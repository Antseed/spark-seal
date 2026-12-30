"""Buyer side. Sends a prompt only after the Spark proves, through its TPM, that it is sealed.
  verify.py [--ref DIR] enroll HOST          record what a good boot looks like, in DIR (default ref/)
  verify.py [--ref DIR] run HOST "prompt" n  check, then talk to it encrypted
  verify.py status HOST                      why the head is not serving yet (not authenticated)
The head's service imports this file to check the second machine."""
import base64, fnmatch, hashlib, hmac, json, os, socket, struct, sys, datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.join(HERE, "ref")
PCRS = [0, 2, 4, 7, 8, 9, 10, 12, 14, 15]
# Files whose content legitimately differs between boots. Only reading them is excused, never executing.
DATA = ("/var/*", "/run/*", "/etc/cups/printers.conf", "/etc/cups/subscriptions.conf",
        "/root/var/lib/plymouth/boot-duration", "/tmp/syscheck-mountpoint-*/canary.txt", "/tmp/tf-p2p-*/nccl.log")
b64 = lambda b: base64.b64encode(b).decode()
un = base64.b64decode
sha = lambda b: hashlib.sha256(b).digest()
tpm2b = lambda b: struct.pack(">H", len(b)) + b

class Refused(Exception):
    pass

def refuse(why):
    raise Refused(why)

def call(host, req, timeout=600):
    with socket.create_connection((host, 8898), timeout=timeout) as s:
        s.sendall(json.dumps(req).encode() + b"\n")
        reply = json.loads(s.makefile("rb").readline())
    if "error" in reply:
        refuse("server error " + reply["error"])
    return reply

def load_refs(folder):
    """The maker's certificates and, once enrolled, the record of a good boot. The head loads them before READY."""
    cert = lambda n: x509.load_der_x509_certificate(open(os.path.join(folder, n), "rb").read())
    path = os.path.join(folder, "good-boot.json")
    good = json.load(open(path)) if os.path.exists(path) else None
    return {"leaf": cert("leaf.cer"), "root": cert("root.cer"), "good": good}

def chip_key(der, refs):
    """The TPM's factory key, accepted only if the certificate chains to the chip maker."""
    der = der[: int.from_bytes(der[2:4], "big") + 4]
    cert = x509.load_der_x509_certificate(der)
    leaf, root = refs["leaf"], refs["root"]
    try:
        cert.verify_directly_issued_by(leaf)
        leaf.verify_directly_issued_by(root)
    except Exception:
        refuse("the TPM certificate is not from the chip maker")
    return cert.public_key()

def kdfa(key, label, context, bits):
    return hmac.new(key, struct.pack(">I", 1) + label + b"\0" + context + struct.pack(">I", bits), hashlib.sha256).digest()[: bits // 8]

def make_credential(ek, name, secret):
    """TPM2_MakeCredential: only the real chip can open this, and only for a key that lives inside it."""
    seed = os.urandom(32)
    wrapped = ek.encrypt(seed, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"IDENTITY\0"))
    enc = Cipher(algorithms.AES(kdfa(seed, b"STORAGE", name, 128)), modes.CFB(bytes(16))).encryptor()
    identity = enc.update(tpm2b(secret)) + enc.finalize()
    mac = hmac.new(kdfa(seed, b"INTEGRITY", b"", 256), identity + name, hashlib.sha256).digest()
    return struct.pack(">II", 0xBADCC0DE, 1) + tpm2b(tpm2b(mac) + identity) + tpm2b(wrapped)

class Reader:
    def __init__(self, b): self.b, self.i = b, 0
    def raw(self, n):
        out = self.b[self.i : self.i + n]; self.i += n; return out
    def num(self, n): return int.from_bytes(self.raw(n), "big")
    def sized(self): return self.raw(self.num(2))

def attestation_key(blob):
    r = Reader(blob[2:])
    kind, name_alg, attrs = r.num(2), r.num(2), r.num(4)
    r.sized()
    symmetric, scheme, scheme_hash, curve, kdf = (r.num(2) for _ in range(5))
    x, y = r.sized(), r.sized()
    need = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 18)  # fixed to this chip, restricted, signing
    if (kind, name_alg, symmetric, scheme, scheme_hash, curve) != (0x23, 0x0B, 0x10, 0x18, 0x0B, 0x03) or attrs & need != need or attrs & (1 << 17):
        refuse("the signing key is not a restricted key of this chip")
    public = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    return public, b"\x00\x0b" + sha(blob[2:])

def check_quote(ak, reply, nonce):
    quote = un(reply["quote"])
    try:
        ak.verify(un(reply["signature"]), quote, ec.ECDSA(hashes.SHA256()))
    except Exception:
        refuse("bad TPM signature")
    r = Reader(quote)
    if r.num(4) != 0xFF544347 or r.num(2) != 0x8018:
        refuse("not a TPM quote")
    r.sized()
    if r.sized() != nonce:
        refuse("old quote replayed")
    r.raw(17 + 8)
    if r.num(4) != 1 or r.num(2) != 0x0B:
        refuse("unexpected PCR bank")
    mask = int.from_bytes(r.raw(r.num(1)), "little")
    selected = [i for i in range(24) if mask >> i & 1]
    if selected != PCRS:
        refuse("unexpected PCR selection")
    if r.sized() != sha(b"".join(bytes.fromhex(reply["pcrs"][str(i)]) for i in selected)):
        refuse("PCR values do not match the signed quote")
    return reply["pcrs"]

def check_log(text, pcrs):
    """Recompute every entry from its file hash and path, so neither can be edited.
    PCR 12 holds what was executed, PCR 10 what was only read."""
    running = {10: bytes(32), 12: bytes(32)}
    matched = {10: False, 12: pcrs["12"] == "0" * 64}
    entries = []
    for line in text.splitlines():
        index, template, _, digest, path = line.split(" ", 4)
        index = int(index)
        algorithm, value = digest.split(":")
        value = bytes.fromhex(value)
        field = algorithm.encode() + b":\0" + value
        name = path.encode() + b"\0"
        computed = sha(struct.pack("<I", len(field)) + field + struct.pack("<I", len(name)) + name)
        violation = set(template) == {"0"}
        if violation and index == 12:  # a program changed while it was in use: what ran is unknown
            refuse("a program was changed while in use: " + path)
        if not violation and computed.hex() != template:
            refuse("log entry edited: " + path)
        if index not in running:
            refuse("unexpected log register")
        running[index] = sha(running[index] + (b"\xff" * 32 if violation else computed))
        matched[index] = matched[index] or running[index].hex() == pcrs[str(index)]
        entries.append((path, "violation" if violation else digest, index == 12))
    if not all(matched.values()):
        refuse("the program log does not match the TPM")
    return entries

def attest(host, refs):
    identity = call(host, {"op": "identity"})
    ak, name = attestation_key(un(identity["ak_pub"]))
    secret, nonce = os.urandom(32), os.urandom(32)
    reply = call(host, {"op": "attest", "nonce": nonce.hex(),
                        "credential": b64(make_credential(chip_key(un(identity["ek_cert"]), refs), name, secret))})
    if un(reply["secret"]) != secret:
        refuse("the signing key is not inside the certified chip")
    pcrs = check_quote(ak, reply, nonce)
    entries = check_log(reply["ima"], pcrs)
    pub = un(reply["key"])
    if pcrs["15"] != sha(bytes(32) + sha(pub)).hex():
        refuse("this is not the key recorded at boot")
    return pub, pcrs, entries

def boot_of(pcrs):
    return {i: pcrs[i] for i in ("0", "2", "4", "7", "8", "9", "14")}

def judge(pcrs, entries, refs):
    """The boot is the recorded one, and nothing ran or was read by root that the record lacks."""
    good = refs["good"]
    if not good:
        refuse("no record of a good boot")
    if pcrs["12"] == "0" * 64:
        refuse("programs were not recorded: the IMA policy was not loaded")
    for i, value in boot_of(pcrs).items():
        if good["boot"].get(i) != value:
            refuse(f"firmware or kernel changed (PCR {i})")
    # Anything executed must be known. So must anything read, except data under /var and /run.
    unknown = sorted((p, d, x) for p, d, x in set(entries) - {tuple(f) for f in good["files"]}
                     if x or p.startswith("/run/sealed-code/") or not any(fnmatch.fnmatch(p, data) for data in DATA))
    if unknown:
        refuse(f"{len(unknown)} unexpected programs or files, e.g. " + ", ".join(p for p, _, _ in unknown[:6]))

def main():
    args, folder = sys.argv[1:], REF
    if args[0] == "--ref":
        folder, args = args[1], args[2:]
    mode, host = args[0], args[1]
    if mode == "status":
        print(call(host, {"op": "status"})["status"])
        return
    refs = load_refs(folder)
    pub, pcrs, entries = attest(host, refs)
    if mode == "enroll":
        path = os.path.join(folder, "good-boot.json")
        files = set(entries) | {tuple(f) for f in (refs["good"] or {}).get("files", [])}
        json.dump({"boot": boot_of(pcrs), "files": sorted(files)}, open(path, "w"))
        print(f"enrolled: {len(files)} programs and files")
        return
    if mode != "run":
        refuse("unknown mode " + mode)
    judge(pcrs, entries, refs)
    print(f"VERIFIED: real TPM, expected boot, {len(entries)} log entries all expected, key recorded at boot")

    mine = X25519PrivateKey.generate()
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"sealed-v1").derive(mine.exchange(X25519PublicKey.from_public_bytes(pub)))
    prompt = args[2] if len(args) > 2 else "Say hello in one sentence."
    limit = int(args[3]) if len(args) > 3 else 300
    box = AESGCM(okm[:32]).encrypt(bytes(12), json.dumps({"messages": [{"role": "user", "content": prompt}], "max_tokens": limit}).encode(), None)
    reply = call(host, {"op": "chat", "key": b64(mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)), "box": b64(box)})
    print(json.loads(AESGCM(okm[32:]).decrypt(bytes(12), un(reply["box"]), None))["content"])

if __name__ == "__main__":
    try:
        main()
    except Refused as why:
        sys.exit(f"REFUSED: {why}")
