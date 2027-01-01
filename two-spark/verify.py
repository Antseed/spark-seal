"""Buyer side. Sends a prompt only after the Spark proves, through its TPM, that it is sealed, on a chip the
record names.
  verify.py [--ref DIR] enroll HOST          record what a good boot looks like, in DIR/good-boot.json
                                             (default ref/), the reference format of @antseed/node's
                                             verifyPlatformEvidence
  verify.py [--ref DIR] run HOST "prompt" n  check, then talk to it encrypted
  verify.py status HOST                      why the head is not serving yet (not authenticated)
The head's service imports this file to check the second machine."""
import base64, collections, contextlib, datetime, fnmatch, hashlib, hmac, json, os, select, socket, struct, sys, time
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import e2e
from e2e import b64
REF = os.path.join(HERE, "ref")
PORT = 8898
CONNECT_SECONDS = 5  # to reach the service: it is on this network or it is down, and a caller may be waiting
PROTOCOL = 3  # of the service's JSON lines: every request names it, and the service refuses any other
PCRS = [0, 2, 4, 7, 8, 9, 10, 12, 14, 15]
# Files whose content legitimately differs between boots. Only reading them is excused, never executing.
DATA = ("/var/*", "/run/*", "/etc/cups/printers.conf", "/etc/cups/subscriptions.conf",
        "/root/var/lib/plymouth/boot-duration", "/tmp/syscheck-mountpoint-*/canary.txt", "/tmp/tf-p2p-*/nccl.log")
un = base64.b64decode
sha = lambda b: hashlib.sha256(b).digest()
tpm2b = lambda b: struct.pack(">H", len(b)) + b

class Refused(Exception):
    pass

class ServiceError(Refused):
    """The service answered a request with an error, and showed nothing to judge."""

def refuse(why):
    raise Refused(why)

MAX_REPLY_BYTES = 64 * 1024 * 1024  # one reply line: evidence with a program log of a few MB

def writable(sock, seconds):
    """Whether `sock` finished connecting within `seconds`."""
    waiting = select.poll()  # select() cannot take a descriptor above 1023
    waiting.register(sock, select.POLLOUT)
    return bool(waiting.poll(seconds * 1000))

def connect(host, waiter=None):
    """A connection to the service, within CONNECT_SECONDS. A `waiter` that left ends the attempt at once:
    nothing else is waiting on it."""
    family, kind, proto, _, address = socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM)[0]
    s = socket.socket(family, kind, proto)
    try:
        s.setblocking(False)
        s.connect_ex(address)
        deadline = time.monotonic() + CONNECT_SECONDS
        while not writable(s, 0.1):
            if waiter and waiter.left():
                raise ConnectionAbortedError("whoever waited on this connection left")
            if time.monotonic() > deadline:
                raise TimeoutError("the service could not be reached")
        error = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise OSError(error, os.strerror(error))
        s.setblocking(True)
        return s
    except BaseException:
        s.close()
        raise

@contextlib.contextmanager
def connected(host, timeout, waiter):
    """A connection to the service that `waiter` (a server.Caller, or nobody) is told of, so it can close it."""
    with connect(host, waiter) as s:
        s.settimeout(timeout)
        if waiter:
            waiter.hold(s)
        try:
            yield s
        finally:
            if waiter:
                waiter.hold(None)

@contextlib.contextmanager
def exchange(host, req, timeout=600, waiter=None):
    """Sends one request line to the service and gives its reply lines, each read within `timeout` of the last."""
    with connected(host, timeout, waiter) as s:
        s.sendall(json.dumps(dict(req, v=PROTOCOL)).encode() + b"\n")
        with s.makefile("rb") as replies:
            yield replies

def reply_line(s, seconds):
    """One reply line, within `seconds` in all: a service that sends a byte now and then is not waited on longer
    than one that sends nothing."""
    deadline, parts, size = time.monotonic() + seconds, [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the reply took too long")
        s.settimeout(left)
        part = s.recv(1 << 20)
        if not part:
            raise ConnectionError("the reply was cut off")
        parts.append(part)
        size += len(part)
        if size > MAX_REPLY_BYTES:
            raise ValueError("the reply is too large")
        if b"\n" in part:
            return b"".join(parts).split(b"\n", 1)[0]

def call(host, req, timeout=600, waiter=None):
    """One request and its one reply line, the whole of it within `timeout` seconds once connected."""
    with connected(host, timeout, waiter) as s:
        s.sendall(json.dumps(dict(req, v=PROTOCOL)).encode() + b"\n")
        reply = json.loads(reply_line(s, timeout))
    if reply.get("error") == "unsupported_version":
        refuse(f"the service speaks protocol {reply.get('v')}, this verifier {PROTOCOL}: update both together")
    if "error" in reply:
        raise ServiceError("server error " + reply["error"])
    return reply

def load_refs(folder):
    """The maker's root and, once enrolled, the record of a good boot. The head loads them before READY."""
    root = os.path.join(folder, "root.cer")
    if not os.path.exists(root):
        root = os.path.join(HERE, "ref", "root.cer")
    path = os.path.join(folder, "good-boot.json")
    good = json.load(open(path)) if os.path.exists(path) else None
    if good is not None and ("bootPcrs" not in good or not good.get("chips") or any(len(f) != 3 for f in good.get("files", []))):
        refuse(path + " is in the old format: delete it and enroll again")
    return {"root": x509.load_der_x509_certificate(open(root, "rb").read()), "good": good}

def valid_now(cert):
    now = datetime.datetime.now(datetime.timezone.utc)
    # Ubuntu 24.04 ships a cryptography without the *_utc properties.
    start = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return start - datetime.timedelta(minutes=1) <= now <= end

def is_ca(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False

def endorsement(der):
    """(certificate, chip id) of the TPM's factory certificate, without the padding NV storage may add. The chip
    id is the SHA-256 of the certificate: what a record names to mean this machine and no other."""
    der = der[: int.from_bytes(der[2:4], "big") + 4]
    return x509.load_der_x509_certificate(der), sha(der).hex()

def verify_chip_certificate(cert, intermediate, refs):
    """Accepts the factory certificate only if it chains, through the intermediate the machine sent, to the chip
    maker's root held here. That shows a real TPM of the maker, not which machine it is in: see judge()."""
    middle, root = x509.load_der_x509_certificate(intermediate), refs["root"]
    try:
        cert.verify_directly_issued_by(middle)
        middle.verify_directly_issued_by(root)
        if is_ca(cert) or not is_ca(middle) or not all(map(valid_now, (cert, middle, root))):
            raise ValueError
    except Exception:
        refuse("the TPM certificate is not from the chip maker")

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
    if r.sized() != pcr_digest(reply["pcrs"], selected):
        refuse("PCR values do not match the signed quote")
    return reply["pcrs"]

def pcr_digest(pcrs, selected=PCRS):
    """What a quote signs of the PCR values (hex, by register number as text): their hash, in register order."""
    return sha(b"".join(bytes.fromhex(pcrs[str(i)]) for i in selected))

def key_measurement(service_key, signing_key):
    """What PCR 15 is extended with at boot: the keys this boot made."""
    return sha(service_key + signing_key)

def check_log(text, pcrs):
    """Recompute every entry from its file hash and path, so neither can be edited.
    PCR 12 holds what was executed, PCR 10 what was only read. A violation (a file open for writing while it
    was measured) covers neither path nor digest, so none is accepted, as in Antseed's verifier."""
    running = {10: bytes(32), 12: bytes(32)}
    matched = {10: False, 12: pcrs["12"] == "0" * 64}  # nothing executed was recorded: judge() says so
    entries, violations = [], []
    for line in text.splitlines():
        index, template, _, digest, path = line.lstrip().split(" ", 4)
        index = int(index)
        if index not in running:
            refuse("unexpected log register")
        algorithm, value = digest.split(":")
        value = bytes.fromhex(value)
        field = algorithm.encode() + b":\0" + value
        name = path.encode() + b"\0"
        computed = sha(struct.pack("<I", len(field)) + field + struct.pack("<I", len(name)) + name)
        violation = set(template) == {"0"}
        if violation:
            violations.append(path)
        elif computed.hex() != template:
            refuse("log entry edited: " + path)
        running[index] = sha(running[index] + (b"\xff" * 32 if violation else computed))
        matched[index] = matched[index] or running[index].hex() == pcrs[str(index)]
        entries.append((path, digest, index == 12))
    if not all(matched.values()):
        refuse("the program log does not match the TPM")
    if violations:
        refuse("measurement violations (files open for writing while measured): " + ", ".join(sorted(set(violations))))
    return entries

def evidence(host, refs, timeout=600, waiter=None):
    """The machine's answer to a fresh challenge: the PlatformEvidence of @antseed/node."""
    identity = call(host, {"op": "identity"}, timeout, waiter)
    ak, name = attestation_key(un(identity["akPublic"]))
    secret, nonce = os.urandom(32), os.urandom(32)
    # The intermediate is checked against the root after the answer; the EK is only used to wrap the secret.
    cert, chip = endorsement(un(identity["ekCertificate"]))
    reply = call(host, {"op": "attest", "nonce": nonce.hex(), "credential": b64(make_credential(cert.public_key(), name, secret))},
                 timeout, waiter)
    verify_chip_certificate(cert, un(reply["intermediateCertificate"]), refs)
    if un(reply["secret"]) != secret:
        refuse("the signing key is not inside the certified chip")
    pcrs = check_quote(ak, reply, nonce)
    return reply, chip, pcrs

AttestedBoot = collections.namedtuple("AttestedBoot", "service_key signing_key chip pcrs entries")

def attest(host, refs, timeout=600, waiter=None):
    """What a machine that answered a fresh challenge showed."""
    reply, chip, pcrs = evidence(host, refs, timeout, waiter)
    entries = check_log(reply["imaLog"], pcrs)
    pub, signing = bytes.fromhex(reply["serviceKey"]), bytes.fromhex(reply["signingKey"])
    e2e.public_key(pub)
    e2e.public_key(signing)
    if pcrs["15"] != sha(bytes(32) + key_measurement(pub, signing)).hex():
        refuse("these are not the keys recorded at boot")
    return AttestedBoot(pub, signing, chip, pcrs, entries)

def require_programs_recorded(pcrs):
    """PCR 12 holds what was executed: empty, the IMA policy was not loaded, and the log says nothing."""
    if pcrs["12"] == "0" * 64:
        refuse("programs were not recorded: the IMA policy was not loaded")

def boot_of(pcrs):
    return {i: pcrs[i] for i in ("0", "2", "4", "7", "8", "9", "14")}

def judge(boot, refs):
    """The machine is one the record names, its boot is the recorded one, and nothing ran or was read by root that
    the record lacks. Anyone can write a good boot's values into a TPM module of their own, so a record that names
    no chip accepts no machine."""
    chip, pcrs, entries = boot.chip, boot.pcrs, boot.entries
    good = refs["good"]
    if not good:
        refuse("no record of a good boot")
    if chip not in good.get("chips", []):
        refuse(f"this TPM chip is not the recorded machine's: {chip}")
    require_programs_recorded(pcrs)
    if set(good["bootPcrs"].get("9", "0")) == {"0"}:
        refuse("the record measured no initrd (PCR 9)")
    for i, value in boot_of(pcrs).items():
        if good["bootPcrs"].get(i) != value:
            refuse(f"firmware or kernel changed (PCR {i})")
    # Anything executed must be known. So must anything read, except the record's data paths.
    unknown = sorted((p, d, x) for p, d, x in set(entries) - {tuple(f) for f in good["files"]}
                     if x or p.startswith("/run/sealed-code/") or not any(fnmatch.fnmatchcase(p, data) for data in good["dataPaths"]))
    if unknown:
        refuse(f"{len(unknown)} unexpected programs or files, e.g. " + ", ".join(p for p, _, _ in unknown[:6]))

def record(folder, refs, boot):
    """Adds this boot to the record: {chips, bootPcrs, files: [[path, digest, executed]], dataPaths}. A record is
    of one machine: its chip is fixed by the first boot recorded."""
    chip, pcrs, entries = boot.chip, boot.pcrs, boot.entries
    chips = (refs["good"] or {}).get("chips") or [chip]
    if chip not in chips:
        refuse(f"the record is of another TPM chip than this one ({chip}): delete it to record this machine")
    # A boot judge() could never accept is not recorded: it would replace a record that works.
    require_programs_recorded(pcrs)
    if set(pcrs["9"]) == {"0"}:
        refuse("this boot measured no initrd (PCR 9)")
    os.makedirs(folder, exist_ok=True)
    files = set(entries) | {tuple(f) for f in (refs["good"] or {}).get("files", [])}
    with open(os.path.join(folder, "good-boot.json"), "w") as out:
        # The excused paths are chosen once: a record narrowed by hand stays narrowed, even to nothing.
        data = (refs["good"] or {}).get("dataPaths", list(DATA))
        json.dump({"chips": chips, "bootPcrs": boot_of(pcrs), "files": sorted(files), "dataPaths": data}, out)
    return len(files)

def ask(host, pub, prompt, limit):
    """One sealed chat request straight to the service, as a pool worker would relay it."""
    worker = "0x" + "00" * 19 + "01"  # any address: the service has no identity of its own
    body = {"model": "sealed", "messages": [{"role": "user", "content": prompt}], "max_tokens": limit}
    sealed, bases = e2e.seal_request(body, [(worker, pub)])
    status, data = None, bytearray()
    with exchange(host, {"op": "e2e", "worker": worker, "key": pub.hex(), "body": b64(sealed)}) as replies:
        for line in replies:
            reply = json.loads(line)
            if "error" in reply:
                refuse("server error " + reply["error"])
            status = reply.get("status", status)
            data.extend(un(reply.get("data", "")))
            if reply.get("end"):
                plain = e2e.open_body(data, status, bases)
                if status != 200:
                    refuse(f"the engine refused the request ({status})")  # its error need not be JSON
                return json.loads(plain)["choices"][0]["message"]["content"]
    refuse("the answer was cut off")

def main():
    args, folder = sys.argv[1:], REF
    if args[0] == "--ref":
        folder, args = args[1], args[2:]
    mode, host = args[0], args[1]
    if mode == "status":
        print(call(host, {"op": "status"})["status"])
        return
    if mode not in ("enroll", "run"):
        refuse("unknown mode " + mode)
    refs = load_refs(folder)
    boot = attest(host, refs)
    if mode == "enroll":
        print(f"enrolled TPM chip {boot.chip}: check it is this machine's. {record(folder, refs, boot)} programs and files")
        return
    judge(boot, refs)
    print(f"VERIFIED: real TPM, expected boot, {len(boot.entries)} log entries all expected, keys recorded at boot")
    print(ask(host, boot.service_key, args[2] if len(args) > 2 else "Say hello in one sentence.", int(args[3]) if len(args) > 3 else 300))

if __name__ == "__main__":
    try:
        main()
    except Refused as why:
        sys.exit(f"REFUSED: {why}")
