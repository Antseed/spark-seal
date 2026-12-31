"""Antseed's colony-pool end-to-end encryption, envelope v3, as packages/node/src/colony-pool/worker-crypto.ts
and docs/protocol/colony-pool.md define it. The service uses the worker side; verify.py and the tests use the
buyer side. test/vectors/ checks both against the TypeScript code."""
import base64, codecs, json, os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 3
INFO = "antseed-worker-e2e/v3"
ROUTE = "POST /v1/chat/completions"  # the one route a worker serves; never one the pool names
MAX_RECIPIENTS = 3
b64 = lambda b: base64.b64encode(b).decode()
un = lambda s: base64.b64decode(s, validate=True)
compact = lambda v: json.dumps(v, separators=(",", ":"), ensure_ascii=False)

# ── P-256 keys: public keys travel as uncompressed points (04 ‖ x ‖ y) ──

def generate_key():
    return ec.generate_private_key(ec.SECP256R1())

def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

def public_key(raw):
    if len(raw) != 65 or raw[0] != 4:
        raise ValueError("not an uncompressed P-256 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)

def hkdf(secret, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info.encode()).derive(secret)

def nonce(seq):
    return bytes(4) + seq.to_bytes(8, "big")

def seal(key, seq, aad, plaintext):
    return AESGCM(key).encrypt(nonce(seq), plaintext, aad.encode())

def unseal(key, seq, aad, sealed):
    return AESGCM(key).decrypt(nonce(seq), sealed, aad.encode())

def recipient_keys(shared, ephemeral_point, worker_point):
    okm = hkdf(shared, ephemeral_point + worker_point, INFO, 64)
    return okm[:32], okm[32:]  # wrap key, response base key

def recipient_list(workers):
    return ",".join(w.lower() for w in workers)

def request_aad(workers, model):
    return f"{INFO}|req|{ROUTE}|{recipient_list(workers)}|{model}"

def wrap_aad(workers, model):
    return f"{INFO}|wrap|{recipient_list(workers)}|{model}"

def response_aad(status, seq, end):
    return f"{INFO}|resp|{status}|{seq}" + ("|end" if end else "")

def response_key(base, salt):
    if len(salt) != 16:
        raise ValueError("response salt must be 16 bytes")
    return hkdf(base, salt, f"{INFO}|resp-key", 32)

# ── worker side ──

def open_request(body, worker, key):
    """(plaintext JSON object, plaintext length, response base key) of a request sealed to `key` for `worker`."""
    outer = json.loads(body)
    envelope, model = outer["antseed_e2e"], outer["model"]
    if envelope["v"] != VERSION or not isinstance(model, str):
        raise ValueError("unsupported envelope")
    recipients = envelope["recipients"]
    if not 1 <= len(recipients) <= MAX_RECIPIENTS:
        raise ValueError("malformed envelope")
    workers = [r["worker"] for r in recipients]
    if len({w.lower() for w in workers}) != len(workers):
        raise ValueError("envelope names a worker twice")
    mine = next((r for r in recipients if r["worker"].lower() == worker.lower()), None)
    if mine is None:
        raise ValueError("envelope is addressed to other workers")
    ephemeral = un(mine["epk"])
    wrap, base = recipient_keys(key.exchange(ec.ECDH(), public_key(ephemeral)), ephemeral, point(key))
    content_key = unseal(wrap, 0, wrap_aad(workers, model), un(mine["wk"]))
    plaintext = unseal(content_key, 0, request_aad(workers, model), un(envelope["ct"]))
    inner = json.loads(plaintext)
    if inner.get("model") != model:
        raise ValueError("inner and outer model differ")
    return inner, len(plaintext), base

def split_events(buffer):
    parts = buffer.replace("\r\n", "\n").split("\n\n")
    return [e for e in parts[:-1] if e.strip()], parts[-1]

def event_data(event):
    lines = [line[5:].removeprefix(" ") for line in event.split("\n") if line.startswith("data:")]
    return "\n".join(lines) if lines else None

def usage_of(data):
    try:
        usage = json.loads(data).get("usage")
    except (ValueError, AttributeError):
        return None
    return usage if isinstance(usage, dict) else None

class ResponseSealer:
    """Seals one answer for the buyer under its own key, naming `worker` so the buyer picks that key."""
    def __init__(self, base, worker, salt=None):
        salt = salt or os.urandom(16)
        self.key, self.salt, self.worker = response_key(base, salt), b64(salt), worker
        self.seq, self.buffer = 0, ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def seal_body(self, body, status):
        out = {"antseed_e2e": {"v": VERSION, "worker": self.worker, "salt": self.salt,
                               "ct": b64(seal(self.key, 0, response_aad(status, 0, True), body))}}
        usage = usage_of(body.decode("utf-8", "replace"))
        if usage is not None:
            out["usage"] = usage  # in the clear, so the pool's seller can meter
        return compact(out).encode()

    def push(self, chunk, status):
        events, self.buffer = split_events(self.buffer + self.decoder.decode(chunk))
        return "".join(self._event(e, status) for e in events).encode()

    def finish(self, status):
        self.buffer += self.decoder.decode(b"", True)
        tail = self._event(self.buffer, status) if self.buffer.strip() else ""
        self.buffer = ""
        return (tail + self._record(b"", status, True)).encode()

    def _record(self, plaintext, status, end):
        seq, self.seq = self.seq, self.seq + 1
        record = {"seq": seq}
        if end:
            record["end"] = True
        record["ct"] = b64(seal(self.key, seq, response_aad(status, seq, end), plaintext))
        if seq == 0:
            record.update(worker=self.worker, salt=self.salt)
        return f"data: {compact({'antseed_e2e': record})}\n\n"

    def _event(self, event, status):
        out = self._record(event.encode(), status, False)
        data = event_data(event)
        usage = usage_of(data) if data else None
        if usage is not None:
            out += f"data: {compact({'choices': [], 'usage': usage})}\n\n"
        return out

# ── buyer side ──

def seal_request(body, recipients):
    """`body` (a dict naming a model) sealed to `recipients`, a list of (worker address, public point).
    Returns (request bytes, {lowercase worker: response base key}). Unbound: no buyer signature or channel."""
    model = body["model"]
    workers = [w for w, _ in recipients]
    content_key = os.urandom(32)
    ct = seal(content_key, 0, request_aad(workers, model), compact(body).encode())
    entries, bases = [], {}
    for worker, worker_point in recipients:
        ephemeral = generate_key()
        wrap, base = recipient_keys(ephemeral.exchange(ec.ECDH(), public_key(worker_point)), point(ephemeral), worker_point)
        bases[worker.lower()] = base
        entries.append({"worker": worker, "epk": b64(point(ephemeral)), "wk": b64(seal(wrap, 0, wrap_aad(workers, model), content_key))})
    outer = {"model": model}
    for name in ("stream", "max_tokens", "max_completion_tokens"):
        if name in body:
            outer[name] = body[name]
    outer["antseed_e2e"] = {"v": VERSION, "recipients": entries, "ct": b64(ct)}
    return compact(outer).encode(), bases

def open_body(body, status, bases):
    envelope = json.loads(body)["antseed_e2e"]
    key = response_key(bases[envelope["worker"].lower()], un(envelope["salt"]))
    return unseal(key, 0, response_aad(status, 0, True), un(envelope["ct"]))

def open_stream(data, status, bases):
    """The plaintext SSE of a whole sealed stream; raises unless it ends with the authenticated end record."""
    events, rest = split_events(data.decode())
    out, seq, key, complete = [], 0, None, False
    for event in events:
        envelope = json.loads(event_data(event)).get("antseed_e2e")
        if envelope is None:
            continue  # usage in the clear
        if complete or envelope["seq"] != seq:
            raise ValueError("answer events are out of order")
        if seq == 0:
            key = response_key(bases[envelope["worker"].lower()], un(envelope["salt"]))
        complete = envelope.get("end") is True
        plaintext = unseal(key, seq, response_aad(status, seq, complete), un(envelope["ct"]))
        if not complete:
            out.append(plaintext.decode() + "\n\n")
        seq += 1
    if rest.strip() or not complete:
        raise ValueError("answer was cut off")
    return "".join(out)
