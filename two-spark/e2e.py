"""Antseed's colony-pool end-to-end encryption, envelope v3, and its usage receipts, as
packages/node/src/colony-pool/worker-crypto.ts, usage-receipt.ts and docs/protocol/colony-pool.md define them. The service uses the worker side; verify.py and the tests use the
buyer side. test/vectors/ checks both against the TypeScript code."""
import base64, codecs, collections, hashlib, json, os, re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 3
INFO = "antseed-worker-e2e/v3"
METHOD, PATH = "POST", "/v1/chat/completions"
ROUTE = f"{METHOD} {PATH}"  # the one route a worker serves; never one the pool names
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

# ── usage receipts: what an answer used, signed by the key measured with the service key ──

ZERO_CHANNEL = "0x" + "00" * 32

def parsed(body):
    """A sealed request's JSON: taken as it is when already parsed, as its ciphertext can be large."""
    return body if isinstance(body, dict) else json.loads(body)

def request_context(envelope, ciphertext):
    """(payment channel, SHA-256 of the ciphertext) of a sealed request: what its receipt names."""
    channel = envelope.get("channel")
    if not isinstance(channel, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", channel):
        channel = ZERO_CHANNEL
    return channel.lower(), hashlib.sha256(ciphertext).hexdigest()

Counts = collections.namedtuple("Counts", "input cached output")  # tokens; the input includes the cached ones

def counts_of(usage):
    """The Counts of an OpenAI-style usage object, as Antseed bills it: cache hits are part of the input."""
    def count(value):
        return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else 0
    details = usage.get("prompt_tokens_details")
    cached = details.get("cached_tokens") if isinstance(details, dict) else None
    if cached is None:
        cached = usage.get("prompt_cache_hit_tokens", usage.get("cache_read_input_tokens"))
    total = count(usage.get("prompt_tokens"))
    return Counts(total, min(count(cached), total), count(usage.get("completion_tokens")))

def receipt_message(worker, channel, request, answer, status, counts):
    counts = Counts(*counts)
    return "\n".join(["antseed-usage-receipt/v1", "worker:" + worker.lower(), "channel:" + channel.lower(),
                      "request:" + request, "answer:" + answer, f"status:{status}",
                      f"input:{counts.input}", f"cached-input:{counts.cached}", f"output:{counts.output}"])

# ── worker side ──

# A sealed request, opened: its JSON object and that plaintext's length, the key its answer is sealed under,
# and the payment channel and request digest its receipt names.
Opened = collections.namedtuple("Opened", "inner length base channel request")

def open_request(body, worker, key):
    """The Opened request sealed to `key` for `worker`."""
    outer = parsed(body)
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
    ciphertext = un(envelope["ct"])
    plaintext = unseal(content_key, 0, request_aad(workers, model), ciphertext)
    inner = json.loads(plaintext)
    if inner.get("model") != model:
        raise ValueError("inner and outer model differ")
    return Opened(inner, len(plaintext), base, *request_context(envelope, ciphertext))

MAX_EVENT_CHARS = 4 * 1024 * 1024  # one SSE event of an answer, in decoded characters; a token's delta is a few hundred

def split_events(buffer):
    parts = buffer.replace("\r\n", "\n").split("\n\n")
    return [e for e in parts[:-1] if e.strip()], parts[-1]

def event_data(event):
    # A field ends at its first colon; a line that is only "data" is a data line with no text.
    fields = (line.partition(":") for line in event.split("\n"))
    lines = [value.removeprefix(" ") for name, _, value in fields if name == "data"]
    return "\n".join(lines) if lines else None

def usage_of(data):
    try:
        usage = json.loads(data).get("usage")
    except (ValueError, AttributeError):
        return None
    return usage if isinstance(usage, dict) else None

class ResponseSealer:
    """Seals one answer for the buyer under its own key, naming `worker` so the buyer picks that key.
    With `receipt` (the signing key, the channel and the request digest) it signs what the answer used."""
    def __init__(self, base, worker, salt=None, receipt=None):
        salt = salt or os.urandom(16)
        self.key, self.salt, self.worker = response_key(base, salt), b64(salt), worker
        self.seq, self.buffer = 0, ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.receipt, self.answer = receipt, hashlib.sha256(salt)
        self.counts = Counts(0, 0, 0)  # stay 0 when the engine reports no usage
        self.complete = False  # a whole `data: [DONE]` event was sealed: the engine finished its stream

    def _sealed(self, seq, aad, plaintext):
        ct = seal(self.key, seq, aad, plaintext)
        self.answer.update(ct)
        return b64(ct)

    def _count(self, usage):
        """Folds one usage report in, as Antseed's UsageTally does: the input from the report with the most
        of it, the largest output."""
        new, held = counts_of(usage), self.counts
        if new.input <= 0 and new.output <= 0:
            return
        if new.input > 0 and new.input >= held.input:
            held = held._replace(input=new.input, cached=new.cached)
        self.counts = held._replace(output=max(held.output, new.output))

    def _receipt(self, status):
        if not self.receipt:
            return {}
        signing, channel, request = self.receipt
        message = receipt_message(self.worker, channel, request, self.answer.hexdigest(), status, self.counts)
        signature = signing.sign(message.encode(), ec.ECDSA(hashes.SHA256()))
        return {"antseed_usage_receipt": {"v": 1, "inputTokens": self.counts.input, "cachedInputTokens": self.counts.cached,
                                          "outputTokens": self.counts.output, "signature": b64(signature)}}

    def seal_body(self, body, status):
        out = {"antseed_e2e": {"v": VERSION, "worker": self.worker, "salt": self.salt,
                               "ct": self._sealed(0, response_aad(status, 0, True), body)}}
        usage = usage_of(body.decode("utf-8", "replace"))
        if usage is not None:
            out["usage"] = usage  # in the clear, so the pool's seller can meter
            self._count(usage)
        out.update(self._receipt(status))
        return compact(out).encode()

    def push(self, chunk, status):
        events, self.buffer = split_events(self.buffer + self.decoder.decode(chunk))
        # An event that never ends would be held here, in locked memory, for as long as the engine sends.
        if len(self.buffer) > MAX_EVENT_CHARS or any(len(event) > MAX_EVENT_CHARS for event in events):
            raise ValueError("the engine sent an event over the size limit")
        return "".join(self._event(e, status) for e in events).encode()

    def finish(self, status):
        # What is left was never ended by a blank line, so no client would dispatch it: it is dropped.
        self.buffer = ""
        return self._record(b"", status, True).encode()

    def _record(self, plaintext, status, end):
        seq, self.seq = self.seq, self.seq + 1
        record = {"seq": seq}
        if end:
            record["end"] = True
        record["ct"] = self._sealed(seq, response_aad(status, seq, end), plaintext)
        if seq == 0:
            record.update(worker=self.worker, salt=self.salt)
        out = {"antseed_e2e": record}
        if end:
            out.update(self._receipt(status))
        return f"data: {compact(out)}\n\n"

    def _event(self, event, status):
        data = event_data(event)
        # [DONE] ends the answer: data after it could raise the counts of one already finished. A block with
        # no data (a comment sent as a heartbeat) is nothing a client would act on, and is left out.
        if self.complete:
            if data is None:
                return ""
            raise ValueError("the engine sent an event after [DONE]")
        out = self._record(event.encode(), status, False)
        self.complete = self.complete or data == "[DONE]"
        usage = usage_of(data) if data else None
        if usage is not None:
            self._count(usage)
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
    wrap_context = wrap_aad(workers, model)
    for worker, worker_point in recipients:
        ephemeral = generate_key()
        ephemeral_point = point(ephemeral)
        wrap, base = recipient_keys(ephemeral.exchange(ec.ECDH(), public_key(worker_point)), ephemeral_point, worker_point)
        bases[worker.lower()] = base
        entries.append({"worker": worker, "epk": b64(ephemeral_point), "wk": b64(seal(wrap, 0, wrap_context, content_key))})
    outer = {"model": model}
    for name in ("stream", "max_tokens", "max_completion_tokens"):
        if name in body:
            outer[name] = body[name]
    outer["antseed_e2e"] = {"v": VERSION, "recipients": entries, "ct": b64(ct)}
    return compact(outer).encode(), bases

def key_of(envelope, bases):
    """The key of the answer whose first envelope this is."""
    return response_key(bases[envelope["worker"].lower()], un(envelope["salt"]))

def open_body(body, status, bases):
    envelope = json.loads(body)["antseed_e2e"]
    return unseal(key_of(envelope, bases), 0, response_aad(status, 0, True), un(envelope["ct"]))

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
            key = key_of(envelope, bases)
        complete = envelope.get("end") is True
        plaintext = unseal(key, seq, response_aad(status, seq, complete), un(envelope["ct"]))
        if not complete:
            out.append(plaintext.decode() + "\n\n")
        seq += 1
    if rest.strip() or not complete:
        raise ValueError("answer was cut off")
    return "".join(out)
