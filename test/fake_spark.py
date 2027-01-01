"""A software stand-in for a sealed Spark: the real two-spark/server.py with its TPM, program log and engine
replaced, and a test CA in place of the chip maker's. For tests only; every value in it is made up.
  python3 test/fake_spark.py PORT    serve until killed, printing where the test root and record are"""
import datetime, hashlib, hmac, http.client, http.server, importlib.util, json, os, struct, sys, tempfile, threading

SPARK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "two-spark")
sys.path.insert(0, SPARK)
import verify
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

sha = lambda b: hashlib.sha256(b).digest()
be = lambda v, n: v.to_bytes(n, "big")
sized = lambda b: be(len(b), 2) + b
FILES = (("boot_aggregate", False), ("/usr/bin/example-server", True), ("/etc/example.conf", False),
         ("/run/sealed-code/own-leaf.cer", False), ("/var/lib/example/state", False))

def certificate(name, issuer, public, signer, ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    cn = lambda n: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])
    return (x509.CertificateBuilder().subject_name(cn(name)).issuer_name(cn(issuer)).public_key(public)
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True).sign(signer, hashes.SHA256()))

class Maker:
    """The test chip maker: one root, and an intermediate per machine."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.root = certificate("Test TPM Root", "Test TPM Root", self.key.public_key(), self.key, True)

    def pem(self):
        return self.root.public_bytes(serialization.Encoding.PEM)

class Machine:
    def __init__(self, maker, role, settings=None, files=FILES, violations=(), contents=None):
        self.folder = tempfile.TemporaryDirectory(prefix="spark-")  # removed with the machine
        self.dir = self.folder.name
        self.files, self.violations = list(files), set(violations)
        self.contents = contents or {}  # what a measured file holds, where a test cares
        middle = ec.generate_private_key(ec.SECP256R1())
        self.ek = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ak = ec.generate_private_key(ec.SECP256R1())
        der = lambda c: c.public_bytes(serialization.Encoding.DER)
        self.intermediate = der(certificate("Test TPM CA", "Test TPM Root", middle.public_key(), maker.key, True))
        self.ek_der = der(certificate("Test TPM", "Test TPM CA", self.ek.public_key(), middle, False))
        self.ek_cert = self.ek_der + b"\xff" * 16  # padded, as NV storage holds it
        numbers = self.ak.public_key().public_numbers()
        self.ak_area = (be(0x23, 2) + be(0x0B, 2) + be(0x00050072, 4) + sized(b"") + be(0x10, 2) + be(0x18, 2) +
                        be(0x0B, 2) + be(0x03, 2) + be(0x10, 2) + sized(be(numbers.x, 32)) + sized(be(numbers.y, 32)))
        self.write("own-leaf.cer", self.intermediate)
        self.write("root.cer", der(maker.root))
        self.pcrs = {i: (sha(f"test PCR {i}".encode()) if i < 10 or i == 14 else bytes(32)) for i in range(24)}
        self.log()
        self.server = load_server()
        self.server.HERE, self.server.ROLE = self.dir, role
        self.server.IMA, self.server.PCR_DIR = os.path.join(self.dir, "ima"), self.dir
        self.server.SETTINGS.update(settings or {})
        self.server.tpm = self.tpm

    def chip(self):
        return sha(self.ek_der).hex()

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)

    def set_pcr(self, i, value):
        self.pcrs[i] = value
        self.write(str(i), value.hex().upper().encode() + b"\n")  # as sysfs shows them

    def log(self):
        running, lines = {10: bytes(32), 12: bytes(32)}, []
        for path, executed in self.files:
            index, violation = 12 if executed else 10, path in self.violations
            digest = bytes(32) if violation else sha(self.contents.get(path, path.encode()))
            field, name = b"sha256:\0" + digest, path.encode() + b"\0"
            entry = sha(struct.pack("<I", len(field)) + field + struct.pack("<I", len(name)) + name)
            running[index] = sha(running[index] + (b"\xff" * 32 if violation else entry))
            lines.append(f"{index} {bytes(32).hex() if violation else entry.hex()} ima-ng sha256:{digest.hex()} {path}\n")
        self.write("ima", "".join(lines).encode())
        for i in range(24):
            self.set_pcr(i, running.get(i, self.pcrs[i]))

    def tpm(self, *args):
        """The tpm2-tools commands server.py runs, with keys in memory and files in this machine's folder."""
        command, opt = args[0], dict(zip(args[1::2], args[2::2]))
        if command == "tpm2_createak":
            self.write("ak.pub", sized(self.ak_area))
        elif command == "tpm2_pcrextend":
            index, value = args[1].split(":sha256=")
            self.set_pcr(int(index), sha(self.pcrs[int(index)] + bytes.fromhex(value)))
        elif command == "tpm2_nvread":
            return self.ek_cert
        elif command == "tpm2_activatecredential":
            with open(self.path(opt["-i"]), "rb") as f:
                self.write("secret", self.activate(f.read()))
        elif command == "tpm2_quote":
            selected = [int(i) for i in opt["-l"].split(":")[1].split(",")]
            mask = sum(1 << i for i in selected).to_bytes(3, "little")
            quote = (be(0xFF544347, 4) + be(0x8018, 2) + sized(b"name") + sized(bytes.fromhex(opt["-q"])) +
                     bytes(25) + be(1, 4) + be(0x0B, 2) + be(3, 1) + mask +
                     sized(sha(b"".join(self.pcrs[i] for i in selected))))
            self.write(opt["-m"], quote)
            self.write(opt["-s"], self.ak.sign(quote, ec.ECDSA(hashes.SHA256())))
        return b""

    def activate(self, blob):
        length = int.from_bytes(blob[8:10], "big")
        wrapped = blob[12 + length :]
        sealed = blob[10 : 10 + length]
        integrity = sealed[2 : 2 + int.from_bytes(sealed[:2], "big")]
        encrypted = sealed[2 + len(integrity) :]
        seed = self.ek.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"IDENTITY\0"))
        name = b"\x00\x0b" + sha(self.ak_area)
        if not hmac.compare_digest(integrity, hmac.new(verify.kdfa(seed, b"INTEGRITY", b"", 256), encrypted + name, hashlib.sha256).digest()):
            raise ValueError("credential integrity check failed")
        dec = Cipher(algorithms.AES(verify.kdfa(seed, b"STORAGE", name, 128)), modes.CFB(bytes(16))).decryptor()
        plain = dec.update(encrypted) + dec.finalize()
        return plain[2 : 2 + int.from_bytes(plain[:2], "big")]

    def serve(self, port=0):
        real_open = open
        self.server.open = lambda p, *a: real_open(p if os.path.isabs(p) else self.path(p), *a)
        self.server.make_key()
        listening = self.server.Server(("127.0.0.1", port), self.server.Handler)
        threading.Thread(target=listening.serve_forever, daemon=True).start()
        return listening

def load_server():
    """A copy of server.py of its own, so two machines can run in one process."""
    spec = importlib.util.spec_from_file_location("server_copy", os.path.join(SPARK, "server.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class Engine(http.server.ThreadingHTTPServer):
    """An OpenAI-compatible engine that answers "Hello" and remembers what it was asked."""
    def __init__(self):
        super().__init__(("127.0.0.1", 0), EngineHandler)
        self.requests = []
        self.broken, self.hold, self.dropped = False, None, threading.Event()
        self.short, self.stall, self.tail = False, None, None
        self.refusal = None  # (status, body) to answer with instead
        threading.Thread(target=self.serve_forever, daemon=True).start()

class EngineHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(body)
        if self.server.hold is not None:  # never answers: notes when the service gives up on it
            self.connection.settimeout(10)
            if not self.connection.recv(1):
                self.server.dropped.set()
            return
        if self.server.refusal:
            status, text = self.server.refusal
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(text)
            return
        # Some of the prompt came from a cache: a receipt has to say how much, not only the total.
        usage = {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9, "prompt_tokens_details": {"cached_tokens": 3}}
        if body["stream"]:
            chunks = [{"choices": [{"index": 0, "delta": {"content": "Hel"}}]},
                      {"choices": [{"index": 0, "delta": {"content": "lo"}, "finish_reason": "stop"}]},
                      {"choices": [], "usage": usage}]
            data = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks)
            if not self.server.broken:
                data += "data: [DONE]\n\n"
            kind = "text/event-stream"
        else:
            said = "Ready." if body.get("reasoning_effort") == "none" else "Hello"  # a pool's join check wants "ready"
            data = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": said},
                                            "finish_reason": "stop"}], "usage": usage})
            kind = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        if self.server.short:  # declares more than it sends
            self.send_header("Content-Length", str(len(data) + 100))
        self.end_headers()
        if self.server.stall is not None:  # headers, then nothing: notes when the service gives up
            self.wfile.flush()
            self.connection.settimeout(10)
            if not self.connection.recv(1):
                self.server.dropped.set()
            return
        if body["stream"] and self.server.tail is not None:
            data = data.replace("data: [DONE]\n\n", self.server.tail)
        self.wfile.write(data.encode())

    def log_message(self, *args):
        pass

def start_head(maker, port=0, **kwargs):
    """A head that is serving, its engine the fake one."""
    machine, engine = Machine(maker, "head", **kwargs), Engine()
    listening = machine.serve(port)
    server = machine.server
    server.check_second = lambda *args, **kwargs: None
    server.EngineConnection = lambda host, timeout: http.client.HTTPConnection("127.0.0.1", engine.server_address[1], timeout=timeout)
    server.serving.set()
    server.status = "serving"
    return machine, listening, engine

if __name__ == "__main__":
    maker = Maker()
    machine, listening, _ = start_head(maker, int(sys.argv[1]))
    with open(machine.path("root.pem"), "wb") as f:
        f.write(maker.pem())
    refs = {"root": maker.root, "good": None}
    verify.PORT = listening.server_address[1]
    boot = verify.attest("127.0.0.1", refs)
    verify.record(machine.dir, refs, boot)
    print(f"ready {machine.path('root.pem')} {machine.path('good-boot.json')}", flush=True)
    threading.Event().wait()
