"""Holds the only private key (public half written into TPM PCR 15 once per boot) and runs the engine."""
import base64, ctypes, glob, hashlib, http.client, json, os, socket, socketserver, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PORT = 8898
MODEL_NAME = "Qwen3.8-27B"
MODEL = "@HOME@/models/hf/Qwen3.8-27B-NVFP4"
ENGINE = "/opt/sealed-engine/bin/tensorfold-native"
SOCKET = "/run/sealed/engine.sock"
IMA = "/sys/kernel/security/ima/ascii_runtime_measurements_sha256"
PCRS = [0, 2, 4, 7, 8, 9, 10, 12, 15]
b64 = lambda b: base64.b64encode(b).decode()
read = lambda p, mode="rb": open(p, mode).read()

def tpm(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, env={"TPM2TOOLS_TCTI": "device:/dev/tpmrm0", "PATH": "/usr/bin:/bin"})

def require_locked():
    assert read("/proc/sys/kernel/yama/ptrace_scope").strip() == b"3"
    assert all(os.path.exists("/proc/self/fd/" + f) for f in os.environ["GUARD_FD"].split(","))
    assert b"[confidentiality]" in read("/sys/kernel/security/lockdown")
    assert read("/proc/sys/kernel/kexec_load_disabled").strip() == b"1"

def protect():
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE 0: no core dumps, no attach
    assert libc.mlockall(3) == 0           # nothing is ever written to swap

def shortcuts():
    """Links from program folders into places whose content may change."""
    for top in ("/etc", "/usr", "/opt", "/boot", "/snap"):
        for folder, dirs, files in os.walk(top):
            for name in dirs + files:
                p = os.path.join(folder, name)
                if os.path.islink(p):
                    target = os.path.realpath(p)
                    if target.startswith(("/var/", "/run/", "/tmp/", "/home/", "/dev/shm/", "/mnt/", "/media/")):
                        yield p + " " + target

def require_no_shortcuts():
    allowed = set(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "shortcuts.txt")).read().splitlines())
    new = sorted(set(shortcuts()) - allowed)
    assert not new, "new shortcut into a changing folder: " + new[0]

engine = []

def start_engine():
    """The engine listens on a socket this process created, so nothing else can take its place."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    listener.bind(SOCKET)
    listener.listen(64)

    def run():
        while not (os.path.exists("/dev/nvidiactl") and os.path.exists("/dev/nvidia0") and os.path.exists("/dev/nvidia-uvm")):
            subprocess.run(["/usr/bin/nvidia-modprobe", "-u", "-c", "0"], check=False)
            time.sleep(2)
        os.makedirs("/run/sealed/home", exist_ok=True)
        engine.append(subprocess.Popen([ENGINE, "serve", MODEL, "--confidential", "--listen-fd", str(listener.fileno()), "--name", MODEL_NAME],
                         env={"HOME": "/run/sealed/home", "PATH": "/usr/bin:/bin"}, pass_fds=[listener.fileno(), *[int(f) for f in os.environ["GUARD_FD"].split(",")]]))

    threading.Thread(target=run, daemon=True).start()

class EngineConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)
        # The kernel reports who called listen() on the other end: the engine this process started, or nobody.
        owner = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        if not engine or engine[0].poll() is not None or owner != engine[0].pid:
            self.sock.close()
            raise ConnectionError("the engine socket was replaced")

def chat(body):
    request = {"model": MODEL_NAME, "messages": body["messages"], "max_tokens": min(int(body.get("max_tokens", 1024)), 8192),
               "chat_template_kwargs": {"enable_thinking": bool(body.get("thinking", False))}}
    connection = EngineConnection("localhost", timeout=600)
    connection.request("POST", "/v1/chat/completions", json.dumps(request), {"Content-Type": "application/json"})
    answer = connection.getresponse()
    data = json.loads(answer.read())
    if answer.status != 200:
        raise RuntimeError("engine refused the request")
    return {"content": data["choices"][0]["message"]["content"], "usage": data["usage"]}

def session_keys(shared):
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"sealed-v1").derive(shared)
    return AESGCM(okm[:32]), AESGCM(okm[32:])

require_locked()
protect()
require_no_shortcuts()
os.chdir("/run/sealed")
key = X25519PrivateKey.generate()
pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
tpm("tpm2_createek", "-G", "rsa", "-c", "ek.ctx", "-u", "ek.pub")
tpm("tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-u", "ak.pub", "-n", "ak.name")
tpm("tpm2_flushcontext", "-t")
assert read("/sys/class/tpm/tpm0/pcr-sha256/15", "r").strip() == "0" * 64, "another key was already recorded this boot"
tpm("tpm2_pcrextend", "15:sha256=" + hashlib.sha256(pub).hexdigest())

attesting = threading.Lock()

def handle(req):
    if req["op"] == "identity":
        ek = subprocess.run(["tpm2_nvread", "0x01c00002"], check=True, capture_output=True,
                            env={"TPM2TOOLS_TCTI": "device:/dev/tpmrm0", "PATH": "/usr/bin:/bin"}).stdout
        return {"ek_cert": b64(ek), "ak_pub": b64(read("ak.pub"))}
    if req["op"] == "attest":
        open("cred", "wb").write(base64.b64decode(req["credential"]))
        open("nonce", "wb").write(bytes.fromhex(req["nonce"]))
        try:
            tpm("tpm2_startauthsession", "--policy-session", "-S", "s.ctx")
            tpm("tpm2_policysecret", "-S", "s.ctx", "-c", "e")
            tpm("tpm2_activatecredential", "-c", "ak.ctx", "-C", "ek.ctx", "-i", "cred", "-o", "secret", "-P", "session:s.ctx")
            tpm("tpm2_flushcontext", "s.ctx")
        finally:
            tpm("tpm2_flushcontext", "-t")
        # The kernel keeps measuring, so retake the quote until the values sent with it are the ones it signed.
        for _ in range(40):
            try:
                tpm("tpm2_quote", "-c", "ak.ctx", "-l", "sha256:" + ",".join(map(str, PCRS)), "-q", bytes.fromhex(req["nonce"]).hex(),
                    "-m", "q.msg", "-s", "q.sig", "-f", "plain", "-g", "sha256")
            finally:
                tpm("tpm2_flushcontext", "-t")
            pcrs = {i: read(f"/sys/class/tpm/tpm0/pcr-sha256/{i}", "r").strip().lower() for i in PCRS}
            if read("q.msg")[-32:] == hashlib.sha256(b"".join(bytes.fromhex(pcrs[i]) for i in PCRS)).digest():
                break
            time.sleep(0.25)
        return {"secret": b64(read("secret")), "quote": b64(read("q.msg")), "signature": b64(read("q.sig")),
                "pcrs": pcrs, "ima": read(IMA, "r"), "key": b64(pub)}
    if req["op"] == "chat":
        inbound, outbound = session_keys(key.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(req["key"]))))
        msg = json.loads(inbound.decrypt(bytes(12), base64.b64decode(req["box"]), None))
        return {"box": b64(outbound.encrypt(bytes(12), json.dumps(chat(msg)).encode(), None))}
    raise ValueError("unknown op")

class Handler(socketserver.StreamRequestHandler):
    timeout = 600
    def handle(self):
        try:
            req = json.loads(self.rfile.readline(1 << 23))
            if req["op"] == "chat":
                reply = handle(req)
            else:
                with attesting:  # the TPM tool files are shared
                    reply = handle(req)
        except Exception as error:
            reply = {"error": type(error).__name__}
        self.wfile.write(json.dumps(reply).encode() + b"\n")

socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
start_engine()
server = socketserver.ThreadingTCPServer(("0.0.0.0", PORT), Handler)
if os.environ.get("NOTIFY_SOCKET"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
server.serve_forever()
