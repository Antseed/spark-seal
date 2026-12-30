"""Holds this boot's only private key (public half written into TPM PCR 15) and runs one rank of the engine.
head:   checks the second machine's TPM evidence, makes the rank secret, serves buyers.
second: takes one rank secret per boot, encrypted to its key, and starts the follower with it."""
import base64, ctypes, glob, hashlib, http.client, json, os, socket, socketserver, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's folder out; it is root's and measured
import verify  # HERE is /run/sealed-code, unpacked from the initrd (PCR 9)

PORT = 8898
SETTINGS = json.load(open(os.path.join(HERE, "engine.json")))
ROLE = SETTINGS["role"]
MODEL_NAME = "DeepSeek-V4.1-Flash-1214"
SOCKET = "/run/sealed/engine.sock"
IMA = "/sys/kernel/security/ima/ascii_runtime_measurements_sha256"
PCRS = verify.PCRS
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
    allowed = set(open(os.path.join(HERE, "shortcuts.txt")).read().splitlines())
    new = sorted(set(shortcuts()) - allowed)
    assert not new, "new shortcut into a changing folder: " + new[0]

engine = []

def start_engine(secret, listener=None):
    """The rank secret reaches the engine through a socket pair: nothing root can open holds it."""
    while not all(os.path.exists("/dev/" + d) for d in ("nvidiactl", "nvidia0", "nvidia-uvm", "infiniband")):
        subprocess.run(["/usr/bin/nvidia-modprobe", "-u", "-c", "0"], check=False)
        time.sleep(2)
    os.makedirs("/run/sealed/calib", exist_ok=True)
    theirs, ours = socket.socketpair()
    with theirs, ours:
        ours.sendall(secret)
        ours.shutdown(socket.SHUT_WR)
        argv = list(SETTINGS["argv"])
        fds = [theirs.fileno(), *[int(f) for f in os.environ["GUARD_FD"].split(",")]]
        if listener:
            argv += ["--listen-fd", str(listener.fileno())]
            fds.append(listener.fileno())
        env = dict(SETTINGS["env"], TF_RANK_SECRET_FILE=f"fd:{theirs.fileno()}")
        engine.append(subprocess.Popen(argv, env=env, pass_fds=fds))

def listen():
    """The head engine listens on a socket this process created, so nothing else can take its place."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    listener.bind(SOCKET)
    listener.listen(64)
    return listener

status = "starting"
serving = threading.Event()
checking = threading.Lock()
second_key = []

def say(text):
    global status
    status = text
    print("sealed: " + text, flush=True)

def require_same_engine(entries):
    """The second machine must run what this one has, whatever its own record says: the same service code,
    engine, programs and model, and the settings this machine was installed with for it."""
    own, cache = {}, {}
    for line in open(IMA):
        _, _, _, digest, path = line.rstrip("\n").split(" ", 4)
        own.setdefault(path, set()).add(digest)

    def mine(path):
        if path not in cache:
            try:
                h = hashlib.sha256()
                with open(path, "rb") as f:
                    for block in iter(lambda: f.read(1 << 22), b""):
                        h.update(block)
                cache[path] = "sha256:" + h.hexdigest()
            except OSError:
                cache[path] = None
        return cache[path]

    model = SETTINGS["argv"][2] + "/"
    for path, digest, executed in entries:
        if path == "/run/sealed-code/engine.json":
            same = digest == mine("/run/sealed-code/engine-second.json")
        elif path.startswith(("/opt/sealed-tp2/", "/run/sealed-code/")):
            same = digest == mine(path)
        elif path.startswith(model):
            # Weights are too large to hash here: compare with what this machine's own engine read.
            same = digest in own[path] if path in own else path.endswith(".safetensors") or digest == mine(path)
        elif executed and path.startswith(("/usr/", "/opt/")) and os.path.isfile(path):
            same = digest == mine(path)
        else:
            continue
        if not same:
            verify.refuse("the second machine does not run what this one runs: " + path)

def check_second():
    """Fresh TPM evidence from the second machine, judged by the record that came in this initrd.
    Once the secret is sent, it must still be the same boot: the same key."""
    pub, pcrs, entries = verify.attest(SETTINGS["peer"], PEER)
    verify.judge(pcrs, entries, PEER)
    require_same_engine(entries)
    if second_key and pub != second_key[0]:
        verify.refuse("the second machine rebooted or was replaced")
    return pub

def send_secret(pub, secret):
    mine = X25519PrivateKey.generate()
    box = secret_box(mine.exchange(X25519PublicKey.from_public_bytes(pub))).encrypt(bytes(12), secret, None)
    mine_pub = mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    verify.call(SETTINGS["peer"], {"op": "secret", "key": b64(mine_pub), "box": b64(box)})

def stop(why):
    serving.clear()
    for process in engine:
        process.kill()
    say(f"stopped: {why}. Reboot both machines.")

def wait_ready():
    while True:
        if engine[0].poll() is not None:
            raise RuntimeError("the engine exited")
        try:
            connection = EngineConnection("localhost", timeout=10)
            connection.request("GET", "/health")
            if connection.getresponse().status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(5)

def pair(listener):
    """Head only. Retries until the second machine passes; after the secret leaves, any failure is final."""
    while True:
        try:
            pub = check_second()
            break
        except Exception as error:
            say(f"waiting for the second machine: {type(error).__name__}: {error}")
            time.sleep(10)
    try:
        second_key.append(pub)
        secret = os.urandom(32).hex().encode()
        send_secret(pub, secret)
        check_second()  # what the follower ran to start, checked before this side ever uses the secret
        say("second machine checked twice; loading the model")
        start_engine(secret, listener)
        wait_ready()
        check_second()  # what both engines loaded on the way up
        serving.set()
        say("serving")
    except Exception as error:
        stop(f"{type(error).__name__}: {error}")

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
    if not serving.is_set():
        raise RuntimeError("not serving")
    with checking:  # no prompt leaves this machine unless the other one still passes
        try:
            check_second()
        except verify.Refused as why:
            stop(why)
            raise
    request = {"model": MODEL_NAME, "messages": body["messages"], "max_tokens": min(int(body.get("max_tokens", 1024)), 8192),
               "chat_template_kwargs": {"enable_thinking": bool(body.get("thinking", False))}}
    connection = EngineConnection("localhost", timeout=600)
    connection.request("POST", "/v1/chat/completions", json.dumps(request), {"Content-Type": "application/json"})
    answer = connection.getresponse()
    data = json.loads(answer.read())
    if answer.status != 200:
        raise RuntimeError("engine refused the request")
    return {"content": data["choices"][0]["message"]["content"], "usage": data["usage"]}

def secret_box(shared):
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"sealed-tp2-rank-secret").derive(shared))

def session_keys(shared):
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"sealed-v1").derive(shared)
    return AESGCM(okm[:32]), AESGCM(okm[32:])

require_locked()
protect()
require_no_shortcuts()
# A missing or edited policy on disk would leave programs unrecorded.
assert read("/etc/ima/ima-policy") == read(os.path.join(HERE, "ima-policy")), "the IMA policy is not ours"
assert ROLE in ("head", "second")
# Read once, before anyone can log in: a later change to the files changes nothing.
PEER = verify.load_refs(HERE) if ROLE == "head" else None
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
    if req["op"] == "status" and ROLE == "head":
        return {"status": status}
    if req["op"] == "secret" and ROLE == "second":
        # The sender is not checked: this machine holds nobody's data, and it takes one secret per boot.
        box = secret_box(key.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(req["key"]))))
        secret = box.decrypt(bytes(12), base64.b64decode(req["box"]), None)
        if engine:
            raise RuntimeError("this boot already has its rank secret")
        start_engine(secret)
        return {}
    if req["op"] == "chat" and ROLE == "head":
        inbound, outbound = session_keys(key.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(req["key"]))))
        msg = json.loads(inbound.decrypt(bytes(12), base64.b64decode(req["box"]), None))
        return {"box": b64(outbound.encrypt(bytes(12), json.dumps(chat(msg)).encode(), None))}
    raise ValueError("unknown op")

class Handler(socketserver.StreamRequestHandler):
    timeout = 600
    def handle(self):
        try:
            req = json.loads(self.rfile.readline(1 << 23))
            if req["op"] in ("chat", "status"):
                reply = handle(req)
            else:
                with attesting:  # the TPM tool files are shared, and one secret is taken
                    reply = handle(req)
        except Exception as error:
            reply = {"error": type(error).__name__}
        self.wfile.write(json.dumps(reply).encode() + b"\n")

socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
listener = listen() if ROLE == "head" else None
server = socketserver.ThreadingTCPServer(("0.0.0.0", PORT), Handler)
if os.environ.get("NOTIFY_SOCKET"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
if ROLE == "head":  # after READY: the network comes up only once this service has
    threading.Thread(target=pair, args=(listener,), daemon=True).start()
server.serve_forever()
