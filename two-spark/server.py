"""Holds this boot's only private keys (P-256: one decrypts, one signs usage receipts; the hash of both is extended
into TPM PCR 15) and runs one rank of the engine.
head:   checks the second machine's TPM evidence and chip, makes the rank secret, answers sealed requests.
second: takes one rank secret per boot, encrypted to its key, and starts the follower with it.

The protocol on port 8898 is JSON lines, one request a connection. Nothing on it is authenticated and none of
it needs to be: the evidence proves itself, and requests and answers are Antseed's end-to-end envelopes."""
import base64, ctypes, glob, hashlib, http.client, json, os, re, select, socket, socketserver, struct, subprocess, sys, threading, time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # -I leaves the script's folder out; it is root's and measured
import e2e, verify  # HERE is /run/sealed-code, unpacked from the initrd (PCR 9)
from e2e import b64

MODEL_NAME = "DeepSeek-V4.1-Flash-1214"
SOCKET = "/run/sealed/engine.sock"
IMA = "/sys/kernel/security/ima/ascii_runtime_measurements_sha256"
PCR_DIR = "/sys/class/tpm/tpm0/pcr-sha256"
PCRS = verify.PCRS
TPM_ENV = {"TPM2TOOLS_TCTI": "device:/dev/tpmrm0", "PATH": "/usr/bin:/bin"}
# The request fields that reach the engine. Anything else the buyer sent is dropped: `keep_seconds` would keep
# prompt state across requests, and `n` would multiply the work.
FORWARDED = ("messages", "stream", "temperature", "top_p", "top_k", "min_p", "stop", "seed", "tools", "tool_choice",
             "parallel_tool_calls", "response_format", "presence_penalty", "frequency_penalty",
             "reasoning_effort", "reasoning", "thinking", "chat_template_kwargs")
DEFAULT_MAX_TOKENS, MAX_TOKENS = 8192, 32768
CHECK_MAX_TOKENS, MAX_CHECK_BYTES = 16, 8 * 1024
MAX_BUFFERED_BYTES = 11 * 1024 * 1024  # sealed it stays under the pool's 15 MiB
# A pool's frame to a worker is at most 16 MiB, so no sealed request is larger. Its line here carries it in base64.
MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_LINE_BYTES = 4 * ((MAX_BODY_BYTES + 2) // 3) + 64 * 1024
# Sealed requests held at once, waiting ones included: each keeps its whole prompt in locked memory.
MAX_REQUESTS = 32
# Connections held at once, whatever they are doing: each costs a thread and, while its request line arrives,
# up to MAX_LINE_BYTES of locked memory. The few past MAX_REQUESTS are for `key`, `status` and evidence.
MAX_CONNECTIONS = MAX_REQUESTS + 8
REQUEST_LINE_SECONDS = 120  # for the whole request line, however slowly its bytes arrive
FOLLOWER_CHECK_SECONDS = 60  # per exchange with the second machine while a request waits on it
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
SETTINGS = {}  # engine.json, read by main()
ROLE = PEER = key = pub = signing = signing_pub = None
read = lambda p, mode="rb": open(p, mode).read()

def tpm(*args):
    return subprocess.run(args, check=True, capture_output=True, env=TPM_ENV).stdout

def pcr(i):
    return read(f"{PCR_DIR}/{i}", "r").strip().lower()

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
slots = []  # one token per sealed request being held
second_key = []

def ready():
    """Serving, with every engine process this machine started still running."""
    return serving.is_set() and all(process.poll() is None for process in engine)

def watch_engine(process):
    process.wait()
    stop("the engine exited")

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
        if path == "/run/sealed-code/own-leaf.cer":
            continue  # each machine's own TPM intermediate: public, and checked against the root by its reader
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

class Rebooted(verify.Refused):
    """The second machine passes, but it is another boot than the one that holds the secret."""

REPAIR_SECONDS = 600  # how long a second machine that stopped answering has to come back restarted
REPAIR_PAUSE = 10
LOAD_CHECK_SECONDS = 60  # while the engine loads, how often to look for a second machine that restarted

def check_second(timeout=600, waiter=None):
    """Fresh TPM evidence from the second machine, judged by the record that came in this initrd: its chip must
    be the one recorded. Once the secret is sent, it must still be the same boot: the same key. `waiter` (a
    Caller) is told each connection to it, so one that left ends the wait."""
    boot = verify.attest(SETTINGS["peer"], PEER, timeout, waiter)
    verify.judge(boot, PEER)
    require_same_engine(boot.entries)
    if second_key and boot.service_key != second_key[0]:
        raise Rebooted("the second machine rebooted or was replaced")
    return boot.service_key

def send_secret(peer_point, secret):
    mine = e2e.generate_key()
    box = secret_box(mine.exchange(ec.ECDH(), e2e.public_key(peer_point))).encrypt(bytes(12), secret, None)
    verify.call(SETTINGS["peer"], {"op": "secret", "key": b64(e2e.point(mine)), "box": b64(box)})

stopping = threading.Lock()
stopped = []  # why, once: the first reason is the one an operator has to fix

def stop(why):
    """Stops serving for good. The first reason stays: killing the engine wakes its watcher, which would
    otherwise report only that the engine exited."""
    with stopping:
        first = not stopped
        if first:
            stopped.append(str(why))
    serving.clear()
    if first:
        say(f"stopped: {why}. Reboot both machines.")
    for process in engine:
        process.kill()

def wait_ready():
    """Until the engine answers. It need not exit when the second machine restarts or changes while it loads,
    so the second is checked here too: a refusal ends the wait, and so does no answer for REPAIR_SECONDS."""
    looked = answered = time.monotonic()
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
        if time.monotonic() - looked >= LOAD_CHECK_SECONDS:
            try:
                check_second(REPAIR_PAUSE)
                answered = time.monotonic()
            except verify.ServiceError:
                pass
            except verify.Refused:
                raise
            except Exception:
                pass  # not answering
            looked = time.monotonic()
            if looked - answered >= REPAIR_SECONDS:
                raise TimeoutError("the second machine stopped answering while the engine loaded")
        time.sleep(5)

def rebooted_clean(error):
    """Retry only if the original error or a follow-up check reports Rebooted.

    Rebooted means the second machine passed verification with a different boot key. Other refusals are final,
    and one that a follow-up check finds is raised.
    After any other error, an error the service answered included, the checks repeat for REPAIR_SECONDS: a
    second machine that is restarting does not answer or fails a request that spans two boots, and one still
    shutting down answers as the old boot.
    """
    if isinstance(error, Rebooted):
        return True
    if isinstance(error, verify.Refused) and not isinstance(error, verify.ServiceError):
        return False
    deadline = time.monotonic() + REPAIR_SECONDS
    while time.monotonic() < deadline:
        try:
            check_second(REPAIR_PAUSE)
        except Rebooted:
            return True
        except verify.ServiceError:
            pass
        except verify.Refused:
            raise
        except Exception:
            pass  # not answering
        time.sleep(REPAIR_PAUSE)
    return False

def pair(listener):
    """Head only. Retries until the second machine passes; after the secret leaves, a failure is final, except
    that a second machine that restarted before this one served is paired with again, under a new secret."""
    while True:
        try:
            pub = check_second()
        except Exception as error:
            say(f"waiting for the second machine: {type(error).__name__}: {error}")
            time.sleep(10)
            continue
        try:
            second_key.append(pub)
            secret = os.urandom(32).hex().encode()
            send_secret(pub, secret)
            check_second()  # what the follower ran to start, checked before this side ever uses the secret
            say("second machine checked twice; loading the model")
            start_engine(secret, listener)
            wait_ready()
            check_second()  # what both engines loaded on the way up
        except Exception as error:
            try:
                again = rebooted_clean(error)
            except verify.Refused as why:
                again, error = False, why
            if not again:
                stop(f"{type(error).__name__}: {error}")
                return
            say("the second machine restarted before serving; pairing again")
            # Nothing was served under the old secret, and the boot that held it is gone.
            for process in engine:
                process.kill()
                process.wait()
            engine.clear()
            second_key.clear()
            continue
        serving.set()
        say("serving")
        for process in engine:
            threading.Thread(target=watch_engine, args=(process,), daemon=True).start()
        return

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

def engine_body(inner, length, check):
    """The request the engine gets: the buyer's fields it may set, under this service's model and limits.
    A pool's own check (a health probe or join test) stays tiny."""
    forwarded = ("messages", "stream") if check else FORWARDED
    body = {name: inner[name] for name in forwarded if name in inner}
    asked = inner.get("max_tokens", inner.get("max_completion_tokens"))
    limit = max(1, min(int(asked), MAX_TOKENS)) if isinstance(asked, (int, float)) else DEFAULT_MAX_TOKENS
    if check:
        if length > MAX_CHECK_BYTES:
            raise ValueError("check request too large")
        limit = min(limit, CHECK_MAX_TOKENS)
        body.update(reasoning_effort="none", chat_template_kwargs={"enable_thinking": False})
    body.update(model=MODEL_NAME, max_tokens=limit, stream=body.get("stream") is True)
    if body["stream"]:
        body["stream_options"] = {"include_usage": True}
    return body

class Gone(Exception):
    """The caller hung up."""

def closed(sock):
    """Whether the other end of `sock` hung up."""
    try:
        readable = select.poll()  # select() cannot watch a descriptor above 1023
        readable.register(sock, select.POLLIN)
        return bool(readable.poll(0)) and not sock.recv(1, socket.MSG_PEEK)
    except (OSError, ValueError):
        return True

class Caller:
    """Watches the caller's connection while a request runs: once it closes, the work done for it is stopped."""
    def __init__(self, sock):
        # upstream: the socket this request waits on (the second machine's, then the engine's), held here
        # because http.client may let go of it
        self.sock, self.upstream = sock, None
        self.gone, self.done = threading.Event(), threading.Event()
        threading.Thread(target=self.watch, daemon=True).start()

    def hold(self, sock):
        """The socket this request now waits on, or None once it stopped waiting."""
        self.upstream = sock
        if sock is not None and self.gone.is_set():
            self.interrupt()  # it left between two exchanges

    def watch(self):
        while not self.done.wait(0.1):
            if closed(self.sock):
                self.gone.set()
                self.interrupt()
                return

    def interrupt(self):
        upstream = self.upstream
        if upstream is not None:
            try:
                upstream.shutdown(socket.SHUT_RDWR)  # wakes a read waiting on it
            except OSError:
                pass

    def left(self):
        """Whether the caller has left, as the watcher last saw it."""
        return self.gone.is_set()

    def check(self):
        """Raises once the caller has left, looking at the connection now: the watcher may not have yet."""
        if not self.gone.is_set() and closed(self.sock):
            self.gone.set()
        if self.gone.is_set():
            raise Gone()

def answer(req, send, sock):
    """Open a sealed request, run it, and send the sealed answer as it arrives, with a signed receipt of what it
    used. The caller sees only ciphertext (and the token usage, which Antseed's envelope leaves in the clear)."""
    if not ready():
        raise RuntimeError("not serving")
    if req["key"] != pub.hex():
        send({"error": "key_changed"})
        return
    if not ADDRESS.fullmatch(req["worker"]):
        raise ValueError("bad worker address")
    token = object()
    slots.append(token)  # appended before counted, so two at once cannot both take the last place
    try:
        if len(slots) > MAX_REQUESTS:
            send({"error": "busy"})
            return
        open_and_run(req, send, sock)
    finally:
        slots.remove(token)

def check_second_for(caller):
    """No prompt leaves this machine unless the other one still passes. One check at a time; a caller that left
    gives its place up, and ends a check of its own that is still waiting on the second machine, so the next
    request starts a new one. Only a refusal stops the service: a second machine that did not answer in time,
    or a wait a leaving caller ended, fails that request alone."""
    while not checking.acquire(timeout=0.1):
        caller.check()
    try:
        caller.check()
        try:
            check_second(FOLLOWER_CHECK_SECONDS, caller)
        except verify.Refused as why:
            stop(why)
            raise
        except (OSError, ValueError):
            caller.check()
            raise
    finally:
        caller.hold(None)
        checking.release()

def open_and_run(req, send, sock):
    body_bytes = base64.b64decode(req["body"])
    if len(body_bytes) > MAX_BODY_BYTES:
        send({"error": "request_too_large"})
        return
    opened = e2e.open_request(body_bytes, req["worker"], key)
    body = engine_body(opened.inner, opened.length, req.get("check") is True)
    send({"accepted": True})
    caller = Caller(sock)
    try:
        check_second_for(caller)
        sealer = e2e.ResponseSealer(opened.base, req["worker"], receipt=(signing, opened.channel, opened.request))
        run_engine(body, sealer, send, caller)
    finally:
        caller.done.set()

def send_stream(response, sealer, send, caller):
    code = response.status
    send({"status": code, "contentType": "text/event-stream"})
    while chunk := response.read1(65536):
        caller.check()
        if part := sealer.push(chunk, code):
            send({"data": b64(part)})
    caller.check()
    tail = sealer.finish(code)
    # The end record says the answer is whole. An engine that broke off never sent its [DONE] event, or
    # closed with bytes it declared still to come.
    if not sealer.complete or response.length:
        raise ValueError("the engine's stream broke off")
    send({"data": b64(tail)})

def send_buffered(response, sealer, send, caller):
    code = response.status
    plain = response.read(MAX_BUFFERED_BYTES + 1)
    caller.check()
    if len(plain) > MAX_BUFFERED_BYTES:
        raise ValueError("answer too large: ask for a stream")
    if response.length:  # fewer bytes than the engine declared
        raise ValueError("the engine's answer broke off")
    if code < 400:
        json.loads(plain)  # an answer with no declared length is whole only if it parses
    send({"status": code, "contentType": "application/json"})
    send({"data": b64(sealer.seal_body(plain, code))})

def run_engine(body, sealer, send, caller):
    connection = EngineConnection("localhost", timeout=600)
    try:
        connection.connect()
        caller.hold(connection.sock)
        caller.check()  # nothing reaches the engine for a caller that already left
        connection.request(e2e.METHOD, e2e.PATH, json.dumps(body), {"Content-Type": "application/json"})
        response = connection.getresponse()
        streams = "text/event-stream" in (response.getheader("Content-Type") or "")
        (send_stream if streams else send_buffered)(response, sealer, send, caller)
        send({"end": True})
    except (OSError, http.client.HTTPException):
        caller.check()
        raise
    finally:
        connection.close()  # a caller that hung up stops the engine's work

def secret_box(shared):
    return AESGCM(e2e.hkdf(shared, None, "sealed-tp2-rank-secret", 32))

def make_key():
    """This boot's service and signing keys and the TPM's two keys. PCR 15 must be empty: nothing else recorded
    a key."""
    global key, pub, signing, signing_pub
    key, signing = e2e.generate_key(), e2e.generate_key()
    pub, signing_pub = e2e.point(key), e2e.point(signing)
    tpm("tpm2_createek", "-G", "rsa", "-c", "ek.ctx", "-u", "ek.pub")
    tpm("tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-u", "ak.pub", "-n", "ak.name")
    tpm("tpm2_flushcontext", "-t")
    assert pcr(15) == "0" * 64, "another key was already recorded this boot"
    tpm("tpm2_pcrextend", "15:sha256=" + verify.key_measurement(pub, signing_pub).hex())

attesting = threading.Lock()

def attest_reply(req):
    """This boot's evidence for one challenge."""
    open("cred", "wb").write(base64.b64decode(req["credential"]))
    nonce = bytes.fromhex(req["nonce"]).hex()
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
            tpm("tpm2_quote", "-c", "ak.ctx", "-l", "sha256:" + ",".join(map(str, PCRS)), "-q", nonce,
                "-m", "q.msg", "-s", "q.sig", "-f", "plain", "-g", "sha256")
        finally:
            tpm("tpm2_flushcontext", "-t")
        pcrs = {str(i): pcr(i) for i in PCRS}
        quote = read("q.msg")
        if quote[-32:] == verify.pcr_digest(pcrs):
            break
        time.sleep(0.25)
    return {"intermediateCertificate": b64(read(os.path.join(HERE, "own-leaf.cer"))), "secret": b64(read("secret")),
            "quote": b64(quote), "signature": b64(read("q.sig")), "pcrs": pcrs, "imaLog": read(IMA, "r"),
            "serviceKey": pub.hex(), "signingKey": signing_pub.hex()}

def handle(req):
    """Every op that answers with one line. The evidence uses the field names of @antseed/node's
    PlatformIdentity and PlatformEvidence, so a buyer passes them to verifyPlatformEvidence unchanged."""
    if req["op"] == "identity":
        return {"ekCertificate": b64(tpm("tpm2_nvread", "0x01c00002")), "akPublic": b64(read("ak.pub"))}
    if req["op"] == "attest":
        return attest_reply(req)
    if req["op"] == "key" and ROLE == "head":
        return {"serviceKey": pub.hex(), "signingKey": signing_pub.hex(), "serving": ready()}
    if req["op"] == "status":
        return {"status": status}
    if req["op"] == "secret" and ROLE == "second":
        # The sender is not checked: this machine holds nobody's data, and it takes one secret per boot.
        box = secret_box(key.exchange(ec.ECDH(), e2e.public_key(base64.b64decode(req["key"]))))
        secret = box.decrypt(bytes(12), base64.b64decode(req["box"]), None)
        if engine:
            raise RuntimeError("this boot already has its rank secret")
        start_engine(secret)
        say("following the head")
        return {}
    raise ValueError("unknown op")

def read_line(sock, limit, seconds):
    """The one request line of a connection, or None when it is over `limit` bytes. It has `seconds` in all:
    a caller that sends a byte now and then holds its place no longer than one that sends nothing."""
    deadline, parts, size = time.monotonic() + seconds, [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request line took too long")
        sock.settimeout(left)
        part = sock.recv(65536)
        if not part:
            raise ValueError("unterminated request")
        end = part.find(b"\n")
        size += len(part) if end < 0 else end + 1
        if size > limit:
            return None
        parts.append(part if end < 0 else part[: end + 1])
        if end >= 0:
            return b"".join(parts)

class Handler(socketserver.StreamRequestHandler):
    timeout = 600

    def send(self, reply):
        self.wfile.write(json.dumps(reply).encode() + b"\n")

    def handle(self):
        try:
            line = read_line(self.connection, MAX_LINE_BYTES, REQUEST_LINE_SECONDS)
            self.connection.settimeout(self.timeout)
            if line is None:
                self.send({"error": "request_too_large"})
                return
            req = json.loads(line)
            # One protocol at a time: a caller of another version is told so by name, before anything it
            # sent is acted on, instead of failing on a reply it cannot read.
            if req.get("v") != verify.PROTOCOL:
                self.send({"error": "unsupported_version", "v": verify.PROTOCOL})
                return
            if req["op"] == "e2e" and ROLE == "head":
                answer(req, self.send, self.connection)
                return
            if req["op"] in ("key", "status"):
                reply = handle(req)
            else:
                with attesting:  # the TPM tool files are shared, and one secret is taken
                    reply = handle(req)
        except Exception as error:
            # A refusal is "Refused" to a caller whichever kind it is.
            name = "Refused" if isinstance(error, verify.Refused) else type(error).__name__
            reply = {"error": name}  # never the message: it could quote a prompt
        try:
            self.send(reply)
        except OSError:
            pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, *args):
        super().__init__(*args)
        self.places = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        """A connection past the limit is closed before a thread is started or a byte of it is read."""
        if not self.places.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.places.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.places.release()

def main():
    global ROLE, PEER
    require_locked()
    protect()
    require_no_shortcuts()
    # A missing or edited policy on disk would leave programs unrecorded.
    assert read("/etc/ima/ima-policy") == read(os.path.join(HERE, "ima-policy")), "the IMA policy is not ours"
    SETTINGS.update(json.load(open(os.path.join(HERE, "engine.json"))))
    ROLE = SETTINGS["role"]
    assert ROLE in ("head", "second")
    # Read once, before anyone can log in: a later change to the files changes nothing.
    PEER = verify.load_refs(HERE) if ROLE == "head" else None
    os.chdir("/run/sealed")
    make_key()
    if ROLE == "second":
        say("waiting for the rank secret")
    listener = listen() if ROLE == "head" else None
    server = Server(("0.0.0.0", verify.PORT), Handler)
    if os.environ.get("NOTIFY_SOCKET"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
    if ROLE == "head":  # after READY: the network comes up only once this service has
        threading.Thread(target=pair, args=(listener,), daemon=True).start()
    server.serve_forever()

if __name__ == "__main__":
    main()
