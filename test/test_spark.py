"""server.py and verify.py end to end on a software TPM (fake_spark.py). With ANTSEED_REPO set to a built
Antseed checkout, the same evidence is also judged by @antseed/node's verifyPlatformEvidence."""
import fcntl, json, os, resource, shutil, socket, subprocess, sys, tempfile, threading, time, types, unittest, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fake_spark
from fake_spark import Machine, Maker, start_head, verify
import e2e
from cryptography.exceptions import InvalidSignature

warnings.simplefilter("ignore", ResourceWarning)  # short-lived reads of the fake machine's files
REPO = os.environ.get("ANTSEED_REPO") and os.path.abspath(os.environ["ANTSEED_REPO"])
maker = Maker()

def antseed_counts(receipt, bound, signing_key):
    """The counts @antseed/node's verifyUsageReceipt accepts, or "null"."""
    done = subprocess.run(["node", os.path.join(HERE, "check-receipt.mjs"), REPO], capture_output=True, text=True,
                          input=json.dumps({"receipt": receipt, "bound": bound, "signingKey": signing_key}), timeout=60)
    return done.stdout.strip() or done.stderr

def serving_head(test, **kwargs):
    machine, listening, engine = start_head(maker, **kwargs)
    test.addCleanup(listening.server_close)
    test.addCleanup(listening.shutdown)
    test.addCleanup(engine.server_close)
    test.addCleanup(engine.shutdown)
    verify.PORT = listening.server_address[1]
    machine.listening = listening
    return machine, engine

def refs_of(folder=None):
    return {"root": maker.root, "good": json.load(open(os.path.join(folder, "good-boot.json"))) if folder else None}

def enroll(test):
    """A record of the machine now serving, in a folder that is removed with `test`."""
    folder = tempfile.mkdtemp(prefix="ref-")
    test.addCleanup(shutil.rmtree, folder, True)
    boot = verify.attest("127.0.0.1", refs_of())
    verify.record(folder, refs_of(), boot)
    return folder

def antseed_verdict(folder):
    root = os.path.join(folder, "root.pem")
    with open(root, "wb") as f:
        f.write(maker.pem())
    done = subprocess.run(["node", os.path.join(HERE, "check-evidence.mjs"), f"127.0.0.1:{verify.PORT}",
                           os.path.join(folder, "good-boot.json"), REPO, root], capture_output=True, text=True, timeout=60)
    return done.stdout.strip()

class Evidence(unittest.TestCase):
    def test_enrolled_boot_verifies(self):
        machine, _ = serving_head(self)
        folder = enroll(self)
        record = json.load(open(os.path.join(folder, "good-boot.json")))
        self.assertEqual(sorted(record), ["bootPcrs", "chips", "dataPaths", "files"])
        self.assertEqual(record["chips"], [machine.chip()])
        self.assertIn(["/usr/bin/example-server", "sha256:" + fake_spark.sha(b"/usr/bin/example-server").hex(), True], record["files"])
        boot = verify.attest("127.0.0.1", refs_of(folder))
        pub = boot.service_key
        verify.judge(boot, refs_of(folder))
        self.assertEqual(len(pub), 65)
        if REPO:
            self.assertIn("VERIFIED by @antseed/node: 5 log entries, service key " + pub.hex(), antseed_verdict(folder))

    def test_refuses_a_program_the_record_lacks(self):
        machine, _ = serving_head(self)
        folder = enroll(self)
        machine.files.append(("/usr/bin/other", True))
        machine.log()
        boot = verify.attest("127.0.0.1", refs_of(folder))
        with self.assertRaisesRegex(verify.Refused, "/usr/bin/other"):
            verify.judge(boot, refs_of(folder))
        if REPO:
            self.assertIn("/usr/bin/other", antseed_verdict(folder))

    def test_refuses_violations_even_under_data_paths(self):
        machine, _ = serving_head(self)
        folder = enroll(self)
        machine.violations.add("/var/lib/example/state")
        machine.log()
        with self.assertRaisesRegex(verify.Refused, "violations.*/var/lib/example/state"):
            verify.attest("127.0.0.1", refs_of(folder))
        if REPO:
            self.assertIn("measurement violation: /var/lib/example/state", antseed_verdict(folder))

    def test_refuses_another_maker(self):
        serving_head(self)
        with self.assertRaisesRegex(verify.Refused, "not from the chip maker"):
            verify.attest("127.0.0.1", {"root": Maker().root, "good": None})

WORKER = "0x" + "4" * 40

def sealed_request(machine, body, check=False, key=None):
    pub = e2e.point(machine.server.key)
    sealed, bases = e2e.seal_request(body, [(WORKER, pub)])
    request = {"op": "e2e", "worker": WORKER, "key": (key or pub).hex(), "check": check, "body": e2e.b64(sealed)}
    return request, sealed, bases

def send_line(request):
    """A connection to the service with `request` sent on it."""
    s = verify.socket.create_connection(("127.0.0.1", verify.PORT), timeout=15)
    s.sendall(json.dumps(dict(request, v=verify.PROTOCOL)).encode() + b"\n")
    return s

def ask(machine, body, check=False, key=None):
    request, sealed, bases = sealed_request(machine, body, check, key)
    with verify.exchange("127.0.0.1", request, timeout=15) as lines:
        replies = [json.loads(line) for line in lines]
    return replies, b"".join(e2e.un(r.get("data", "")) for r in replies), bases, sealed

def records(data, stream):
    """The JSON records of a sealed answer, as they travel in the clear."""
    if not stream:
        return [json.loads(data)]
    return [json.loads(line[6:]) for line in data.decode().split("\n") if line.startswith("data: ")]

class Records(unittest.TestCase):
    def test_enrolling_again_keeps_the_excused_paths_as_they_are(self):
        serving_head(self)
        folder = enroll(self)
        path = os.path.join(folder, "good-boot.json")
        for narrowed in (["/run/*"], []):
            with open(path) as f:
                record = json.load(f)
            record["dataPaths"] = narrowed
            with open(path, "w") as f:
                json.dump(record, f)
            boot = verify.attest("127.0.0.1", refs_of())
            verify.record(folder, refs_of(folder), boot)
            with open(path) as f:
                self.assertEqual(json.load(f)["dataPaths"], narrowed)

    def test_a_boot_no_record_could_accept_is_not_enrolled_over_one_that_works(self):
        machine, _ = serving_head(self)
        folder = enroll(self)
        path = os.path.join(folder, "good-boot.json")
        with open(path) as f:
            before = f.read()
        machine.set_pcr(9, bytes(32))  # booted without the initrd being measured
        boot = verify.attest("127.0.0.1", refs_of())
        with self.assertRaisesRegex(verify.Refused, "measured no initrd"):
            verify.record(folder, refs_of(folder), boot)
        with open(path) as f:
            self.assertEqual(f.read(), before)

class Protocol(unittest.TestCase):
    """The service's own lines: the version they name, and how many callers it holds before reading them."""
    def reply_to(self, line):
        with socket.create_connection(("127.0.0.1", verify.PORT), timeout=15) as s:
            s.sendall(line)
            return json.loads(s.makefile("rb").readline())

    def test_names_its_version_to_a_caller_of_another(self):
        machine, engine = serving_head(self)
        # A verifier from before versions, one of another version, and the operation that no longer exists.
        for request in ({"op": "identity"}, {"op": "identity", "v": 2}, {"op": "chat", "prompt": "hi"}):
            self.assertEqual(self.reply_to(json.dumps(request).encode() + b"\n"), {"error": "unsupported_version", "v": 3})
        self.assertEqual(verify.call("127.0.0.1", {"op": "status"}), {"status": "serving"})
        # And this verifier says which side is behind when the service is the newer one.
        machine.server.verify = type("Newer", (), {"PROTOCOL": 4, "__getattr__": lambda self, name: getattr(verify, name)})()
        with self.assertRaisesRegex(verify.Refused, "speaks protocol 4, this verifier 3"):
            verify.call("127.0.0.1", {"op": "status"})
        self.assertEqual(engine.requests, [])

    def test_holds_no_more_connections_than_its_limit_and_reads_nothing_of_the_rest(self):
        machine, _ = serving_head(self)
        listening = machine.listening
        listening.places = threading.BoundedSemaphore(2)
        started, handle = [], listening.process_request_thread  # this server's handlers, whatever else runs
        listening.process_request_thread = lambda *args: (started.append(1), handle(*args))
        idle = [socket.create_connection(("127.0.0.1", verify.PORT), timeout=15) for _ in range(2)]  # send nothing
        for s in idle:
            self.addCleanup(s.close)
        for _ in range(100):
            if len(started) == 2:
                break
            time.sleep(0.05)
        self.assertEqual(len(started), 2)
        for _ in range(6):  # past the limit: closed at once, with no thread and nothing read
            with socket.create_connection(("127.0.0.1", verify.PORT), timeout=15) as s:
                self.assertEqual(s.recv(1), b"")
        self.assertEqual(len(started), 2)
        idle[0].close()  # a place is free again
        for _ in range(100):
            try:
                self.assertEqual(verify.call("127.0.0.1", {"op": "status"}), {"status": "serving"})
                break
            except (ValueError, OSError):
                time.sleep(0.05)
        else:
            self.fail("the place of a caller that left was not freed")

    def test_a_request_line_has_one_deadline_however_slowly_it_arrives(self):
        machine, engine = serving_head(self)
        machine.server.REQUEST_LINE_SECONDS = 0.6
        with socket.create_connection(("127.0.0.1", verify.PORT), timeout=15) as s:
            started = time.monotonic()

            def trickle():  # a byte every 100 ms would keep a per-read timeout from ever firing
                try:
                    for _ in range(40):
                        s.sendall(b" ")
                        time.sleep(0.1)
                except OSError:
                    pass
            threading.Thread(target=trickle, daemon=True).start()
            self.assertEqual(json.loads(s.makefile("rb").readline()), {"error": "TimeoutError"})
            self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(engine.requests, [])

    def test_antseed_s_own_worker_client_relays_a_request_and_its_answer(self):
        if not REPO:
            self.skipTest("needs ANTSEED_REPO, a built Antseed checkout")
        machine, engine = serving_head(self)
        for stream, kind in ((False, "application/json"), (True, "text/event-stream")):
            request, _, bases = sealed_request(machine, {"model": "m", "messages": [], "stream": stream})
            done = subprocess.run(["node", os.path.join(HERE, "check-relay.mjs"), str(verify.PORT), REPO],
                                  input=json.dumps(request), capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            relayed = json.loads(done.stdout)
            # One acceptance, one start, then only data: a second start would not show in the bytes.
            events = relayed["events"]
            self.assertEqual((relayed["serving"], events[:2]), (True, ["accepted", f"start 200 {kind}"]))
            self.assertEqual(set(events[2:]), {"data"})
            data = e2e.un(relayed["data"])
            plain = e2e.open_stream(data, 200, bases) if stream else e2e.open_body(data, 200, bases).decode()
            self.assertIn('"content":', plain.replace(": ", ":"))
        self.assertEqual(len(engine.requests), 2)

class Requests(unittest.TestCase):
    def test_answers_sealed_and_forwards_only_what_a_buyer_may_set(self):
        machine, engine = serving_head(self)
        body = {"model": "m", "messages": [{"role": "user", "content": "private words"}], "max_tokens": 999999,
                "keep_seconds": 60, "n": 4, "temperature": 0.5}
        replies, data, bases, _ = ask(machine, body)
        self.assertEqual([sorted(r)[0] for r in replies], ["accepted", "contentType", "data", "end"])
        # In the clear: the envelope, the usage and its signature, never what was said.
        self.assertEqual([sorted(r) for r in records(data, False)], [["antseed_e2e", "antseed_usage_receipt", "usage"]])
        self.assertEqual(json.loads(e2e.open_body(data, 200, bases))["choices"][0]["message"]["content"], "Hello")
        self.assertEqual(json.loads(data)["usage"]["total_tokens"], 9)
        self.assertEqual(engine.requests[0], {"model": "DeepSeek-V4.1-Flash-1214", "messages": body["messages"],
                                              "max_tokens": 32768, "temperature": 0.5, "stream": False})

    def test_streams(self):
        machine, engine = serving_head(self)
        replies, data, bases, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertIn('"content":', e2e.open_stream(data, 200, bases).replace(": ", ":"))
        for record in records(data, True):
            self.assertLessEqual(set(record), {"antseed_e2e", "antseed_usage_receipt", "usage", "choices"})
            self.assertEqual(record.get("choices", []), [])
        self.assertEqual(engine.requests[0]["stream_options"], {"include_usage": True})
        self.assertEqual(replies[-1], {"end": True})

    def test_keeps_the_engine_s_refusal_and_its_status(self):
        machine, engine = serving_head(self)
        engine.refusal = (429, b'{"error":{"message":"too many"}}')
        replies, data, bases, _ = ask(machine, {"model": "m", "messages": []})
        self.assertEqual([r["status"] for r in replies if "status" in r], [429])
        self.assertEqual(e2e.open_body(data, 429, bases), engine.refusal[1])
        with self.assertRaises(Exception):
            e2e.open_body(data, 200, bases)

    def test_refuses_more_requests_than_it_holds_and_frees_the_place_of_a_caller_that_left(self):
        machine, engine = serving_head(self)
        machine.server.MAX_REQUESTS = 2
        asked, release = threading.Event(), threading.Event()
        machine.server.check_second = lambda *args, **kwargs: (asked.set(), release.wait(10))
        request, _, _ = sealed_request(machine, {"model": "m", "messages": []})
        first = send_line(request)  # holds the follower check
        self.assertTrue(asked.wait(10))
        waiting = send_line(request)
        self.assertEqual(json.loads(waiting.makefile("rb").readline()), {"accepted": True})
        replies, _, _, _ = ask(machine, {"model": "m", "messages": []})
        self.assertEqual(replies, [{"error": "busy"}])
        waiting.close()
        for _ in range(100):
            if len(machine.server.slots) == 1:
                break
            time.sleep(0.05)
        self.assertEqual(len(machine.server.slots), 1, "the caller that left still holds its place")
        release.set()
        with first:
            self.assertIn({"end": True}, [json.loads(line) for line in first.makefile("rb")])
        self.assertEqual(len(engine.requests), 1)

    def test_keeps_a_pool_check_tiny(self):
        machine, engine = serving_head(self)
        ask(machine, {"model": "m", "messages": [], "max_tokens": 500, "tools": []}, check=True)
        self.assertEqual((engine.requests[0]["max_tokens"], engine.requests[0]["reasoning_effort"]), (16, "none"))
        self.assertNotIn("tools", engine.requests[0])
        replies, _, _, _ = ask(machine, {"model": "m", "messages": [{"role": "user", "content": "x" * 9000}]}, check=True)
        self.assertEqual(replies, [{"error": "ValueError"}])

    def test_names_a_replaced_key_and_keeps_errors_to_their_type(self):
        machine, engine = serving_head(self)
        replies, _, _, _ = ask(machine, {"model": "m", "messages": []}, key=e2e.point(e2e.generate_key()))
        self.assertEqual(replies, [{"error": "key_changed"}])
        machine.server.serving.clear()
        replies, _, _, _ = ask(machine, {"model": "m", "messages": []})
        self.assertEqual(replies, [{"error": "RuntimeError"}])
        self.assertEqual(engine.requests, [])

    def test_verify_run_round_trip(self):
        machine, _ = serving_head(self)
        self.assertEqual(verify.ask("127.0.0.1", e2e.point(machine.server.key), "hi", 20), "Hello")

ENGINE = "/opt/sealed-tp2/bin/engine"

class TwoMachines(unittest.TestCase):
    def pair(self, change_record=lambda record: None, once=False, engine_file=None, prepare=None):
        """A head pairing with a second machine, its record of it changed by `change_record`. Returns the head
        and what each engine was started with; the machines stay in self.head and self.second."""
        measured = {} if engine_file is None else {
            "files": fake_spark.FILES + ((ENGINE, True),), "contents": {ENGINE: engine_file}}
        second = Machine(maker, "second", **measured)
        listening = second.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        record = enroll(self)
        path = os.path.join(record, "good-boot.json")
        with open(path) as f:
            stored = json.load(f)
        change_record(stored)
        with open(path, "w") as f:
            json.dump(stored, f)
        head = Machine(maker, "head", settings={"peer": "127.0.0.1", "argv": ["x", "serve", "/model"]})
        self.head, self.second = head, second
        server = head.server
        head.write("engine", b"same")  # the head's own copy of the engine
        server.open = lambda path, *args: open(head.path("engine") if path == ENGINE else path, *args)
        server.make_key()
        server.PEER = refs_of(record)
        got = {}
        second.server.start_engine = lambda secret: got.update(second=secret)
        server.start_engine = lambda secret, listener: got.update(head=secret)
        real_wait_ready, server.wait_ready = server.wait_ready, lambda: None
        if once:  # the head retries a refused machine for ever: end it at its first wait
            server.time = types.SimpleNamespace(sleep=lambda seconds: sys.exit())
        self.wait_ready = real_wait_ready
        if prepare:
            prepare(server, second)
        done = threading.Thread(target=server.pair, args=(None,), daemon=True)
        done.start()
        done.join(10)
        self.assertFalse(done.is_alive())
        return server, got

    def test_head_checks_the_second_and_hands_it_one_secret(self):
        server, got = self.pair()
        self.assertEqual(server.status, "serving")
        self.assertEqual(got["head"], got["second"])
        self.assertEqual(len(got["head"]), 64)

    def test_head_gives_no_secret_to_another_chip_or_to_a_record_that_names_none(self):
        # The same boot, program log and maker: only the chip says it is not the second machine.
        for change in (lambda r: r.update(chips=["0" * 64]), lambda r: r.pop("chips"), lambda r: r.update(chips=[])):
            server, got = self.pair(change, once=True)
            self.assertEqual(got, {})
            self.assertIn("this TPM chip is not the recorded machine's", server.status)

    def test_a_second_machine_that_changed_stops_the_head_before_the_next_prompt(self):
        server, got = self.pair()
        self.assertEqual(server.status, "serving")
        server.engine.append(types.SimpleNamespace(kill=lambda: got.update(killed=True), poll=lambda: None))
        asked = []
        server.EngineConnection = lambda *args, **kwargs: asked.append(1)
        listening = server.Server(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=listening.serve_forever, daemon=True).start()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        self.second.set_pcr(0, bytes(31) + b"\x01")  # another boot than the recorded one
        request, _, _ = sealed_request(self.head, {"model": "m", "messages": []})
        with socket.create_connection(("127.0.0.1", listening.server_address[1]), timeout=30) as s:
            s.sendall(json.dumps(dict(request, v=verify.PROTOCOL)).encode() + b"\n")
            replies = [json.loads(line) for line in s.makefile("rb")]
        self.assertEqual(replies[-1], {"error": "Refused"})
        self.assertFalse(server.serving.is_set())
        self.assertTrue(got["killed"])
        self.assertEqual(asked, [])
        # The engine's watcher wakes on that kill: what the operator reads is still why the head stopped.
        server.watch_engine(types.SimpleNamespace(wait=lambda: None))
        self.assertIn("firmware or kernel changed (PCR 0)", server.status)
        self.assertNotIn("the engine exited", server.status)

    def test_a_head_whose_engine_exited_stops_saying_it_serves(self):
        server, _ = self.pair()
        exit_code, exited = [None], threading.Event()
        process = types.SimpleNamespace(kill=lambda: None, poll=lambda: exit_code[0], wait=lambda: exited.wait(10))
        server.engine.append(process)
        self.assertTrue(server.ready())
        watcher = threading.Thread(target=server.watch_engine, args=(process,), daemon=True)
        watcher.start()
        exit_code[0] = 1
        self.assertFalse(server.ready())  # before the watcher has noticed
        exited.set()
        watcher.join(10)
        self.assertFalse(server.serving.is_set())
        self.assertIn("the engine exited", server.status)

    def restart(self, second):
        second.set_pcr(15, bytes(32))  # a new boot: PCR 15 starts empty, then records the new keys
        second.server.make_key()

    def pair_while_the_second_restarts(self, after_restart=None, during_load=None, before_secret=None):
        """The head pairs while the second machine restarts: before it takes the first secret (`before_secret`),
        or else while the head loads. `after_restart` and `during_load` get the second machine and the head."""
        secrets, engines = [], []

        def change(server, second):
            def start(secret, listener):
                process = types.SimpleNamespace(killed=False, poll=lambda: None, wait=lambda: None)
                process.kill = lambda: setattr(process, "killed", True)
                server.engine.append(process)
                engines.append(process)
                secrets.append(secret)

            def wait_ready():
                if len(engines) != 1 or before_secret:
                    return
                if during_load:
                    during_load(second, server)
                    return
                self.restart(second)
                if after_restart:
                    after_restart(second)

            deliver = server.send_secret

            def send_secret(peer_point, secret):
                server.send_secret = deliver
                if before_secret:
                    self.restart(second)
                deliver(peer_point, secret)

            server.start_engine, server.wait_ready, server.send_secret = start, wait_ready, send_secret
            server.watch_engine = lambda process: None
            server.REPAIR_SECONDS, server.REPAIR_PAUSE = 3, 0.2

        server, got = self.pair(prepare=change)
        return server, secrets, engines

    def assert_paired_again(self, server, secrets, engines):
        self.assertEqual(server.status, "serving")
        self.assertEqual([process.killed for process in engines], [True, False])
        self.assertNotEqual(secrets[0], secrets[1])
        self.assertEqual(server.engine, engines[1:])

    def test_a_second_machine_that_restarted_before_serving_is_paired_with_again(self):
        def lose_the_engine(second):
            raise RuntimeError("the engine exited")

        for after_restart in (None, lose_the_engine):
            self.assert_paired_again(*self.pair_while_the_second_restarts(after_restart))

    def test_a_second_machine_still_restarting_is_waited_for(self):
        def lose_the_engine_while_it_is_down(second, server):
            attest, tries = server.verify.attest, []

            def offline(*args, **kwargs):
                tries.append(1)
                if len(tries) < 3:
                    raise ConnectionRefusedError("down")
                server.verify.attest = attest
                self.restart(second)
                return attest(*args, **kwargs)

            server.verify.attest = offline
            self.addCleanup(setattr, server.verify, "attest", attest)
            raise RuntimeError("the engine exited")

        self.assert_paired_again(*self.pair_while_the_second_restarts(during_load=lose_the_engine_while_it_is_down))

    def test_a_second_machine_that_restarts_in_the_middle_of_a_check_is_checked_again(self):
        def restart_between_the_two_requests(second, server):
            call, check = server.verify.call, server.check_second

            def split(host, req, *args, **kwargs):
                if req["op"] != "attest":
                    return call(host, req, *args, **kwargs)
                server.verify.call = call
                self.restart(second)
                raise server.verify.ServiceError("server error CalledProcessError")

            def check_once_split(*args, **kwargs):
                server.check_second = check
                server.verify.call = split
                return check(*args, **kwargs)

            self.addCleanup(setattr, server.verify, "call", call)
            server.check_second = check_once_split
            raise RuntimeError("the engine exited")

        self.assert_paired_again(*self.pair_while_the_second_restarts(during_load=restart_between_the_two_requests))

    def test_a_second_machine_that_restarted_before_the_secret_reached_it_is_paired_with_again(self):
        server, secrets, engines = self.pair_while_the_second_restarts(before_secret=True)
        self.assertEqual((server.status, len(secrets), [process.killed for process in engines]), ("serving", 1, [False]))

    def test_an_engine_that_exits_beside_an_unchanged_second_machine_stops_the_head(self):
        def lose_the_engine(second, server):
            raise RuntimeError("the engine exited")

        server, secrets, _ = self.pair_while_the_second_restarts(during_load=lose_the_engine)
        self.assertFalse(server.serving.is_set())
        self.assertIn("the engine exited", server.status)
        self.assertEqual(len(secrets), 1)

    def test_a_second_machine_that_restarts_while_the_engine_loads_is_noticed(self):
        server, _ = self.pair()
        server.engine.append(types.SimpleNamespace(poll=lambda: None, kill=lambda: None))
        server.EngineConnection = lambda *args, **kwargs: (_ for _ in ()).throw(OSError("still loading"))
        server.LOAD_CHECK_SECONDS = 0
        server.time = types.SimpleNamespace(sleep=lambda seconds: None, monotonic=time.monotonic)
        self.restart(self.second)
        with self.assertRaises(server.Rebooted):
            self.wait_ready()

    def test_a_second_machine_refused_while_the_engine_loads_ends_the_wait(self):
        server, _ = self.pair()
        server.engine.append(types.SimpleNamespace(poll=lambda: None, kill=lambda: None))
        server.EngineConnection = lambda *args, **kwargs: (_ for _ in ()).throw(OSError("still loading"))
        server.LOAD_CHECK_SECONDS = 0
        server.time = types.SimpleNamespace(sleep=lambda seconds: None, monotonic=time.monotonic)
        self.second.set_pcr(0, bytes(31) + b"\x01")
        with self.assertRaisesRegex(server.verify.Refused, "firmware or kernel changed"):
            self.wait_ready()

    def test_a_second_machine_silent_while_the_engine_loads_ends_the_wait(self):
        server, _ = self.pair()
        server.engine.append(types.SimpleNamespace(poll=lambda: None, kill=lambda: None))
        server.EngineConnection = lambda *args, **kwargs: (_ for _ in ()).throw(OSError("still loading"))
        server.LOAD_CHECK_SECONDS = server.REPAIR_SECONDS = 0
        server.time = types.SimpleNamespace(sleep=lambda seconds: None, monotonic=time.monotonic)
        server.check_second = lambda *args: (_ for _ in ()).throw(ConnectionRefusedError("down"))
        with self.assertRaisesRegex(TimeoutError, "stopped answering"):
            self.wait_ready()

    def test_a_caller_is_told_refused_whichever_kind_of_refusal_it_was(self):
        server, _ = self.pair()
        listening = server.Server(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=listening.serve_forever, daemon=True).start()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        server.handle = lambda req: (_ for _ in ()).throw(server.Rebooted("rebooted"))
        with socket.create_connection(("127.0.0.1", listening.server_address[1]), timeout=30) as s:
            s.sendall(json.dumps({"op": "status", "v": verify.PROTOCOL}).encode() + b"\n")
            self.assertEqual(json.loads(s.makefile("rb").readline()), {"error": "Refused"})

    def test_a_second_machine_that_restarted_into_another_boot_stops_the_head(self):
        server, secrets, _ = self.pair_while_the_second_restarts(lambda second: second.set_pcr(0, bytes(31) + b"\x01"))
        self.assertFalse(server.serving.is_set())
        self.assertIn("firmware or kernel changed (PCR 0)", server.status)
        self.assertEqual(len(secrets), 1)

    def test_a_refusal_found_while_recovering_is_the_reason_reported(self):
        def lose_the_engine(second):
            second.set_pcr(0, bytes(31) + b"\x01")
            raise RuntimeError("the engine exited")

        server, _, _ = self.pair_while_the_second_restarts(lose_the_engine)
        self.assertIn("firmware or kernel changed (PCR 0)", server.status)

    def test_a_follower_running_another_engine_gets_no_secret(self):
        for changed, paired in ((False, True), (True, False)):
            server, got = self.pair(once=not paired, engine_file=b"other" if changed else b"same")
            self.assertEqual(bool(got), paired, server.status)
            if not paired:
                self.assertIn("does not run what this one runs: /opt/sealed-tp2/bin/engine", server.status)

    def test_a_record_stays_one_machine_s(self):
        first = Machine(maker, "second")
        listening = first.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        folder = enroll(self)
        other = Machine(maker, "second")
        listening = other.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        boot = verify.attest("127.0.0.1", refs_of())
        with self.assertRaisesRegex(verify.Refused, "another TPM chip"):
            verify.record(folder, refs_of(folder), boot)

CHANNEL = "0x" + "cd" * 32

class Receipts(unittest.TestCase):
    """What an answer used, signed by the key measured beside the service key."""
    def check(self, stream):
        machine, _ = serving_head(self)
        request, sealed, _ = sealed_request(machine, {"model": "m", "messages": [], "stream": stream})
        outer = json.loads(sealed)
        outer["antseed_e2e"]["channel"] = CHANNEL  # a paid request's; the service does not check the signature
        request["body"] = e2e.b64(json.dumps(outer).encode())
        digest = fake_spark.hashlib.sha256(e2e.un(outer["antseed_e2e"]["ct"])).hexdigest()
        with verify.exchange("127.0.0.1", request, timeout=15) as lines:
            data = b"".join(e2e.un(json.loads(line).get("data", "")) for line in lines)
        parsed = records(data, stream)
        receipt = next(p["antseed_usage_receipt"] for p in parsed if "antseed_usage_receipt" in p)
        envelopes = [p["antseed_e2e"] for p in parsed if "antseed_e2e" in p]
        answer = fake_spark.hashlib.sha256(e2e.un(envelopes[0]["salt"]))
        for envelope in envelopes:
            answer.update(e2e.un(envelope["ct"]))
        counts = (receipt["inputTokens"], receipt["cachedInputTokens"], receipt["outputTokens"])
        self.assertEqual(counts, (7, 3, 2))
        public = machine.server.signing.public_key()

        def verify_for(channel, request_digest):
            message = e2e.receipt_message(WORKER, channel, request_digest, answer.hexdigest(), 200, counts)
            public.verify(e2e.un(receipt["signature"]), message.encode(), e2e.ec.ECDSA(fake_spark.hashes.SHA256()))
        verify_for(CHANNEL, digest)
        for wrong in ((e2e.ZERO_CHANNEL, digest), (CHANNEL, "0" * 64)):
            with self.assertRaises(InvalidSignature):
                verify_for(*wrong)
        if REPO:
            self.assertEqual(antseed_counts(receipt, {"worker": WORKER, "channel": CHANNEL, "request": digest,
                                                      "answer": answer.hexdigest(), "status": 200},
                                            e2e.point(machine.server.signing).hex()), "7,3,2")

    def test_signs_zero_counts_for_an_answer_with_no_usage(self):
        base, signing = e2e.os.urandom(32), e2e.generate_key()
        sealer = e2e.ResponseSealer(base, WORKER, receipt=(signing, e2e.ZERO_CHANNEL, "0" * 64))
        receipt = json.loads(sealer.seal_body(b'{"choices":[]}', 200))["antseed_usage_receipt"]
        self.assertEqual((receipt["inputTokens"], receipt["cachedInputTokens"], receipt["outputTokens"]), (0, 0, 0))

    def test_signs_a_buffered_answer(self):
        self.check(False)

    def test_signs_a_stream(self):
        self.check(True)

class BrokenOff(unittest.TestCase):
    def assert_not_whole(self, replies, data):
        self.assertIn("error", replies[-1])
        self.assertNotIn({"end": True}, replies)
        self.assertNotIn('"end":true', data.decode())

    def test_a_stream_without_its_done_event_is_never_marked_whole(self):
        # Cut off before it, or ending in a longer event that only has a line reading [DONE].
        for tail in ("", "data: [DONE]\ndata: and more\n\n", "data: [DONE]\ndata\n\n", "data: [DONE]\n"):
            machine, engine = serving_head(self)
            engine.tail = tail
            replies, data, _, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
            self.assert_not_whole(replies, data)

    def test_a_buffered_answer_cut_short_is_never_marked_whole(self):
        machine, engine = serving_head(self)
        engine.short = True
        replies, data, _, _ = ask(machine, {"model": "m", "messages": []})
        self.assert_not_whole(replies, data)

    def test_a_caller_that_left_before_the_engine_was_asked_costs_nothing(self):
        machine, engine = serving_head(self)
        asked, release, finished, tries = threading.Event(), threading.Event(), threading.Event(), []
        connect, handled = machine.server.EngineConnection, machine.server.answer

        def paused(*args, **kwargs):
            asked.set()
            release.wait(10)

        def answer(*args):
            try:
                handled(*args)
            finally:
                finished.set()
        machine.server.check_second = paused
        machine.server.answer = answer
        def connection(*args, **kwargs):
            made = connect(*args, **kwargs)
            send = made.request
            made.request = lambda *sent: tries.append(1) or send(*sent)  # every POST, answered or not
            return made
        machine.server.EngineConnection = connection
        request, _, _ = sealed_request(machine, {"model": "m", "messages": []})
        s = send_line(request)
        self.assertTrue(asked.wait(10))
        s.close()
        release.set()  # at once: before the watcher need have looked
        self.assertTrue(finished.wait(10))
        self.assertEqual(tries, [])

    def test_a_caller_that_closed_only_its_side_for_writing_has_left(self):
        machine, engine = serving_head(self)
        asked, release = threading.Event(), threading.Event()
        machine.server.check_second = lambda *args, **kwargs: (asked.set(), release.wait(10))
        request, _, _ = sealed_request(machine, {"model": "m", "messages": []})
        with send_line(request) as s:
            self.assertTrue(asked.wait(10))
            s.shutdown(socket.SHUT_WR)
            release.set()
            replies = [json.loads(line) for line in s.makefile("rb")]
        self.assertEqual(replies, [{"accepted": True}, {"error": "Gone"}])
        self.assertEqual(engine.requests, [])

    def test_watches_a_caller_on_a_descriptor_select_cannot(self):
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1025:
            self.skipTest("this runner cannot open a descriptor above 1023")
        if soft < 1025:
            wanted = 1200 if hard == resource.RLIM_INFINITY else min(1200, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        closed = fake_spark.load_server().closed
        one, other = socket.socketpair()
        self.addCleanup(other.close)
        self.addCleanup(one.close)
        with socket.socket(fileno=fcntl.fcntl(one.fileno(), fcntl.F_DUPFD, 1024)) as high:  # a free one
            self.assertGreater(high.fileno(), 1023)
            self.assertFalse(closed(high))
            other.close()
            self.assertTrue(closed(high))

    def test_refuses_a_request_over_the_size_limit_by_name(self):
        machine, engine = serving_head(self)
        machine.server.MAX_LINE_BYTES = 4096
        for size, error in ((4096, "JSONDecodeError"), (4097, "request_too_large")):  # at the limit it is read
            with socket.create_connection(("127.0.0.1", verify.PORT), timeout=30) as s:
                s.sendall((b'{"op":"' + b"x" * size)[: size - 1] + b"\n")
                self.assertEqual(json.loads(s.makefile("rb").readline()), {"error": error})
        self.assertEqual(engine.requests, [])

    def test_usage_in_an_event_the_engine_never_ended_is_not_counted(self):
        machine, engine = serving_head(self)
        engine.tail = 'data: [DONE]\n\ndata: {"usage": {"prompt_tokens": 900, "completion_tokens": 900}}\n'
        replies, data, _, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertEqual(replies[-1], {"end": True})
        receipt = next(p["antseed_usage_receipt"] for p in records(data, True) if "antseed_usage_receipt" in p)
        self.assertEqual((receipt["inputTokens"], receipt["outputTokens"]), (7, 2))

    def test_takes_the_largest_sealed_request_a_pool_can_relay_and_no_larger(self):
        machine, engine = serving_head(self)
        limit = machine.server.MAX_BODY_BYTES
        self.assertEqual(limit, 16 * 1024 * 1024)
        request, sealed, _ = sealed_request(machine, {"model": "m", "messages": []})
        # A real envelope, padded to the limit with the whitespace JSON allows, ahead of it: were the last
        # byte dropped, it would no longer parse. It is answered whole.
        at_limit = b" " * (limit - len(sealed)) + sealed
        request["body"] = e2e.b64(at_limit)
        with verify.exchange("127.0.0.1", request, timeout=60) as lines:
            replies = [json.loads(line) for line in lines]
        self.assertEqual((replies[0], replies[-1]), ({"accepted": True}, {"end": True}))
        self.assertEqual(len(engine.requests), 1)
        # One byte more is refused by name, and the engine is not asked.
        request["body"] = e2e.b64(b" " + at_limit)
        with verify.exchange("127.0.0.1", request, timeout=60) as lines:
            self.assertEqual([json.loads(line) for line in lines], [{"error": "request_too_large"}])
        self.assertEqual(len(engine.requests), 1)

    def test_an_event_after_the_done_event_ends_the_answer_unsigned(self):
        # Whole, and after [DONE]: counted, it would raise what an answer already finished is owed.
        machine, engine = serving_head(self)
        engine.tail = 'data: [DONE]\n\ndata: {"usage": {"prompt_tokens": 900, "completion_tokens": 900}}\n\n'
        replies, data, _, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertEqual(replies[-1], {"error": "ValueError"})
        self.assertNotIn({"end": True}, replies)
        self.assertNotIn("antseed_usage_receipt", data.decode())

    def test_a_comment_after_the_done_event_changes_nothing(self):
        # A heartbeat some engines send: no client acts on it, so the answer is still whole and signed.
        machine, engine = serving_head(self)
        engine.tail = "data: [DONE]\n\n: keep-alive\n\n"
        replies, data, bases, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertEqual(replies[-1], {"end": True})
        self.assertNotIn("keep-alive", e2e.open_stream(data, 200, bases))
        receipt = next(p["antseed_usage_receipt"] for p in records(data, True) if "antseed_usage_receipt" in p)
        self.assertEqual((receipt["inputTokens"], receipt["outputTokens"]), (7, 2))

    def test_an_event_is_refused_as_soon_as_it_passes_the_size_limit(self):
        self.addCleanup(setattr, e2e, "MAX_EVENT_CHARS", e2e.MAX_EVENT_CHARS)
        e2e.MAX_EVENT_CHARS = 100
        sealer = e2e.ResponseSealer(os.urandom(32), WORKER)
        self.assertTrue(sealer.push(b"data: " + b"x" * 94 + b"\n\n", 200))  # a whole event of exactly the limit
        self.assertEqual(sealer.push(b"data: " + b"y" * 94, 200), b"")  # at the limit and unfinished: held
        with self.assertRaisesRegex(ValueError, "size limit"):
            sealer.push(b"y", 200)  # one more character, with no end in sight

    def test_an_event_the_engine_never_ends_is_not_held_without_limit(self):
        machine, engine = serving_head(self)
        self.addCleanup(setattr, e2e, "MAX_EVENT_CHARS", e2e.MAX_EVENT_CHARS)  # the module the service shares
        e2e.MAX_EVENT_CHARS = 64
        engine.tail = "data: " + "x" * 200  # no blank line ever ends it
        replies, data, _, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertEqual(replies[-1], {"error": "ValueError"})
        self.assertNotIn({"end": True}, replies)
        self.assertNotIn("antseed_usage_receipt", data.decode())

    def test_a_second_machine_that_cannot_be_reached_is_given_up_on_quickly_and_at_once_for_a_caller_that_left(self):
        serving_head(self)
        self.addCleanup(setattr, verify, "writable", verify.writable)
        self.addCleanup(setattr, verify, "CONNECT_SECONDS", verify.CONNECT_SECONDS)
        verify.writable = lambda sock, seconds: time.sleep(0.02)  # a connection that never completes
        verify.CONNECT_SECONDS = 0.3
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            verify.call("127.0.0.1", {"op": "status"})
        self.assertLess(time.monotonic() - started, 2)
        # A caller that left does not wait even that long: the attempt ends the next time it looks.
        verify.CONNECT_SECONDS = 60
        held = []
        gone = types.SimpleNamespace(left=lambda: True, hold=held.append)
        started = time.monotonic()
        with self.assertRaises(ConnectionAbortedError):
            verify.call("127.0.0.1", {"op": "status"}, waiter=gone)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(held, [])

    def test_a_reply_has_one_deadline_however_slowly_it_arrives(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def trickle():  # a byte every 100 ms, and never the end of the line
            peer, _ = listener.accept()
            with peer:
                try:
                    for _ in range(60):
                        peer.sendall(b" ")
                        time.sleep(0.1)
                except OSError:
                    pass
        threading.Thread(target=trickle, daemon=True).start()
        self.addCleanup(setattr, verify, "PORT", verify.PORT)
        verify.PORT = listener.getsockname()[1]
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            verify.call("127.0.0.1", {"op": "status"}, timeout=0.6)
        self.assertLess(time.monotonic() - started, 3)

    def test_a_caller_leaving_ends_its_wait_on_the_second_machine(self):
        machine, engine = serving_head(self)
        ours, theirs = socket.socketpair()  # stands for the connection to a second machine that stopped answering
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        waiting, ended = threading.Event(), threading.Event()

        def check(timeout=None, waiter=None):
            if ended.is_set():
                return  # the second machine answers again
            waiter.hold(ours)
            waiting.set()
            try:
                if not ours.recv(1):
                    raise OSError("the wait was ended")
            finally:
                waiter.hold(None)
                ended.set()
        machine.server.check_second = check
        request, _, _ = sealed_request(machine, {"model": "m", "messages": []})
        s = send_line(request)
        self.assertTrue(waiting.wait(10))
        s.close()
        self.assertTrue(ended.wait(5), "the check went on waiting for a caller that left")
        # Its place in the queue is free: the next request is checked and answered.
        replies, _, _, _ = ask(machine, {"model": "m", "messages": []})
        self.assertEqual(replies[-1], {"end": True})
        self.assertEqual(len(engine.requests), 1)

    def test_a_stream_cut_short_of_its_declared_length_is_never_marked_whole(self):
        machine, engine = serving_head(self)
        engine.short = True
        replies, data, _, _ = ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assert_not_whole(replies, data)

    def leave_once_asked(self, hold):
        machine, engine = serving_head(self)
        started, real = threading.Event(), machine.server.EngineConnection

        def connection(*args, **kwargs):
            made = real(*args, **kwargs)
            respond = made.getresponse

            def getresponse():
                response = respond()
                started.set()  # the headers arrived
                return response
            made.getresponse = getresponse
            return made
        machine.server.EngineConnection = connection
        setattr(engine, hold, True)
        request, _, _ = sealed_request(machine, {"model": "m", "messages": []})
        s = send_line(request)
        for _ in range(100):
            if engine.requests:
                break
            time.sleep(0.05)
        self.assertTrue(engine.requests)
        if hold == "stall":
            self.assertTrue(started.wait(5))
        s.close()
        self.assertTrue(engine.dropped.wait(5), "the engine's connection was not closed")

    def test_a_caller_leaving_stops_an_answer_not_yet_started(self):
        self.leave_once_asked("hold")

    def test_a_caller_leaving_stops_an_answer_stalled_after_its_headers(self):
        self.leave_once_asked("stall")

class Settings(unittest.TestCase):
    def test_both_ranks_run_without_drafts(self):
        load = lambda role: json.load(open(os.path.join(HERE, "..", "two-spark", f"engine-{role}.json")))
        head, second = load("head"), load("second")
        self.assertIn("--no-drafts", head["argv"])
        # `tf-dsv41 follow` takes no flag but --confidential: the follower's drafts are off through its environment.
        self.assertEqual(second["argv"][-1], "--confidential")
        self.assertNotIn("--no-drafts", second["argv"])
        for settings in (head, second):
            self.assertEqual(settings["env"]["TF_DSV41_DRAFTS"], "0")

if __name__ == "__main__":
    unittest.main()
