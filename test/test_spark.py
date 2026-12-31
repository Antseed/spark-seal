"""server.py and verify.py end to end on a software TPM (fake_spark.py). With ANTSEED_REPO set to a built
Antseed checkout, the same evidence is also judged by @antseed/node's verifyPlatformEvidence."""
import json, os, subprocess, sys, tempfile, threading, time, unittest, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fake_spark
from fake_spark import Machine, Maker, start_head, verify
import e2e

warnings.simplefilter("ignore", ResourceWarning)  # short-lived reads of the fake machine's files
REPO = os.environ.get("ANTSEED_REPO")
maker = Maker()

def antseed_counts(receipt, bound, signing_key):
    """The counts @antseed/node's verifyUsageReceipt accepts, or "null"."""
    done = subprocess.run(["node", os.path.join(HERE, "check-receipt.mjs"), REPO], capture_output=True, text=True,
                          input=json.dumps({"receipt": receipt, "bound": bound, "signingKey": signing_key}))
    return done.stdout.strip() or done.stderr

def serving_head(test, **kwargs):
    machine, listening, engine = start_head(maker, **kwargs)
    test.addCleanup(listening.server_close)
    test.addCleanup(listening.shutdown)
    test.addCleanup(engine.server_close)
    test.addCleanup(engine.shutdown)
    verify.PORT = listening.server_address[1]
    return machine, engine

def refs_of(folder=None):
    return {"root": maker.root, "good": json.load(open(os.path.join(folder, "good-boot.json"))) if folder else None}

def enroll():
    folder = tempfile.mkdtemp(prefix="ref-")
    _, _, chip, pcrs, entries = verify.attest("127.0.0.1", refs_of())
    verify.record(folder, refs_of(), chip, pcrs, entries)
    return folder

def antseed_verdict(folder):
    root = os.path.join(folder, "root.pem")
    with open(root, "wb") as f:
        f.write(maker.pem())
    done = subprocess.run(["node", os.path.join(HERE, "check-evidence.mjs"), f"127.0.0.1:{verify.PORT}",
                           os.path.join(folder, "good-boot.json"), REPO, root], capture_output=True, text=True)
    return done.stdout.strip()

class Evidence(unittest.TestCase):
    def test_enrolled_boot_verifies(self):
        machine, _ = serving_head(self)
        folder = enroll()
        record = json.load(open(os.path.join(folder, "good-boot.json")))
        self.assertEqual(sorted(record), ["bootPcrs", "chips", "dataPaths", "files"])
        self.assertEqual(record["chips"], [machine.chip()])
        self.assertIn(["/usr/bin/example-server", "sha256:" + fake_spark.sha(b"/usr/bin/example-server").hex(), True], record["files"])
        pub, _, chip, pcrs, entries = verify.attest("127.0.0.1", refs_of(folder))
        verify.judge(chip, pcrs, entries, refs_of(folder))
        self.assertEqual(len(pub), 65)
        if REPO:
            self.assertIn("VERIFIED by @antseed/node: 5 log entries, service key " + pub.hex(), antseed_verdict(folder))

    def test_refuses_a_program_the_record_lacks(self):
        machine, _ = serving_head(self)
        folder = enroll()
        machine.files.append(("/usr/bin/other", True))
        machine.log()
        _, _, chip, pcrs, entries = verify.attest("127.0.0.1", refs_of(folder))
        with self.assertRaisesRegex(verify.Refused, "/usr/bin/other"):
            verify.judge(chip, pcrs, entries, refs_of(folder))
        if REPO:
            self.assertIn("/usr/bin/other", antseed_verdict(folder))

    def test_refuses_violations_even_under_data_paths(self):
        machine, _ = serving_head(self)
        folder = enroll()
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

class Requests(unittest.TestCase):
    def ask(self, machine, body, check=False, key=None):
        worker = "0x" + "4" * 40
        pub = e2e.point(machine.server.key)
        sealed, bases = e2e.seal_request(body, [(worker, pub)])
        replies = []
        request = {"op": "e2e", "worker": worker, "key": (key or pub).hex(), "check": check, "body": e2e.b64(sealed)}
        with fake_spark.verify.socket.create_connection(("127.0.0.1", verify.PORT)) as s:
            s.sendall(json.dumps(request).encode() + b"\n")
            replies = [json.loads(line) for line in s.makefile("rb")]
        self.sent = sealed
        return replies, b"".join(e2e.un(r.get("data", "")) for r in replies), bases

    def test_answers_sealed_and_forwards_only_what_a_buyer_may_set(self):
        machine, engine = serving_head(self)
        body = {"model": "m", "messages": [{"role": "user", "content": "private words"}], "max_tokens": 999999,
                "keep_seconds": 60, "n": 4, "temperature": 0.5}
        replies, data, bases = self.ask(machine, body)
        self.assertEqual([sorted(r)[0] for r in replies], ["accepted", "contentType", "data", "end"])
        self.assertNotIn("Hello", data.decode())
        self.assertEqual(json.loads(e2e.open_body(data, 200, bases))["choices"][0]["message"]["content"], "Hello")
        self.assertEqual(json.loads(data)["usage"]["total_tokens"], 9)
        self.assertEqual(engine.requests[0], {"model": "DeepSeek-V4.1-Flash-1214", "messages": body["messages"],
                                              "max_tokens": 32768, "temperature": 0.5, "stream": False})

    def test_streams(self):
        machine, engine = serving_head(self)
        replies, data, bases = self.ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertIn('"content":', e2e.open_stream(data, 200, bases).replace(": ", ":"))
        self.assertNotIn("Hel", data.decode())
        self.assertEqual(engine.requests[0]["stream_options"], {"include_usage": True})
        self.assertEqual(replies[-1], {"end": True})

    def test_keeps_a_pool_check_tiny(self):
        machine, engine = serving_head(self)
        self.ask(machine, {"model": "m", "messages": [], "max_tokens": 500, "tools": []}, check=True)
        self.assertEqual((engine.requests[0]["max_tokens"], engine.requests[0]["reasoning_effort"]), (16, "none"))
        self.assertNotIn("tools", engine.requests[0])
        replies, _, _ = self.ask(machine, {"model": "m", "messages": [{"role": "user", "content": "x" * 9000}]}, check=True)
        self.assertEqual(replies, [{"error": "ValueError"}])

    def test_names_a_replaced_key_and_keeps_errors_to_their_type(self):
        machine, engine = serving_head(self)
        replies, _, _ = self.ask(machine, {"model": "m", "messages": []}, key=e2e.point(e2e.generate_key()))
        self.assertEqual(replies, [{"error": "key_changed"}])
        machine.server.serving.clear()
        replies, _, _ = self.ask(machine, {"model": "m", "messages": []})
        self.assertEqual(replies, [{"error": "RuntimeError"}])
        self.assertEqual(engine.requests, [])

    def test_verify_run_round_trip(self):
        machine, _ = serving_head(self)
        self.assertEqual(verify.ask("127.0.0.1", e2e.point(machine.server.key), "hi", 20), "Hello")

class TwoMachines(unittest.TestCase):
    def pair(self, change_record=lambda record: None):
        """A head pairing with a second machine, its record of it changed by `change_record`. Returns the head
        and what each engine was started with."""
        second = Machine(maker, "second")
        listening = second.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        record = enroll()
        path = os.path.join(record, "good-boot.json")
        with open(path) as f:
            stored = json.load(f)
        change_record(stored)
        with open(path, "w") as f:
            json.dump(stored, f)
        head = Machine(maker, "head", settings={"peer": "127.0.0.1", "argv": ["x", "serve", "/model"]})
        server = head.server
        server.make_key()
        server.PEER = refs_of(record)
        got = {}
        second.server.start_engine = lambda secret: got.update(second=secret)
        server.start_engine = lambda secret, listener: got.update(head=secret)
        server.wait_ready = lambda: None
        done = threading.Thread(target=server.pair, args=(None,), daemon=True)
        done.start()
        done.join(5)
        return server, got

    def test_head_checks_the_second_and_hands_it_one_secret(self):
        server, got = self.pair()
        self.assertEqual(server.status, "serving")
        self.assertEqual(got["head"], got["second"])
        self.assertEqual(len(got["head"]), 64)

    def test_head_gives_no_secret_to_another_chip_or_to_a_record_that_names_none(self):
        # The same boot, program log and maker: only the chip says it is not the second machine.
        for change in (lambda r: r.update(chips=["0" * 64]), lambda r: r.pop("chips"), lambda r: r.update(chips=[])):
            server, got = self.pair(change)
            self.assertEqual(got, {})
            self.assertIn("this TPM chip is not the recorded machine's", server.status)

    def test_a_record_stays_one_machine_s(self):
        first = Machine(maker, "second")
        listening = first.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        folder = enroll()
        other = Machine(maker, "second")
        listening = other.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        _, _, chip, pcrs, entries = verify.attest("127.0.0.1", refs_of())
        with self.assertRaisesRegex(verify.Refused, "another TPM chip"):
            verify.record(folder, refs_of(folder), chip, pcrs, entries)

class Receipts(unittest.TestCase):
    """What an answer used, signed by the key measured beside the service key."""
    ask = Requests.ask

    def check(self, stream):
        machine, _ = serving_head(self)
        replies, data, bases = self.ask(machine, {"model": "m", "messages": [], "stream": stream})
        records = [data.decode()] if not stream else [line[6:] for line in data.decode().split("\n") if line.startswith("data: ")]
        parsed = [json.loads(record) for record in records]
        receipt = next(p["antseed_usage_receipt"] for p in parsed if "antseed_usage_receipt" in p)
        sealed = [p["antseed_e2e"] for p in parsed if "antseed_e2e" in p]
        answer = fake_spark.hashlib.sha256(e2e.un(sealed[0]["salt"]))
        for envelope in sealed:
            answer.update(e2e.un(envelope["ct"]))
        counts = (receipt["inputTokens"], receipt["cachedInputTokens"], receipt["outputTokens"])
        self.assertEqual(counts, (7, 0, 2))
        channel, request = e2e.request_context(self.sent)
        message = e2e.receipt_message("0x" + "4" * 40, channel, request, answer.hexdigest(), 200, counts)
        machine.server.signing.public_key().verify(e2e.un(receipt["signature"]), message.encode(),
                                                   e2e.ec.ECDSA(fake_spark.hashes.SHA256()))
        if REPO:
            self.assertEqual(antseed_counts(receipt, {"worker": "0x" + "4" * 40, "channel": channel, "request": request,
                                                      "answer": answer.hexdigest(), "status": 200},
                                            e2e.point(machine.server.signing).hex()), "7,0,2")

    def test_signs_a_buffered_answer(self):
        self.check(False)

    def test_signs_a_stream(self):
        self.check(True)

class BrokenOff(unittest.TestCase):
    ask = Requests.ask

    def test_an_engine_stream_without_done_is_never_marked_whole(self):
        machine, engine = serving_head(self)
        engine.broken = True
        replies, data, bases = self.ask(machine, {"model": "m", "messages": [], "stream": True})
        self.assertIn("error", replies[-1])
        self.assertNotIn({"end": True}, replies)
        self.assertNotIn('"end":true', data.decode())

    def test_a_caller_that_left_before_the_engine_was_asked_costs_nothing(self):
        machine, engine = serving_head(self)
        asked, release = threading.Event(), threading.Event()

        def paused():
            asked.set()
            release.wait(10)
        machine.server.check_second = paused
        sealed, _ = e2e.seal_request({"model": "m", "messages": []}, [("0x" + "4" * 40, e2e.point(machine.server.key))])
        request = {"op": "e2e", "worker": "0x" + "4" * 40, "key": e2e.point(machine.server.key).hex(), "check": False,
                   "body": e2e.b64(sealed)}
        s = verify.socket.create_connection(("127.0.0.1", verify.PORT))
        s.sendall(json.dumps(request).encode() + b"\n")
        self.assertTrue(asked.wait(10))
        s.close()
        time.sleep(0.5)
        release.set()
        time.sleep(0.5)
        self.assertEqual(engine.requests, [])

    def test_a_caller_leaving_stops_a_buffered_answer(self):
        machine, engine = serving_head(self)
        engine.hold = threading.Event()
        self.addCleanup(engine.hold.set)
        sealed, _ = e2e.seal_request({"model": "m", "messages": []}, [("0x" + "4" * 40, e2e.point(machine.server.key))])
        request = {"op": "e2e", "worker": "0x" + "4" * 40, "key": e2e.point(machine.server.key).hex(), "check": False,
                   "body": e2e.b64(sealed)}
        s = verify.socket.create_connection(("127.0.0.1", verify.PORT))
        s.sendall(json.dumps(request).encode() + b"\n")
        for _ in range(100):
            if engine.requests:
                break
            time.sleep(0.05)
        self.assertTrue(engine.requests)
        s.close()
        self.assertTrue(engine.dropped.wait(5), "the engine's connection was not closed")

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
