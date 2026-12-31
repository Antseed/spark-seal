"""server.py and verify.py end to end on a software TPM (fake_spark.py). With ANTSEED_REPO set to a built
Antseed checkout, the same evidence is also judged by @antseed/node's verifyPlatformEvidence."""
import json, os, subprocess, sys, tempfile, threading, unittest, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fake_spark
from fake_spark import Machine, Maker, start_head, verify
import e2e

warnings.simplefilter("ignore", ResourceWarning)  # short-lived reads of the fake machine's files
REPO = os.environ.get("ANTSEED_REPO")
maker = Maker()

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

def enroll(machine):
    folder = tempfile.mkdtemp(prefix="ref-")
    _, pcrs, entries = verify.attest("127.0.0.1", refs_of())
    verify.record(folder, refs_of(), pcrs, entries)
    return folder

def antseed_verdict(machine, folder):
    root = os.path.join(folder, "root.pem")
    with open(root, "wb") as f:
        f.write(maker.pem())
    done = subprocess.run(["node", os.path.join(HERE, "check-evidence.mjs"), f"127.0.0.1:{verify.PORT}",
                           os.path.join(folder, "good-boot.json"), REPO, root], capture_output=True, text=True)
    return done.stdout.strip()

class Evidence(unittest.TestCase):
    def test_enrolled_boot_verifies(self):
        machine, _ = serving_head(self)
        folder = enroll(machine)
        record = json.load(open(os.path.join(folder, "good-boot.json")))
        self.assertEqual(sorted(record), ["bootPcrs", "dataPaths", "files"])
        self.assertIn(["/usr/bin/example-server", "sha256:" + fake_spark.sha(b"/usr/bin/example-server").hex(), True], record["files"])
        pub, pcrs, entries = verify.attest("127.0.0.1", refs_of(folder))
        verify.judge(pcrs, entries, refs_of(folder))
        self.assertEqual(len(pub), 65)
        if REPO:
            self.assertIn("VERIFIED by @antseed/node: 5 log entries, service key " + pub.hex(), antseed_verdict(machine, folder))

    def test_refuses_a_program_the_record_lacks(self):
        machine, _ = serving_head(self)
        folder = enroll(machine)
        machine.files.append(("/usr/bin/other", True))
        machine.log()
        _, pcrs, entries = verify.attest("127.0.0.1", refs_of(folder))
        with self.assertRaisesRegex(verify.Refused, "/usr/bin/other"):
            verify.judge(pcrs, entries, refs_of(folder))
        if REPO:
            self.assertIn("/usr/bin/other", antseed_verdict(machine, folder))

    def test_refuses_violations_even_under_data_paths(self):
        machine, _ = serving_head(self)
        folder = enroll(machine)
        machine.violations.add("/var/lib/example/state")
        machine.log()
        with self.assertRaisesRegex(verify.Refused, "violations.*/var/lib/example/state"):
            verify.attest("127.0.0.1", refs_of(folder))
        if REPO:
            self.assertIn("measurement violation: /var/lib/example/state", antseed_verdict(machine, folder))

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
    def test_head_checks_the_second_and_hands_it_one_secret(self):
        second = Machine(maker, "second")
        listening = second.serve()
        self.addCleanup(listening.server_close)
        self.addCleanup(listening.shutdown)
        verify.PORT = listening.server_address[1]
        record = enroll(second)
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
        done.join(20)
        self.assertEqual(server.status, "serving")
        self.assertEqual(got["head"], got["second"])
        self.assertEqual(len(got["head"]), 64)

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
