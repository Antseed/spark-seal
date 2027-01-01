"""Writes vectors/from-python.json: requests and answers sealed by e2e.py, for check-vectors.mjs to open."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "two-spark"))
import e2e

worker = "0x1111111111111111111111111111111111111111"
key = e2e.generate_key()
request = {"model": "deepseek-v4.1-flash", "stream": True, "max_tokens": 64,
           "messages": [{"role": "user", "content": "héllo ✓"}]}
sealed, bases = e2e.seal_request(request, [(worker, e2e.point(key))])
usage = {"prompt_tokens": 5, "completion_tokens": 2}
events = ('data: {"choices":[{"delta":{"content":"hé"}}]}\n\n'
          f'data: {{"choices":[],"usage":{e2e.compact(usage)}}}\n\ndata: [DONE]\n\n').encode()
stream = e2e.ResponseSealer(bases[worker], worker)
split = events.index("é".encode()) + 1
streamed = stream.push(events[:split], 200) + stream.push(events[split:], 200) + stream.finish(200)
body = e2e.compact({"choices": [{"message": {"content": "héllo"}}], "usage": usage}).encode()
refusal = b'{"error":{"message":"no"}}'
out = {
    "worker": worker,
    "workerPrivateKey": key.private_numbers().private_value.to_bytes(32, "big").hex(),
    "workerPublicKey": e2e.point(key).hex(),
    "request": request,
    "sealedRequest": e2e.b64(sealed),
    "responseBaseKey": bases[worker].hex(),
    "events": e2e.b64(events),
    "sealedStream": e2e.b64(streamed),
    "responseBody": e2e.b64(body),
    "sealedBody": e2e.b64(e2e.ResponseSealer(bases[worker], worker).seal_body(body, 200)),
    "refusalBody": e2e.b64(refusal),
    "sealedRefusal": e2e.b64(e2e.ResponseSealer(bases[worker], worker).seal_body(refusal, 400)),
}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "from-python.json"), "w") as f:
    json.dump(out, f, indent=1)
    f.write("\n")
