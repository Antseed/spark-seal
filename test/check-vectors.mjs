// Antseed's TypeScript code opens what e2e.py sealed.   node test/check-vectors.mjs ANTSEED_REPO
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { colonyModulePath } from './antseed.mjs';

const dist = colonyModulePath(process.argv[2], 'worker-crypto.js');
const { openRequest, ResponseOpener } = await import(pathToFileURL(dist).href);
const v = JSON.parse(readFileSync(new URL('vectors/from-python.json', import.meta.url), 'utf8'));
const bytes = (b64) => Buffer.from(b64, 'base64');
const hex = (text) => new Uint8Array(Buffer.from(text, 'hex'));

const opened = openRequest(bytes(v.sealedRequest), v.worker, { publicKey: hex(v.workerPublicKey), privateKey: hex(v.workerPrivateKey) });
assert.deepEqual(JSON.parse(Buffer.from(opened.body)), v.request);

const opener = () => new ResponseOpener(new Map([[v.worker.toLowerCase(), Buffer.from(v.responseBaseKey, 'hex')]]));
const stream = opener();
assert.equal(Buffer.from(stream.pushStream(bytes(v.sealedStream), 200)).toString(), bytes(v.events).toString());
assert.equal(stream.verified, true);
for (const usage of [stream.usage.authenticated, stream.usage.clear]) {
  assert.deepEqual([usage.inputTokens, usage.cachedInputTokens, usage.outputTokens], [5, 0, 2]);
}
assert.deepEqual(Buffer.from(opener().openBody(bytes(v.sealedBody), 200)), bytes(v.responseBody));
assert.deepEqual(Buffer.from(opener().openBody(bytes(v.sealedRefusal), 400)), bytes(v.refusalBody));
assert.throws(() => opener().openBody(bytes(v.sealedRefusal), 200));
console.log('the TypeScript code opens what e2e.py sealed');
