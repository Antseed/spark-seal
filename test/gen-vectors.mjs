// Writes vectors/from-ts.json with Antseed's TypeScript code: a sealed request and the sealed answers to it.
//   node test/gen-vectors.mjs ANTSEED_REPO
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = resolve(process.argv[2]);
const dist = join(repo, 'packages/node/dist/colony-pool/worker-crypto.js');
const { generateWorkerEncryptionKey, openRequest, sealRequest, ResponseSealer, workerKeyHex } = await import(pathToFileURL(dist).href);
const { Wallet } = createRequire(dist)('ethers');

const worker = '0x1111111111111111111111111111111111111111';
const other = '0x2222222222222222222222222222222222222222';
const key = generateWorkerEncryptionKey();
const request = { model: 'deepseek-v4.1-flash', stream: true, max_tokens: 64, messages: [{ role: 'user', content: 'héllo ✓' }] };
const buyer = Wallet.createRandom();
const sealed = await sealRequest({
  body: new TextEncoder().encode(JSON.stringify(request)),
  recipients: [{ worker: other, key: generateWorkerEncryptionKey().publicKey }, { worker, key: key.publicKey }],
  buyer: { address: buyer.address, signMessage: (m) => buyer.signMessage(m) },
});

const usage = { prompt_tokens: 5, completion_tokens: 2 };
const events = [
  'data: {"choices":[{"delta":{"content":"hé"}}]}\r\n\r\n',
  `data: {"choices":[],"usage":${JSON.stringify(usage)}}\n\ndata: [DONE]\n\n`,
];
// Split inside the two bytes of "é": chunks can end mid-character.
const bytes = Buffer.from(events.join(''));
const split = bytes.indexOf(Buffer.from('é')) + 1;
const chunks = [bytes.subarray(0, split), bytes.subarray(split)];
const salt = Buffer.alloc(16, 7);
// The response key comes from the buyer's opener, so the answer can be sealed with a fixed salt and repeated.
const answeredAs = openRequest(sealed.body, worker, key).recipients[1];
const baseKey = sealed.opener.bases.get(worker.toLowerCase());
const stream = new ResponseSealer(baseKey, answeredAs, salt);
const streamed = Buffer.concat([...chunks.map((c) => stream.pushStream(c, 200)), stream.finishStream(200)]);
const body = Buffer.from(JSON.stringify({ choices: [{ message: { content: 'héllo' } }], usage }));
const whole = new ResponseSealer(baseKey, answeredAs, salt).sealBody(body, 200);

writeFileSync(fileURLToPath(new URL('vectors/from-ts.json', import.meta.url)), `${JSON.stringify({
  worker,
  workerPrivateKey: Buffer.from(key.privateKey).toString('hex'),
  workerPublicKey: workerKeyHex(key.publicKey),
  request,
  sealedRequest: Buffer.from(sealed.body).toString('base64'),
  salt: salt.toString('base64'),
  chunks: chunks.map((c) => c.toString('base64')),
  sealedStream: streamed.toString('base64'),
  responseBody: body.toString('base64'),
  sealedBody: Buffer.from(whole).toString('base64'),
}, null, 1)}\n`);
