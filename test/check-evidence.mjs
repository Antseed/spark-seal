// Runs Antseed's own verifier on a running service's evidence: what a buyer of the pool would check.
//   node test/check-evidence.mjs HOST[:PORT] ref/good-boot.json ANTSEED_REPO [root.pem]
// ANTSEED_REPO is a built Antseed checkout. root.pem replaces the chip maker's root, for the software tests.
import { readFileSync } from 'node:fs';
import { connect } from 'node:net';
import { colonyModule, PROTOCOL } from './antseed.mjs';

const [address, referencePath, repo, rootPath] = process.argv.slice(2);
const { makeCredential, verifyPlatformEvidence } = await colonyModule(repo, 'e2e.js');
// The log a reply carries is at most 8 MiB to Antseed's verifier; past twice that it is not evidence.
const MAX_REPLY_BYTES = 16 * 1024 * 1024;
const [host, port = '8898'] = address.split(':');

const call = (request) => new Promise((done, fail) => {
  // Kept as the bytes that arrived and counted as such: decoded characters would let a reply of
  // multibyte text through at several times the limit. Decoded once, whole, so none is split.
  const chunks = [];
  let bytes = 0;
  const socket = connect(Number(port), host, () => socket.write(`${JSON.stringify({ ...request, v: PROTOCOL })}\n`));
  socket.on('data', (chunk) => {
    bytes += chunk.length;
    if (bytes > MAX_REPLY_BYTES) socket.destroy(new Error(`the answer to ${request.op} is over 16 MiB`));
    else chunks.push(chunk);
  });
  socket.on('error', fail);
  // The whole exchange has this long, however slowly bytes keep arriving.
  const deadline = setTimeout(() => socket.destroy(new Error(`no answer to ${request.op} in 30 s`)), 30_000);
  socket.on('close', () => clearTimeout(deadline));
  socket.on('end', () => {
    let reply;
    try {
      reply = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      fail(new Error(`the answer to ${request.op} was cut off or is not JSON (${bytes} bytes)`));
      return;
    }
    if (reply.error) fail(new Error(`server error ${reply.error}`));
    else done(reply);
  });
});

const challenge = makeCredential(await call({ op: 'identity' }));
const evidence = await call({ op: 'attest', nonce: challenge.nonce, credential: challenge.credential });
const result = verifyPlatformEvidence(evidence, {
  challenge,
  reference: JSON.parse(readFileSync(referencePath, 'utf8')),
  ...(rootPath ? { rootCertificate: readFileSync(rootPath, 'utf8') } : {}),
});
console.log(result.valid
  ? `VERIFIED by @antseed/node: ${result.report.verifiedLogEntries} log entries, service key ${result.report.quotedServiceKey}`
  : `REFUSED by @antseed/node: ${result.reason}`);
process.exit(result.valid ? 0 : 1);
