// Runs Antseed's own verifier on a running service's evidence: what a buyer of the pool would check.
//   node test/check-evidence.mjs HOST[:PORT] ref/good-boot.json ANTSEED_REPO [root.pem]
// ANTSEED_REPO is a built Antseed checkout. root.pem replaces the chip maker's root, for the software tests.
import { readFileSync } from 'node:fs';
import { connect } from 'node:net';
import { pathToFileURL } from 'node:url';
import { colonyModulePath } from './antseed.mjs';

const [address, referencePath, repo, rootPath] = process.argv.slice(2);
const { makeCredential, verifyPlatformEvidence } = await import(
  pathToFileURL(colonyModulePath(repo, 'e2e.js')).href
);
const [host, port = '8898'] = address.split(':');

const call = (request) => new Promise((done, fail) => {
  let text = '';
  const socket = connect(Number(port), host, () => socket.write(`${JSON.stringify(request)}\n`));
  // Decoded across chunks: a path in the log may split a multibyte character.
  socket.setEncoding('utf8');
  socket.on('data', (chunk) => {
    text += chunk;
    // The log a reply carries is at most 8 MiB to Antseed's verifier; past twice that it is not evidence.
    if (text.length > 16 * 1024 * 1024) socket.destroy(new Error(`the answer to ${request.op} is over 16 MiB`));
  });
  socket.on('error', fail);
  // The whole exchange has this long, however slowly bytes keep arriving.
  const deadline = setTimeout(() => socket.destroy(new Error(`no answer to ${request.op} in 30 s`)), 30_000);
  socket.on('close', () => clearTimeout(deadline));
  socket.on('end', () => {
    let reply;
    try {
      reply = JSON.parse(text);
    } catch {
      fail(new Error(`the answer to ${request.op} was cut off or is not JSON (${text.length} bytes)`));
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
