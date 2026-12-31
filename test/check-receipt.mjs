// Antseed's verifyUsageReceipt on a receipt the service signed, given as JSON on stdin.
//   node test/check-receipt.mjs ANTSEED_REPO < {receipt, bound, signingKey}
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const dist = join(resolve(process.argv[2]), 'packages/node/dist/colony-pool/usage-receipt.js');
const { verifyUsageReceipt } = await import(pathToFileURL(dist).href);
const { receipt, bound, signingKey } = JSON.parse(readFileSync(0, 'utf8'));
const counts = verifyUsageReceipt(receipt, bound, signingKey);
console.log(counts ? `${counts.inputTokens},${counts.cachedInputTokens},${counts.outputTokens}` : 'null');
