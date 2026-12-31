// Antseed's verifyUsageReceipt on a receipt the service signed, given as JSON on stdin.
//   node test/check-receipt.mjs ANTSEED_REPO < {receipt, bound, signingKey}
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { colonyModulePath } from './antseed.mjs';

const dist = colonyModulePath(process.argv[2], 'usage-receipt.js');
const { verifyUsageReceipt } = await import(pathToFileURL(dist).href);
const { receipt, bound, signingKey } = JSON.parse(readFileSync(0, 'utf8'));
const counts = verifyUsageReceipt(receipt, bound, signingKey);
console.log(counts ? `${counts.inputTokens},${counts.cachedInputTokens},${counts.outputTokens}` : 'null');
