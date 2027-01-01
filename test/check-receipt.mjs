// Antseed's verifyUsageReceipt on a receipt the service signed, given as JSON on stdin.
//   node test/check-receipt.mjs ANTSEED_REPO < {receipt, bound, signingKey}
import { readFileSync } from 'node:fs';
import { colonyModule } from './antseed.mjs';

const { verifyUsageReceipt } = await colonyModule(process.argv[2], 'usage-receipt.js');
const { receipt, bound, signingKey } = JSON.parse(readFileSync(0, 'utf8'));
const counts = verifyUsageReceipt(receipt, bound, signingKey);
console.log(counts ? `${counts.inputTokens},${counts.cachedInputTokens},${counts.outputTokens}` : 'null');
