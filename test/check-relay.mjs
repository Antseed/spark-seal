// Antseed's own pool worker client relays one sealed request to a running service, with the connection
// lifecycle a worker has: one request line, then its side kept open until the answer ends.
//   node test/check-relay.mjs PORT ANTSEED_REPO < {worker, key, check, body (base64 sealed request)}
// Prints {serving, events, data (base64 sealed answer)}.
import { readFileSync } from 'node:fs';
import { poolWorkerModule } from './antseed.mjs';

const [port, repo] = process.argv.slice(2);
const { sealedService } = await poolWorkerModule(repo, 'sealed-service.js');
const { worker, key, check, body } = JSON.parse(readFileSync(0, 'utf8'));
const service = sealedService(`127.0.0.1:${port}`);
const { key: serviceKey, serving } = await service.key();
if (serviceKey !== key) throw new Error('the service answered with another key than the request was sealed to');
const events = [];
const data = [];
for await (const event of service.serve({ worker, key, check, body: Buffer.from(body, 'base64') }, AbortSignal.timeout(30_000))) {
  events.push(event.type === 'start' ? `start ${event.status} ${event.contentType}` : event.type);
  if (event.type === 'data') data.push(Buffer.from(event.data));
}
console.log(JSON.stringify({ serving, events: [...new Set(events)], data: Buffer.concat(data).toString('base64') }));
