import { parentPort, workerData } from 'node:worker_threads';
import { WireTransport, deliver } from './transport.mjs';
import { finding, planSnapshot } from './model.mjs';
import { encode } from './codec.mjs';

const { config, signal: family } = workerData;
const transport = new WireTransport(config, family);
const controller = new AbortController();
let busy = false;
parentPort.on('message', async message => {
  if (message.type === 'cancel') {
    controller.abort();
    transport.close();
    return;
  }
  if (message.type !== 'send' || busy) return;
  busy = true;
  let remaining = message.events.length;
  const progress = (accepted, lost) => {
    remaining -= accepted + lost;
    parentPort.postMessage({ type: 'progress', accepted, lost });
  };
  try {
    let requests;
    if (family === 'sbom') {
      requests = planSnapshot(
        message.events[0],
        message.context,
        config.maxBytes
      );
      remaining = requests.length;
      parentPort.postMessage({ type: 'planned', count: remaining });
    } else {
      requests = [];
      let batch = [];
      for (const event of message.events) {
        let row;
        try {
          row = finding(event);
        } catch {
          progress(0, 1);
          continue;
        }
        const request = rows => ({ context: message.context, findings: rows });
        if (
          (batch.length && row.instance_id !== batch[0].instance_id) ||
          encode('ExportFindingsRequest', request([...batch, row])).length >
            config.maxBytes ||
          batch.length >= config.maxEvents
        ) {
          if (batch.length) requests.push(request(batch));
          batch = [];
        }
        if (
          encode('ExportFindingsRequest', request([row])).length >
          config.maxBytes
        ) {
          progress(0, 1);
          continue;
        }
        batch.push(row);
      }
      if (batch.length)
        requests.push({ context: message.context, findings: batch });
    }
    for (const request of requests) {
      if (controller.signal.aborted) break;
      await deliver(transport, request, {
        signal: controller.signal,
        onAccepted: count => progress(count, 0),
        onLost: count => progress(0, count),
      });
    }
  } catch {
    /* Never send payloads, credentials or remote error text to diagnostics. */
  } finally {
    if (remaining > 0) progress(0, remaining);
    busy = false;
    parentPort.postMessage({ type: 'done' });
  }
});
