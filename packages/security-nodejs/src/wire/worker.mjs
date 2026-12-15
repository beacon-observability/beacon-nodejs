import { parentPort, workerData } from 'node:worker_threads';
import { WireTransport, deliver } from './transport.mjs';
import { finding, planSnapshot } from './model.mjs';
import { encode } from './codec.mjs';
import { limit } from '../config.mjs';
import { boundedRecord } from '../exporter/bounded-record.mjs';
import { setTimeout as sleep } from 'node:timers/promises';

const { config, signal: family, stopAt } = workerData;
const transport = new WireTransport(config, family);
transport.shutdownDeadline = () => Number(Atomics.load(stopAt, 0));
const controller = new AbortController();
let busy = false;
const eventsPerSecond = limit(
  `beacon.security.export.${family === 'sbom' ? 'sbom' : 'security'}.events-per-second`,
  family === 'sbom' ? 200 : 100
);
const bytesPerSecond = limit(
  `beacon.security.export.${family === 'sbom' ? 'sbom' : 'security'}.bytes-per-second`,
  family === 'sbom' ? 262144 : 524288
);
const evidenceBytes = limit('beacon.security.evidence.max.bytes', 65536);
const budget = { until: 0, events: 0, bytes: 0 };
const diagnostic = (name, amount = 1) =>
  parentPort.postMessage({ type: 'diagnostic', name, amount });
function reserve(bytes, now = performance.now()) {
  if (now >= budget.until)
    Object.assign(budget, {
      until: now + 1000,
      events: 0,
      bytes: 0,
    });
  if (budget.events >= eventsPerSecond || budget.bytes + bytes > bytesPerSecond)
    return false;
  budget.events++;
  budget.bytes += bytes;
  return true;
}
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
  const expired = () =>
    controller.signal.aborted ||
    performance.now() >= transport.shutdownDeadline();
  try {
    if (expired()) return;
    let requests;
    if (family === 'sbom') {
      requests = planSnapshot(
        message.events[0],
        message.context,
        Math.min(config.maxBytes, bytesPerSecond)
      );
      remaining = requests.length;
      parentPort.postMessage({ type: 'planned', count: remaining });
    } else {
      requests = [];
      let batch = [];
      for (const [index, event] of message.events.entries()) {
        if (expired()) return;
        let row;
        try {
          const bounded = boundedRecord(event, evidenceBytes);
          if (bounded.truncated) diagnostic('record_truncated');
          row = finding(bounded.event);
          if (!reserve(bounded.bytes.length, message.arrivals[index])) {
            diagnostic('budget_exceeded');
            progress(0, 1);
            continue;
          }
        } catch {
          diagnostic('record_invalid_or_oversized');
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
      if (expired()) break;
      if (family === 'sbom') {
        const bytes = encode('PublishSbomRequest', request).length;
        while (!reserve(bytes)) {
          if (expired()) return;
          diagnostic('budget_deferred');
          await sleep(
            Math.max(1, budget.until - performance.now()),
            undefined,
            { signal: controller.signal }
          );
        }
      }
      await deliver(transport, request, {
        signal: controller.signal,
        onDiagnostic: diagnostic,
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
