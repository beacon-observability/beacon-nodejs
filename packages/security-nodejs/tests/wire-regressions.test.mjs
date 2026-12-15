import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { serialize } from 'node:v8';
import { once } from 'node:events';
import test from 'node:test';
import grpc from '@grpc/grpc-js';
import { RemoteChannel, setSecurityResource } from '../src/wire/channel.mjs';
import { WireTransport, deliver } from '../src/wire/transport.mjs';
import { exporterConfig } from '../src/wire/config.mjs';
import { encode, decode } from '../src/wire/codec.mjs';
import { exportContext } from '../src/wire/model.mjs';
import { eventRecord, onlineEvent } from '../src/schema.mjs';
import { SbomInventory } from '../src/sbom/index.mjs';
import { Exporter } from '../src/exporter/index.mjs';

const event = (id, extra = {}) => ({
  event_name: 'beacon.security.finding',
  occurrence_id: id,
  observed_at: '2026-10-02T00:00:00Z',
  instance_id: 'instance',
  finding_id: 'finding-' + 'a'.repeat(64),
  fingerprint_version: 1,
  rule: 'sql_injection',
  attack_evidence: { status: 'unknown', reason: '' },
  sink: {},
  ...extra,
});
async function receiver() {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    let bytes = Buffer.concat(chunks);
    if (req.headers['content-encoding'] === 'gzip') bytes = gunzipSync(bytes);
    requests.push(decode('ExportFindingsRequest', bytes));
    res.writeHead(200, { 'content-type': 'application/x-protobuf' });
    res.end(encode('ExportFindingsResponse', {}));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    requests,
    endpoint: `http://127.0.0.1:${server.address().port}`,
    close: () =>
      new Promise(resolve => {
        server.closeAllConnections();
        server.close(resolve);
      }),
  };
}
async function withChannel(extra, resource, check) {
  const original = { ...process.env };
  const peer = await receiver();
  Object.assign(process.env, {
    BEACON_SECURITY_EXPORTER_MODE: 'http',
    BEACON_SECURITY_EXPORTER_ENDPOINT: peer.endpoint,
    ...extra,
  });
  setSecurityResource(resource);
  const counters = {};
  const channel = new RemoteChannel(
    'findings',
    (name, n) => (counters[name] = (counters[name] || 0) + n)
  );
  try {
    await check(channel, peer.requests, counters);
  } finally {
    await channel.close(0);
    for (const key of Object.keys(process.env))
      if (!(key in original)) delete process.env[key];
    Object.assign(process.env, original);
    await peer.close();
  }
}
test('one flush preserves independent arrival windows', async () => {
  await withChannel(
    { BEACON_SECURITY_EXPORT_SECURITY_EVENTS_PER_SECOND: '2' },
    { attributes: {} },
    async (channel, requests, counters) => {
      await new Promise(resolve => setImmediate(resolve));
      channel.emit(event('a'));
      channel.emit(event('b'));
      await new Promise(resolve => setTimeout(resolve, 1100));
      channel.emit(event('c'));
      channel.emit(event('d'));
      await channel.close(3000);
      assert.equal(requests.length, 1);
      assert.equal(counters.accepted, 4);
      assert.equal(counters.lost || 0, 0);
    }
  );
});
test('expired shutdown never dispatches queued work', async () => {
  await withChannel(
    {},
    { attributes: {} },
    async (channel, requests, counters) => {
      await new Promise(resolve => setImmediate(resolve));
      channel.emit(event('late'));
      const messages = [];
      const post = channel.worker.postMessage.bind(channel.worker);
      channel.worker.postMessage = message => {
        messages.push(message.type);
        post(message);
      };
      await channel.close(0);
      assert.deepEqual(messages, ['cancel']);
      assert.equal(counters.lost, 1);
      assert.equal(requests.length, 0);
    }
  );
});
test('gRPC targets keep the endpoint scheme default and explicit ports', () => {
  for (const [endpoint, target] of [
    ['http://localhost:80', 'localhost:80'],
    ['https://localhost', 'localhost:443'],
    ['http://[::1]:8317', '[::1]:8317'],
  ]) {
    const transport = new WireTransport(
      exporterConfig('findings', {
        BEACON_SECURITY_EXPORTER_MODE: 'grpc',
        BEACON_SECURITY_EXPORTER_ENDPOINT: endpoint,
      }),
      'findings'
    );
    try {
      assert.ok(transport.client.getChannel().getTarget().endsWith(target));
    } finally {
      transport.close();
    }
  }
});
test('a split cannot bypass Retry-After or reset attempts', async () => {
  for (const [attempts, delay] of [
    [1, 0],
    [3, 60000],
  ]) {
    let calls = 0,
      lost = 0;
    await deliver(
      {
        signal: 'findings',
        config: {
          attempts,
          elapsed: 600,
          timeout: 500,
          initialBackoff: 1,
          maxBackoff: 5,
        },
        async send() {
          calls++;
          throw Object.assign(new Error(), { tooLarge: true, delay });
        },
      },
      { findings: [{ event_id: 'a' }, { event_id: 'b' }] },
      { onLost: n => (lost += n) }
    );
    assert.equal(calls, 1);
    assert.equal(lost, 2);
  }
});
test('Resource memory encoding cannot reject a protobuf request that fits the cap', async () => {
  const resource = {
    attributes: {
      'service.name': 'demo',
      'example.flags': Array(100).fill(true),
    },
  };
  const context = await exportContext(resource);
  assert.ok(serialize(context).length > 1024);
  await withChannel(
    { BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES: '1024' },
    resource,
    async (channel, requests, counters) => {
      channel.emit(event('fits'));
      await channel.close(2000);
      assert.equal(requests.length, 1);
      assert.ok(encode('ExportFindingsRequest', requests[0]).length <= 1024);
      assert.equal(counters.resource_invalid || 0, 0);
      assert.equal(counters.accepted, 1);
    }
  );
});
test('remote wire preserves evidence truncation, rate budgets and stage diagnostics', async () => {
  await withChannel(
    {
      BEACON_SECURITY_EVIDENCE_MAX_BYTES: '1024',
      BEACON_SECURITY_EXPORT_SECURITY_EVENTS_PER_SECOND: '1',
    },
    { attributes: { 'service.name': 'budget' } },
    async (channel, requests, counters) => {
      channel.emit(
        event('large', { evidence_sampled: true, stack: ['x'.repeat(5000)] })
      );
      channel.emit(event('rate-limited'));
      await channel.close(2000);
      assert.equal(requests.length, 1);
      assert.equal(requests[0].findings.length, 1);
      const row = requests[0].findings[0];
      assert.equal(row.coverage.truncated, true);
      assert.equal(row.coverage.collection_complete ?? false, false);
      assert.equal(row.coverage.evidence_sampled ?? false, false);
      assert.equal(row.evidence, undefined);
      assert.equal(row.coverage.truncation_reason, 'record_byte_limit');
      assert.equal(counters.record_truncated, 1);
      assert.equal(counters.budget_exceeded, 1);
      assert.equal(counters.accepted, 1);
      assert.equal(counters.lost, 1);
      assert.equal(counters.attempted, 1);
      assert.equal(counters.transport_completed, 1);
    }
  );
});
test('remote byte and priority admission stays bounded before Resource readiness', async () => {
  const original = { ...process.env };
  Object.assign(process.env, {
    BEACON_SECURITY_EXPORTER_MODE: 'http',
    BEACON_SECURITY_EXPORTER_ENDPOINT: 'http://127.0.0.1:1',
    BEACON_SECURITY_EXPORT_QUEUE_SIZE: '1',
    BEACON_SECURITY_EXPORT_QUEUE_MAX_BYTES: '2000',
  });
  setSecurityResource(undefined);
  let lost = 0;
  const channel = new RemoteChannel('findings', (name, count) => {
    if (name === 'lost') lost += count;
  });
  try {
    assert.equal(channel.emit(event('ordinary')), true);
    assert.equal(
      channel.emit(
        event('attack', {
          attack_evidence: { status: 'suspected', reason: 'test' },
        })
      ),
      true
    );
    assert.equal(channel.queue[0].event.occurrence_id, 'attack');
    assert.equal(
      channel.emit(event('oversized', { stack: ['x'.repeat(4000)] })),
      false
    );
    assert.equal(channel.queue.length, 1);
    assert.ok(channel.bytes <= 2000);
    await channel.close(1);
    assert.equal(lost, 3);
    await channel.close(1);
    assert.equal(lost, 3);
  } finally {
    await channel.close(0);
    for (const key of Object.keys(process.env))
      if (!(key in original)) delete process.env[key];
    Object.assign(process.env, original);
  }
});
for (const mode of ['http', 'grpc']) {
  test(`${mode} cancels when the shared cutoff changes during request preparation`, async () => {
    const peer = await receiver();
    let cutoff = Infinity;
    const config = exporterConfig('findings', {
      BEACON_SECURITY_EXPORTER_MODE: mode,
      BEACON_SECURITY_EXPORTER_ENDPOINT: peer.endpoint,
      BEACON_SECURITY_EXPORTER_COMPRESSION: 'gzip',
    });
    // Advance the shared cutoff after serialization and before network dispatch.
    const headers = {
      get 'x-test'() {
        cutoff = 0;
        return 'value';
      },
    };
    const transport = new WireTransport({ ...config, headers }, 'findings');
    transport.shutdownDeadline = () => cutoff;
    let calls = 0;
    if (mode === 'grpc') {
      transport.client.makeUnaryRequest = () => {
        calls++;
        throw new Error('late dispatch');
      };
    }
    try {
      await assert.rejects(
        transport.send({ context: { resource: {} }, findings: [] }, 1000),
        /security_deadline/
      );
      assert.equal(cutoff, 0);
      assert.equal(peer.requests.length, 0);
      assert.equal(calls, 0);
    } finally {
      transport.close();
      await peer.close();
    }
  });
}
test('quota language never causes size splitting; only explicit message limits do', async () => {
  for (const [details, size] of [
    ['message quota exceeded', false],
    ['message rate limit exceeded', false],
    ['payload byte-rate quota exceeded', false],
    ['Received message larger than max (2048 vs. 1024)', true],
    ['message size exceeds maximum', true],
  ]) {
    const config = exporterConfig('findings', {
      BEACON_SECURITY_EXPORTER_MODE: 'grpc',
      BEACON_SECURITY_EXPORTER_ENDPOINT: 'http://127.0.0.1:1',
    });
    const transport = new WireTransport(config, 'findings');
    transport.client.close();
    transport.client = {
      makeUnaryRequest(...args) {
        queueMicrotask(() =>
          args.at(-1)({ code: grpc.status.RESOURCE_EXHAUSTED, details })
        );
        return { cancel() {} };
      },
      close() {},
    };
    try {
      await assert.rejects(
        transport.send({ context: { resource: {} }, findings: [] }, 500),
        error => error.tooLarge === size && error.retryable === !size
      );
    } finally {
      transport.close();
    }
  }
});
test('observed artifact SHA remains legacy local hash and typed wire metadata', () => {
  const value = eventRecord(
    event('artifact', {
      component: { name: 'pkg', version: '1', artifact_sha256: 'a'.repeat(64) },
    })
  );
  assert.equal(value.component.artifact_sha256, 'a'.repeat(64));
  assert.equal(onlineEvent(value).component.hash, 'a'.repeat(64));
});
test('full caller shutdown is bounded even when scanner or local I/O termination stalls', async () => {
  const inventory = new SbomInventory();
  inventory.worker = {
    postMessage() {},
    unref() {},
    terminate() {
      return new Promise(() => {});
    },
  };
  const start = Date.now();
  await inventory.close(1);
  assert.ok(Date.now() - start < 100);
  const exporter = new Exporter();
  // Initialization is deliberately unreferenced in production. This test owns
  // the idle process while waiting to replace the real worker with a stalled one.
  exporter.worker.ref();
  await exporter.initialization;
  await exporter.worker.terminate();
  exporter.workerFailed = null;
  exporter.worker = {
    postMessage() {},
    unref() {},
    terminate() {
      return new Promise(() => {});
    },
  };
  const before = Date.now();
  await exporter.close(1);
  assert.ok(Date.now() - before < 100);
});
