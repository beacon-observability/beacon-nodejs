import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import { gunzipSync } from 'node:zlib';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import test from 'node:test';
import grpc from '@grpc/grpc-js';
import { WireTransport, deliver } from '../src/wire/transport.mjs';
import { exporterConfig } from '../src/wire/config.mjs';
import { encode, decode } from '../src/wire/codec.mjs';
import { RemoteChannel, setSecurityResource } from '../src/wire/channel.mjs';
import { Exporter } from '../src/exporter/index.mjs';

const fixture = name =>
  new URL(`./fixtures/wire-v1/${name}/request.json`, import.meta.url);
const request = JSON.parse(await readFile(fixture('finding-multiple'), 'utf8'));
const snapshot = JSON.parse(await readFile(fixture('sbom-single'), 'utf8'));
async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}
async function close(server) {
  server.closeAllConnections?.();
  await new Promise(resolve => server.close(resolve));
}
function config(mode, endpoint, extra = {}) {
  return exporterConfig('findings', {
    BEACON_SECURITY_EXPORTER_MODE: mode,
    BEACON_SECURITY_EXPORTER_ENDPOINT: endpoint,
    BEACON_SECURITY_EXPORTER_TIMEOUT_MS: '500',
    BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS: '1',
    BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS: '2',
    ...extra,
  });
}
async function body(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const data = Buffer.concat(chunks);
  return req.headers['content-encoding'] === 'gzip' ? gunzipSync(data) : data;
}
function reply(res, type, value = {}, headers = {}) {
  res.writeHead(200, { 'content-type': 'application/x-protobuf', ...headers });
  res.end(encode(type, value));
}

test('HTTP sends protobuf/gzip, exact context and only rejected retryable occurrences', async () => {
  const received = [];
  const times = [];
  const server = http.createServer(async (req, res) => {
    assert.equal(req.url, '/v1/security/findings');
    assert.equal(req.method, 'POST');
    assert.equal(req.headers.authorization, 'Bearer test-token');
    assert.equal(req.headers['content-encoding'], 'gzip');
    assert.match(req.headers['user-agent'], /^beacon-nodejs\//);
    const value = decode('ExportFindingsRequest', await body(req));
    received.push(value);
    times.push(Date.now());
    reply(
      res,
      'ExportFindingsResponse',
      received.length === 1
        ? {
            partial_success: {
              rejected_events: 1,
              rejected: [
                { event_id: value.findings[1].event_id, retryable: true },
              ],
              retry_after_ms: '25',
            },
          }
        : {},
      { 'retry-after': received.length === 1 ? '0' : '0' }
    );
  });
  const endpoint = await listen(server);
  const transport = new WireTransport(
    config('http', endpoint, {
      BEACON_SECURITY_EXPORTER_HEADERS: 'Authorization=Bearer%20test-token',
    }),
    'findings'
  );
  let accepted = 0,
    lost = 0;
  try {
    await deliver(transport, request, {
      onAccepted: n => (accepted += n),
      onLost: n => (lost += n),
    });
    assert.equal(received.length, 2);
    assert.equal(accepted, request.findings.length);
    assert.equal(lost, 0);
    assert.deepEqual(received[1].findings, [received[0].findings[1]]);
    assert.deepEqual(received[0].context, request.context);
    assert.ok(times[1] - times[0] >= 20);
  } finally {
    transport.close();
    await close(server);
  }
});
test('HTTP status, partial-success, bounded response and deadline failure paths', async t => {
  for (const scenario of [
    'auth',
    'redirect',
    'malformed',
    'oversized',
    'trickle',
    'retry-after',
    'partial-retry-after',
    'quota',
    'split',
  ])
    await t.test(scenario, async () => {
      let calls = 0;
      const timers = [];
      const inputs = [];
      const server = http.createServer(async (req, res) => {
        calls++;
        const value = decode('ExportFindingsRequest', await body(req));
        inputs.push(value);
        if (scenario === 'auth') {
          res.writeHead(401);
          res.end();
        }
        if (scenario === 'redirect') {
          res.writeHead(302, { location: '/redirect' });
          res.end();
        }
        if (scenario === 'malformed')
          reply(res, 'ExportFindingsResponse', {
            partial_success: { rejected_events: 1 },
          });
        if (scenario === 'oversized') {
          res.writeHead(200, { 'content-type': 'application/x-protobuf' });
          res.end(Buffer.alloc(1048577));
        }
        if (scenario === 'trickle') {
          res.writeHead(200, { 'content-type': 'application/x-protobuf' });
          timers.push(setInterval(() => res.write(Buffer.from([0])), 5));
        }
        if (scenario === 'retry-after') {
          res.writeHead(503, { 'retry-after': '60' });
          res.end();
        }
        if (scenario === 'partial-retry-after')
          reply(
            res,
            'ExportFindingsResponse',
            {
              partial_success: {
                rejected_events: 1,
                rejected: [
                  { event_id: value.findings[0].event_id, retryable: true },
                ],
              },
            },
            { 'retry-after': '60' }
          );
        if (scenario === 'quota') {
          res.writeHead(calls === 1 ? 429 : 200, {
            'content-type': 'application/x-protobuf',
          });
          res.end();
        }
        if (scenario === 'split') {
          if (value.findings.length > 1) {
            res.writeHead(413);
            res.end();
          } else reply(res, 'ExportFindingsResponse');
        }
      });
      const endpoint = await listen(server);
      const transport = new WireTransport(
        config('http', endpoint, {
          BEACON_SECURITY_EXPORTER_TIMEOUT_MS: '60',
          BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS: '130',
          BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS: '2',
        }),
        'findings'
      );
      let accepted = 0,
        lost = 0;
      const started = Date.now();
      try {
        await deliver(transport, request, {
          onAccepted: n => (accepted += n),
          onLost: n => (lost += n),
        });
        assert.equal(accepted + lost, request.findings.length);
        assert.ok(Date.now() - started < 500);
        if (
          [
            'auth',
            'redirect',
            'malformed',
            'oversized',
            'retry-after',
            'partial-retry-after',
          ].includes(scenario)
        )
          assert.equal(calls, 1);
        if (scenario === 'quota') {
          assert.equal(calls, 2);
          assert.deepEqual(inputs[0], inputs[1]);
          assert.equal(lost, 0);
        }
        if (scenario === 'split') {
          assert.equal(calls, 1 + request.findings.length);
          assert.equal(lost, 0);
        }
        if (scenario === 'trickle') assert.ok(lost > 0);
      } finally {
        for (const timer of timers) clearInterval(timer);
        transport.close();
        await close(server);
      }
    });
});
test('shutdown cancels active HTTP and retry backoff without late requests or duplicate loss', async () => {
  let calls = 0;
  const server = http.createServer((_req, res) => {
    calls++;
    res.writeHead(503);
    res.end();
  });
  const transport = new WireTransport(
    config('http', await listen(server), {
      BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS: '1000',
      BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS: '1000',
    }),
    'findings'
  );
  const controller = new AbortController();
  let lost = 0;
  try {
    const pending = deliver(transport, request, {
      signal: controller.signal,
      onLost: n => (lost += n),
    });
    while (!calls) await new Promise(resolve => setTimeout(resolve, 5));
    controller.abort();
    transport.close();
    await pending;
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(calls, 1);
    assert.equal(lost, request.findings.length);
  } finally {
    transport.close();
    await close(server);
  }
});
function definition(method) {
  const requestType =
    method === 'ExportFindings'
      ? 'ExportFindingsRequest'
      : 'PublishSbomRequest';
  const responseType =
    method === 'ExportFindings'
      ? 'ExportFindingsResponse'
      : 'PublishSbomResponse';
  return {
    path: `/beacon.security.v1.SecurityExportService/${method}`,
    requestStream: false,
    responseStream: false,
    requestSerialize: row => encode(requestType, row),
    requestDeserialize: bytes => decode(requestType, bytes),
    responseSerialize: row => encode(responseType, row),
    responseDeserialize: bytes => decode(responseType, bytes),
  };
}
async function grpcServer(credentials, handler) {
  const server = new grpc.Server();
  server.addService(
    {
      exportFindings: definition('ExportFindings'),
      publishSbom: definition('PublishSbom'),
    },
    { exportFindings: handler, publishSbom: handler }
  );
  const port = await new Promise((resolve, reject) =>
    server.bindAsync('127.0.0.1:0', credentials, (error, port) =>
      error ? reject(error) : resolve(port)
    )
  );
  return { server, port };
}
test('gRPC unary methods use protobuf, metadata and quota backoff without splitting', async () => {
  let calls = 0;
  const seen = [];
  const { server, port } = await grpcServer(
    grpc.ServerCredentials.createInsecure(),
    (call, callback) => {
      calls++;
      seen.push(call.request);
      assert.equal(call.metadata.get('authorization')[0], 'Bearer test-token');
      if (calls === 1)
        callback({
          code: grpc.status.RESOURCE_EXHAUSTED,
          details: 'quota exceeded',
        });
      else callback(null, {});
    }
  );
  const endpoint = `http://127.0.0.1:${port}`;
  const transport = new WireTransport(
    config('grpc', endpoint, {
      BEACON_SECURITY_EXPORTER_HEADERS: 'authorization=Bearer%20test-token',
    }),
    'findings'
  );
  const sbom = new WireTransport(
    config('grpc', endpoint, {
      BEACON_SECURITY_EXPORTER_HEADERS: 'authorization=Bearer%20test-token',
    }),
    'sbom'
  );
  let accepted = 0;
  try {
    await deliver(transport, request, { onAccepted: n => (accepted += n) });
    assert.equal(calls, 2);
    assert.deepEqual(seen[0], seen[1]);
    assert.equal(accepted, request.findings.length);
    await deliver(sbom, snapshot, { onAccepted: n => (accepted += n) });
    assert.equal(calls, 3);
    assert.equal(seen[2].snapshot.event_id, snapshot.snapshot.event_id);
    assert.equal(accepted, request.findings.length + 1);
  } finally {
    transport.close();
    sbom.close();
    server.forceShutdown();
  }
});
test('gRPC stalled response is cancelled by elapsed budget', async () => {
  const { server, port } = await grpcServer(
    grpc.ServerCredentials.createInsecure(),
    () => {}
  );
  const transport = new WireTransport(
    config('grpc', `http://127.0.0.1:${port}`, {
      BEACON_SECURITY_EXPORTER_TIMEOUT_MS: '50',
      BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS: '100',
    }),
    'findings'
  );
  let lost = 0;
  const start = Date.now();
  try {
    await deliver(transport, request, { onLost: n => (lost += n) });
    assert.equal(lost, request.findings.length);
    assert.ok(Date.now() - start < 500);
  } finally {
    transport.close();
    server.forceShutdown();
  }
});
test('HTTP and gRPC verify custom CA and mutual TLS', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'beacon-wire-tls-'));
  const cert = join(directory, 'cert.pem'),
    key = join(directory, 'key.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      key,
      '-out',
      cert,
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ],
    { stdio: 'ignore' }
  );
  const certificate = await readFile(cert),
    privateKey = await readFile(key);
  const tls = {
    BEACON_SECURITY_EXPORTER_TLS_CA_FILE: cert,
    BEACON_SECURITY_EXPORTER_TLS_CERT_FILE: cert,
    BEACON_SECURITY_EXPORTER_TLS_KEY_FILE: key,
  };
  const httpServer = https.createServer(
    {
      cert: certificate,
      key: privateKey,
      ca: certificate,
      requestCert: true,
      rejectUnauthorized: true,
    },
    async (req, res) => {
      assert.ok(req.socket.authorized);
      await body(req);
      reply(res, 'ExportFindingsResponse');
    }
  );
  const address = (await listen(httpServer)).replace('http:', 'https:');
  const secureGrpc = await grpcServer(
    grpc.ServerCredentials.createSsl(
      certificate,
      [{ private_key: privateKey, cert_chain: certificate }],
      true
    ),
    (_call, callback) => callback(null, {})
  );
  try {
    for (const [mode, endpoint] of [
      ['http', address],
      ['grpc', `https://127.0.0.1:${secureGrpc.port}`],
    ]) {
      const transport = new WireTransport(
        config(mode, endpoint, tls),
        'findings'
      );
      try {
        const result = await transport.send(request, 2000);
        assert.deepEqual(result.response, {});
      } finally {
        transport.close();
      }
      const untrusted = new WireTransport(config(mode, endpoint), 'findings');
      try {
        await assert.rejects(untrusted.send(request, 300));
      } finally {
        untrusted.close();
      }
    }
  } finally {
    secureGrpc.server.forceShutdown();
    await close(httpServer);
    await rm(directory, { recursive: true, force: true });
  }
});
test('SBOM network/encoding work cannot stall finding worker; shutdown and crash loss counted once', async () => {
  const received = [];
  let sbomStarted = false;
  const server = http.createServer(async (req, res) => {
    const bytes = await body(req);
    if (req.url.endsWith('/findings')) {
      received.push(decode('ExportFindingsRequest', bytes));
      reply(res, 'ExportFindingsResponse');
    } else sbomStarted = true;
    // SBOM response intentionally never completes.
  });
  const env = { ...process.env };
  const endpoint = await listen(server);
  Object.assign(process.env, {
    BEACON_SECURITY_EXPORTER_MODE: 'http',
    BEACON_SECURITY_EXPORTER_ENDPOINT: endpoint,
    BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS: '1',
  });
  setSecurityResource({
    attributes: {
      'service.name': 'isolated',
      'process.command_line': 'private',
    },
  });
  const counters = {};
  const count = (name, n) => (counters[name] = (counters[name] || 0) + n);
  const sbom = new RemoteChannel('sbom', count);
  const findings = new RemoteChannel('findings', count);
  try {
    sbom.emit({
      instance_id: 'instance',
      observed_at: '2026-10-02T00:00:00Z',
      dependencies: Array.from({ length: 5000 }, (_, i) => ({
        name: `package-${i}`,
        version: '1',
      })),
    });
    const waiting = Date.now() + 3000;
    while (!sbomStarted && Date.now() < waiting)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(sbomStarted, true, 'SBOM network request must be in flight');
    const source = request.findings[0];
    findings.emit({
      event_name: 'beacon.security.finding',
      occurrence_id: source.event_id,
      observed_at: '2026-10-02T00:00:00Z',
      instance_id: source.instance_id,
      finding_id: source.finding_id,
      fingerprint_version: 1,
      rule: source.rule,
      attack_evidence: { status: 'unknown', reason: '' },
      sink: {},
    });
    const deadline = Date.now() + 3000;
    while (!received.length && Date.now() < deadline)
      await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(received.length, 1);
    assert.ok(!JSON.stringify(received).includes('private'));
    await Promise.all([findings.close(500), sbom.close(50)]);
    const before = counters.lost;
    await sbom.close(50);
    assert.equal(counters.lost, before);
    assert.ok(before >= 1);
    const broken = new RemoteChannel('findings', count);
    broken.emit({});
    await broken.worker.terminate();
    await new Promise(resolve => setTimeout(resolve, 20));
    const losses = counters.lost;
    await broken.close(20);
    assert.equal(counters.lost, losses);
    assert.ok(counters.worker_failed >= 1);
  } finally {
    await findings.close(0);
    await sbom.close(0);
    for (const key of Object.keys(process.env))
      if (!(key in env)) delete process.env[key];
    Object.assign(process.env, env);
    await close(server);
  }
});
test('Security ignores Logger providers, and disabled transport does not acquire one', async () => {
  const { SecurityInstrumentation } = await import('../src/index.mjs');
  new SecurityInstrumentation({ enabled: false }).setLoggerProvider({
    getLogger() {
      throw new Error('must not acquire');
    },
  });
  const exporter = new Exporter();
  try {
    assert.equal(
      exporter.delivery().remote_profile,
      'beacon-security-proto-v1'
    );
    assert.equal(exporter._emitOtel, undefined);
  } finally {
    await exporter.close(100);
  }
});
