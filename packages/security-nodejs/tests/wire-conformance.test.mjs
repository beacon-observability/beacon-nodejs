import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { encode, decode } from '../src/wire/codec.mjs';
import {
  validateRequest,
  snapshotHash,
  canonicalDependencies,
  partialSuccess,
  finding,
  exportContext,
  planSnapshot,
  component,
} from '../src/wire/model.mjs';
import { exporterConfig } from '../src/wire/config.mjs';
import { SecurityReceiver } from './helpers/security-receiver.mjs';

const base = new URL('./fixtures/wire-v1/', import.meta.url);
const json = async path =>
  JSON.parse(await readFile(new URL(path, base), 'utf8'));
const manifest = await json('manifest.json');
assert.equal(manifest.vectors.length, 33);
for (const vector of manifest.vectors)
  test(`wire request: ${vector.name}`, async () => {
    const type = vector.type.split('.').at(-1);
    const expected = await json(`${vector.name}/request.json`);
    const bytes = await readFile(new URL(`${vector.name}/request.bin`, base));
    const actual = decode(type, bytes);
    assert.deepEqual(
      actual,
      decode(type, encode(type, expected)),
      'known fields/types/oneofs/presence'
    );
    assert.deepEqual(decode(type, encode(type, actual)), actual);
    const response = await json(`${vector.name}/response.json`);
    const rejected = new SecurityReceiver().accept(actual);
    assert.deepEqual(
      response,
      rejected.length
        ? {
            partial_success: {
              rejected_events: rejected.length,
              rejected: rejected.map(event_id => ({
                event_id: event_id ?? '',
                code: 'invalid_event',
                retryable: false,
              })),
            },
          }
        : {}
    );
    if (vector.valid) validateRequest(type, actual);
    else assert.throws(() => validateRequest(type, actual));
  });
const hashes = await json('snapshot-hash-v1.json');
assert.equal(hashes.vectors.length, 11);
assert.equal(hashes.invalid_inputs.length, 5);
for (const row of hashes.vectors)
  test(`snapshot hash: ${row.name}`, () => {
    assert.equal(canonicalDependencies(row.dependencies), row.canonical_json);
    assert.equal(snapshotHash(row.dependencies), row.sha256);
  });
for (const row of hashes.invalid_inputs)
  test(`invalid hash input: ${row.name}`, () =>
    assert.throws(() => snapshotHash(row.dependencies)));
const partials = await json('partial-success-v1.json');
assert.equal(partials.vectors.length, 5);
for (const row of partials.vectors)
  test(`partial success: ${row.name}`, () => {
    if (!row.valid)
      return assert.throws(() =>
        partialSuccess(row.response, row.request_event_ids)
      );
    const result = partialSuccess(row.response, row.request_event_ids);
    assert.deepEqual(result.retry, row.retry_event_ids);
    assert.deepEqual(result.failed, row.failed_event_ids);
  });
const scenarios = await json('receiver-scenarios.json');
assert.equal(scenarios.scenarios.length, 10);
for (const scenario of scenarios.scenarios)
  test(`receiver state: ${scenario.name}`, async () => {
    const receiver = new SecurityReceiver();
    for (const step of scenario.steps) {
      const vector = manifest.vectors.find(row => row.name === step.request);
      const request = decode(
        vector.type.split('.').at(-1),
        await readFile(new URL(`${step.request}/request.bin`, base))
      );
      assert.deepEqual(
        receiver.accept(request),
        step.expect.rejected_event_ids
      );
      assert.deepEqual(
        [...receiver.findings.keys()].sort(),
        step.expect.finding_event_ids.slice().sort()
      );
      const inventory = receiver.inventory ? { ...receiver.inventory } : null;
      if (inventory) delete inventory.time_unix_nano;
      const expected = step.expect.inventory
        ? {
            ...step.expect.inventory,
            dependencies: step.expect.inventory.dependencies.map(component),
          }
        : null;
      assert.deepEqual(inventory, expected);
    }
  });
test('mapper retains int64, optional zeros, empty reason and invocation context', () => {
  const row = finding({
    occurrence_id: 'occurrence',
    observed_at: '2026-10-02T00:00:00.123456789Z',
    instance_id: 'instance',
    finding_id: 'fingerprint',
    fingerprint_version: 1,
    rule: 'sql_injection',
    sink: {},
    attack_evidence: { status: 'unknown', reason: '' },
    evidence_sampled: true,
    propagation: [{ id: 1, parent_id: 0 }],
    ranges: [
      { source_id: 'source', start: 0, end: 0, unit: 'utf16_code_unit' },
    ],
    sources: [{ value_length: 0 }],
    trace_id: 'a'.repeat(32),
    span_id: 'b'.repeat(16),
    trace_flags: 1,
  });
  const [decoded] = decode(
    'ExportFindingsRequest',
    encode('ExportFindingsRequest', {
      context: { resource: {} },
      findings: [row],
    })
  ).findings;
  assert.equal(decoded.time_unix_nano, '1790899200123456789');
  assert.equal(decoded.evidence.propagation[0].parent_id, 0);
  assert.equal(decoded.evidence.ranges[0].end, '0');
  assert.equal(decoded.evidence.sources[0].value_length, 0);
  assert.equal(row.attack_evidence.reason, '');
  assert.deepEqual(decoded.sink, {});
  assert.equal(decoded.trace.span_id, 'b'.repeat(16));
  assert.throws(() =>
    finding({
      ...row,
      occurrence_id: 'x',
      observed_at: '2026-10-02T00:00:00Z',
      attack_evidence: { status: '' },
    })
  );
});
test('SDK Resource resolution preserves kinds/positions and sanitizes a copy', async () => {
  const source = {
    attributes: {
      'process.command_args': ['secret'],
      'process.command': 'secret',
      'process.owner': 'secret',
      apiKey: 'secret',
      links: ['https://example.invalid/?token=secret'],
      'process.command_line': 'secret',
      values: [null, '', false, 0, 1.5, ['nested']],
    },
    async waitForAsyncAttributes() {
      await Promise.resolve();
      this.attributes['service.name'] = 'async-service';
    },
  };
  const context = await exportContext(source, {
    attributes: source.attributes,
  });
  assert.equal(source.attributes['process.owner'], 'secret');
  for (const type of ['ExportFindingsRequest', 'PublishSbomRequest']) {
    assert.ok(!encode(type, { context }).includes('secret'));
  }
  assert.ok(source.attributes['process.command_line']);
  const values = Object.fromEntries(
    context.resource.attributes.map(row => [row.key, row.value])
  );
  assert.equal(values['process.command_line'], undefined);
  assert.equal(values['service.name'].string_value, 'async-service');
  assert.deepEqual(values.values.array_value.values.slice(0, 4), [
    {},
    { string_value: '' },
    { bool_value: false },
    { int_value: '0' },
  ]);
});
test('snapshot planning measures full envelopes and final single-part IDs', () => {
  const event = {
    event_id: 'e',
    collection_id: 'c',
    instance_id: 'i',
    observed_at: '2026-10-02T00:00:00Z',
    uptime_ms: 0,
    dependencies: [{ name: 'a', version: '' }],
  };
  const context = { resource: {} };
  const [request] = planSnapshot(event, context, 10000);
  const exact = encode('PublishSbomRequest', request).length;
  assert.deepEqual(planSnapshot(event, context, exact), [request]);
  assert.equal(request.snapshot.uptime_ms, '0');
  assert.ok(!Object.hasOwn(request.snapshot, 'part_index'));
  const parts = planSnapshot(
    {
      ...event,
      dependencies: Array.from({ length: 100 }, (_, i) => ({
        name: `${i}-` + 'a'.repeat(50),
      })),
    },
    context,
    400
  );
  assert.ok(parts.length > 1);
  parts.forEach((part, i) => {
    assert.equal(part.snapshot.part_index, i);
    assert.equal(part.snapshot.part_count, parts.length);
    assert.ok(encode('PublishSbomRequest', part).length <= 400);
    assert.equal(part.snapshot.snapshot_hash, parts[0].snapshot.snapshot_hash);
  });
  assert.equal(
    new Set(parts.map(part => part.snapshot.event_id)).size,
    parts.length
  );
  assert.throws(() =>
    planSnapshot(
      { ...event, dependencies: [{ name: 'x'.repeat(1000) }] },
      context,
      400
    )
  );
});
test('canonical configuration has independent routes, disabled defaults and strict secret-safe validation', () => {
  assert.equal(exporterConfig('findings', {}).enabled, false);
  const env = {
    BEACON_SECURITY_EXPORTER_MODE: 'http',
    BEACON_SECURITY_EXPORTER_ENDPOINT: 'https://localhost/base',
    BEACON_SECURITY_EXPORTER_HEADERS: 'Authorization=Bearer%20a%2Cb+c%3Dd',
  };
  const config = exporterConfig('findings', env);
  assert.equal(config.endpoint, 'https://localhost/base/v1/security/findings');
  assert.equal(config.headers.authorization, 'Bearer a,b+c=d');
  assert.equal(
    exporterConfig('sbom', env).endpoint,
    'https://localhost/base/v1/security/sbom/snapshots'
  );
  for (const value of ['Content-Type=x', 'a=x%0Dy', 'invalid', 'host=evil'])
    assert.throws(() =>
      exporterConfig('findings', {
        ...env,
        BEACON_SECURITY_EXPORTER_HEADERS: value,
      })
    );
  assert.throws(() =>
    exporterConfig('findings', {
      ...env,
      BEACON_SECURITY_EXPORTER_ENDPOINT: 'https://user:password@localhost/',
    })
  );
  assert.equal(
    exporterConfig('findings', {
      OTEL_EXPORTER_OTLP_LOGS_ENDPOINT: 'http://localhost:4318',
    }).enabled,
    false
  );
});
