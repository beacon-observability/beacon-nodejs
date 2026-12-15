import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { gunzipSync } from 'node:zlib';
import { decode, encode } from '../src/wire/codec.mjs';

process.env.BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED = 'true';
process.env.BEACON_SECURITY_ENABLED = 'true';
process.env.BEACON_SECURITY_NODE_INCLUDE = process.cwd();
process.env.BEACON_SECURITY_LOCAL_OUTPUT_ENABLED = 'false';
process.env.OTEL_LOGS_EXPORTER = 'none';
const { validateFinding } = await import('../src/wire/model.mjs');
const { setSecurityResource } = await import('../src/wire/channel.mjs');
const { RuntimeLedger } = await import('../src/exporter/ledger.mjs');
const { Exporter } = await import('../src/exporter/index.mjs');
const { SecurityState } = await import('../src/core/state.mjs');
const { onlineEvent } = await import('../src/schema.mjs');
const identity = {
  application_id: 'occurrence-app',
  instance_id: '11111111-1111-4111-8111-111111111111',
  runtime: { language: 'javascript' },
};
function occurrence(ledger, index, location = 'query', fragment) {
  const state = new SecurityState(identity);
  ledger.begin(state);
  state.trace_id = index ? index.toString(16).padStart(32, '0') : '';
  state.server_span_id = index ? index.toString(16).padStart(16, '0') : '';
  const input =
    fragment === undefined
      ? undefined
      : 'SELECT * FROM users WHERE id=' + fragment;
  const marks = state
    .source(input || `input-${index}`, 'http.request.parameter', 'q')
    .map(mark => ({
      ...mark,
      start: input ? input.indexOf(fragment) : mark.start,
    }));
  try {
    const event = state.sink(
      'sql_injection',
      'template',
      'db.query',
      location,
      marks,
      input
    );
    assert.ok(event);
    assert.equal(
      state.sink(
        'sql_injection',
        'template',
        'db.query',
        location,
        marks,
        input
      ),
      null
    );
    assert.equal(state.pending.length, 1);
    const events = ledger.end(state);
    assert.equal(events.length, 1);
    assert.ok(event.sources.length);
    return events[0];
  } finally {
    state.close();
  }
}

test('each request retains its occurrence and trace when detail sampling suppresses the graph', () => {
  const ledger = new RuntimeLedger(identity, 'occurrences', '');
  const events = [1, 2, 0].map(index => occurrence(ledger, index));
  assert.equal(new Set(events.map(event => event.finding_id)).size, 1);
  assert.equal(new Set(events.map(event => event.occurrence_id)).size, 3);
  assert.ok(
    events.every(
      event => !Object.hasOwn(onlineEvent(event), 'occurrences_total')
    )
  );
  assert.deepEqual(
    events.map(event => event.evidence_sampled),
    [true, false, false]
  );
  assert.deepEqual(
    events.map(event => event.trace_id),
    ['1'.padStart(32, '0'), '2'.padStart(32, '0'), '']
  );
  for (const event of events.slice(1)) {
    assert.ok(event.occurrence_id);
    assert.equal(onlineEvent(event).truncated, undefined);
    for (const field of ['sources', 'propagation', 'ranges', 'stack'])
      assert.deepEqual(event[field], []);
  }
});

test('aggregation capacity does not suppress occurrence export', () => {
  const ledger = new RuntimeLedger(identity, 'capacity', '');
  ledger.maxFindings = 1;
  occurrence(ledger, 1);
  const event = occurrence(ledger, 2, 'another-query');
  assert.equal(event.aggregation_status, 'capacity_exceeded');
  assert.equal(event.evidence_sample_reason, 'finding_capacity');
  assert.equal(event.evidence_sampled, false);
  assert.equal(event.occurrences_total, undefined);
  assert.equal(event.trace_id, '2'.padStart(32, '0'));
  assert.equal(ledger.counts.finding_capacity_dropped, 1);
});

test('interleaved asynchronous requests retain independent IDs and context', async () => {
  const ledger = new RuntimeLedger(identity, 'async-occurrences', '');
  const events = await Promise.all(
    Array.from({ length: 12 }, async (_, index) => {
      await new Promise(resolve => setImmediate(resolve));
      return occurrence(ledger, index + 1);
    })
  );
  assert.equal(new Set(events.map(event => event.occurrence_id)).size, 12);
  assert.ok(
    events.every(
      event => !Object.hasOwn(onlineEvent(event), 'occurrences_total')
    )
  );
  assert.deepEqual(
    events.map(event => event.trace_id),
    Array.from({ length: 12 }, (_, i) => (i + 1).toString(16).padStart(32, '0'))
  );
});

for (const fragments of [undefined, ['12', '1 OR 1=1', '14']]) {
  test(`occurrences reach a real Security HTTP receiver (attack analysis: ${Boolean(fragments)})`, async () => {
    if (fragments) process.env.BEACON_SECURITY_ANALYSIS_SQL_DIALECT = 'ansi';
    else delete process.env.BEACON_SECURITY_ANALYSIS_SQL_DIALECT;
    const received = [];
    const server = http.createServer(async (request, response) => {
      assert.equal(request.url, '/v1/security/findings');
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      let bytes = Buffer.concat(chunks);
      if (request.headers['content-encoding'] === 'gzip')
        bytes = gunzipSync(bytes);
      received.push(...decode('ExportFindingsRequest', bytes).findings);
      response.writeHead(200, { 'content-type': 'application/x-protobuf' });
      response.end(encode('ExportFindingsResponse', {}));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const output = await mkdtemp(join(tmpdir(), 'security-occurrences-'));
    process.env.BEACON_SECURITY_EXPORTER_MODE = 'http';
    process.env.BEACON_SECURITY_EXPORTER_ENDPOINT = `http://127.0.0.1:${server.address().port}`;
    setSecurityResource({ attributes: { 'service.name': 'occurrences' } });
    const exporter = new Exporter(identity, 'wire-occurrences', output);
    try {
      const events = [];
      for (const index of [1, 2, 3]) {
        const event = occurrence(
          exporter.ledger,
          index,
          'query',
          fragments?.[index - 1]
        );
        events.push(event);
        assert.equal(exporter.emit(event, { evidence: true }), true);
      }
      await exporter.close(5000);
      assert.equal(received.length, 3, JSON.stringify(exporter.counters));
      received.forEach(validateFinding);
      assert.equal(new Set(received.map(row => row.finding_id)).size, 1);
      assert.equal(new Set(received.map(row => row.event_id)).size, 3);
      assert.deepEqual(
        received.map(row => row.event_id),
        events.map(row => row.occurrence_id)
      );
      assert.deepEqual(
        received.map(row => row.coverage.evidence_sampled ?? false),
        [true, Boolean(fragments), false]
      );
      if (fragments)
        assert.deepEqual(
          received.map(row => row.attack_evidence.status),
          ['no_evidence', 'suspected', 'no_evidence']
        );
      for (const row of received)
        assert.equal(row.trace, undefined, 'no fabricated invocation span');
    } finally {
      await exporter.close(1000);
      delete process.env.BEACON_SECURITY_EXPORTER_MODE;
      delete process.env.BEACON_SECURITY_EXPORTER_ENDPOINT;
      await new Promise(resolve => server.close(resolve));
      await rm(output, { recursive: true, force: true });
    }
  });
}
