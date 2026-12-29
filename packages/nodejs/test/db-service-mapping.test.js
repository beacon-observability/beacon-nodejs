/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

const assert = require('node:assert/strict');
const { SpanKind } = require('@opentelemetry/api');
const { tracing } = require('@opentelemetry/sdk-node');
const { mappings, system } = require('../src/db-service-mapping');
const { DbComponentAliasSpanProcessor } = require('../src/db-alias-processor');
const vectors = require('../../../beacon/dbm/trace-db-service-mapping.json');

describe('Database component aliases', () => {
  for (const vector of vectors.cases) {
    it(vector.name, async () => {
      const exporter = new tracing.InMemorySpanExporter();
      const provider = new tracing.BasicTracerProvider({
        spanProcessors: [
          new DbComponentAliasSpanProcessor(
            mappings(vector.config ?? '', () => {})
          ),
          new tracing.SimpleSpanProcessor(exporter),
        ],
      });
      try {
        const tracer = provider.getTracer(
          vector.supported
            ? '@opentelemetry/instrumentation-pg'
            : '@opentelemetry/instrumentation-pg-extra'
        );
        const span = tracer.startSpan('query', {
          kind: SpanKind[vector.span_kind],
        });
        const original = span.spanContext();
        const resource = span.resource;
        span.setAttributes(vector.attributes);
        span.end();
        await provider.forceFlush();
        const [result] = exporter.getFinishedSpans();
        assert.deepEqual(result.attributes, {
          ...vector.attributes,
          ...vector.expected.attributes,
        });
        assert.equal(result.name, 'query');
        assert.equal(result.resource, resource);
        assert.deepEqual(result.spanContext(), original);
      } finally {
        await provider.shutdown();
      }
    });
  }

  it('normalizes all shared keys and attribute values with ASCII rules', () => {
    assert.equal(vectors.cases.length, 22);
    assert.equal(Object.keys(vectors.system_aliases).length, 17);
    for (const [legacy, current] of Object.entries(vectors.system_aliases)) {
      const key = '\v\f' + legacy.toUpperCase() + '\r\t';
      assert.equal(system({ 'db.system': key }), current);
      assert.equal(
        mappings(key + '= Mixed  Case ').get(current),
        'Mixed  Case'
      );
    }
    assert.equal(system({ 'db.system.name': 'K' }), 'K');
    assert.equal(mappings('redis=\u00a0').get('redis'), '\u00a0');
  });

  it('warns once without disclosing values and never restores a conflict', () => {
    const warnings = [];
    const parse = value => mappings(value, m => warnings.push(m));
    for (const value of [undefined, ' ,\r\n,', 'postgres=x,postgresql=x'])
      parse(value);
    assert.equal(warnings.length, 0);
    const conflicts = [];
    const empty = mappings(
      'postgres=private,postgresql=other,postgres=private,bad',
      m => conflicts.push(m)
    );
    assert.equal(empty.size, 0);
    assert.deepEqual(conflicts, [
      'Ignoring invalid or conflicting BEACON_SERVICE_MAPPING entries',
    ]);
    assert.deepEqual(
      [
        ...parse(
          'postgres=private,postgresql=other,postgres=private,1bad=x,a=b=c,db=bad\x7f,redis=ok'
        ),
      ],
      [['redis', 'ok']]
    );
    assert.deepEqual(warnings, [
      'Ignoring invalid or conflicting BEACON_SERVICE_MAPPING entries',
    ]);
  });

  it('requires exact AWS RPC identity and the selected DynamoDB system', async () => {
    const provider = new tracing.BasicTracerProvider({
      spanProcessors: [
        new DbComponentAliasSpanProcessor(
          mappings('dynamodb=Tables,redis=Cache')
        ),
      ],
    });
    try {
      const scope = '@opentelemetry/instrumentation-aws-sdk';
      for (const [rpc, service, stable, expected] of [
        ['aws-api', 'DynamoDB', ' DYNAMODB ', 'Tables'],
        ['aws-api', 'DynamoDB', 'aws.dynamodb', 'Tables'],
        ['aws-api', 'DynamoDB', ' ', 'Tables'],
        ['aws-api', 'DynamoDB', 'redis', undefined],
        ['aws-api', 'DynamoDB', 'unknown', undefined],
        ['aws-api', 'S3', 'dynamodb', undefined],
        ['aws-api', 'DynamoDBStreams', 'dynamodb', undefined],
        ['aws-api', undefined, 'dynamodb', undefined],
        [undefined, 'DynamoDB', 'dynamodb', undefined],
        ['grpc', 'DynamoDB', 'dynamodb', undefined],
      ]) {
        const span = provider
          .getTracer(scope)
          .startSpan('DynamoDB.ListTables', {
            kind: SpanKind.CLIENT,
            attributes: {
              'rpc.system': rpc,
              'rpc.service': service,
              'db.system': 'dynamodb',
            },
          });
        span.setAttribute('db.system.name', stable);
        span.end();
        assert.equal(span.attributes['db.system.alias'], expected);
        assert.equal(span.attributes['db.system.name'], stable);
      }
    } finally {
      await provider.shutdown();
    }
  });

  it('uses final attributes and overrides a manual alias only on an exact CLIENT match', async () => {
    const provider = new tracing.BasicTracerProvider({
      spanProcessors: [
        new DbComponentAliasSpanProcessor(mappings('mysql=old,redis=new')),
      ],
    });
    try {
      for (const driver of [
        'cassandra-driver',
        'ioredis',
        'knex',
        'memcached',
        'mongodb',
        'mongoose',
        'mysql',
        'mysql2',
        'oracledb',
        'pg',
        'redis',
        'tedious',
        'http',
        'express',
        'fs',
        'redis-extra',
        'dbm',
      ]) {
        const scope =
          driver === 'dbm'
            ? '@beacon-observability/nodejs/dbm'
            : '@opentelemetry/instrumentation-' + driver;
        const tracer = provider.getTracer(scope);
        for (const kind of [
          SpanKind.CLIENT,
          SpanKind.SERVER,
          SpanKind.INTERNAL,
          SpanKind.PRODUCER,
          SpanKind.CONSUMER,
        ]) {
          for (const value of ['redis', 'unknown']) {
            const span = tracer.startSpan('late', {
              kind,
              attributes: { 'db.system': 'mysql', 'db.system.alias': 'manual' },
            });
            span.setAttribute('db.system.name', value);
            span.end();
            const match =
              kind === SpanKind.CLIENT &&
              !['http', 'express', 'fs', 'redis-extra'].includes(driver) &&
              value === 'redis';
            assert.equal(
              span.attributes['db.system.alias'],
              match ? 'new' : 'manual',
              scope
            );
          }
        }
      }
    } finally {
      await provider.shutdown();
    }
  });
});

describe('Preload exporter selection with database aliases', () => {
  const { execFile } = require('node:child_process');
  const { promisify } = require('node:util');
  const http = require('node:http');

  for (const exporter of [undefined, 'otlp,console,zipkin', 'none']) {
    it('preserves ' + (exporter ?? 'default OTLP'), async function () {
      this.timeout(25000);
      const spans = [];
      const zipkin = [];
      const receiver = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const payload = JSON.parse(Buffer.concat(chunks));
        if (req.url === '/api/v2/spans') {
          zipkin.push(...payload);
          res.writeHead(202);
          res.end();
          return;
        }
        for (const resource of payload.resourceSpans)
          for (const scope of resource.scopeSpans) spans.push(...scope.spans);
        res.end('{}');
      });
      await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
      try {
        const { stdout, stderr } = await promisify(execFile)(
          process.execPath,
          [
            '--require',
            'ts-node/register/transpile-only',
            '--require',
            './src/register',
            '-e',
            `
              const { trace, SpanKind } = require('@opentelemetry/api');
              process.env.BEACON_SERVICE_MAPPING = 'redis=changed';
              const span = trace.getTracer('@opentelemetry/instrumentation-redis')
                .startSpan('late', { kind: SpanKind.CLIENT });
              console.log('recording=' + span.isRecording());
              span.setAttribute('db.system.name', 'redis');
              span.end();
            `,
          ],
          {
            cwd: __dirname + '/..',
            timeout: 20000,
            env: {
              PATH: process.env.PATH,
              TMPDIR: process.env.TMPDIR,
              BEACON_SERVICE_MAPPING: 'redis=Cache,private=one,private=two,bad',
              OTEL_TRACES_EXPORTER: exporter,
              OTEL_METRICS_EXPORTER: 'none',
              OTEL_LOGS_EXPORTER: 'none',
              OTEL_NODE_RESOURCE_DETECTORS: 'env',
              OTEL_NODE_ENABLED_INSTRUMENTATIONS: 'redis',
              OTEL_EXPORTER_ZIPKIN_ENDPOINT:
                'http://127.0.0.1:' + receiver.address().port + '/api/v2/spans',
              OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: 'http/json',
              OTEL_EXPORTER_OTLP_TRACES_ENDPOINT:
                'http://127.0.0.1:' + receiver.address().port + '/v1/traces',
            },
          }
        );
        assert.equal((stderr.match(/BEACON_SERVICE_MAPPING/g) || []).length, 1);
        assert.doesNotMatch(stderr, /private/);
        assert.equal(stdout.includes('recording=true'), exporter !== 'none');
        assert.equal(
          stdout.includes('db.system.alias'),
          exporter === 'otlp,console,zipkin'
        );
        assert.deepEqual(
          zipkin.map(s => s.tags['db.system.alias']),
          exporter === 'otlp,console,zipkin' ? ['Cache'] : []
        );
        assert.equal(spans.length, exporter === 'none' ? 0 : 1);
        if (spans.length)
          assert.deepEqual(
            spans[0].attributes.find(a => a.key === 'db.system.alias')?.value,
            { stringValue: 'Cache' }
          );
      } finally {
        receiver.close();
      }
    });
  }
});
