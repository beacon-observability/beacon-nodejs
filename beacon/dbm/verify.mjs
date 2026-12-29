/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';

const spans = [];
const receiver = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  for (const resource of JSON.parse(Buffer.concat(chunks)).resourceSpans) {
    for (const scope of resource.scopeSpans) {
      for (const span of scope.spans)
        spans.push({
          ...span,
          resource: resource.resource,
          scope: scope.scope,
        });
    }
  }
  res.end('{}');
});
await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
const endpoint = 'http://127.0.0.1:' + receiver.address().port;
const env = {
  ...process.env,
  NODE_OPTIONS: '',
  OTEL_SERVICE_NAME: 'orders',
  OTEL_RESOURCE_ATTRIBUTES:
    'deployment.environment.name=local,service.version=1.0',
  BEACON_SERVICE_MAPPING:
    'postgres=orders-postgresql,mysql=orders-mysql,mariadb=orders-mariadb',
  OTEL_SDK_DISABLED: 'false',
  OTEL_NODE_ENABLED_INSTRUMENTATIONS: 'http,express,pg,mysql2',
  OTEL_NODE_DISABLED_INSTRUMENTATIONS: '',
  OTEL_NODE_RESOURCE_DETECTORS: 'env',
  OTEL_METRICS_EXPORTER: 'none',
  OTEL_LOGS_EXPORTER: 'none',
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: endpoint + '/v1/traces',
  OTEL_EXPORTER_OTLP_TRACES_PROTOCOL: 'http/json',
  OTEL_TRACES_EXPORTER: 'otlp',
  OTEL_BSP_SCHEDULE_DELAY: '50',
  OTEL_TRACES_SAMPLER: 'always_on',
  BEACON_SECURITY_ENABLED: 'false',
  OTEL_PROFILING_ENABLED: 'false',
  BEACON_DBM_PROPAGATION_MODE: 'full',
  BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT: 'false',
};
async function run(file, settings) {
  spans.length = 0;
  const { stdout, stderr } = await promisify(execFile)(
    process.execPath,
    file === 'aliases.cjs'
      ? ['--dns-result-order=ipv4first', file]
      : [
          file.endsWith('mjs') ? '--import' : '--require',
          '@beacon-observability/nodejs/register',
          file,
        ],
    { env: { ...env, ...settings }, timeout: 60000 }
  );
  assert.equal(
    (stderr.match(/BEACON_SERVICE_MAPPING/g) || []).length,
    settings.BEACON_SERVICE_MAPPING?.includes('private') ? 1 : 0
  );
  assert.doesNotMatch(stderr, /private/);
  return JSON.parse(stdout.trim().split('\n').at(-1));
}
function sqlSpans() {
  return spans.filter(span => {
    const attr = span.attributes.find(a => a.key === 'db.query.text');
    if (!attr) return false;
    assert.equal(span.kind, 3);
    assert.doesNotMatch(
      attr.value.stringValue,
      /traceparent='00-|db\.system\.name=|bound-value/
    );
    return true;
  });
}
function attributes(list) {
  return Object.fromEntries(
    list.map(({ key, value }) => [key, Object.values(value)[0]])
  );
}

async function aliases(mapping, mode, exporter) {
  const { contexts, parent } = await run('aliases.cjs', {
    BEACON_SERVICE_MAPPING: mapping,
    BEACON_DBM_PROPAGATION_MODE: mode,
    OTEL_TRACES_EXPORTER: exporter,
    OTEL_NODE_ENABLED_INSTRUMENTATIONS: 'pg,ioredis',
  });
  const results = [];
  for (const [driver, system, alias, port] of [
    ['pg', 'postgresql', 'Orders DB', env.DBM_PG_PORT],
    ['ioredis', 'redis', 'Cache', env.DBM_REDIS_PORT],
  ]) {
    for (const host of ['127.0.0.1', 'localhost']) {
      const matches = spans.filter(span => {
        const a = attributes(span.attributes);
        return (
          span.scope.name === '@opentelemetry/instrumentation-' + driver &&
          a['server.address'] === host &&
          (driver === 'pg'
            ? a['db.query.text'] === 'SELECT 42 AS answer'
            : span.name === 'ping')
        );
      });
      assert.equal(matches.length, 1, driver + ' ' + host);
      const [span] = matches;
      assert.equal(span.kind, 3);
      assert.equal(span.traceId, parent.traceId);
      assert.equal(span.parentSpanId, parent.spanId);
      assert.deepEqual(contexts[span.spanId], {
        traceId: span.traceId,
        host,
        scope: span.scope.name,
      });
      const a = attributes(span.attributes);
      assert.equal(a['db.system.name'], system);
      assert.equal(Number(a['server.port']), Number(port));
      assert.equal(
        a['peer.service'],
        host === 'localhost' ? undefined : 'billing-db'
      );
      assert.equal(a['db.system.alias'], mapping?.trim() ? alias : undefined);
      delete a['db.system.alias'];
      results.push({
        attributes: a,
        name: span.name,
        scope: span.scope,
        resource: span.resource,
        flags: span.flags,
      });
    }
  }
  return results;
}
try {
  await run('aws.cjs', {
    AWS_EC2_METADATA_DISABLED: 'true',
    OTEL_NODE_ENABLED_INSTRUMENTATIONS: 'aws-sdk',
    BEACON_SERVICE_MAPPING: 'aws.dynamodb=Tables',
    BEACON_DBM_PROPAGATION_MODE: undefined,
  });
  assert.equal(spans.length, 2);
  for (const service of ['DynamoDB', 'S3']) {
    const span = spans.find(
      s => attributes(s.attributes)['rpc.service'] === service
    );
    assert.ok(span, service);
    assert.equal(span.kind, 3);
    assert.equal(span.scope.name, '@opentelemetry/instrumentation-aws-sdk');
    const a = attributes(span.attributes);
    assert.equal(a['rpc.system'], 'aws-api');
    assert.equal(
      a['db.system.name'],
      service === 'DynamoDB' ? 'dynamodb' : undefined
    );
    assert.equal(
      a['db.system.alias'],
      service === 'DynamoDB' ? 'Tables' : undefined
    );
  }
  console.log('AWS SDK DynamoDB and S3 command checks passed');
  const baseline = await aliases();
  const mapping =
    'postgres=Orders DB,redis=Cache,private=one,private=two,private-invalid';
  assert.deepEqual(await aliases('  ', 'disabled', 'otlp'), baseline);
  assert.deepEqual(await aliases(mapping), baseline);
  assert.deepEqual(await aliases(mapping, 'disabled', 'otlp'), baseline);
  console.log('PostgreSQL and Redis endpoint comparisons passed');
  for (const [mode, sampler, append, sdkDisabled = 'false'] of [
    ['full', 'always_on', 'false'],
    ['full', 'always_off', 'true'],
    ['service', 'always_on', 'true'],
    ['disabled', 'always_on', 'false'],
    ['', 'always_on', 'false'],
    ['full', 'always_on', 'false', 'true'],
  ]) {
    const ids = await run('live.cjs', {
      BEACON_SERVICE_MAPPING:
        env.BEACON_SERVICE_MAPPING + ',private=one,private=two,private-invalid',
      BEACON_DBM_PROPAGATION_MODE: mode,
      OTEL_TRACES_SAMPLER: sampler,
      BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT: append,
      OTEL_SDK_DISABLED: sdkDisabled,
    });
    if (sampler === 'always_off' || sdkDisabled === 'true')
      assert.equal(spans.length, 0);
    else {
      const dbm = Boolean(mode && mode !== 'disabled');
      for (const [port, system] of [
        [env.DBM_MYSQL_PORT, 'mysql'],
        [env.DBM_MARIA_PORT, dbm ? 'mariadb' : 'mysql'],
      ]) {
        const matches = spans.filter(span => {
          const a = attributes(span.attributes);
          return (
            Number(a['server.port']) === Number(port) &&
            a['db.query.text']?.includes('mysql_promise')
          );
        });
        assert.equal(matches.length, 1, system);
        const [span] = matches;
        assert.equal(span.kind, 3);
        assert.equal(
          span.scope.name,
          dbm
            ? '@beacon-observability/nodejs/dbm'
            : '@opentelemetry/instrumentation-mysql2'
        );
        const a = attributes(span.attributes);
        assert.equal(a['db.system.name'], system);
        assert.equal(a['db.system.alias'], 'orders-' + system);
      }
    }
    if (
      sampler === 'always_on' &&
      sdkDisabled === 'false' &&
      mode &&
      mode !== 'disabled'
    ) {
      const database = sqlSpans();
      for (const span of database) {
        const a = attributes(span.attributes);
        assert.equal(a['db.system.alias'], 'orders-' + a['db.system.name']);
      }
      const keys = database.map(s => s.traceId + '-' + s.spanId);
      for (const key of ids)
        assert.equal(keys.filter(k => k === key).length, 1, key);
      for (const [marker, count] of [
        ['pg_callback', 1],
        ['pg_promise', 1],
        ['pg_pool', 1],
        ['mysql_callback', 2],
        ['mysql_promise', 2],
        ['mysql_pool', 2],
        ['dbm_cancel', 2],
        ['pg_sleep', 1],
        ['missing_dbm_column', 3],
      ]) {
        const matches = database.filter(s =>
          s.attributes.some(
            a =>
              a.key === 'db.query.text' && a.value.stringValue.includes(marker)
          )
        );
        assert.equal(matches.length, count, marker);
        if (['pg_sleep', 'missing_dbm_column', 'dbm_cancel'].includes(marker))
          for (const span of matches) assert.equal(span.status.code, 2);
      }
    }
    console.log(
      mode || 'default',
      sampler,
      'append=' + append,
      'sdkDisabled=' + sdkDisabled,
      'passed'
    );
  }
  const result = await run('security.mjs', {
    BEACON_SECURITY_ENABLED: 'true',
    BEACON_SECURITY_LOCAL_OUTPUT_ENABLED: 'true',
    BEACON_SECURITY_SBOM_ENABLED: 'false',
    BEACON_SECURITY_NODE_INCLUDE: process.cwd(),
    BEACON_SECURITY_OUTPUT: process.cwd() + '/security-output',
    BEACON_SECURITY_QA_PG_URL:
      'postgresql://postgres:' +
      env.DBM_PASSWORD +
      '@127.0.0.1:' +
      env.DBM_PG_PORT +
      '/postgres',
    BEACON_SECURITY_QA_MYSQL_URL:
      'mysql://root:' +
      env.DBM_PASSWORD +
      '@127.0.0.1:' +
      env.DBM_MYSQL_PORT +
      '/dbm',
  });
  assert.equal(result.status, 'pass');
  assert.equal(result.security.sql_finding_count, 2);
  const esmSpans = sqlSpans();
  assert.equal(esmSpans.length, 4);
  for (const span of esmSpans) {
    const a = attributes(span.attributes);
    assert.equal(a['db.system.alias'], 'orders-' + a['db.system.name']);
  }
  assert.doesNotMatch(
    await readFile('security-output/findings.json', 'utf8'),
    /traceparent=|db\.system\.name=/
  );
  console.log('Security template and bind isolation passed');
} finally {
  receiver.close();
}
