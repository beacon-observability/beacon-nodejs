/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const preload = '@beacon-observability/nodejs/register';
const fromBeacon = createRequire(require.resolve(preload));
const { context, trace } = fromBeacon('@opentelemetry/api');

// Test-only endpoint rule and pre-export context snapshot. Keep all SDK
// exporters and run this observer before the alias processor's onEnding.
const utils = fromBeacon('@opentelemetry/sdk-node/build/src/utils');
const factory = utils.getSpanProcessorsFromEnv;
const contexts = {};
utils.getSpanProcessorsFromEnv = meter => [
  {
    onStart(span) {
      const attributes = span.attributes;
      if (attributes['server.address'] === '127.0.0.1')
        span.setAttribute('peer.service', 'billing-db');
      const { traceId, spanId } = span.spanContext();
      contexts[spanId] = {
        traceId,
        host: attributes['server.address'],
        scope: span.instrumentationScope.name,
      };
    },
    onEnd() {},
    async shutdown() {},
    async forceFlush() {},
  },
  ...factory(meter),
];
require(preload);
const pg = require('pg');
const Redis = require('ioredis');
const parent = {
  traceId: '1'.repeat(32),
  spanId: '2'.repeat(16),
  traceFlags: 1,
  isRemote: true,
};

async function calls() {
  for (const host of ['127.0.0.1', 'localhost']) {
    const client = new pg.Client({
      host,
      user: 'postgres',
      password: process.env.DBM_PASSWORD,
      port: Number(process.env.DBM_PG_PORT),
    });
    await client.connect();
    try {
      const result = await client.query('SELECT 42 AS answer');
      assert.equal(result.rows[0].answer, 42);
    } finally {
      await client.end();
    }
    const redis = new Redis({
      host,
      port: Number(process.env.DBM_REDIS_PORT),
      lazyConnect: true,
      retryStrategy: () => null,
    });
    try {
      await redis.connect();
      assert.equal(await redis.ping(), 'PONG');
    } finally {
      redis.disconnect();
    }
  }
  console.log(JSON.stringify({ contexts, parent }));
}
context.with(trace.setSpanContext(context.active(), parent), calls);
