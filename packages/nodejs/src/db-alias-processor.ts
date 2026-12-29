/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

import { SpanKind } from '@opentelemetry/api';
import type { tracing } from '@opentelemetry/sdk-node';
import { system } from './db-service-mapping';

const databaseScopes = new Set([
  '@beacon-observability/nodejs/dbm',
  '@opentelemetry/instrumentation-cassandra-driver',
  '@opentelemetry/instrumentation-ioredis',
  '@opentelemetry/instrumentation-knex',
  '@opentelemetry/instrumentation-memcached',
  '@opentelemetry/instrumentation-mongodb',
  '@opentelemetry/instrumentation-mongoose',
  '@opentelemetry/instrumentation-mysql',
  '@opentelemetry/instrumentation-mysql2',
  '@opentelemetry/instrumentation-oracledb',
  '@opentelemetry/instrumentation-pg',
  '@opentelemetry/instrumentation-redis',
  '@opentelemetry/instrumentation-tedious',
]);

export class DbComponentAliasSpanProcessor implements tracing.SpanProcessor {
  constructor(private readonly aliases: ReadonlyMap<string, string>) {}

  // Drivers can populate attributes after start. onEnd is already read-only.
  onEnding(span: tracing.Span) {
    if (span.kind !== SpanKind.CLIENT) return;
    const scope = span.instrumentationScope.name;
    const aws = scope === '@opentelemetry/instrumentation-aws-sdk';
    if (!aws && !databaseScopes.has(scope)) return;
    const name = system(span.attributes);
    // AWS SDK shares one scope across database and non-database services.
    if (
      aws &&
      (span.attributes['rpc.system'] !== 'aws-api' ||
        span.attributes['rpc.service'] !== 'DynamoDB' ||
        name !== 'aws.dynamodb')
    )
      return;
    const alias = this.aliases.get(name);
    if (alias !== undefined) span.setAttribute('db.system.alias', alias);
  }

  onStart() {}
  onEnd() {}
  async forceFlush() {}
  async shutdown() {}
}
