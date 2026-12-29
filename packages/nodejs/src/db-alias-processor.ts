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
    if (
      span.kind !== SpanKind.CLIENT ||
      !databaseScopes.has(span.instrumentationScope.name)
    )
      return;
    const alias = this.aliases.get(system(span.attributes));
    if (alias !== undefined) span.setAttribute('db.system.alias', alias);
  }

  onStart() {}
  onEnd() {}
  async forceFlush() {}
  async shutdown() {}
}
