/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

import { Attributes, Histogram, SpanKind, context } from '@opentelemetry/api';
import { types } from 'node:util';
import {
  InstrumentationBase,
  InstrumentationNodeModuleDefinition,
  InstrumentationNodeModuleFile,
  isWrapped,
} from '@opentelemetry/instrumentation';
import { operation } from './operation';
import { Config, mappings } from './sql';

type Method = (this: any, ...args: any[]) => any;
const pgVersions = ['8.7.1'];
const mysqlVersions = ['3.22.0'];
const unwrapModule = (mod: any) =>
  mod?.[Symbol.toStringTag] === 'Module' ? mod.default : mod;

function options(input: any) {
  if (typeof input === 'string') return {};
  if (
    !input ||
    Object.getPrototypeOf(input) !== Object.prototype ||
    'submit' in input
  )
    return;
  // Never invoke an application getter to decide whether to annotate.
  if (
    Object.values(Object.getOwnPropertyDescriptors(input)).some(
      d => !d.enumerable || !('value' in d)
    )
  )
    return;
  return input;
}

export class DbmInstrumentation extends InstrumentationBase {
  declare private duration: Histogram;

  protected override _updateMetricInstruments() {
    this.duration = this.meter.createHistogram('db.client.operation.duration', {
      description: 'Duration of database client operations.',
      unit: 's',
      advice: {
        explicitBucketBoundaries: [
          0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10,
        ],
      },
    });
  }
  private readonly aliases = mappings(process.env.BEACON_SERVICE_MAPPING);
  private readonly commands = new WeakSet<object>();
  private readonly clients = new WeakMap<object, any>();
  private readonly customQueries = new WeakSet<object>();
  private readonly active = new WeakMap<
    object,
    Set<ReturnType<typeof operation>>
  >();
  private readonly pending = new WeakMap<
    Function,
    ReturnType<typeof operation>
  >();
  constructor(
    private readonly settings: Config,
    private readonly resource: Attributes,
    private readonly drivers: Set<string>
  ) {
    super('@beacon-observability/nodejs/dbm', '1.0.0', { enabled: false });
    this.enable();
  }

  private fields(connection: any, pg: boolean) {
    const config = pg ? connection.connectionParameters : connection.config;
    const system = pg
      ? 'postgresql'
      : /mariadb/i.test(connection._handshakePacket?.serverVersion)
        ? 'mariadb'
        : 'mysql';
    return {
      'db.system.name': system,
      'db.namespace': config.database,
      'server.address': config.host,
      'server.port': Number(config.port),
      'db.system.alias': this.aliases.get(system),
    };
  }

  private start(connection: any, pg: boolean, text: string, plan?: string) {
    const fields = this.fields(connection, pg);
    const attributes: Attributes = { ...fields };
    const verb =
      /^[\t-\r ]*([a-z]+)/i.exec(text)?.[1]?.toUpperCase() || 'QUERY';
    attributes['db.query.text'] = text;
    attributes['db.operation.name'] = verb;
    if (pg && plan) attributes['db.postgresql.plan'] = plan;
    const database = attributes['db.namespace'];
    const name = pg
      ? 'pg.query:' + (plan || verb) + (database ? ' ' + database : '')
      : verb;
    const span = this.tracer.startSpan(name, {
      kind: SpanKind.CLIENT,
      attributes,
    });
    const op = operation(
      this.settings,
      { ...this.resource, ...attributes },
      span
    );
    if (pg) {
      const started = performance.now();
      const metric: Attributes = { ...fields, 'db.operation.name': verb };
      op.onFinish(error => {
        if (
          error &&
          typeof error === 'object' &&
          'code' in error &&
          typeof error.code === 'string'
        ) {
          metric['error.type'] = error.code;
          span.setAttribute('error.type', error.code);
        }
        this.duration.record((performance.now() - started) / 1000, metric);
      });
    }
    return op;
  }

  // Replace just the verified query overloads. Keep the installed upstream
  // wrapper for streams, custom query objects and other unsupported calls.
  private patch(prototype: any, method: 'query' | 'execute', pg: boolean) {
    const upstream = prototype[method];
    if (!isWrapped(upstream)) return;
    const plugin = this;
    this._wrap(
      prototype,
      method,
      (native: Method) =>
        function (this: any, ...args: any[]) {
          const input = args[0];
          if (types.isProxy(input)) return native.apply(this, args);
          const pooled =
            !pg &&
            method === 'query' &&
            input &&
            plugin.commands.has(Object.getPrototypeOf(input));
          const spec = pooled ? input : options(input);
          if (!spec && input && typeof input === 'object') {
            if (pg) plugin.customQueries.add(input);
            // Do not pass accessor-backed options to another SQL formatter.
            if (Object.getPrototypeOf(input) === Object.prototype)
              return native.apply(this, args);
          }
          const text =
            typeof input === 'string' ? input : spec?.[pg ? 'text' : 'sql'];
          const index = typeof args[2] === 'function' ? 2 : 1;
          const cb = pooled
            ? input.onResult
            : typeof args[index] === 'function'
              ? args[index]
              : pg
                ? spec?.callback
                : undefined;
          if (
            !spec ||
            typeof text !== 'string' ||
            (pg && !cb && this._Promise !== Promise) ||
            (!pg && typeof cb !== 'function') ||
            (!pg && !this._handshakePacket)
          )
            return upstream.apply(this, args);

          let op: ReturnType<typeof operation>;
          try {
            op = plugin.start(this, pg, text, spec.name);
          } catch {
            return native.apply(this, args);
          }
          let wrapped: Function | undefined;
          if (!pg) {
            const calls =
              plugin.active.get(this) ??
              new Set<ReturnType<typeof operation>>();
            if (!plugin.active.has(this)) {
              plugin.active.set(this, calls);
              this.stream.once('close', () => {
                for (const call of calls)
                  call.finish(new Error('Connection closed'));
              });
            }
            calls.add(op);
            op.onFinish(() => {
              calls.delete(op);
              if (wrapped) plugin.pending.delete(wrapped);
            });
          }
          if (pg) {
            const values = Array.isArray(args[1]) ? args[1] : spec.values;
            const prepared = !!(spec.name || spec.rows || values?.length);
            // Keep the original plan text in pg's parsedStatements map. The wire
            // Parse message below is emitted only on a cache miss.
            if (prepared) plugin.clients.set(this.connection, this);
            const sql = prepared ? text : op.sql(text);
            args[0] = typeof input === 'string' ? sql : { ...spec, text: sql };
          }
          if (typeof cb === 'function') {
            wrapped = op.callback(cb);
            if (pooled) input.onResult = wrapped;
            else if (typeof args[index] === 'function') args[index] = wrapped;
            else args[0].callback = wrapped;
            if (!pg && method === 'query') plugin.pending.set(wrapped, op);
          }
          return op.submit(() => native.apply(this, args));
        }
    );
  }

  // mysql2 indexes its cache by options.sql. Only change the command's
  // packet input during start(), never the options or cached statement.
  private packet(proto: any, prepared: boolean) {
    const plugin = this;
    const field = prepared ? 'query' : 'sql';
    this._wrap(
      proto,
      'start',
      (start: Method) =>
        function (this: any, packet: any, connection: any) {
          const original = this[field];
          if (
            prepared &&
            connection._statements.has(
              connection.constructor.statementKey(this.options)
            )
          )
            return start.call(this, packet, connection);
          const op = prepared
            ? operation(plugin.settings, {
                ...plugin.resource,
                ...plugin.fields(connection, false),
              })
            : plugin.pending.get(this.onResult);
          if (!op || typeof original !== 'string')
            return start.call(this, packet, connection);
          if (!prepared) plugin.pending.delete(this.onResult);
          this[field] = op.sql(original, prepared);
          try {
            return start.call(this, packet, connection);
          } finally {
            this[field] = original;
          }
        }
    );
  }

  protected init() {
    const plugin = this;
    const base = (mod: any) => Object.getPrototypeOf(mod.prototype);
    return [
      new InstrumentationNodeModuleDefinition(
        'pg',
        pgVersions,
        mod => {
          const pg = unwrapModule(mod);
          if (
            plugin.drivers.has('pg') &&
            pg?.Client &&
            pg.Connection &&
            process.env.NODE_PG_FORCE_NATIVE === undefined
          ) {
            plugin.patch(pg.Client.prototype, 'query', true);
            plugin._wrap(
              pg.Connection.prototype,
              'parse',
              (parse: Method) =>
                function (this: any, message: any) {
                  const client = plugin.clients.get(this);
                  const query = client?.activeQuery;
                  if (
                    query &&
                    Object.getPrototypeOf(query) === pg.Query.prototype &&
                    !plugin.customQueries.has(query) &&
                    query.text === message.text
                  ) {
                    const op = operation(plugin.settings, {
                      ...plugin.resource,
                      ...plugin.fields(client, true),
                    });
                    message = { ...message, text: op.sql(message.text, true) };
                  }
                  return parse.call(this, message);
                }
            );
          }
          return mod;
        },
        mod => {
          const pg = unwrapModule(mod);
          if (
            plugin.drivers.has('pg') &&
            pg?.Client &&
            pg.Connection &&
            process.env.NODE_PG_FORCE_NATIVE === undefined
          ) {
            plugin._unwrap(pg.Client.prototype, 'query');
            plugin._unwrap(pg.Connection.prototype, 'parse');
          }
        }
      ),
      new InstrumentationNodeModuleDefinition(
        'mysql2',
        mysqlVersions,
        undefined,
        undefined,
        [
          new InstrumentationNodeModuleFile(
            'mysql2/lib/connection.js',
            mysqlVersions,
            mod => {
              if (plugin.drivers.has('mysql2')) {
                plugin.patch(base(mod), 'query', false);
                plugin.patch(base(mod), 'execute', false);
              }
              return mod;
            },
            mod => {
              if (mod && plugin.drivers.has('mysql2'))
                plugin._massUnwrap([base(mod)], ['query', 'execute']);
            }
          ),
          new InstrumentationNodeModuleFile(
            'mysql2/lib/base/pool.js',
            mysqlVersions,
            mod => {
              if (plugin.drivers.has('mysql2'))
                plugin._wrap(
                  mod.prototype,
                  'getConnection',
                  (get: Method) =>
                    function (this: any, cb: Function) {
                      return get.call(
                        this,
                        typeof cb === 'function'
                          ? context.bind(context.active(), cb)
                          : cb
                      );
                    }
                );
              return mod;
            },
            mod => {
              if (mod && plugin.drivers.has('mysql2'))
                plugin._unwrap(mod.prototype, 'getConnection');
            }
          ),
          ...['query', 'prepare'].map(
            name =>
              new InstrumentationNodeModuleFile(
                'mysql2/lib/commands/' + name + '.js',
                mysqlVersions,
                mod => {
                  if (name === 'query') plugin.commands.add(mod.prototype);
                  if (plugin.drivers.has('mysql2'))
                    plugin.packet(mod.prototype, name === 'prepare');
                  return mod;
                },
                mod => {
                  if (mod && plugin.drivers.has('mysql2'))
                    plugin._unwrap(mod.prototype, 'start');
                }
              )
          ),
        ]
      ),
    ];
  }
}
