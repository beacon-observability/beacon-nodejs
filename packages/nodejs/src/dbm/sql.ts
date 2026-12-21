/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

type Fields = Record<string, unknown>;
export interface Config {
  propagation_mode: 'disabled' | 'service' | 'full';
  always_append_sql_comment: boolean;
}

function trim(value: unknown) {
  return typeof value === 'string'
    ? value.replace(/^[\t-\r ]+|[\t-\r ]+$/g, '')
    : '';
}

export function configuration(
  env: Fields,
  properties: Fields = {},
  warn = process.emitWarning
): Config {
  function read(key: string, property: string, options: string[]) {
    const value = (trim(properties[property]) || trim(env[key])).toLowerCase();
    if (options.includes(value)) return value;
    if (value) warn('Invalid ' + key + ', using the default');
    return options[0];
  }
  return {
    propagation_mode: read(
      'BEACON_DBM_PROPAGATION_MODE',
      'beacon.dbm.propagation.mode',
      ['disabled', 'service', 'full']
    ) as Config['propagation_mode'],
    always_append_sql_comment:
      read(
        'BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT',
        'beacon.dbm.always-append-sql-comment',
        ['false', 'true']
      ) === 'true',
  };
}

const aliases = new Map(
  Object.entries({
    adabas: 'softwareag.adabas',
    cosmosdb: 'azure.cosmosdb',
    db2: 'ibm.db2',
    dynamodb: 'aws.dynamodb',
    firebird: 'firebirdsql',
    h2: 'h2database',
    hanadb: 'sap.hana',
    informix: 'ibm.informix',
    ingres: 'actian.ingres',
    intersystems_cache: 'intersystems.cache',
    maxdb: 'sap.maxdb',
    mssql: 'microsoft.sql_server',
    netezza: 'ibm.netezza',
    oracle: 'oracle.db',
    postgres: 'postgresql',
    redshift: 'aws.redshift',
    spanner: 'gcp.spanner',
  })
);
function normalize(value: string) {
  const name = value.replace(/[A-Z]/g, c => c.toLowerCase());
  return aliases.get(name) ?? name;
}

export function mappings(value = '', warn = process.emitWarning) {
  const result = new Map<string, string | undefined>();
  let invalid = false;
  for (const part of value.split(',')) {
    if (!trim(part)) continue;
    const [key, alias, extra] = part.split('=').map(trim);
    const name = normalize(key);
    if (
      extra !== undefined ||
      !/^[a-z][a-z0-9._-]*$/.test(name) ||
      !alias ||
      /[\x00-\x1f\x7f]/.test(alias)
    ) {
      invalid = true;
      continue;
    }
    if (result.has(name) && result.get(name) !== alias) {
      invalid = true;
      result.set(name, undefined);
    } else result.set(name, alias);
  }
  if (invalid)
    warn('Ignoring invalid or conflicting BEACON_SERVICE_MAPPING entries');
  return result;
}

const keys = [
  'db.namespace',
  'db.system.alias',
  'db.system.name',
  'deployment.environment.name',
  'server.address',
  'service.name',
  'service.version',
  'traceparent',
];
function system(a: Fields) {
  return normalize(trim(a['db.system.name']) || trim(a['db.system']));
}
function encode(s: string) {
  return encodeURIComponent(s).replace(
    /[!'()*]/g,
    c => '%' + c.charCodeAt(0).toString(16).toUpperCase()
  );
}
export function comment(a: Fields, traceparent?: string) {
  const parent = trim(traceparent);
  const values: Fields = {
    ...a,
    'db.namespace': trim(a['db.namespace']) || a['db.name'],
    'db.system.name': system(a),
    'deployment.environment.name':
      trim(a['deployment.environment.name']) || a['deployment.environment'],
    traceparent:
      /^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/.test(
        parent
      )
        ? parent
        : undefined,
  };
  const parts = keys
    .filter(k => trim(values[k]))
    .map(k => k + "='" + encode(values[k] as string) + "'");
  return parts.length ? '/*' + parts.join(',') + '*/' : '';
}

const space = /[\t-\r ]/;
const identifier = /[a-zA-Z0-9_$\u0080-\uffff]/;
// Locate real boundary comments and reject ambiguous append positions.
// Quoted bodies and nested blocks are consumed once, without tokenizing SQL.
function insertionPoint(
  sql: string,
  db: string,
  mysql: boolean,
  append: boolean,
  end: number,
  at: number
) {
  const pg = db === 'postgresql',
    ms = db === 'microsoft.sql_server';
  let i = 0;
  const ambiguous = () => (append ? ('skip' as const) : ('prepend' as const));
  while (i < sql.length) {
    const start = i,
      c = sql[i++],
      next = sql[i];
    if (c === '/' && next === '*') {
      // Only an outer block can be a hint. Quoted and commented text
      // containing the same characters is consumed by the scanner below.
      if (pg && sql[i + 1] === '+') append = true;
      i++;
      let depth = 1;
      while (i < sql.length && depth) {
        const ch = sql[i++];
        if (ch === '*' && sql[i] === '/') {
          i++;
          depth--;
        } else if ((pg || ms) && ch === '/' && sql[i] === '*') {
          i++;
          depth++;
        }
      }
      if (depth) return ambiguous();
      if (
        (start === 0 || i === end) &&
        keys.some(key => sql.slice(start, i).includes(key + "='"))
      )
        return 'skip';
    } else if (
      (mysql && c === '#') ||
      (c === '-' &&
        next === '-' &&
        (!mysql || i + 1 === sql.length || sql.charCodeAt(i + 1) <= 32))
    ) {
      while (i < sql.length && sql[i] !== '\n' && (mysql || sql[i] !== '\r'))
        i++;
      if (i === sql.length) return ambiguous();
      // A semicolon inside a terminated line comment is not a delimiter.
      if (start < at && at < i) at = sql.length;
    } else if (
      pg &&
      c === '$' &&
      (!start || !identifier.test(sql[start - 1]))
    ) {
      const tag =
        /^\$(?:[a-zA-Z_\u0080-\uffff][a-zA-Z_0-9\u0080-\uffff]*)?\$/.exec(
          sql.slice(start)
        )?.[0];
      if (tag) {
        const close = sql.indexOf(tag, start + tag.length);
        if (close < 0) return ambiguous();
        i = close + tag.length;
      }
    } else if (
      db === 'oracle.db' &&
      c === "'" &&
      /[qQ]/.test(sql[start - 1] || '') &&
      next
    ) {
      const close = sql.indexOf(
        (new Map([
          ['[', ']'],
          ['{', '}'],
          ['(', ')'],
          ['<', '>'],
        ]).get(next) ?? next) + "'",
        i + 1
      );
      if (close < 0) return ambiguous();
      i = close + 2;
    } else if (
      c === "'" ||
      c === '"' ||
      (mysql && c === '\x60') ||
      (ms && c === '[')
    ) {
      const quote = c === '[' ? ']' : c;
      const escape =
        pg &&
        c === "'" &&
        /[eE]/.test(sql[start - 1] || '') &&
        (start < 2 || !identifier.test(sql[start - 2]));
      for (;;) {
        if (i >= sql.length) return ambiguous();
        const ch = sql[i++];
        if (ch === '\\' && mysql && c !== '\x60' && append) return 'skip';
        if (ch === '\\' && (escape || (mysql && c !== '\x60'))) i++;
        else if (ch === quote) {
          if (sql[i] !== quote) break;
          i++;
        }
      }
    }
  }
  return append ? at : 'prepend';
}

interface Submission {
  supported: boolean;
  span_kind?: string | null;
  statement_type: 'direct' | 'prepared';
  attributes: Fields;
  traceparent?: string;
}
export function annotate(sql: string, config: Config, op: Submission): string {
  if (
    !sql ||
    config.propagation_mode === 'disabled' ||
    !op.supported ||
    (op.span_kind != null && op.span_kind !== 'CLIENT')
  )
    return sql;
  const db = system(op.attributes);
  if (!db || !/[^\t-\r ;]/.test(sql)) return sql;
  const mysql = db === 'mysql' || db === 'mariadb',
    ms = db === 'microsoft.sql_server',
    pg = db === 'postgresql';
  const prepared = op.statement_type === 'prepared';
  const leading = /^[\t-\r ]*/.exec(sql)![0];
  const body = sql.slice(leading.length);
  if (pg && body[0] === '{') return sql;
  const append =
    config.always_append_sql_comment ||
    /^call[\t-\r (]/i.test(body) ||
    ((mysql || ms) && body[0] === '{') ||
    (ms && prepared);
  let end = body.length;
  while (end && space.test(body[end - 1])) end--;
  const delimiter = body[end - 1] === ';' ? end - 1 : body.length;
  if (delimiter !== body.length) {
    end--;
    while (end && space.test(body[end - 1])) end--;
  }
  const at = insertionPoint(body, db, mysql, append, end, delimiter);
  if (at === 'skip') return sql;
  const full =
    config.propagation_mode === 'full' &&
    !prepared &&
    !ms &&
    db !== 'oracle.db' &&
    op.span_kind === 'CLIENT';
  const block = comment(op.attributes, full ? op.traceparent : undefined);
  if (!block) return sql;
  if (at === 'prepend') return leading + block + ' ' + body;
  return (
    leading +
    body.slice(0, at) +
    (space.test(body[at - 1]) ? '' : ' ') +
    block +
    body.slice(at)
  );
}
