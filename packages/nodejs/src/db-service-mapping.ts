/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

export function trim(value: unknown) {
  return typeof value === 'string'
    ? value.replace(/^[\t-\r ]+|[\t-\r ]+$/g, '')
    : '';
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
  const result = new Map<string, string>();
  const conflicts = new Set<string>();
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
    if (conflicts.has(name)) continue;
    if (result.has(name) && result.get(name) !== alias) {
      invalid = true;
      result.delete(name);
      conflicts.add(name);
    } else result.set(name, alias);
  }
  if (invalid)
    warn('Ignoring invalid or conflicting BEACON_SERVICE_MAPPING entries');
  return result;
}

export function system(a: Record<string, unknown>) {
  return normalize(trim(a['db.system.name']) || trim(a['db.system']));
}
