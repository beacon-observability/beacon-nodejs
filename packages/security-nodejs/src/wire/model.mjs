import { createHash, randomUUID } from 'node:crypto';
import { eventTime } from '../log-record.mjs';
import { VERSION } from '../config.mjs';
import { encode } from './codec.mjs';

const own = (value, key) => Object.hasOwn(value, key);
const fail = () => {
  throw new Error('invalid_security_event');
};
const fields = (value, names) =>
  Object.fromEntries(
    names
      .split(' ')
      .filter(k => value[k] !== undefined && value[k] !== null)
      .map(k => [k, value[k]])
  );
function unicode(value) {
  if (
    typeof value !== 'string' ||
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(
      value
    )
  )
    fail();
  return value;
}
export function component(value) {
  if (!value || !unicode(value.name)) fail();
  const result = {
    name: value.name,
    version: own(value, 'version') ? unicode(value.version) : '',
  };
  for (const key of ['identity_hash', 'artifact_sha256'])
    if (own(value, key)) result[key] = unicode(value[key]);
  return result;
}
export function canonicalDependencies(rows) {
  const objects = rows.map(row => {
    const item = component(row);
    return Buffer.from(
      JSON.stringify(
        Object.fromEntries(
          Object.keys(item)
            .sort()
            .map(key => [key, item[key]])
        )
      )
    );
  });
  objects.sort(Buffer.compare);
  return '[' + objects.map(value => value.toString('utf8')).join(',') + ']';
}
export const snapshotHash = rows =>
  createHash('sha256').update(canonicalDependencies(rows)).digest('hex');
function integer(value, minimum = 0n, maximum = 9223372036854775807n) {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) fail();
  if (!/^-?\d+$/.test(String(value))) fail();
  const result = BigInt(value);
  if (result < minimum || result > maximum) fail();
  return String(result);
}
export function validateFinding(value) {
  if (
    !value.event_id ||
    !value.instance_id ||
    !value.finding_id ||
    value.fingerprint_version !== 1 ||
    !value.rule ||
    !value.sink ||
    !value.coverage ||
    !['unknown', 'no_evidence', 'suspected'].includes(
      value.attack_evidence?.status
    )
  )
    fail();
  integer(value.time_unix_nano, 1n);
  if (value.component) component(value.component);
  if (
    value.trace &&
    (!/^[0-9a-f]{32}$/.test(value.trace.trace_id) ||
      /^0+$/.test(value.trace.trace_id) ||
      !/^[0-9a-f]{16}$/.test(value.trace.span_id) ||
      /^0+$/.test(value.trace.span_id) ||
      !Number.isInteger(value.trace.trace_flags ?? 0) ||
      (value.trace.trace_flags ?? 0) > 255 ||
      (value.trace.trace_flags ?? 0) < 0)
  )
    fail();
  for (const row of value.evidence?.sources || [])
    if (own(row, 'value_length')) integer(row.value_length, 0n, 4294967295n);
  for (const row of value.evidence?.propagation || []) {
    integer(row.id ?? 0, 0n, 4294967295n);
    if (own(row, 'parent_id')) integer(row.parent_id, 0n, 4294967295n);
  }
  for (const row of value.evidence?.ranges || []) {
    integer(row.start ?? 0, 0n, 18446744073709551615n);
    if (
      own(row, 'end') &&
      BigInt(integer(row.end, 0n, 18446744073709551615n)) <
        BigInt(row.start ?? 0)
    )
      fail();
    if (!['utf16_code_unit', 'unicode_code_point', 'byte'].includes(row.unit))
      fail();
  }
  return value;
}
export function validateSnapshot(value) {
  if (
    !value?.event_id ||
    !value.collection_id ||
    !value.instance_id ||
    !/^[0-9a-f]{64}$/.test(value.snapshot_hash)
  )
    fail();
  integer(value.time_unix_nano, 1n);
  if (own(value, 'started_at_unix_nano'))
    integer(value.started_at_unix_nano, 1n);
  if (own(value, 'uptime_ms'))
    integer(value.uptime_ms, 0n, 18446744073709551615n);
  if (own(value, 'part_index') !== own(value, 'part_count')) fail();
  if (
    own(value, 'part_count') &&
    (!Number.isInteger(value.part_count) ||
      value.part_count < 2 ||
      !Number.isInteger(value.part_index) ||
      value.part_index < 0 ||
      value.part_index >= value.part_count)
  )
    fail();
  for (const row of value.dependencies || []) component(row);
  if (
    !own(value, 'part_count') &&
    snapshotHash(value.dependencies || []) !== value.snapshot_hash
  )
    fail();
  return value;
}
export function validateRequest(type, request) {
  if (!request.context?.resource) fail();
  if (type.endsWith('ExportFindingsRequest')) {
    if (
      !request.findings?.length ||
      new Set(request.findings.map(row => row.instance_id)).size !== 1
    )
      fail();
    request.findings.forEach(validateFinding);
  } else if (type.endsWith('PublishSbomRequest'))
    validateSnapshot(request.snapshot);
  else fail();
  return request;
}
export function finding(event) {
  const result = {
    event_id: event.occurrence_id,
    time_unix_nano: String(eventTime(event.observed_at)),
    ...fields(
      event,
      'instance_id finding_id fingerprint_version rule precision'
    ),
    attack_evidence:
      event.attack_evidence == null
        ? { status: 'unknown', reason: 'analysis_unavailable' }
        : fields(event.attack_evidence, 'status reason'),
    sink: fields(
      event.sink || {},
      'function role location operation path_role input_part'
    ),
    coverage: {
      ...fields(
        event,
        'evidence_sampled evidence_sample_reason coverage_gaps truncated truncation_reason'
      ),
      collection_complete:
        event.collection_complete !== false &&
        event.truncated !== true &&
        !event.coverage_gaps?.length,
    },
  };
  if (event.request)
    result.request = fields(
      event.request,
      'method route status_code error_type'
    );
  if (event.component?.name) result.component = component(event.component);
  if (event.trace_id && event.span_id)
    result.trace = fields(event, 'trace_id span_id trace_flags');
  if (event.evidence_sampled)
    result.evidence = {
      sources: (event.sources || []).map(row =>
        fields(row, 'id type name location value_type value_length')
      ),
      propagation: (event.propagation || []).map(row =>
        fields(row, 'id parent_id source_id operation location')
      ),
      ranges: (event.ranges || []).map(row =>
        fields(row, 'source_id start end exact unit')
      ),
      stack: event.stack || [],
    };
  return validateFinding(result);
}
function attribute(value) {
  if (value == null) return {};
  if (typeof value === 'string') return { string_value: unicode(value) };
  if (typeof value === 'boolean') return { bool_value: value };
  if (typeof value === 'bigint')
    return { int_value: integer(value, -9223372036854775808n) };
  if (typeof value === 'number' && Number.isFinite(value))
    return Number.isSafeInteger(value)
      ? { int_value: String(value) }
      : { double_value: value };
  if (value instanceof Uint8Array) return { bytes_value: value };
  if (Array.isArray(value))
    return { array_value: { values: Array.from(value, attribute) } };
  if (typeof value === 'object')
    return { kvlist_value: { values: attributes(value) } };
  fail();
}
function unsafeUrl(item) {
  if (Array.isArray(item)) return item.some(unsafeUrl);
  return typeof item === 'string' && /:\/\/[^\s]*(?:\?|@)/.test(item);
}
const attributes = value =>
  Object.entries(value)
    .filter(
      ([key, item]) =>
        !/^process\.(command|command_args|command_line|owner)$/i.test(key) &&
        !/(api[._-]?key|token|secret|password|authorization|credential)/i.test(
          key
        ) &&
        !unsafeUrl(item)
    )
    .map(([key, item]) => ({ key, value: attribute(item) }));
export async function exportContext(resource, scope = {}) {
  if (!resource) throw new Error('security_resource_unavailable');
  await resource.waitForAsyncAttributes?.();
  return {
    producer: {
      language: 'nodejs',
      language_version: process.versions.node,
      implementation: 'beacon-nodejs',
      implementation_version: VERSION,
    },
    resource: { attributes: attributes(resource.attributes || {}) },
    scope: {
      name: scope.name ?? 'io.beacon.security',
      version: scope.version ?? VERSION,
      attributes: attributes(scope.attributes || {}),
    },
  };
}
export function planSnapshot(event, context, maximum) {
  const dependencies = event.dependencies.map(component);
  const collection = event.collection_id || randomUUID();
  const base = {
    event_id: event.event_id || randomUUID(),
    collection_id: collection,
    instance_id: event.instance_id,
    time_unix_nano: String(eventTime(event.observed_at)),
    ...('uptime_ms' in event
      ? { uptime_ms: integer(event.uptime_ms, 0n, 18446744073709551615n) }
      : {}),
    ...(event.started_at
      ? { started_at_unix_nano: String(eventTime(event.started_at)) }
      : {}),
    snapshot_hash: snapshotHash(dependencies),
  };
  const request = snapshot => ({ context, snapshot });
  const fits = snapshot =>
    encode('PublishSbomRequest', request(snapshot)).length <= maximum;
  const single = { ...base, dependencies };
  if (fits(single)) return [request(validateSnapshot(single))];
  const ids = [base.event_id];
  const id = index => (ids[index] ||= randomUUID());
  let count = 2;
  // Count can only grow at varint boundaries. Replan with final part metadata
  // and stable actual IDs, rather than padding IDs or rejecting an exact fit.
  for (;;) {
    const chunks = [[]];
    const part = (index, rows) => ({
      ...base,
      event_id: id(index),
      part_index: index,
      part_count: count,
      dependencies: rows,
    });
    chunks.length = 0;
    let start = 0;
    while (start < dependencies.length) {
      const index = chunks.length;
      let low = start + 1,
        high = dependencies.length,
        end = start;
      // Binary search avoids encoding every growing prefix of a large inventory.
      while (low <= high) {
        const middle = Math.floor((low + high) / 2);
        if (fits(part(index, dependencies.slice(start, middle)))) {
          end = middle;
          low = middle + 1;
        } else high = middle - 1;
      }
      if (end === start) throw new Error('security_component_too_large');
      chunks.push(dependencies.slice(start, end));
      start = end;
    }
    if (chunks.length < 2) throw new Error('security_snapshot_too_large');
    if (chunks.length !== count) {
      count = chunks.length;
      continue;
    }
    return chunks.map((rows, index) =>
      request(validateSnapshot(part(index, rows)))
    );
  }
}
export function partialSuccess(response, ids) {
  const partial = response.partial_success;
  const rows = partial?.rejected || [];
  if (
    (partial?.rejected_events ?? 0) !== rows.length ||
    new Set(rows.map(row => row.event_id)).size !== rows.length ||
    rows.some(row => !ids.includes(row.event_id))
  )
    throw new Error('invalid_security_partial_success');
  const retry = rows
    .filter(row => row.retryable === true)
    .map(row => row.event_id);
  return {
    retry,
    failed: rows.filter(row => row.retryable !== true).map(row => row.event_id),
    accepted: ids.filter(id => !rows.some(row => row.event_id === id)),
    delay: Number(integer(partial?.retry_after_ms ?? 0)),
  };
}
