import { eventRecord, onlineEvent } from '../schema.mjs';
import { logRecord } from '../log-record.mjs';
import { limit } from '../config.mjs';

export function dependencyEntries(records) {
  const unique = new Map();
  for (const record of records) {
    if (
      record.type !== 'library' ||
      !record.properties?.some(
        item =>
          item.name === 'beacon:security:sbom:loaded' && item.value === 'true'
      )
    )
      continue;
    const dependency = { name: record.name, version: record.version || '' };
    if (!record.purl || !record.version) {
      const hash = record.hashes?.find(item => item.alg === 'SHA-256')?.content;
      if (hash) dependency.hash = hash;
    }
    unique.set(JSON.stringify(dependency), dependency);
  }
  return [...unique]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, row]) => row);
}

export function dependencySnapshot(event, records, identity) {
  return encodeDependencySnapshot(event, dependencyEntries(records), identity);
}

export function encodeDependencySnapshot(event, rows, identity) {
  const envelope = onlineEvent(
    eventRecord(
      {
        ...event,
        event_name: 'beacon.security.sbom.inventory',
        part_index: 2147483647,
        part_count: 2147483647,
        dependencies: [],
      },
      identity
    )
  );
  const maximum = Math.min(
    limit('beacon.security.evidence.max.bytes', 65536),
    limit('beacon.security.export.sbom.bytes-per-second', 262144)
  );
  const overhead = Buffer.byteLength(logRecord(envelope).body);
  if (overhead > maximum)
    throw new Error('dependency_snapshot_envelope_exceeds_budget');
  const chunks = [[]];
  let bytes = overhead;
  for (const row of rows) {
    const size = Buffer.byteLength(JSON.stringify(row));
    if (overhead + size > maximum)
      throw new Error('dependency_snapshot_item_exceeds_budget');
    let chunk = chunks.at(-1);
    if (bytes + size + (chunk.length ? 1 : 0) > maximum) {
      chunk = [];
      chunks.push(chunk);
      bytes = overhead;
    }
    bytes += size + (chunk.length ? 1 : 0);
    chunk.push(row);
  }
  return chunks.map((dependencies, part_index) => {
    const result = { ...envelope, dependencies };
    if (chunks.length > 1) {
      result.part_index = part_index;
      result.part_count = chunks.length;
    } else {
      delete result.part_index;
      delete result.part_count;
    }
    return result;
  });
}

export function packageDocument(document) {
  return {
    ...document,
    components: document.components.map(component => {
      const compact = {
        ...component,
        properties: component.properties.filter(
          item =>
            item.name !== 'beacon:security:sbom:lifecycle' &&
            item.name !== 'beacon:security:sbom:coordinate-status'
        ),
      };
      if (component.evidence) {
        const evidence = { ...component.evidence };
        delete evidence.occurrences;
        if (Object.keys(evidence).length) compact.evidence = evidence;
        else delete compact.evidence;
      }
      return compact;
    }),
  };
}
