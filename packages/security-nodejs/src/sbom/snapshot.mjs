import { eventRecord } from '../schema.mjs';
import { randomUUID } from 'node:crypto';
import { snapshotHash } from '../wire/model.mjs';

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
    {
      const hash = record.hashes?.find(item => item.alg === 'SHA-256')?.content;
      if (hash) dependency.artifact_sha256 = hash;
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

// Collection metadata is frozen in the scan worker. Wire partitioning runs in
// the independent sender after the SDK Resource is available.
export function encodeDependencySnapshot(event, rows, identity) {
  return [
    {
      ...eventRecord(event, identity),
      event_name: 'beacon.security.sbom.inventory',
      event_id: randomUUID(),
      collection_id: randomUUID(),
      snapshot_hash: snapshotHash(rows),
      dependencies: rows,
    },
  ];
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
