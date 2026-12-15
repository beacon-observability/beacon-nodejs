// In-memory conformance adapter, not a production storage service.
import {
  validateFinding,
  validateSnapshot,
  snapshotHash,
  component,
} from '../../src/wire/model.mjs';

export class SecurityReceiver {
  findings = new Map();
  collections = new Map();
  inventory = null;
  accept(request) {
    const rejected = [];
    for (const row of request.findings ||
      (request.snapshot ? [request.snapshot] : [])) {
      try {
        if (request.findings) {
          validateFinding(row);
          const previous = this.findings.get(row.event_id);
          if (previous && JSON.stringify(previous) !== JSON.stringify(row))
            throw new Error('conflict');
          this.findings.set(row.event_id, row);
        } else this.snapshot(row);
      } catch {
        rejected.push(row.event_id);
      }
    }
    return rejected;
  }
  snapshot(row) {
    validateSnapshot(row);
    const key = `${row.instance_id}/${row.collection_id}`;
    const meta = JSON.stringify([
      row.time_unix_nano,
      row.snapshot_hash,
      row.part_count,
      row.started_at_unix_nano,
      row.uptime_ms,
    ]);
    let collection = this.collections.get(key);
    if (collection && collection.meta !== meta) throw new Error('inconsistent');
    collection ||= { meta, parts: new Map() };
    const index = row.part_index || 0;
    const previous = collection.parts.get(index);
    if (previous && JSON.stringify(previous) !== JSON.stringify(row))
      throw new Error('conflict');
    collection.parts.set(index, row);
    this.collections.set(key, collection);
    if (collection.parts.size !== (row.part_count || 1)) return;
    const parts = [...collection.parts]
      .sort(([a], [b]) => a - b)
      .map(([, part]) => part);
    const dependencies = parts
      .flatMap(part => part.dependencies || [])
      .map(component);
    if (snapshotHash(dependencies) !== row.snapshot_hash)
      throw new Error('hash');
    if (
      this.inventory &&
      BigInt(this.inventory.time_unix_nano) > BigInt(row.time_unix_nano)
    )
      return;
    this.inventory = {
      instance_id: row.instance_id,
      collection_id: row.collection_id,
      dependencies,
      snapshot_hash: row.snapshot_hash,
      event_ids: parts.map(part => part.event_id),
      time_unix_nano: row.time_unix_nano,
    };
  }
}
