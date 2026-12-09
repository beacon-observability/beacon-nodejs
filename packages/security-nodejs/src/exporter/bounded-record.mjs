import { logRecord } from '../log-record.mjs';
import { onlineEvent } from '../schema.mjs';

// Keep the existing UTF-8 evidence budget independently of remote wire format.
// The caller owns the detached event; structural reduction preserves identity,
// collection time, trace context and the assessment itself.
export function boundedRecord(event, maximum) {
  const body = value => Buffer.from(logRecord(onlineEvent(value)).body, 'utf8');
  let bytes = body(event);
  if (bytes.length <= maximum) return { event, bytes, truncated: false };
  if (event.event_name !== 'beacon.security.finding')
    throw new Error('record_limit');
  const reduced = { ...event };
  for (const field of ['propagation', 'ranges', 'sources', 'stack'])
    delete reduced[field];
  Object.assign(reduced, {
    evidence_sampled: false,
    evidence_sample_reason: 'record_byte_limit',
    collection_complete: false,
    truncated: true,
    truncation_reason: 'record_byte_limit',
  });
  bytes = body(reduced);
  if (bytes.length > maximum) throw new Error('record_limit');
  return { event: reduced, bytes, truncated: true };
}
