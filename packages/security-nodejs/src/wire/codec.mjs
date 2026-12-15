import protobuf from 'protobufjs/light.js';
import { readFileSync } from 'node:fs';

// Generated descriptor; runtime loads no .proto files and invokes no compiler.
const root = protobuf.Root.fromJSON(
  JSON.parse(readFileSync(new URL('./generated.json', import.meta.url), 'utf8'))
);
export const types = Object.fromEntries(
  [
    'ExportFindingsRequest',
    'ExportFindingsResponse',
    'PublishSbomRequest',
    'PublishSbomResponse',
  ].map(name => [name, root.lookupType(`beacon.security.v1.${name}`)])
);
export function encode(type, value) {
  const message = types[type].fromObject(value);
  const error = types[type].verify(message);
  if (error) throw new Error('invalid_security_protobuf');
  return Buffer.from(types[type].encode(message).finish());
}
export function decode(type, bytes) {
  return types[type].toObject(types[type].decode(bytes), {
    longs: String,
    bytes: Buffer,
  });
}
