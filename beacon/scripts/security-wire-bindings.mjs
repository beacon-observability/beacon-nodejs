import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';

const base = new URL('../../', import.meta.url);
const require = createRequire(
  new URL('packages/security-nodejs/package.json', base)
);
const protobuf = require('protobufjs');
const lock = JSON.parse(
  await readFile(new URL('beacon/security-wire.lock.json', base))
);
assert.equal(
  require('protobufjs/package.json').version,
  lock.generator.version
);
const root = new protobuf.Root();
for (const [path, hash] of Object.entries(lock.sha256)) {
  const data = await readFile(new URL(path, base));
  assert.equal(createHash('sha256').update(data).digest('hex'), hash, path);
  if (path.endsWith('.proto'))
    protobuf.parse(data.toString(), root, { keepCase: true });
}
root.resolveAll();
const generated = JSON.stringify(root.toJSON(), null, 2) + '\n';
const target = new URL(
  'packages/security-nodejs/src/wire/generated.json',
  base
);
if (process.argv.includes('--write')) await writeFile(target, generated);
else
  assert.deepEqual(
    JSON.parse(await readFile(target)),
    JSON.parse(generated),
    'generated binding drift'
  );
console.log(
  `Security wire bindings verified: ${lock.revision} (${fileURLToPath(target).split('/').at(-1)})`
);
