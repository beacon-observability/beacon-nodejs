# Release Process

Beacon Node.js publishes fixed GitHub source releases and the Beacon-owned
`@beacon-observability/nodejs`,
`@beacon-observability/profiler-nodejs`, and
`@beacon-observability/security-nodejs` packages. Inherited OpenTelemetry
packages retain their upstream identities and must not be published by Beacon.

## Release note layout

- Keep the GitHub Release title to `vX.Y.Z`; do not repeat the project/version
  as an H1 in the body.
- Lead with `Breaking Changes`, then use applicable `Added`, `Changed`,
  `Deprecated`, `Removed`, `Fixed`, and `Security` sections. Reserve `Security`
  for vulnerability fixes. Finish with `Upgrade` when needed and a full
  changelog comparison link.
- Keep each paragraph and list item on one physical line. Do not manually
  hard-wrap prose for an 80-column editor: GitHub Release rendering can turn
  those breaks into fragmented lines.
- Keep consumer changes, defaults, rollback versions, component versions, and
  validated scope explicit. Link full commit/digest values, implementation
  history, and detailed validation receipts instead of embedding long blocks.
- Review the rendered GitHub page after editing. Preserve published tags and
  assets when changing release text.

## Version Rules

- `beacon/version.properties` is the single manually maintained Beacon product
  version.
- For each new release, increment only the patch number of the latest stable
  Beacon Node.js release (for example, `4.1.0` to `4.1.1`). Use a different
  version or increment only if the release request explicitly specifies it.
- All Beacon-owned workspace versions must match the Beacon product version;
  `node beacon/scripts/check-project.mjs` enforces this relationship.
- Development versions use `X.Y.Z-dev`, release candidates use `X.Y.Z-rc.N`,
  and official releases use `X.Y.Z` with a `vX.Y.Z` tag.
- Beacon product versions remain independent of inherited OpenTelemetry package
  versions and the pinned upstream commit.

Before a release:

1. Pin the adopted upstream commit and all release inputs.
2. Update `beacon/version.properties`, all Beacon-owned workspace versions,
   the `profiler_version` resource tag, lockfiles, and Beacon changelogs
   together.
3. Pass the declared Node.js runtime matrix and Beacon-specific regression
   tests.
4. Inspect the exact npm package contents, install all packed tarballs in a
   clean application outside the repository, and run the application through
   the zero-code preload entry point.
5. Verify that inherited release workflows remain disabled and that only the
   three Beacon-owned packages are in the npm publication scope.
6. Publish the profiler and Security component first and the product package
   last, then publish the
   immutable `vX.Y.Z` source tag and matching GitHub Release. The release title
   must exactly match the tag.

## Candidate Validation

From a clean, fixed source commit:

```sh
node beacon/scripts/check-project.mjs
npm ci
npm run compile --workspace=@beacon-observability/nodejs
npm test --workspace=@beacon-observability/nodejs
npm run compile --workspace=@beacon-observability/profiler-nodejs
npm test --workspace=@beacon-observability/profiler-nodejs
npm test --workspace=@beacon-observability/security-nodejs
npm pack --dry-run --workspace=@beacon-observability/nodejs
npm pack --dry-run --workspace=@beacon-observability/profiler-nodejs
npm pack --dry-run --workspace=@beacon-observability/security-nodejs
npm publish --dry-run --workspace=@beacon-observability/nodejs
npm publish --dry-run --workspace=@beacon-observability/profiler-nodejs
npm publish --dry-run --workspace=@beacon-observability/security-nodejs
node beacon/scripts/zero-code-smoke.mjs
```

Compilation, tests, packing, or dry-run publication do not constitute receiver
acceptance. Record the source commit, dependency lockfile, candidate digest,
runtime matrix, and known limitations together.

If a tag or artifact differs from the accepted candidate, stop the release and
use a new version after correcting and revalidating it. Never overwrite a
published version.

After publication, install the exact public versions from npm in a clean
application, repeat the zero-code injection smoke test, verify the exported
APIs, and confirm that the GitHub tag resolves to all three published package source
commits.

## Container distribution

After stable public-package and GitHub Release acceptance, manually run the
[container distribution workflow](docker/nodejs/README.md#build-and-publish)
from `main` with the existing product version. Routine image releases need no
source changes or version-bump PR. One preparation job verifies the public
artifacts and generates a shared dependency lock; native amd64/arm64 jobs consume
that exact snapshot. The protected `beacon-release` job promotes the tested image
archives without rebuilding or republishing packages. Version tags cannot be
overwritten. Dependency locks and provenance are retained in the images; the
checksummed build-context artifact is retained for 90 days and reused on reruns.
