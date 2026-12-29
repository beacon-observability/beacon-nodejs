# Beacon Node.js Changelog

This file records Beacon product changes. The root
[CHANGELOG.md](../CHANGELOG.md) remains the inherited upstream changelog, and
the exact adopted OpenTelemetry commit is recorded in
[`upstream.lock.json`](upstream.lock.json).

## 4.1.4 - 2026-12-29

- Apply database aliases to eligible CLIENT spans independently of SQL comments. See the [4.1.4 release notes](releases/4.1.4.md) for coverage, configuration and rollback.

## 4.1.3 - 2026-12-28

- Add opt-in SQL comments for database monitoring through the zero-code preload. See the [4.1.3 release notes](releases/4.1.3.md) for verified drivers, defaults and rollback.

## 4.1.2 - 2026-12-15

- Use OpenTelemetry resource keys for multipart profile identity and omit missing values.
- Publish runtime inventories on change and resend unchanged snapshots every 1800 seconds by default. Add a package-only local CycloneDX mode.
- Migrate Security findings and runtime SBOM from OTLP Logs to the dedicated
  `beacon-security-proto-v1` HTTP/gRPC protocol, disabled remotely by default;
  retain independent local diagnostics and CycloneDX output.

## 4.1.1 - 2026-12-04

- Adopt OpenTelemetry JavaScript Contrib at `1c132aa96a5f4a45f639af540d08de7003600941` as the source baseline. The published Beacon runtime continues to use auto-instrumentation 0.80.x and OpenTelemetry Core 2.x.

## 4.1.0 - 2026-12-01

- Report the Node.js runtime version in the `language_version` attribute of Security findings and SBOM inventory logs.

## 4.0.0 - 2026-11-27

- Validate native Security log metadata and compact v2 Body in the active-request
  SIGTERM smoke test, retaining shutdown delivery and invocation span checks.

- Preserve compact Security v2 JSON Body; move event time to native log metadata
  and occurrence identity to `event_id`, retaining fingerprint v1 and source.

- Preserve provenance through numeric validation predicates without reporting
  an unknown-call gap for those modeled checks. Add opt-in, bounded source-site
  diagnostics for remaining unknown calls and a four-worker mixed-workload
  regression; document the unsupported Redis result boundary tracked in #37.

## 3.0.0 - 2026-11-23

- Export Security findings and runtime inventories in SIEM v1 envelopes with
  complete serialized v2 evidence in `message`. This is a breaking wire-format
  change; consumers must parse `message` for detailed evidence and dependencies.
- Correlate evidence and OTel LogRecords with the span active at detection via
  `span_id`; stop exporting `server_span_id` and `current_span_id`.
- Budget final escaped envelope bytes for export and inventory fragmentation,
  retain deterministic inventory event IDs, and preserve fingerprint v1.
- Pin Security contract `4a30f30e1027568cfbcf8661079a072fc89bd825` and align the
  three Beacon packages and their telemetry identities at 3.0.0.

## 2.0.3 - 2026-11-13

- Accept `OTEL_PROFILING_EXPORTER=http` and `OTEL_PROFILING_ENDPOINT` for the
  existing multipart/pprof exporter; preserve the explicit upload URL setting.

## 2.0.2 - 2026-11-08

- Adopt the released OpenTelemetry JavaScript Contrib source commit
  `fc3b13eb41e9512fb0d769b431583f90b5ef8326` and retain its complete history.
- Keep the customer package on its existing auto-instrumentation 0.80.x and
  Core 2.x dependency ranges. The inherited source workspace's Core 3 migration
  does not change the product's Node.js 18.19+/20.6+ support declaration.
- Align the three Beacon packages and their telemetry version identities at
  2.0.2. Security retains schema v2, fingerprint v1 and its narrower runtime
  support requirements.

## 2.0.1 - 2026-11-02

- Exclude `no_evidence` Security findings from event export by default. Set
  `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true` to restore their export;
  retain `unknown`, `suspected`, and request-level evidence upgrades.

- Add a separate, manually approved GHCR distribution workflow for the published
  Node.js packages, locked production dependencies, and a pinned Node.js 24 glibc
  runtime. Test native amd64/arm64 images and isolated Kubernetes injection.

## 2.0.0 - 2026-10-30

- Converge opt-in Node.js Security telemetry on the shared schema v2 contract:
  per-request compact findings and periodic dependency inventories, with only
  those two event families exported. Keep fingerprint v1 and bounded delivery.
- Make the successful inventory interval 300 seconds by default, omit failed
  replacement events, and remove online SBOM revisions and local history.
- Adopt the released OpenTelemetry JavaScript Contrib source commit
  `207b9dd1c7e30c12d5dec0e54e476e361b209484` while preserving upstream
  history and Beacon package ownership.
- Adjust Beacon compilation for the upstream TypeScript configuration and
  isolate Beacon package tests from upstream-only Mocha hooks. Build inherited
  packages with Node.js 24 and reinstall native dependencies before testing
  each supported runtime.

## 1.3.1 - 2026-10-22

- Coordinate Security, profiler and SDK shutdown before restoring sole-owner
  signal termination, while allowing application-owned graceful draining.
- Restore Security-disabled ESM preload instrumentation and load the optional
  native profiler only when requested, with initialization failure isolation.
- Prevent background wall sampling from retaining idle applications, bound timer
  configuration, and align decoded profile resource identity with traces.
- Reduce unchanged SBOM refresh work and health volume, retain loaded membership
  after URL-cache eviction, and discover hoisted npm workspace dependencies with
  correct declared package identities.
- Preserve schema/fingerprint version 1 and default-disabled Security. Corrected
  workspace discovery can increase the inventory size and memory requirements.

## 1.3.0 - 2026-10-20

- Export a request-specific finding occurrence and trace/span correlation
  independently of detailed-evidence sampling, including when local
  aggregation is full.
- Add request-specific attack evidence, bounded opt-in ANSI SQL and POSIX
  shell analysis, and conservative unknown states for unsupported syntax or
  missing policies.
- Preserve same-request occurrence identity during evidence upgrades, retain
  the strongest representative, and expose evidence-status request counts
  without inferring exploit success.
- Retain schema version 1, fingerprint version 1, default-disabled Security,
  and bounded export queues and byte budgets.

## 1.2.0 - 2026-10-03

### Opt-in Security

- Added `@beacon-observability/security-nodejs` and integrated it with the
  `@beacon-observability/nodejs/register` ESM preload entry point.
- Added bounded runtime data-flow findings and runtime SBOM events following
  the pinned Beacon Security schema and fingerprint version 1 contract.
- Kept Security and diagnostic file output disabled by default, with explicit
  `BEACON_SECURITY_*` configuration for application source scope and local
  snapshots.
- Added contract, loader, framework boundary, exporter, control, and SBOM
  regression tests for the supported Node.js 22 and 24 runtimes.

## 1.1.0 - 2026-09-28

### Zero-code Node.js package

- Added the `@beacon-observability/nodejs` product package with a
  `@beacon-observability/nodejs/register` preload entry point.
- Added zero-code startup through `NODE_OPTIONS` with standard OpenTelemetry
  environment configuration and automatic Node.js instrumentation.
- Integrated opt-in wall and heap profiling through the matching
  `@beacon-observability/profiler-nodejs` component.
- Added an unchanged HTTP application and release smoke test that verify OTLP
  HTTP trace export and compatible multipart profile export.
- Kept inherited OpenTelemetry packages outside the Beacon publication scope.

### Known limitations

- The zero-code release smoke test covers CommonJS preload through
  `NODE_OPTIONS=--require`; it does not claim complete ESM loader coverage.
- The profiler layout and receiver limitations documented for 1.0.0 still
  apply.

## 1.0.0 - 2026-09-28

### Public npm release

- Published `@beacon-observability/profiler-nodejs` as the first public Beacon
  Node.js npm package.
- Kept inherited OpenTelemetry packages outside the Beacon publication scope.
- Validated project metadata, clean dependency installation, profiler
  compilation, six unit tests, package contents, and the declared Node.js CI
  matrix.

### Known limitations

- The profiler exports the documented compatible multipart `pprof` layout and
  is not an implementation of the OpenTelemetry Profiles signal.
- Receiver compatibility depends on the configured profiling endpoint.
- The complete inherited upstream test matrix is outside this release scope.

## 0.1.0 - 2026-09-28

### Initial downstream project

- Established the Beacon Node.js repository from official OpenTelemetry
  JavaScript Contrib `main` commit
  `31b2af9dd5fcc5f96949e5666f8f45b30b997722`, preserving its complete history.
- Added the private experimental
  `@beacon-observability/profiler-nodejs` workspace and local validation
  examples.
- Added a receiver-neutral HTTP profiling exporter and local validation
  examples.
- Verified the Beacon checks on Node.js 18.19, 20, 22, and 24, including
  profiler compilation and six unit tests.
- Added pinned source metadata, an independent Beacon product version, project
  checks, and isolated Beacon CI.

### Known limitations

- The complete inherited upstream matrix has not been run in the Beacon
  repository.
- Receiver compatibility and install-from-artifact acceptance have not been
  completed.
- The profiler package remains private and experimental; this release does not
  publish an npm package.
