# Security wire protocol

This source implements `beacon-security-proto-v1`, pinned to beacon-spec
`32f53856e702a7fa215f8f8a0bbca2c246a93c4f`. It sends typed findings and loaded
runtime dependency snapshots using HTTP/protobuf or unary gRPC. Ordinary OTel
traces, logs, metrics and profiles retain their existing exporters. No Security
events are emitted through a LoggerProvider, even if one is registered.

## Configure remote export

Security remains opt-in. Remote export additionally defaults to `none`; an
enabled signal without an endpoint has no remote sender. Local diagnostics and
CycloneDX files remain independently configurable.

```sh
export BEACON_SECURITY_ENABLED=true
export BEACON_SECURITY_NODE_INCLUDE=/srv/app
export BEACON_SECURITY_EXPORTER_MODE=http
export BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:4318
export OTEL_SERVICE_NAME=orders
export OTEL_LOGS_EXPORTER=none
node --import @beacon-observability/nodejs/register /srv/app/server.mjs
```

The receiver must implement the dedicated Beacon Security protocol. A generic
OTLP Collector is insufficient. HTTP base endpoints append
`/v1/security/findings` and `/v1/security/sbom/snapshots`; per-signal overrides
are complete URLs. For gRPC, use `grpc` mode and an `http://host:port` or
`https://host:port` channel authority, without an RPC path.

Canonical `beacon.security.*` keys use the uppercase environment bindings below.
They never fall back to `OTEL_EXPORTER_OTLP_LOGS_*` or `OTEL_LOGS_EXPORTER`.

| Environment binding | Default |
| --- | --- |
| `BEACON_SECURITY_EXPORTER_MODE` | `none` (`none`, `http`, `grpc`) |
| `BEACON_SECURITY_EXPORTER_ENDPOINT` | unset |
| `BEACON_SECURITY_EXPORTER_HEADERS` | unset |
| `BEACON_SECURITY_EXPORTER_COMPRESSION` | `gzip` (`gzip`, `none`) |
| `BEACON_SECURITY_EXPORTER_TIMEOUT_MS` | `10000` |
| `BEACON_SECURITY_EXPORTER_TLS_CA_FILE` | unset |
| `BEACON_SECURITY_EXPORTER_TLS_CERT_FILE` | unset |
| `BEACON_SECURITY_EXPORTER_TLS_KEY_FILE` | unset |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS` | `5` |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS` | `30000` |
| `BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS` | `200` |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS` | `10000` |
| `BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS` | `1000` |
| `BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES` | `1048576` uncompressed request bytes |
| `BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS` | `5000` |
| `BEACON_SECURITY_FINDINGS_EXPORTER_ENABLED` | `true` within enabled Security |
| `BEACON_SECURITY_SBOM_EXPORTER_ENABLED` | `true` within enabled Security |
| `BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT` | unset |
| `BEACON_SECURITY_SBOM_EXPORTER_ENDPOINT` | unset |

Headers are comma-separated `name=value` pairs. Split before percent decoding
values: `%2C` represents a comma, `%20` a space, and literal `+` stays `+`.
Use `Authorization=Bearer%20...` or deployment-defined headers. Control
characters, reserved transport headers, URL credentials, redirects and malformed
enabled configurations are rejected. TLS verifies peers; CA overrides and
paired client certificate/private-key files support mTLS. Configuration errors
and remote failures expose only local categories, never credentials or bodies.

## Resource and standalone use

The Beacon preload detects one Resource through the public SDK API and passes
it to the SDK and Security. Security waits for asynchronous attributes, preserves
typed values and empty array positions, and removes `process.command_args` and
`process.command_line` from a copy for both signals. Standard OTel identity
configuration remains authoritative. Producer build metadata does not replace
the observed service or process identity.

A host that installs Security independently supplies its own SDK Resource:

```js
import { SecurityInstrumentation, setSecurityResource, shutdown } from '@beacon-observability/security-nodejs';

// resource is the same Resource supplied to the host's SDK.
const security = new SecurityInstrumentation({ enabled: true, resource });
// A later resolved/replaced Resource can also be injected explicitly.
setSecurityResource(resource);
// During host shutdown, before closing the application SDK:
await shutdown({ timeoutMillis: 1500 });
```

Events admitted before Resource readiness occupy bounded queues. No partial or
environment-only Resource is fabricated. Unresolved/invalid Resource attributes
can cause queued events to expire at shutdown; diagnostics expose
`remote_resource_invalid` when mapping fails. `setLoggerProvider` remains an
instrumentation registration compatibility method and never acquires a logger.
Security only shuts down its own workers, connections and timers.

## Event and inventory semantics

Occurrence IDs, fingerprint v1, request attack evidence, invocation trace/span
IDs, flags and exact int64 event nanoseconds survive mapping and retries.
Required attack evidence is explicit; missing analysis maps to
`unknown/analysis_unavailable`, while an explicit invalid status is rejected.
Empty sink/coverage messages and optional zero values retain presence. Only
structural evidence is sent; this migration adds no raw SQL, shell scripts or
request values. Existing no-evidence filtering remains before admission.

SBOM discovery still runs serially in its own worker, with the existing loaded
membership and workspace/lockfile rules. Defaults remain 300 seconds after a
completed collection and 1800 seconds for unchanged resend. Failed scans emit no
snapshot. Failed local admission preserves the publication baseline for a later
collection. Successful empty collections are valid replacements.

Each collection freezes fresh collection/part IDs, time, uptime and the full-list
SHA-256 before wire partitioning. The hash uses strict canonical UTF-8 JSON,
unsigned byte sorting, duplicate retention and optional hash presence. Lone
surrogates are rejected; Unicode is not normalized. The legacy generic hash is
not blindly relabeled: observed artifact bytes produce `artifact_sha256`, and
unknown metadata/artifact hashes remain absent. Snapshot planning sizes the
complete protobuf request with the actual Resource and final identifiers.
An individually unrepresentable dependency causes loss rather than an incomplete
inventory. Local CycloneDX writes and remote planning/delivery fail independently.

## Delivery and lifecycle

Finding and SBOM senders own separate workers, queues, clients, HTTP pools/gRPC
subchannel pools and retry budgets. Scan, hash, protobuf and gzip work is outside
the request instrumentation path. Findings prefer suspected occurrences when
the remote queue is full. Admission is bounded by count and serialized bytes;
the byte cap includes the in-flight worker message. Existing evidence UTF-8
limits and finding events/bytes-per-second budgets are applied in the sender
worker, including explicit truncation. SBOM parts obey their own events/bytes
budget and defer independently; planning caps a part to that byte budget. Additional Node tuning is
`BEACON_SECURITY_EXPORT_QUEUE_MAX_BYTES` (16 MiB per signal), with the existing
finding/SBOM count caps (`BEACON_SECURITY_EXPORT_QUEUE_SIZE=1024` and
`BEACON_SECURITY_EXPORT_SBOM_QUEUE_SIZE=256`).

Delivery is bounded best effort. PartialSuccess validates count, unique rejected
IDs and membership, retries only explicit retryable IDs, and preserves their
content. Retry-After, protobuf retry hints, jitter, attempt and elapsed limits
apply. HTTP 413 and explicit gRPC size failures can split finding batches; quota
RESOURCE_EXHAUSTED uses backoff. SBOM is partitioned before transmission using
the configured byte cap. A smaller receiver limit can reject a part; configure
the producer cap to that receiver limit. Rejected/oversized parts count as loss,
without inventing a different payload under the same event ID.

Absolute deadlines include encode/compress, connect/DNS/TLS, send, headers, body
consumption and retry waits. Trickled response bytes do not extend a deadline.
Node request destruction prevents a pending DNS lookup from sending after
cancellation; an OS resolver operation itself may finish later. Shutdown cancels
I/O and waits, bounds worker termination, and accounts each abandoned event once.
Idle timers/workers are unreferenced; explicit shutdown temporarily keeps the
sender alive until completion or its deadline. No disk replay or durability
guarantee is introduced.

Supported analysis remains Node 22.22.3+ and 24.11.1+, main thread, with configured
application roots and a compatible loader. Application worker-thread analysis
remains gated; internal workers start without application preload arguments.
Cluster processes retain their own instance IDs and queues. Node 18/20 package
and inactive-Security checks do not establish full analysis support.

Local `delivery.counters` separates `remote_queued`, `remote_accepted`,
`remote_lost`, transport attempts/completions/rejections, configuration/Resource
failures and worker failures per signal.
Receiver acceptance is not searchable backend data; backend acknowledgement
remains `unknown` until verified externally. Local evidence/file failures retain
their own counters. No remote Security OTEL-API-emission counter is reported.

## Reproduce validation

```sh
npm ci
node beacon/scripts/check-project.mjs
node beacon/scripts/security-wire-bindings.mjs
npm run test:conformance --workspace=@beacon-observability/security-nodejs
npm test --workspace=@beacon-observability/security-nodejs
npm run test:mixed-workload --workspace=@beacon-observability/security-nodejs
node beacon/scripts/review-smoke.mjs
```

Regenerate with `node beacon/scripts/security-wire-bindings.mjs --write`.
`beacon/security-wire.lock.json` records the spec revision, generator version and
checksums of the four vendored sources and complete shared fixture corpus.
Generated descriptors ship in `src/wire`; runtime uses protobufjs/light and does
not load `.proto` files or require a compiler/sibling repository.

The suite consumes 33 requests, 11 valid + 5 invalid hash inputs, 5 PartialSuccess
vectors and 10 receiver scenarios. Known-field types, oneofs and presence are
compared semantically, including a Node encode/decode roundtrip. Byte-identical
cross-language encoding and unknown-field byte retention are not required.
The in-memory receiver is a test adapter, not a storage implementation. Real
local HTTP/gRPC tests cover TLS/mTLS, gzip, retries, quotas, deadlines and
shutdown; packed-install smoke covers the preload/SDK integration. These checks
do not establish production receiver support or backend search visibility.
Backend acceptance requires exact IDs, collection hash/inventory and trace/span
links queried over a recorded absolute window for each claimed transport.
