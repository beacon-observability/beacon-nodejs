# `@beacon-observability/security-nodejs`

Beacon Security is the opt-in runtime security capability used by the complete
Beacon Node.js package. It records bounded modeled data-flow observations and a
runtime dependency inventory. Findings are observations or candidate risks, not
confirmed vulnerabilities.

Applications normally install and preload `@beacon-observability/nodejs`
instead of loading this component directly. Security requires Node.js 22.22.3+
or 24.11.1+ because its scoped source transformation uses synchronous module
hooks.

```bash
npm install @beacon-observability/nodejs

export NODE_OPTIONS="--import @beacon-observability/nodejs/register"
export BEACON_SECURITY_ENABLED=true
export BEACON_SECURITY_NODE_INCLUDE=/srv/app
export OTEL_SERVICE_NAME=orders
export BEACON_SECURITY_EXPORTER_MODE=http
export BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:4318
node /srv/app/server.mjs
```

Security is disabled by default. Runtime SBOM is enabled only as part of an
enabled Security lifecycle and can be disabled with
`BEACON_SECURITY_SBOM_ENABLED=false`. Local files are also disabled by default;
set `BEACON_SECURITY_LOCAL_OUTPUT_ENABLED=true` for diagnostic snapshots.

For Kubernetes, install the complete `@beacon-observability/nodejs` package in
the application image and use the checked-in
[Deployment example](examples/kubernetes/deployment.yaml). No Security sidecar
or init container is required; the normal application container only needs the
ESM preload and dedicated Security exporter configuration.

The language-neutral contract is pinned in
[`security-spec.properties`](security-spec.properties), which pins the
[Beacon Security specification](https://github.com/beacon-observability/beacon-spec/blob/main/SECURITY-SPEC.md).
This implementation
currently models selected HTTP inputs and SQL, command, outbound HTTP, and file
sinks. It transforms only application files under
`BEACON_SECURITY_NODE_INCLUDE`; `node_modules`, Node built-ins, and explicitly
excluded roots are not transformed.

## Request coverage and unknown calls

Business success and zero delivery drops do not establish complete Security
analysis. `requests_incomplete` counts requests with at least one coverage gap;
it is independent of `requests_started`, `requests_completed`, and delivery
loss. Reconcile counter deltas per worker before aggregating cluster workers.

`unmodeled_call_result` means a call returned a non-null value while its receiver
or arguments carried tracked provenance, but no model or transformed function
accounted for that result. It does not by itself identify the responsible library.
Number's `isFinite`, `isInteger`, `isNaN`, and `isSafeInteger` predicates preserve
provenance on their boolean results. Checking a number does not sanitize the
original value or guarantee that subsequent calls are modeled.

Redis is not a modeled Security adapter. In particular, a Redis `GET` with a
request-derived key can produce `unmodeled_call_result`. Neither the key's taint
nor the absence of a finding establishes the provenance or safety of the stored
value. Node HTTP event callbacks and Promises are not categorically unsupported;
coverage depends on the calls and data crossing their boundaries.

To locate an unknown call, temporarily set
`BEACON_SECURITY_CALL_DIAGNOSTICS_ENABLED=true` and enable the host OpenTelemetry
diagnostic logger at warning level (for the Beacon preload, `OTEL_LOG_LEVEL=warn`).
The diagnostic contains only the static transformed source location, including
the file path and line/column, encoded as a JSON string. It does not inspect or
log function names, arguments, return values, or request identifiers. Each process
records at most 32 distinct locations, once each, with each location capped at
1024 characters. Diagnostics are disabled by default, create no files, and do
not change incomplete accounting. Restart the process to reset the location
budget. Restrict diagnostic log access because source paths can reveal code
layout.

See [the issue #37 validation record](../../beacon/validation/issue-37.md) for the
reduced mixed-workload regression and its limits. The original frozen 1.3.1 K6
workload must be rerun before claiming its coverage or normal Security overhead
has been validated.

## License

Apache 2.0

## Security protocol output

Security exports findings and runtime SBOM snapshots through the dedicated
`beacon.security.v1` HTTP/protobuf or gRPC service. Remote mode defaults to
`none`; configure `BEACON_SECURITY_EXPORTER_MODE` and an endpoint that implements
this service. It does not use or fall back to OpenTelemetry Logs.
See [the wire protocol guide](WIRE-PROTOCOL.md) for canonical configuration,
Resource injection, delivery semantics, generated bindings and validation limits.

Each matched request retains its occurrence ID as wire `event_id`, unchanged
fingerprint v1, attack evidence and invocation trace/span context. A missing span
is not fabricated. Optional local evidence JSONL retains the prior compact v2
body format; it is independent of remote protobuf export. Body-only archives
omit native event time and occurrence ID.

`BEACON_SECURITY_FINDINGS_SAMPLE_SECONDS` (default `300`) controls full evidence
sampling independently of occurrence delivery and trace sampling. A sampled-out
occurrence still carries its identity, rule, attack-evidence status, sink,
request, and available correlation. It sets `evidence_sampled=false`, retains
the omission reason, and omits empty evidence arrays. Sampling alone does not
set `truncated=true`; that flag describes actual collection or byte truncation.
The `collection_complete` boolean records known collection gaps. Stronger
evidence may upgrade a request's retained occurrence without changing its ID.

The online finding excludes duplicate Resource maps, fixed placeholders,
`evidence_id`, and process-local `occurrences_total`. A resolved `component`
directly carries name, version, and an optional real artifact hash. Findings
without a resolved component remain reportable. Consumers aggregate received
occurrence IDs by finding ID; delivery is best effort and cannot reconstruct
records lost to a full queue or byte budget.

The worker collects loaded library dependencies asynchronously, then waits
300 seconds after each collection by default (`BEACON_SECURITY_SBOM_REFRESH_SECONDS`).
It publishes the first valid snapshot, dependency changes (including an empty
list), and unchanged inventories when `BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS`
is due (default 1800). A failed collection emits nothing. If any part fails
local admission, the next valid collection retries the complete current list.
Match the resend interval to the collection delay to publish every successful
collection. Consumers assessing freshness should allow for the resend interval
and normal collection delay. Consumers replace an inventory only after receiving
all parts for one instance and collection ID with a valid full-inventory hash. Each inventory
includes known process start time and collection-time uptime.

Opt-in `application.cdx.json` output is compact CycloneDX 1.7. Set
`BEACON_SECURITY_SBOM_LOCAL_OUTPUT_MODE` to `package` to omit component locations
and redundant diagnostics. The default `full` retains all existing fields.
Both modes preserve component identities, references and dependency edges.
The optional local findings and run snapshots retain
debug aggregates; default production mode keeps bounded sampling state only.

## Request-specific attack evidence

A finding's `attack_evidence` status is `unknown` for unsupported or imprecise
analysis, `no_evidence` when supported analysis finds no exploitation evidence,
or `suspected` when tainted input controls supported syntax. Reasons are bounded
machine-readable values without captured request data. An invocation, normal
return, or HTTP status cannot establish
successful exploitation. `no_evidence` is not a safety verdict.

Set `BEACON_SECURITY_ANALYSIS_SQL_DIALECT=ansi` to enable the bounded ANSI lexical
subset; the default is `unknown`. It supports single/double quoted strings and
identifiers, doubled SQL quotes, numeric literals, and simple SQL operators and
comments. This is not a SQL parser or complete dialect implementation. Other
dialects, backslash/dollar quoting, unsupported syntax, imprecise ranges, and
inputs exceeding 8192 UTF-16 code units or 64 marks retain uncertainty. Fixed SQL
parameter binding remains separate from untrusted dynamic templates.

The shell subset supports simple POSIX `sh`, `bash`, `dash`, `ksh`, and `zsh`
commands, quoting, escapes, and control separators. Expansion, redirection,
compound syntax, and other shells remain `unknown`. Executable control requires
policy; ordinary argv and fixed-destination path/query input remain separate
observations. Network allowlist and filesystem-root policies are not implemented,
so related boundary decisions remain `unknown`. Normalization alone does not
prove safety. Byte strings are not interpreted as a known textual dialect.

Within a request, `suspected > unknown > no_evidence` selects the retained
occurrence without changing its ID or counting it twice. Stronger evidence
bypasses ordinary detail sampling. Each later request retains its own status;
a weaker request cannot replace a stronger representative.
When local diagnostic output is enabled, `attack_evidence_counts` partitions
process-local request occurrences by the three statuses, and
`strongest_attack_evidence` describes the strongest retained status. These
local counters do not represent confirmed attacks or exploit successes.

### Exporting findings without attack evidence

Findings with `attack_evidence.status=no_evidence` are excluded from remote Security export and
the evidence JSONL stream by default. Set `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true`
to include them. `unknown` and `suspected` remain eligible for export, and SBOM inventories
are unaffected. Filtering happens before queue admission and is not counted as export loss.
Detection, request deduplication, and stronger evidence upgrades still run; optional local
finding snapshots and span summaries can retain observations excluded from event export.
This changes the previous default, which exported all three statuses. `no_evidence` remains
a classification, not a safety verdict.

## Adopted wire and retained local contracts

Current source pins beacon-spec `32f53856e702a7fa215f8f8a0bbca2c246a93c4f`
and remote output profile `beacon-security-proto-v1`. Local schema 2 and fingerprint
v1 remain independent of the protobuf package version. The previous local JSON
binding pin is retained separately in `security-spec.properties`; historical
release documentation does not establish support for this source change.
