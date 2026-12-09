# Issue 71: Security wire adoption

The source adopts beacon-spec `32f53856e702a7fa215f8f8a0bbca2c246a93c4f`
and `beacon-security-proto-v1`, retaining fingerprint v1 and local schema 2.
See [the protocol guide](../../packages/security-nodejs/WIRE-PROTOCOL.md) for
configuration, runtime gates, receiver assumptions and delivery limits.

## Local validation

Validated on Node.js 24.21.0, 2026-12-09:

- Metadata/provenance and generated binding/source/vector drift checks passed.
- All 227 Security tests passed, including 33 shared requests, 11 valid and
  5 invalid hash inputs, 5 PartialSuccess vectors and 10 receiver scenarios.
- Real HTTP/gRPC tests passed for protobuf, gzip, TLS/mTLS, retry/partial success,
  quota/size classification, bounded/trickled responses, cancellation and loss.
- Beacon Node.js compilation and 9 package tests passed; profiler compilation
  and 13 package tests passed.
- Four-process HTTP/Promise mixed workload passed with Security disabled/enabled.
  The optional PostgreSQL/Redis service case was skipped because service URLs
  were not provided; no database/cache acceptance is claimed.
- Zero-code Trace/Profile smoke passed. Packed clean-install smoke passed
  ordinary signal identity, loader/signal regressions, Security with Logs
  disabled, SIGTERM flushing and CJS require-preload beforeExit export.
- Repository Prettier, changed-document Markdown and release-please checks passed.

## Standards

Independent review compared main `821540b8e7e28c46a1d24287cea788462e55ef58`
with the implementation. No actionable documented-standard violation or
judgement-based smell was found. One runtime boundary error was found and fixed:
Resource memory encoding size must not be compared with a protobuf request cap.
Its regression sends a valid request whose V8 representation exceeds that cap.

## Spec

Independent issue/spec review found four correctness gaps, all fixed and covered:

- Apply existing evidence/truncation and rate budgets in the remote worker.
- Back off on message quota/rate errors; split only explicit payload-size errors.
- Preserve the legacy local component hash while retaining typed wire digests.
- Bound caller shutdown independently of scanner/local-I/O thread termination.

Transport attempts, completed responses, per-event acceptance/rejection, loss
and backend visibility remain distinct diagnostic stages.

## External acceptance limit

No production backend acceptance is claimed by this validation. The available
Owl credential context did not identify the requested target workspace and no
authorized route to it was found. No other workspace's business data was queried
and no live Security test data was sent. The user was asked for the correct
target configuration while implementation and CI work continued.

CI results and GitHub review status must be checked against the final PR head;
local success does not establish those outcomes or release publication.
