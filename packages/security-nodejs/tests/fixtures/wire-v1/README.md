# Security wire protocol v1 conformance vectors

This directory defines the shared conformance vectors for the
[Security wire protocol](../../spec/security/wire-protocol.md). The wire profile
identifier is `beacon-security-proto-v1`.

Each vector provides:

- `request.bin`: the serialized protobuf request;
- `request.json`: a ProtoJSON representation (using original proto field names)
  for review and debugging; int64 fields remain JSON strings;
- `response.json`: the expected application-level result;
- optional `receiver.txt`: receiver-side assertions such as idempotency and SBOM
  assembly.

Binary vectors are generated from this revision's protobuf sources and committed
so every language decodes the same reference inputs. Source digests are in
`manifest.json`; consumer repositories pin the containing spec commit. The first
19 vectors come from Python PR #88's merged implementation; subsequent vectors
cover additional shared edge cases. No sibling checkout or Beacon SDK is needed
to regenerate them. JSON files document known decoded fields; they are not an
alternative transport format.

`valid` means all records are semantically valid in a fresh receiver state, not
merely that proto3 parsing succeeds. Mixed valid/invalid batches have
`valid=false` and a per-event response rejecting only the invalid record. A
fixture's standalone response is separate from stateful scenario outcomes;
for example a conflicting part can only be identified after an earlier part.
Duplicates may be acknowledged or rejected with nonretryable `duplicate` as
specified by the receiver contract.

The unknown-field fixture appends `unknown_field_suffix_hex` from its manifest
entry to the deterministic encoding of known fields in `request.json`. Decoders
may retain or discard that additive field; known fields must remain equivalent.
Different valid protobuf field orders from language encoders are allowed.

## Required finding vectors

| Name | Purpose |
| --- | --- |
| `finding-minimal` | Required fields only. |
| `finding-full` | Complete evidence, request, component, and trace context. |
| `finding-sampled-out` | `evidence_sampled=false` with omitted evidence. |
| `finding-truncated` | Declared collection or encoding truncation. |
| `finding-unicode` | Non-ASCII names and escaped values in structural fields. |
| `finding-multiple` | Multiple findings in one request. |
| `finding-no-evidence` | A `no_evidence` finding when export is enabled. |
| `finding-invalid-id` | Negative case: missing or empty `event_id`. |
| `finding-invalid-time` | Negative case: non-positive `time_unix_nano`. |
| `finding-missing-attack-evidence` | Negative case: missing required message. |
| `finding-empty-attack-status`, `finding-invalid-attack-status` | Negative cases: empty or unknown status. |
| `finding-missing-sink`, `finding-missing-coverage` | Negative cases: absent required empty-capable messages. |
| `finding-optional-zero` | Optional zero values retain presence through serialization. |
| `finding-resource-values` | Typed Resource attributes and an empty array position. |
| `finding-unknown-field` | Unknown additive protobuf data does not invalidate known fields. |
| `finding-mixed-valid-invalid` | Valid occurrence retained, invalid occurrence rejected in one batch. |
| `finding-conflicting-id` | Valid alone; conflicts with `finding-full` in the idempotency scenario. |

## Required SBOM vectors

| Name | Purpose |
| --- | --- |
| `sbom-single` | Single-part inventory. |
| `sbom-empty` | Complete empty inventory that clears the previous list. |
| `sbom-multipart-0`, `sbom-multipart-1` | Parts of one collection with a shared `collection_id` and `snapshot_hash`. |
| `sbom-missing-part` | Incomplete collection must not replace the previous inventory. |
| `sbom-duplicate-part` | Duplicate part must be idempotent. |
| `sbom-older-collection` | A late older collection must not overwrite a newer complete collection. |
| `sbom-newer` | New complete collection for explicit late-older replacement checks. |
| `sbom-unicode` | UTF-8 ordering, escaping, unknown version and optional hash presence. |
| `sbom-missing-hash`, `sbom-invalid-hash` | Required full-inventory hash absent or inconsistent. |
| `sbom-invalid-part-count` | Negative case: multipart count below two. |
| `sbom-conflicting-part`, `sbom-inconsistent-part` | Stateful duplicate-content and shared-metadata conflicts. |

## Executable shared checks

```sh
node scripts/check.mjs
python -m venv .wire-vector-env
.wire-vector-env/bin/python -m pip install -r scripts/requirements-security-wire-vectors.txt
.wire-vector-env/bin/python scripts/generate-security-wire-vectors.py --check
.wire-vector-env/bin/python scripts/test-security-wire-vectors.py
```

After installing the pinned development compiler, regeneration and validation
run offline. Omit `--check` only to deliberately update the committed binary
files from reviewed JSON. Update reviewed proto digests in the manifest when
adopting source changes. These compiler dependencies are not runtime requirements
for any language producer.

- `snapshot-hash-v1.json`: inputs, canonical UTF-8 JSON and expected SHA-256,
  including Unicode ordering and absent/present empty optional hashes.
- `partial-success-v1.json`: accepted/retryable/permanent decisions and malformed
  count/duplicate/unknown-ID responses.
- `receiver-scenarios.json`: sequential requests in fresh state per scenario,
  with expected rejections, retained finding IDs, and current inventory after
  **each** step. The offline fixture oracle is not a production receiver.

Scenario state is a logical test-harness view, not a required receiver storage
schema. Its `event_ids` tracks which parts contributed to the complete inventory;
an adapter need not persist a backend field with that name. Compare dependency
multisets with proto3 default versions normalized to `""` and optional hash
presence preserved. Dependency/event-ID array ordering in storage is not part of
conformance; multiplicity and identities are.

The dependency-free Node check validates semantics, hashing, responses and
stateful scenarios. The independent pinned-protobuf check validates actual
binary drift/decoding, ProtoJSON round trips, int64/presence and attribute kinds,
plus Python's independent canonical hash implementation. Neither checker claims
that any remote receiver or language implementation passed.

## Required transport scenarios

| Scenario | Expected behavior |
| --- | --- |
| HTTP finding batch | `POST /v1/security/findings` with `application/x-protobuf`. |
| gRPC finding batch | `SecurityExportService/ExportFindings`. |
| HTTP SBOM part | `POST /v1/security/sbom/snapshots`. |
| gRPC SBOM part | `SecurityExportService/PublishSbom`. |
| Partial success | Retry only `retryable=true` events and retain `event_id`. |
| Rate limit | Honor `Retry-After` and `retry_after_ms`. |
| Oversized batch | Split and retry after `413` or `RESOURCE_EXHAUSTED`. |
| Shutdown | Flush until the configured deadline, then count dropped events. |

## Conformance levels

Implementations report each level separately:

1. `model`: emits the documented logical fields with the correct meaning.
2. `codec`: decodes reference bytes and round-trips known field values/types and
   presence; cross-language byte-for-byte encoder equality is not required.
3. `http`: sends conformant HTTP/protobuf requests.
4. `grpc`: sends conformant gRPC requests.
5. `retry`: implements partial success, retry, and idempotency.
6. `sbom`: produces consistent collection IDs, full hashes and part metadata;
   receiver implementations additionally validate assembly/replacement scenarios.
7. `receiver`: accepts the shared requests and satisfies the
   [receiver contract](../../spec/security/receiver-contract.md).

An implementation MUST NOT claim a level it has not validated.
