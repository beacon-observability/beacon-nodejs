# Database component aliases and SQL comments

## Database component aliases

Set `BEACON_SERVICE_MAPPING` before loading the Beacon register entry point.
Aliases work with DBM unset, disabled or enabled. For example, to group all
PostgreSQL clients under `Orders DB` and Redis clients under `Cache`:

```sh
export BEACON_SERVICE_MAPPING='postgres=Orders DB,redis=Cache'
node --require @beacon-observability/nodejs/register app.js
```

The preload parses the setting once. Unset and ASCII-blank values add no
processor. Separate rules with commas and use exactly one equals sign per
rule. Trim ASCII whitespace (U+0009 through U+000D and space) around both
sides. Keys use ASCII lowercasing and one substitution from the 17-entry
`system_aliases` table, then must match `[a-z][a-z0-9._-]*`. Aliases preserve
case and internal spaces. Empty aliases and ASCII controls (including DEL)
are invalid. Blank entries and identical duplicates are harmless. Malformed
entries are ignored, and conflicting aliases discard that entire normalized
key. One startup warning covers all such errors without printing values.

Only CLIENT spans from the exact scopes below qualify. At span ending the
first nonblank string in `db.system.name`, then `db.system`, is normalized
like a key and looked up once. An unmatched stable value prevents fallback.
A match sets `db.system.alias`, replacing any previous alias. A miss leaves
the span unchanged. Database and network attributes, peer identities,
Resource, span name and trace context are preserved. Normal SDK attribute
limits and sampling still apply. DBM uses the same map for SQL comments.

### Scope and validation boundaries

The following names use the exact prefix `@opentelemetry/instrumentation-`.
Versions are the inspected packages in the lockfile for
`@opentelemetry/auto-instrumentations-node` 0.80.0. Matching uses the scope
name, with extra service checks for AWS. Other instrumentation versions
have not been validated.

| Scope suffix | Version | Alias validation |
| --- | --- | --- |
| `pg` | 0.74.0 | Live PostgreSQL 16.15 with pg 8.7.1 |
| `ioredis` | 0.70.0 | Live Redis 6.2.3 with ioredis 5.6.1 |
| `mysql` | 0.68.0 | SDK scope tests |
| `mysql2` | 0.68.0 | Live MySQL and MariaDB with mysql2 3.22.0 |
| `redis` | 0.70.0 | SDK scope and preload tests |
| `mongodb` | 0.75.0 | SDK scope tests |
| `tedious` | 0.41.0 | SDK scope tests |
| `cassandra-driver` | 0.67.0 | SDK scope tests |
| `knex` | 0.66.0 | SDK scope tests |
| `memcached` | 0.65.0 | SDK scope tests |
| `mongoose` | 0.68.0 | SDK scope tests |
| `oracledb` | 0.47.0 | SDK scope tests |
| `aws-sdk` | 0.77.0 | DynamoDB only. AWS SDK v3 clients 3.995.0 with in-process responses |

The AWS SDK shares its scope across services. A CLIENT span must have
`rpc.system=aws-api` and `rpc.service=DynamoDB` exactly. The selected database
system must normalize to `aws.dynamodb`. Both `dynamodb=Tables` and
`aws.dynamodb=Tables` match the driver's original `dynamodb` value. S3 and
other services are excluded, even with a DynamoDB attribute. The live test
script exercises ListTables and ListBuckets middleware without contacting AWS.

The additional scope `@beacon-observability/nodejs/dbm` 1.0.0 covers the
live SQL adapters below. The alias feature does not enable instrumentations
or create spans. Other scopes, including custom tracers, are excluded.

Aliases follow the reported system, including when the server is MariaDB.
With `mysql=orders-mysql,mariadb=orders-mariadb`, upstream mysql2 reports
`mysql` on both servers and receives `orders-mysql` when DBM is unset or
disabled. With DBM enabled, verified Beacon query spans use the handshake to
identify MariaDB and receive `orders-mariadb` in both span and SQL comment.
MySQL continues to receive `orders-mysql`. No endpoint or driver-name
inference is performed by the alias processor.

The [mapping fixture](trace-db-service-mapping.json) is copied unchanged from
[beacon-spec 60a7141](https://github.com/beacon-observability/beacon-spec/blob/60a7141df8b00731bedee493f7daf7fb2c29b5e1/spec/trace-db-service-mapping.md).
Package tests replay all 22 cases and check late writes, explicit aliases
and exporter selection. SDK trace 2.11.0 calls the experimental `onEnding`
hook while attributes are still writable, before the read-only `onEnd`.
Node SDK 0.222.0 replaces its exporter list when given processors. The
preload reuses its internal `getSpanProcessorsFromEnv` factory after metrics
setup and keeps an empty list empty. Recheck both hooks on SDK upgrades.

## SQL comment propagation

The Beacon Node.js preload implements the candidate
[asynchronous submission contract](https://github.com/beacon-observability/beacon-spec/pull/10).
The two DBM propagation fixtures in this directory come verbatim from
[beacon-spec at 646f053](https://github.com/beacon-observability/beacon-spec/tree/646f053af813bb72a124b424f5e66aaa1664d747/test-vectors).
They cover 65 common cases and six asynchronous scenarios. The implementation
ships in the Beacon package. It requires no unpublished Contrib packages.

### Configuration

Set the variables before loading `@beacon-observability/nodejs/register`.
Restart to change settings. Leave DBM disabled to retain the upstream query
instrumentations without any Beacon comment hooks.

| Environment variable | Default | Effect |
| --- | --- | --- |
| `BEACON_DBM_PROPAGATION_MODE` | `disabled` | `service` adds static attribution. `full` also adds the direct database CLIENT span's W3C `traceparent` when available. |
| `BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT` | `false` | `true` appends before a final statement semicolon or at the end of the SQL. |
| `BEACON_SERVICE_MAPPING` | empty | Optional comma-separated system aliases such as `postgres=orders-db,mysql=inventory,mariadb=events`. Conflicting aliases for one system are discarded. |

Mode and boolean values accept mixed case and surrounding ASCII whitespace.
Blank values are unset. Each invalid setting produces one startup warning and
uses its default. Node.js exposes the environment variables only. Configuration
tests also exercise property precedence from the shared contract.

```sh
export NODE_OPTIONS="--require @beacon-observability/nodejs/register"
export OTEL_SERVICE_NAME=orders
export OTEL_RESOURCE_ATTRIBUTES="service.version=1.0,deployment.environment.name=staging"
export BEACON_DBM_PROPAGATION_MODE=full
node app.js
```

The comment can contain the resource service name, version and environment,
database system, alias, namespace and server address. Values are percent
encoded. Database logs, query views and digest tables may expose this data and
the trace IDs. Check the configured identity and impact on statement grouping
before enabling DBM. No credentials, bind parameters or SQL text are copied
into these fields. Existing SQL telemetry may still contain application literals.

### Verified boundaries

Live checks used Node.js 24.16.0 and the following exact driver versions.
The table describes the published-package preload path tested with local
tarballs. Driver selection honors the OpenTelemetry instrumentation filters.

| Database | Driver | Direct SQL | Prepared SQL |
| --- | --- | --- | --- |
| PostgreSQL 16.15 | `pg` 8.7.1 | JavaScript `Client.query` with a callback or native Promise, checked-out clients and `Pool.query` | Named and parameterized queries add only static fields to the Parse message. Plan text and bindings stay unchanged. |
| MySQL 8.4.9 | `mysql2` 3.22.0 | Connected `query` with callback, Promise facade and pool | `execute` and explicit `prepare` add static fields on cache misses. Handle execution sends no new SQL. |
| MariaDB 11.4.14 | `mysql2` 3.22.0 | Same APIs after the handshake identifies MariaDB | Same preparation and cache rules as MySQL. |

Beacon replaces the upstream query wrapper for the verified overloads. A
single CLIENT span under `@beacon-observability/nodejs/dbm` records the
original template. Pool and connection instrumentation remain upstream.
The zero-code path leaves upstream SQLCommenter off and skips SQL with an
existing recognized boundary comment. The full trace flags byte is preserved.
Its least significant bit indicates sampling.
An unsampled span may be absent from the backend. A missing database context
allows only service attribution. Prepared SQL cannot identify a single execution.

For direct pg queries the preload copies the SQL before enqueue. For mysql2
it associates the callback with its operation and annotates the command at
packet creation after interpolation. The command's original text is restored
on return or throw. The two drivers report cancellation through their normal
error paths. Live tests cover PostgreSQL statement timeout and MySQL/MariaDB
`KILL QUERY`. The adapter does not create a cancellation API.

Comments normally precede the statement after leading whitespace. CALL,
MySQL escape calls and PostgreSQL optimizer hints use append placement.
PostgreSQL escape calls, ambiguous append boundaries and unterminated
trailing line comments are skipped.

Other driver versions, pg-native, custom query objects, streaming APIs,
third-party callback replacement, custom Promise libraries and calls made
before the mysql2 handshake have no verified direct injection support.
The common vectors cover Oracle and SQL Server plan-cache protection.
Neither engine has a Beacon Node.js DBM adapter here. No collector ingestion
or backend correlation was tested.

## Reproduce

Use a short, private `TMPDIR` with space for npm and Nx, a supported Node.js
24 runtime, Docker and OpenSSL. Run from the repository root.

```sh
export TMPDIR="$(mktemp -d)" NX_DAEMON=false
npm ci
npm run compile -w @beacon-observability/profiler-nodejs
npm run compile -w @beacon-observability/nodejs
npm test -w @beacon-observability/nodejs
bash beacon/dbm/run.sh
```

The live check installs three packed Beacon workspaces into an isolated
application and creates disposable localhost databases. For PostgreSQL and
Redis it compares OTLP/HTTP exports with mapping unset, blank and enabled.
A test-only endpoint rule assigns `peer.service=billing-db` to `127.0.0.1`
and leaves `localhost` unmatched. Both names reach the same disposable server.
This checks peer preservation without adding a production peer resolver.
The check also compares
PostgreSQL `current_query()` and MySQL/MariaDB general logs with OTLP/HTTP
spans, exercises queueing, failures and prepared reuse, and runs the ESM
Security fixture with template and bound inputs. Only containers started
by the script are removed. The regular Beacon package tests run without Docker.
