#!/usr/bin/env bash
set -euo pipefail
security_root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$security_root"
# These real HTTP/gRPC receivers validate the dedicated Security contract;
# an OTLP Collector does not implement SecurityExportService.
node --test tests/occurrences.test.mjs tests/wire-conformance.test.mjs tests/wire-transport.test.mjs
