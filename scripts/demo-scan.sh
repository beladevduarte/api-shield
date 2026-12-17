#!/usr/bin/env bash
# Faz login no VulnerableBank com dois usuários e roda o API Shield contra ele.
#   scripts/demo-scan.sh http://localhost:8080 reports/vulneravel [args extras do api-shield]
set -euo pipefail

BASE="${1:-http://localhost:8080}"
OUT="${2:-reports}"
shift $(( $# > 2 ? 2 : $# ))
SHIELD="${SHIELD:-dotnet run --project src/ApiShield.Cli -c Release --}"

login() {
  curl -sf -X POST "$BASE/api/auth/login" -H 'content-type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$1-pass\"}" | sed -E 's/.*"token":"([^"]+)".*/\1/'
}

for i in $(seq 1 30); do curl -sf "$BASE/health" >/dev/null && break; sleep 1; done

$SHIELD scan --spec "$BASE/openapi.json" --target "$BASE" \
  --token-a "$(login alice)" --token-b "$(login bob)" --owned id=101 \
  --allow-writes --out "$OUT" "$@"
