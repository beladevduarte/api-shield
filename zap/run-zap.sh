#!/usr/bin/env bash
# Roda o scan de API do OWASP ZAP (imagem oficial) e converte para o formato do API Shield.
#   zap/run-zap.sh http://bank:8080/openapi.json zap/out
set -euo pipefail

SPEC_URL="${1:?url do openapi.json}"
OUT="${2:-zap/out}"
mkdir -p "$OUT"
chmod 777 "$OUT"

# -I: não falha por causa de avisos; quem decide o corte é o api-shield --fail-on.
docker run --rm --network "${ZAP_NETWORK:-host}" -v "$(realpath "$OUT"):/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t "$SPEC_URL" -f openapi -J zap-report.json -r zap-report.html -I

python3 "$(dirname "$0")/zap_to_shield.py" "$OUT/zap-report.json" -o "$OUT/zap-findings.json"
