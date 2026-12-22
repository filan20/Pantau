#!/bin/sh
set -eu

apk add --no-cache curl jq >/dev/null

echo "[replayer] Shipping sample_attack.log to http://pantau:8080/api/v1/ingest ..."
while IFS= read -r line; do
  case "$line" in
    ""|\#*) continue ;;
  esac
  payload=$(jq -nc --arg log "$line" '{log: $log}')
  curl -fsS -X POST http://pantau:8080/api/v1/ingest \
    -H "Content-Type: application/json" \
    -d "$payload" >/dev/null
done < /sample_attack.log

echo "[replayer] Done. Open http://localhost:8080/ to view the Pantau SOC Dashboard."
