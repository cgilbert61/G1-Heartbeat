#!/usr/bin/env bash
set -euo pipefail
docker compose --profile core up -d --build
echo "Waiting for G1 Heartbeat healthz..."
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    echo "G1 Heartbeat is operational at http://127.0.0.1:8080"
    exit 0
  fi
  sleep 1
done
echo "Timed out waiting for G1 Heartbeat" >&2
exit 1
