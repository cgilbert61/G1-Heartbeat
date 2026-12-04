@echo off
docker compose --profile core up -d --build
echo Waiting for G1 Heartbeat healthz...
powershell -NoProfile -Command "for ($i=0; $i -lt 30; $i++) { try { $r = Invoke-RestMethod http://127.0.0.1:8080/healthz; Write-Host 'G1 Heartbeat operational:' $r.key_id; exit 0 } catch { Start-Sleep -Seconds 1 } }; exit 1"
