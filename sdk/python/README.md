# G1 Heartbeat — Standalone Python Client SDK & CLI

Zero-dependency Python Client SDK (`g1_heartbeat_sdk`) and Operator CLI (`g1-heartbeat-cli`) for G1 Heartbeat.

```bash
pip install ./sdk/python
g1-heartbeat-cli --check-mode
g1-heartbeat-cli status --url http://127.0.0.1:8080
g1-heartbeat-cli --url http://127.0.0.1:8080 --api-key "$G1_ADMIN_API_KEY" demo-import
```
