"""Zero-dependency Python Client SDK for G1 Heartbeat."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class G1HeartbeatError(RuntimeError):
    """Raised when the G1 Heartbeat server rejects or fails a request (fail-closed)."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class G1HeartbeatClient:
    """Client for G1 Heartbeat control plane, grant minting, and fail-closed verification."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        api_key: str = "",
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(err_body).get("error", err_body)
            except Exception:
                msg = err_body or str(exc)
            raise G1HeartbeatError(msg, status_code=exc.code) from exc
        except Exception as exc:
            raise G1HeartbeatError(f"g1-heartbeat unreachable (fail-closed): {exc}") from exc

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/healthz")

    def public_keys(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/public-keys")

    def overview(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/overview")

    def list_connectors(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/connectors")

    def trigger_sync(self, source_id: str) -> Dict[str, Any]:
        return self._request("POST", f"/v1/connectors/{source_id}/sync")

    def demo_import_entra(self) -> Dict[str, Any]:
        return self._request("POST", "/v1/demo/import-entra")

    def demo_reset(self) -> Dict[str, Any]:
        return self._request("POST", "/v1/demo/reset")

    def mint_grant(
        self,
        delegation_id: str,
        agent_id: str,
        requested_scopes: List[str],
        ttl_seconds: int = 120,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/grants/mint",
            {
                "delegation_id": delegation_id,
                "agent_id": agent_id,
                "requested_scopes": requested_scopes,
                "ttl_seconds": ttl_seconds,
            },
        )

    def verify_and_consume(self, token: str, required_scope: str) -> Dict[str, Any]:
        res = self._request(
            "POST",
            "/v1/grants/verify-and-consume",
            {
                "token": token,
                "required_scope": required_scope,
                "consume": True,
                "outcome": "success",
            },
        )
        if not res.get("allowed"):
            raise G1HeartbeatError(res.get("reason", "grant denied (fail-closed)"), status_code=403)
        return res

    def verify_evidence_chain(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/evidence/verify")
