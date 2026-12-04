"""Operator & Developer CLI for G1 Heartbeat (supports --url and --api-key before or after subcommands)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .client import G1HeartbeatClient, G1HeartbeatError


def _extract_global_flags(argv: List[str]) -> tuple[str, str, bool, List[str]]:
    url = os.environ.get("G1_HEARTBEAT_URL", "http://127.0.0.1:8080")
    api_key = os.environ.get("G1_ADMIN_API_KEY", "")
    check_mode = False
    rest: List[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--url" and i + 1 < len(argv):
            url = argv[i + 1]
            i += 2
        elif tok.startswith("--url="):
            url = tok.split("=", 1)[1]
            i += 1
        elif tok == "--api-key" and i + 1 < len(argv):
            api_key = argv[i + 1]
            i += 2
        elif tok.startswith("--api-key="):
            api_key = tok.split("=", 1)[1]
            i += 1
        elif tok == "--check-mode":
            check_mode = True
            i += 1
        else:
            rest.append(tok)
            i += 1
    return url, api_key, check_mode, rest


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    url, api_key, check_mode, rest = _extract_global_flags(raw_argv)

    if check_mode:
        print(json.dumps({"sdk": "g1-heartbeat-sdk", "version": __version__, "target_url": url, "client_only": True}, indent=2))
        return 0

    parser = argparse.ArgumentParser(prog="g1-heartbeat-cli", description="G1 Heartbeat Client SDK CLI")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("status", help="Check server healthz")
    sub.add_parser("keys", help="List active & overlapping retired public keys")
    sub.add_parser("connectors", help="List configured connectors and sync state")
    p_sync = sub.add_parser("sync", help="Trigger background inventory sync for a source_id")
    p_sync.add_argument("source_id")
    sub.add_parser("demo-import", help="Import 100 mock Entra ID agents")
    sub.add_parser("demo-reset", help="Reset demo Entra ID import")
    sub.add_parser("verify-log", help="Verify WORM signed evidence chain")

    args = parser.parse_args(rest)
    if not args.cmd:
        parser.print_help()
        return 0

    client = G1HeartbeatClient(base_url=url, api_key=api_key)
    try:
        if args.cmd == "status":
            res = client.health()
        elif args.cmd == "keys":
            res = client.public_keys()
        elif args.cmd == "connectors":
            res = client.list_connectors()
        elif args.cmd == "sync":
            res = client.trigger_sync(args.source_id)
        elif args.cmd == "demo-import":
            res = client.demo_import_entra()
        elif args.cmd == "demo-reset":
            res = client.demo_reset()
        elif args.cmd == "verify-log":
            res = client.verify_evidence_chain()
        else:
            parser.print_help()
            return 2
        print(json.dumps(res, indent=2))
        return 0
    except G1HeartbeatError as exc:
        print(json.dumps({"error": str(exc), "status_code": exc.status_code}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
