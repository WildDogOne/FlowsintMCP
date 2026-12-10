"""Register a demo account against a LOCAL test Flowsint instance.

Refuses to run unless the base URL is loopback. Not part of the MCP server.
"""

from __future__ import annotations

import json
import os
import sys
from urllib.parse import urlparse

import httpx2


def main() -> int:
    base = (os.environ.get("FLOWSINT_BASE_URL") or "http://localhost:5173").rstrip("/")
    host = urlparse(base).hostname or ""
    if host not in ("localhost", "127.0.0.1", "::1"):
        print(f"Refusing to register against non-loopback host: {base}", file=sys.stderr)
        return 1
    email = os.environ.get("FLOWSINT_USERNAME", "")
    password = os.environ.get("FLOWSINT_PASSWORD", "")
    if not email or not password:
        print("Set FLOWSINT_USERNAME / FLOWSINT_PASSWORD first.", file=sys.stderr)
        return 1
    try:
        resp = httpx2.post(f"{base}/api/auth/register", json={"email": email, "password": password}, timeout=15)
    except httpx2.HTTPError as exc:
        print(f"Cannot reach {base}: {exc}", file=sys.stderr)
        return 1
    print(f"HTTP {resp.status_code}: {json.dumps(resp.json() if resp.content else {}, ensure_ascii=False)[:300]}")
    return 0 if resp.status_code in (200, 201, 400) else 1


if __name__ == "__main__":
    raise SystemExit(main())
