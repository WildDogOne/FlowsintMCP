#!/usr/bin/env python3
"""Smoke test: connect a real fastmcp Client to the server in-process.

Always verifies that the server starts and lists all tools, and that tools
run against a mocked Flowsint API. With a real local instance running and
FLOWSINT_SMOKE_LIVE=1 set (plus credentials), it additionally does a live
whoami call.
"""

from __future__ import annotations

import asyncio
import os
import sys

import httpx2
from fastmcp import Client

from flowsint_mcp import server as server_module
from flowsint_mcp.client import FlowsintClient

EXPECTED_TOOLS = {
    "whoami",
    "list_investigations",
    "create_investigation",
    "delete_investigation",
    "list_sketches",
    "create_sketch",
    "delete_sketch",
    "add_node",
    "list_node_types",
    "list_custom_types",
    "create_custom_type",
    "update_custom_type",
    "delete_custom_type",
    "validate_custom_type",
    "add_relation",
    "update_node",
    "delete_nodes",
    "delete_relations",
    "get_graph",
    "list_enrichers",
    "launch_enricher",
    "run_flow",
    "get_sketch_logs",
    "get_scan_status",
}


def _mock_handler(request: httpx2.Request) -> httpx2.Response:
    if request.url.path == "/api/auth/token":
        return httpx2.Response(200, json={"access_token": "mock-jwt", "token_type": "bearer"}, request=request)
    if request.url.path == "/api/auth/me":
        return httpx2.Response(200, json={"id": "u-1", "email": "smoke@example.com"}, request=request)
    return httpx2.Response(404, json={"detail": f"no route for {request.url.path}"}, request=request)


async def run() -> int:
    failures = 0

    # 1) Server starts and lists tools (no Flowsint needed).
    server_module._client = None
    tools = await server_module.build_server().list_tools()
    names = {t.name for t in tools}
    print(f"tools/list: {len(names)} tools -> {sorted(names)}")
    missing = EXPECTED_TOOLS - names
    if missing:
        print(f"FAIL: missing tools: {sorted(missing)}", file=sys.stderr)
        failures += 1

    # 2) whoami against a mocked API through the full MCP stack.
    server_module.build_flowsint_client = lambda: FlowsintClient(  # noqa: S106
        base_url="http://mocked.flowsint",
        username="smoke@example.com",
        password="mock",
        transport=httpx2.MockTransport(_mock_handler),
    )
    server_module._client = None
    async with Client(server_module.mcp) as client:
        result = await client.call_tool("whoami", {})
        print(f"whoami (mocked) -> {result.data}")
        if result.data.get("email") != "smoke@example.com":
            print("FAIL: mocked whoami returned unexpected payload", file=sys.stderr)
            failures += 1

    # 3) Optional live check against a real local instance.
    if os.environ.get("FLOWSINT_SMOKE_LIVE") == "1":
        server_module._client = None
        try:
            live = FlowsintClient()
            me = live.get("/api/auth/me")
            print(f"whoami (live @ {live.base_url}) -> {str(me)[:200]}")
        except Exception as exc:  # noqa: BLE001 - smoke report
            print(f"LIVE check failed: {exc}", file=sys.stderr)
            failures += 1
    else:
        print("live check skipped (set FLOWSINT_SMOKE_LIVE=1 with a running instance)")

    print("SMOKE OK" if failures == 0 else f"SMOKE FAILED ({failures})")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run()))
