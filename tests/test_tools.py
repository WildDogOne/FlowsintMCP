"""Server-level tests: the MCP tool list and end-to-end tool calls against a fake Flowsint API.

build_server() is wired to an httpx2.MockTransport instead of a live Flowsint instance,
and calls go through the real fastmcp Client (in-memory).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

import httpx2
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import flowsint_mcp.server as server_module
from flowsint_mcp.client import FlowsintClient

EXPECTED_TOOLS = [
    "whoami",
    "list_investigations",
    "create_investigation",
    "list_sketches",
    "create_sketch",
    "add_node",
    "add_relation",
    "delete_nodes",
    "delete_relations",
    "get_graph",
    "list_enrichers",
    "launch_enricher",
    "run_flow",
    "get_sketch_logs",
    "get_scan_status",
]


class MockFlowsint:
    """Minimal fake of the Flowsint API; records non-auth requests."""

    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Any]] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        path, method = request.url.path, request.method
        if path == "/api/auth/token":
            return httpx2.Response(200, json={"access_token": "jwt", "token_type": "bearer"}, request=request)
        body = json.loads(request.content) if request.content else None
        self.requests.append((method, path, body))
        resp = lambda payload: httpx2.Response(200, json=payload, request=request)  # noqa: E731

        if path == "/api/auth/me":
            return resp({"id": "u1", "email": "a@b.c", "password_hash": "x"})
        if path == "/api/investigations":
            return resp([{"id": "inv1", "name": "Incident X", "status": "open", "current_user_role": "owner", "description": "d" * 900}])
        if path == "/api/investigations/create":
            return resp({"id": "inv1", "name": body["name"], "description": body["description"]})
        if path == "/api/investigations/inv1/sketches":
            return resp([{"id": "sk1", "title": "Triage", "investigation_id": "inv1"}])
        if path == "/api/sketches":
            return resp([{"id": "sk1", "title": "Triage", "investigation_id": "inv1"}])
        if path == "/api/sketches/create":
            return resp({"id": "sk1", "title": body["title"], "investigation_id": body["investigation_id"]})
        if path == "/api/sketches/sk1/nodes/add":
            return resp({**body, "id": "n1"})
        if path == "/api/sketches/sk1/relations/add":
            return resp({**body, "id": "e1"})
        if path == "/api/sketches/sk1/nodes" and method == "DELETE":
            return resp({"status": "nodes deleted", **body})
        if path == "/api/sketches/sk1/relationships" and method == "DELETE":
            return resp({"status": "relationships deleted", **body})
        if path == "/api/sketches/sk1/graph":
            return resp({
                # upstream get_graph returns {"nds": ..., "rls": ...}
                "nds": [
                    {"id": "n1", "nodeLabel": "1.2.3.4", "nodeType": "Ip", "nodeProperties": {"address": "1.2.3.4", "isp": "x"}, "x": 1, "y": 2},
                    {"id": "n2", "nodeLabel": "AS15169", "nodeType": "ASN", "nodeProperties": {"asn_str": "AS15169"}},
                ],
                "rls": [{"id": "e1", "source": "n1", "target": "n2", "label": "BELONGS_TO", "weight": 1}],
            })
        if path == "/api/enrichers":
            return resp([
                {"name": "IpToASNEnricher", "category": "Ip", "description": "ip->asn", "inputs": ["Ip"], "outputs": ["ASN"]},
                {"name": "ip_to_dummy_domains", "category": "IP", "description": "test transform", "inputs": ["Ip"], "outputs": ["Domain"]},
            ])
        if path == "/api/enrichers/IpToASNEnricher/launch":
            return resp({"id": "task-42"})
        if path == "/api/flows":
            return resp([{"id": "f1", "name": "IP triage", "description": "asn+cidr+rdns"}])
        if path == "/api/flows/f1/launch":
            return resp({"id": "task-43"})
        if path == "/api/scans/task-42":
            return resp({"id": "task-42", "sketch_id": "sk1", "status": "COMPLETED"})
        if path == "/api/scans/sketch/sk1":
            return resp([{"id": "task-42", "sketch_id": "sk1", "status": "RUNNING"}])
        if path == "/api/events/sketch/sk1/logs":
            assert request.url.params["limit"] == "5"
            return resp([
                {
                    "id": "l1",
                    "sketch_id": "sk1",
                    "type": "SUCCESS",
                    "payload": {"enricher_name": "IpToASNEnricher", "message": "enricher done", "result": {"asn": "AS15169"}},
                    "created_at": "2026-12-10T10:00:00",
                }
            ])
        return httpx2.Response(404, json={"detail": f"no route {path}"}, request=request)


@pytest.fixture()
def mock_server(monkeypatch: pytest.MonkeyPatch) -> Tuple[Any, MockFlowsint]:
    """The real server, with its HTTP client pointed at a mock transport."""
    api = MockFlowsint()
    transport = httpx2.MockTransport(api.handler)
    monkeypatch.setattr(server_module, "build_flowsint_client", lambda: FlowsintClient(
        base_url="http://flowsint.test",
        username="a@b.c",
        password="pw",  # noqa: S106
        transport=transport,
    ))
    monkeypatch.setattr(server_module, "_client", None)
    yield server_module.build_server(), api


async def call(client: Client, tool: str, args: Dict[str, Any]):
    result = await client.call_tool(tool, args)
    return result.data


async def test_tool_surface_is_complete(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        tools = await client.list_tools()
        assert [t.name for t in tools] == EXPECTED_TOOLS
        # OPSEC warning present on the two costly tools
        by_name = {t.name: t for t in tools}
        assert "OPSEC" in by_name["launch_enricher"].description
        assert "OPSEC" in by_name["run_flow"].description
        assert "DESTRUCTIVE" in by_name["delete_nodes"].description
        assert "DESTRUCTIVE" in by_name["delete_relations"].description
        # machine-readable destructive signal for clients, not just prose
        assert by_name["delete_nodes"].annotations.destructive_hint is True
        assert by_name["delete_relations"].annotations.destructive_hint is True


async def test_whoami_strips_sensitive_fields(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        data = await call(client, "whoami", {})
        assert data == {"id": "u1", "email": "a@b.c"}


async def test_investigation_and_sketch_flow(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        inv = await call(client, "create_investigation", {"name": "Inc", "description": "x"})
        assert inv["id"] == "inv1"
        invs = await call(client, "list_investigations", {})
        assert invs["count"] == 1
        assert invs["items"][0]["description"].endswith("[truncated]")
        sk = await call(client, "create_sketch", {"name": "S", "investigation_id": "inv1"})
        assert sk["id"] == "sk1" and sk["name"] == "S"
        sent = api.requests[-1][2]
        assert sent["title"] == "S"  # wrapper maps name -> upstream title
        sks = await call(client, "list_sketches", {"investigation_id": "inv1"})
        assert sks["items"][0]["name"] == "Triage" and "title" not in sks["items"][0]


async def test_add_node_maps_primary_field(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        node = await call(client, "add_node", {"sketch_id": "sk1", "node_type": "Ip", "value": "1.2.3.4"})
        assert node["id"] == "n1"
        sent = api.requests[-1][2]
        assert sent["nodeType"] == "Ip"
        assert sent["nodeProperties"] == {"address": "1.2.3.4"}
        assert sent["nodeLabel"] == "1.2.3.4"
        assert sent["id"] is None  # required key, nullable — Neo4j assigns the real element id

        # custom type without primary field requires explicit properties
        with pytest.raises(ToolError, match="explicit `properties`"):
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "Weird", "value": "x"})

        await client.call_tool("add_relation", {"sketch_id": "sk1", "source_id": "n1", "target_id": "n2", "label": "BELONGS_TO"})
        sent = api.requests[-1][2]
        assert sent == {"source": "n1", "target": "n2", "type": "one-way", "label": "BELONGS_TO"}

        with pytest.raises(ToolError, match="one-way"):
            await client.call_tool("add_relation", {"sketch_id": "sk1", "source_id": "n1", "target_id": "n2", "relation_type": "sideways"})


async def test_delete_tools_send_element_id_bodies(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        out = await call(client, "delete_nodes", {"sketch_id": "sk1", "node_ids": ["4:abc:5"]})
        assert out["status"] == "nodes deleted"
        sent = api.requests[-1][2]
        assert api.requests[-1][0] == "DELETE"
        assert sent == {"nodeIds": ["4:abc:5"]}

        out = await call(client, "delete_relations", {"sketch_id": "sk1", "relation_ids": ["5:abc:1"]})
        assert out["status"] == "relationships deleted"
        assert api.requests[-1][2] == {"relationshipIds": ["5:abc:1"]}

        with pytest.raises(ToolError, match="must not be empty"):
            await client.call_tool("delete_nodes", {"sketch_id": "sk1", "node_ids": []})


async def test_get_graph_compact(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        g = await call(client, "get_graph", {"sketch_id": "sk1"})
        assert g["node_count"] == 2 and g["edge_count"] == 1
        assert g["nodes"][0] == {"id": "n1", "nodeLabel": "1.2.3.4", "nodeType": "Ip"}
        g = await call(client, "get_graph", {"sketch_id": "sk1", "include_properties": True})
        assert g["nodes"][0]["nodeProperties"] == {"address": "1.2.3.4", "isp": "x"}


async def test_launch_enricher_and_run_flow(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        res = await call(client, "launch_enricher", {"enricher_name": "IpToASNEnricher", "sketch_id": "sk1", "node_ids": ["n1"]})
        assert res == {"id": "task-42"}
        sent = api.requests[-1][2]
        assert sent == {"node_ids": ["n1"], "sketch_id": "sk1", "params": {}}

        with pytest.raises(ToolError, match="node_ids must not be empty"):
            await client.call_tool("launch_enricher", {"enricher_name": "X", "sketch_id": "sk1", "node_ids": []})

        flows = await call(client, "run_flow", {"sketch_id": "sk1"})
        assert flows["items"][0]["id"] == "f1"

        res = await call(client, "run_flow", {"sketch_id": "sk1", "flow_id": "f1", "node_ids": ["n1"]})
        assert res == {"id": "task-43"}


async def test_list_enrichers_and_logs(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        enr = await call(client, "list_enrichers", {})
        assert enr["count"] == 2
        dummy = next(i for i in enr["items"] if i["name"] == "ip_to_dummy_domains")
        assert dummy["test_artifact"] is True

        # category filter is case-insensitive: "IP" must match the "Ip"-cased entry too
        enr = await call(client, "list_enrichers", {"category": "IP"})
        assert {i["name"] for i in enr["items"]} == {"IpToASNEnricher", "ip_to_dummy_domains"}

        logs = await call(client, "get_sketch_logs", {"sketch_id": "sk1", "limit": 5})
        entry = logs["items"][0]
        assert entry["type"] == "SUCCESS"
        assert entry["payload"]["enricher_name"] == "IpToASNEnricher"


def test_truncate_any_caps_large_payloads():
    from flowsint_mcp.server import _truncate_any

    big = {"data": "x" * 1000}
    out = _truncate_any(big)
    assert set(out) == {"truncated"} and len(out["truncated"]) <= 410
    assert _truncate_any("y" * 500).endswith("[truncated]")
    assert _truncate_any({"small": 1}) == {"small": 1}


async def test_get_scan_status(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        status = await call(client, "get_scan_status", {"scan_id": "task-42"})
        assert status == {"id": "task-42", "sketch_id": "sk1", "status": "COMPLETED"}
        scans = await call(client, "get_scan_status", {"sketch_id": "sk1"})
        assert scans["items"][0]["status"] == "RUNNING"
        with pytest.raises(ToolError, match="Pass scan_id"):
            await client.call_tool("get_scan_status", {})


async def test_api_errors_surface_as_tool_errors(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        with pytest.raises(ToolError) as exc:
            await client.call_tool("get_graph", {"sketch_id": "missing"})
        assert "HTTP 404" in str(exc.value)
        assert "no route" in str(exc.value)
