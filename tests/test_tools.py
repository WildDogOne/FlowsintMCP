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
]


class MockFlowsint:
    """Minimal fake of the Flowsint API; records non-auth requests."""

    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Any]] = []
        self.node_readback_fails = False
        self.node_state = {"id": "n1", "nodeLabel": "x", "nodeType": "ip"}
        # /graph payload — tests overwrite these to simulate large sketches.
        self.graph_nodes: List[Dict[str, Any]] = [
            {"id": "n1", "nodeLabel": "1.2.3.4", "nodeType": "Ip", "nodeColor": "#f76808", "nodeProperties": {"address": "1.2.3.4", "isp": "x"}, "x": 1, "y": 2},
            {"id": "n2", "nodeLabel": "AS15169", "nodeType": "ASN", "nodeProperties": {"asn_str": "AS15169"}},
        ]
        self.graph_edges: List[Dict[str, Any]] = [
            {"id": "e1", "source": "n1", "target": "n2", "label": "BELONGS_TO", "weight": 1},
        ]
        self.custom_type = {
            "id": "ct1", "name": "network_zone", "status": "draft", "category": "network_category",
            "color": "#3b82f6", "icon": "globe", "checksum": "abc123", "description": "net zone",
            "schema": {"type": "object", "required": ["zone_name"]},
        }
        self.types_payload = [
            {"id": "t1", "type": "Ip", "key": "ip", "label": "Ip", "label_key": "address",
             "fields": [{"name": "address", "required": True}, {"name": "isp", "required": False}]},
            {"id": "t2", "type": "Domain", "key": "domain", "label": "Domain", "label_key": "domain",
             "fields": [{"name": "domain", "required": True}]},
            {"id": "t3", "type": "Email", "key": "email", "label": "Email", "label_key": "email",
             "fields": [{"name": "email", "required": True}]},
            {"id": "t4", "type": "Ticket", "key": "ticket", "label": "Ticket", "label_key": "number",
             "fields": [{"name": "number", "required": True}, {"name": "status", "required": True}]},
            {"id": "t5", "type": "CryptoWalletTransaction", "key": "cryptowallettransaction",
             "label": "CryptoWalletTransaction", "label_key": "source",
             "fields": [{"name": "source", "required": True}]},
        ]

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
        if path == "/api/investigations/inv1" and method == "DELETE":
            return httpx2.Response(204, request=request)
        if path == "/api/investigations/inv1/sketches":
            return resp([{"id": "sk1", "title": "Triage", "investigation_id": "inv1"}])
        if path == "/api/sketches":
            return resp([{"id": "sk1", "title": "Triage", "investigation_id": "inv1"}])
        if path == "/api/sketches/create":
            return resp({"id": "sk1", "title": body["title"], "investigation_id": body["investigation_id"]})
        if path == "/api/sketches/sk1" and method == "DELETE":
            return httpx2.Response(204, request=request)
        if path == "/api/types" and method == "GET":
            assert request.url.params["flat"] == "true"
            return resp(self.types_payload)
        if path == "/api/custom-types" and method == "GET":
            got = request.url.params.get("status")
            items = [self.custom_type] if not got or got == self.custom_type["status"] else []
            return resp(items)
        if path == "/api/custom-types" and method == "POST":
            assert "schema" in body  # upstream alias for json_schema
            return resp({**self.custom_type, "name": body["name"], "status": body["status"], "category": body["category"]})
        if path == "/api/custom-types/ct1" and method == "GET":
            return resp(self.custom_type)
        if path == "/api/custom-types/ct1" and method == "PUT":
            return resp({**self.custom_type, **body})
        if path == "/api/custom-types/ct1" and method == "DELETE":
            return httpx2.Response(204, request=request)
        if path == "/api/custom-types/ct1/validate" and method == "POST":
            ok = "zone_name" in body["payload"]
            return resp({"valid": ok, "errors": None if ok else ["'zone_name' is a required property"]})
        if path == "/api/sketches/sk1/nodes/add":
            # upstream shape: {"status": "node added", "node": GraphNode with id}
            return resp({"status": "node added", "node": {**body, "id": "n1"}})
        if path == "/api/sketches/sk1/nodes/n1" and method == "GET":
            # read-back guard endpoint (get_neighbors); 500 = node won't deserialize
            if self.node_readback_fails:
                return httpx2.Response(500, json={"detail": "Failed to retrieve related nodes"}, request=request)
            return resp({"nds": [self.node_state], "rls": []})
        if path == "/api/sketches/sk1/relations/add":
            return resp({**body, "id": "e1"})
        if path == "/api/sketches/sk1/nodes/edit" and method == "PUT":
            upd = body["updates"]
            self.node_state = {
                **self.node_state,
                **{k: v for k, v in upd.items() if k != "nodeProperties"},
                "nodeProperties": {
                    **(self.node_state.get("nodeProperties") or {}),
                    **(upd.get("nodeProperties") or {}),
                },
            }
            return resp({"status": "node updated", "node": {"id": body["nodeId"]}})
        if path == "/api/sketches/sk1/nodes" and method == "DELETE":
            return resp({"status": "nodes deleted", **body})
        if path == "/api/sketches/sk1/relationships" and method == "DELETE":
            return resp({"status": "relationships deleted", **body})
        if path == "/api/sketches/sk1/graph":
            return resp({
                # upstream get_graph returns {"nds": ..., "rls": ...}
                "nds": self.graph_nodes,
                "rls": self.graph_edges,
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


    def last_body_for(self, method: str, path: str) -> Any:
        """Last recorded request body for method+path (read-back GETs follow POSTs)."""
        for m, p, b in reversed(self.requests):
            if m == method and p == path:
                return b
        raise AssertionError(f"no recorded {method} {path}")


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
    monkeypatch.setattr(server_module, "_TYPE_REGISTRY", None)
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
        assert "DESTRUCTIVE" in by_name["delete_investigation"].description
        assert "DESTRUCTIVE" in by_name["delete_sketch"].description
        # machine-readable destructive signal for clients, not just prose
        assert by_name["delete_nodes"].annotations.destructive_hint is True
        assert by_name["delete_relations"].annotations.destructive_hint is True
        assert by_name["delete_investigation"].annotations.destructive_hint is True
        assert by_name["delete_sketch"].annotations.destructive_hint is True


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


async def test_add_node_fills_required_fields(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        node = await call(client, "add_node", {"sketch_id": "sk1", "node_type": "Ip", "value": "1.2.3.4"})
        assert node["node"]["id"] == "n1"
        sent = api.last_body_for("POST", "/api/sketches/sk1/nodes/add")
        assert sent["nodeType"] == "ip"  # PascalCase auto-normalized to canonical key
        assert sent["nodeProperties"] == {"address": "1.2.3.4"}  # lone required field from `value`
        assert sent["nodeLabel"] == "1.2.3.4"
        assert sent["id"] is None  # required key, nullable — Neo4j assigns the real element id
        # read-back guard ran
        assert ("GET", "/api/sketches/sk1/nodes/n1", None) in api.requests

        # unknown type rejected against the live registry, with the valid list
        with pytest.raises(ToolError, match="Canonical keys are") as exc:
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "Weird", "value": "x"})
        assert "'ip'" in str(exc.value) and "'ticket'" in str(exc.value)

        # multi-required type (ticket: number+status) cannot come from one value
        with pytest.raises(ToolError, match="requires fields"):
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "ticket", "value": "T-1"})
        await call(client, "add_node", {
            "sketch_id": "sk1", "node_type": "ticket", "value": "T-1",
            "properties": {"number": "T-1", "status": "open"},
        })
        sent = api.last_body_for("POST", "/api/sketches/sk1/nodes/add")
        assert sent["nodeType"] == "ticket"
        assert sent["nodeProperties"] == {"number": "T-1", "status": "open"}

        # nested-model required field is wrapped, not assigned raw
        await call(client, "add_node", {"sketch_id": "sk1", "node_type": "cryptowallettransaction", "value": "0xabc"})
        sent = api.last_body_for("POST", "/api/sketches/sk1/nodes/add")
        assert sent["nodeProperties"] == {"source": {"address": "0xabc"}}

        # read-back failure surfaces with a repair hint instead of silently
        # leaving a sketch-wide 500 behind
        api.node_readback_fails = True
        with pytest.raises(ToolError, match="failed read-back"):
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "Ip", "value": "9.9.9.9"})

        await client.call_tool("add_relation", {"sketch_id": "sk1", "source_id": "n1", "target_id": "n2", "label": "BELONGS_TO"})
        sent = api.last_body_for("POST", "/api/sketches/sk1/relations/add")
        assert sent == {"source": "n1", "target": "n2", "type": "one-way", "label": "BELONGS_TO"}

        with pytest.raises(ToolError, match="one-way"):
            await client.call_tool("add_relation", {"sketch_id": "sk1", "source_id": "n1", "target_id": "n2", "relation_type": "sideways"})


async def test_empty_registry_falls_back_to_builtin_keys(mock_server):
    server, api = mock_server
    api.types_payload = []  # malformed/empty registry answer must not poison validation
    async with Client(server) as client:
        node = await call(client, "add_node", {"sketch_id": "sk1", "node_type": "Ip", "value": "1.2.3.4"})
        assert api.last_body_for("POST", "/api/sketches/sk1/nodes/add")["nodeType"] == "ip"  # built-in fallback keys work
        with pytest.raises(ToolError, match="Canonical keys are"):
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "ticket", "value": "T-1"})
        # static REQUIRED_FIELDS still enforced in fallback mode (dnsrecord: value+record_type)
        with pytest.raises(ToolError, match="requires fields"):
            await client.call_tool("add_node", {"sketch_id": "sk1", "node_type": "DnsRecord", "value": "x"})


async def test_list_node_types(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        types = await call(client, "list_node_types", {})
        keys = {i["key"] for i in types["items"]}
        assert {"ip", "domain", "email", "ticket"} <= keys
        ip = next(i for i in types["items"] if i["key"] == "ip")
        assert ip["required_fields"] == ["address"]  # live registry fields
        ticket = next(i for i in types["items"] if i["key"] == "ticket")
        assert ticket["required_fields"] == ["number", "status"]


async def test_update_node_merges_updates(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        out = await call(client, "update_node", {
            "sketch_id": "sk1", "node_id": "n1",
            "updates": {"nodeColor": "#e5484d", "nodeProperties": {"note": "confirmed 10.12 UTC"}},
        })
        assert out == {"status": "node updated", "node": {"id": "n1"}}
        sent = api.last_body_for("PUT", "/api/sketches/sk1/nodes/edit")
        assert sent == {"nodeId": "n1", "updates": {"nodeColor": "#e5484d", "nodeProperties": {"note": "confirmed 10.12 UTC"}}}

        # vault bug 16: bare property keys must be routed under nodeProperties,
        # never sent as junk top-level Neo4j props (silent no-op upstream)
        await call(client, "update_node", {
            "sketch_id": "sk1", "node_id": "n1",
            "updates": {"note": "evidence 11.12 UTC", "asn": 123, "nodeColor": "#30a46c", "x": 1.5},
        })
        sent = api.last_body_for("PUT", "/api/sketches/sk1/nodes/edit")
        assert sent == {"nodeId": "n1", "updates": {
            "nodeColor": "#30a46c", "x": 1.5, "nodeProperties": {"note": "evidence 11.12 UTC", "asn": 123},
        }}
        # explicit nodeProperties wins over a bare key of the same name
        await call(client, "update_node", {
            "sketch_id": "sk1", "node_id": "n1",
            "updates": {"note": "bare", "nodeProperties": {"note": "explicit"}},
        })
        sent = api.last_body_for("PUT", "/api/sketches/sk1/nodes/edit")
        assert sent["updates"]["nodeProperties"] == {"note": "explicit"}

        for key in ("id", "sketch_id", "deleted_at"):
            with pytest.raises(ToolError, match="upstream-managed"):
                await client.call_tool("update_node", {"sketch_id": "sk1", "node_id": "n1", "updates": {key: "x"}})

        # label is the upstream alias for nodeLabel
        await call(client, "update_node", {"sketch_id": "sk1", "node_id": "n1", "updates": {"label": "renamed"}})
        sent = api.last_body_for("PUT", "/api/sketches/sk1/nodes/edit")
        assert sent["updates"] == {"nodeLabel": "renamed"}
        with pytest.raises(ToolError, match="not both"):
            await client.call_tool("update_node", {"sketch_id": "sk1", "node_id": "n1", "updates": {"label": "a", "nodeLabel": "b"}})

        # read-back guard: broken node read surfaces as warning, update stays sent
        api.node_readback_fails = True
        out = await call(client, "update_node", {"sketch_id": "sk1", "node_id": "n1", "updates": {"note": "x"}})
        assert out["status"] == "node updated" and "read-back failed" in out["warning"]
        api.node_readback_fails = False

        with pytest.raises(ToolError, match="must not be empty"):
            await client.call_tool("update_node", {"sketch_id": "sk1", "node_id": "n1", "updates": {}})


async def test_custom_type_tools(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        out = await call(client, "list_custom_types", {"status": "draft"})
        assert out["items"][0]["id"] == "ct1" and "schema" not in out["items"][0]
        assert await call(client, "list_custom_types", {"status": "published"}) == {"count": 0, "truncated": False, "items": []}

        created = await call(client, "create_custom_type", {
            "name": "detection_rule",
            "schema": {"type": "object", "required": ["rule_name"]},
            "category": "security_category",
        })
        assert created["name"] == "detection_rule" and created["status"] == "draft"
        sent = api.last_body_for("POST", "/api/custom-types")
        assert sent["schema"] == {"type": "object", "required": ["rule_name"]}  # alias, not json_schema
        assert sent["status"] == "draft" and sent["category"] == "security_category"

        # guards: unknown category / bad status never reach upstream
        with pytest.raises(ToolError, match="Unknown category"):
            await client.call_tool("create_custom_type", {"name": "x", "schema": {}, "category": "infrastructure_category"})
        with pytest.raises(ToolError, match="status must be"):
            await client.call_tool("create_custom_type", {"name": "x", "schema": {}, "status": "live"})
        # vault: flat schema shapes are silently discarded upstream — reject client-side
        with pytest.raises(ToolError, match="JSON Schema"):
            await client.call_tool("create_custom_type", {"name": "x", "schema": {"field": {"type": "string"}}})
        with pytest.raises(ToolError, match="JSON Schema"):
            await client.call_tool("update_custom_type", {"custom_type_id": "ct1", "schema": {"field": {"type": "string"}}})

        updated = await call(client, "update_custom_type", {"custom_type_id": "ct1", "status": "published"})
        assert updated["status"] == "published"
        sent = api.last_body_for("PUT", "/api/custom-types/ct1")
        assert sent == {"status": "published"}  # partial body, only changed fields
        with pytest.raises(ToolError, match="at least one field"):
            await client.call_tool("update_custom_type", {"custom_type_id": "ct1"})

        bad = await call(client, "validate_custom_type", {"custom_type_id": "ct1", "payload": {"purpose": "dmz"}})
        assert bad["valid"] is False and "zone_name" in bad["errors"][0]
        good = await call(client, "validate_custom_type", {"custom_type_id": "ct1", "payload": {"zone_name": "DMZ"}})
        assert good["valid"] is True

        out = await call(client, "delete_custom_type", {"custom_type_id": "ct1"})
        assert out == {"status": "custom type deleted", "custom_type_id": "ct1"}
        assert api.last_body_for("DELETE", "/api/custom-types/ct1") is None  # no body


async def test_custom_type_rename_and_delete_guards(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        # rename blocked with verbose Flowsint 1.2.14 explanation + recipe
        with pytest.raises(ToolError) as exc:
            await client.call_tool("update_custom_type", {"custom_type_id": "ct1", "name": "NetZone"})
        msg = str(exc.value)
        assert "1.2.14" in msg and "orphans" in msg and "network_zone" in msg and "Safe rename recipe" in msg

        # whitespace in a requested name never reaches upstream
        with pytest.raises(ToolError, match="whitespace"):
            await client.call_tool("update_custom_type", {"custom_type_id": "ct1", "name": "Net Zone"})

        # same name (case-insensitive) is a harmless no-op
        out = await call(client, "update_custom_type", {"custom_type_id": "ct1", "name": "network_zone", "color": "#ffffff"})
        assert out["color"] == "#ffffff"
        # case-only difference passes but warns
        out = await call(client, "update_custom_type", {"custom_type_id": "ct1", "name": "Network_Zone", "color": "#eeeeee"})
        assert "warning" in out and "case" in out["warning"]

        # stored name with whitespace: fields-only edit warns (hidden rename)
        api.custom_type = {**api.custom_type, "name": "Firewall Rule"}
        out = await call(client, "update_custom_type", {"custom_type_id": "ct1", "color": "#000000"})
        assert "warning" in out and "hidden rename" in out["warning"] and "Firewall Rule" in out["warning"]

        # delete blocked while in use, with blast radius (mock graph has one Ip node)
        api.custom_type = {**api.custom_type, "name": "Ip"}
        with pytest.raises(ToolError, match="in use") as exc:
            await client.call_tool("delete_custom_type", {"custom_type_id": "ct1"})
        assert "sk1" in str(exc.value) and "nodes_of_type" in str(exc.value)

        # unused type deletes fine
        api.custom_type = {**api.custom_type, "name": "UnusedType"}
        out = await call(client, "delete_custom_type", {"custom_type_id": "ct1"})
        assert out == {"status": "custom type deleted", "custom_type_id": "ct1"}


async def test_delete_investigation_and_sketch_handle_204(mock_server):
    server, api = mock_server
    async with Client(server) as client:
        out = await call(client, "delete_investigation", {"investigation_id": "inv1"})
        assert out == {"status": "investigation deleted", "investigation_id": "inv1"}
        assert api.requests[-1][:2] == ("DELETE", "/api/investigations/inv1")

        out = await call(client, "delete_sketch", {"sketch_id": "sk1"})
        assert out == {"status": "sketch deleted", "sketch_id": "sk1"}
        assert api.requests[-1][:2] == ("DELETE", "/api/sketches/sk1")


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
        # response shape stays backwards compatible for existing consumers
        assert {"node_count", "edge_count", "nodes_truncated", "edges_truncated", "nodes", "edges"} <= set(g)
        assert g["nodes_truncated"] is False and g["edges_truncated"] is False
        # nodeColor visible in the compact view (bug 12), absent when unset
        assert g["nodes"][0] == {"id": "n1", "nodeLabel": "1.2.3.4", "nodeType": "Ip", "nodeColor": "#f76808"}
        assert "nodeColor" not in g["nodes"][1]
        g = await call(client, "get_graph", {"sketch_id": "sk1", "include_properties": True})
        assert g["nodes"][0]["nodeProperties"] == {"address": "1.2.3.4", "isp": "x"}
        assert g["nodes"][0]["nodeColor"] == "#f76808" and g["nodes"][0]["x"] == 1


def big_graph(node_total: int = 269, edge_total: int = 500) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """A large sketch like the live 269-node one: three node types, the last
    nodes (highest element ids) being the enricher/UI output that used to be
    unreachable behind the hard cap."""
    nodes = [
        {
            "id": f"n{i}",
            "nodeLabel": f"10.0.{i // 256}.{i % 256}" if i % 3 == 0 else f"method-{i}",
            "nodeType": ("Ip", "MfaMethod", "domain")[i % 3],
            "nodeIcon": f"icon-{i}",
            "nodeProperties": {"address": f"10.0.{i // 256}.{i % 256}"},
        }
        for i in range(node_total)
    ]
    edges = [
        {"id": f"e{i}", "source": f"n{i}", "target": f"n{(i + 1) % node_total}", "label": "CONNECTED"}
        for i in range(edge_total)
    ]
    return nodes, edges


async def test_get_graph_pages_through_large_graph(mock_server):
    """The truncation gap: a 269-node sketch must be fully readable via offset paging."""
    server, api = mock_server
    api.graph_nodes, api.graph_edges = big_graph()
    async with Client(server) as client:
        first = await call(client, "get_graph", {"sketch_id": "sk1"})
        assert first["node_count"] == 269 and first["nodes_truncated"] is True
        assert len(first["nodes"]) == 150 and first["offset"] == 0 and first["next_offset"] == 150

        rest = await call(client, "get_graph", {"sketch_id": "sk1", "offset": first["next_offset"]})
        assert len(rest["nodes"]) == 119 and rest["nodes_truncated"] is False
        assert rest["next_offset"] is None
        # the tail (recently created nodes) is reachable, and no node is lost or doubled
        seen = [n["id"] for n in first["nodes"] + rest["nodes"]]
        assert seen == [f"n{i}" for i in range(269)]

        # bigger pages, and the ceiling is honest rather than silent
        big = await call(client, "get_graph", {"sketch_id": "sk1", "limit": 300})
        assert len(big["nodes"]) == 269 and big["nodes_truncated"] is False and "warning" not in big
        clamped = await call(client, "get_graph", {"sketch_id": "sk1", "limit": 5000})
        assert len(clamped["nodes"]) == 269 and "clamped" in clamped["warning"]

        # edges page on their own axis (default 400 of 500)
        assert first["edge_count"] == 500 and first["edges_truncated"] is True
        assert len(first["edges"]) == 400 and first["next_edge_offset"] == 400
        tails = await call(client, "get_graph", {"sketch_id": "sk1", "edge_offset": 400})
        assert len(tails["edges"]) == 100 and tails["edges_truncated"] is False
        assert [e["id"] for e in first["edges"] + tails["edges"]] == [f"e{i}" for i in range(500)]

        # an offset past the end says so instead of looking like an empty sketch
        gone = await call(client, "get_graph", {"sketch_id": "sk1", "offset": 900})
        assert gone["nodes"] == [] and gone["nodes_truncated"] is False and "past the last" in gone["warning"]


async def test_get_graph_filters(mock_server):
    """Targeted subsets: type/label/id filters, edges scoped to the matches."""
    server, api = mock_server
    api.graph_nodes, api.graph_edges = big_graph()
    async with Client(server) as client:
        # node_type matches the stored PascalCase type case-insensitively
        g = await call(client, "get_graph", {"sketch_id": "sk1", "node_type": "mfamethod"})
        assert g["total_nodes"] == 269 and g["filters"] == {"node_type": "mfamethod"}
        assert {n["nodeType"] for n in g["nodes"]} == {"MfaMethod"}
        assert g["node_count"] == len([n for n in api.graph_nodes if n["nodeType"] == "MfaMethod"])
        # edges are scoped to the matched nodes only
        matched = {n["id"] for n in g["nodes"]}
        assert g["edges"] and all(e["source"] in matched or e["target"] in matched for e in g["edges"])

        # label substring, also case-insensitive
        g = await call(client, "get_graph", {"sketch_id": "sk1", "label_contains": "METHOD-7"})
        expected = [n["id"] for n in api.graph_nodes if "method-7" in n["nodeLabel"].casefold()]
        assert expected and g["node_count"] == len(expected)
        assert [n["id"] for n in g["nodes"]] == expected

        # targeted fetch: read one node's stored nodeIcon out of a 269-node sketch
        g = await call(client, "get_graph", {
            "sketch_id": "sk1", "node_ids": ["n268"], "include_properties": True,
        })
        assert g["node_count"] == 1 and g["nodes"][0]["id"] == "n268"
        assert g["nodes"][0]["nodeIcon"] == "icon-268"
        assert g["nodes"][0]["nodeProperties"] == {"address": "10.0.1.12"}

        # filters combine with paging
        ips = [n["id"] for n in api.graph_nodes if n["nodeType"] == "Ip"]
        g = await call(client, "get_graph", {"sketch_id": "sk1", "node_type": "Ip", "limit": 10, "offset": 10})
        assert g["node_count"] == len(ips) and len(g["nodes"]) == 10
        assert [n["id"] for n in g["nodes"]] == ips[10:20]
        assert g["next_offset"] == 20 and g["nodes_truncated"] is True

        # a filter that matches nothing is reported as such, with the real totals
        g = await call(client, "get_graph", {"sketch_id": "sk1", "node_type": "Nonexistent"})
        assert g["node_count"] == 0 and g["nodes"] == [] and g["total_nodes"] == 269


async def test_get_graph_rejects_bad_paging_args(mock_server):
    server, _ = mock_server
    async with Client(server) as client:
        for args in ({"offset": -1}, {"edge_offset": -5}, {"limit": 0}, {"edge_limit": -3}):
            with pytest.raises(ToolError, match="must be"):
                await client.call_tool("get_graph", {"sketch_id": "sk1", **args})
        # an empty id list must not silently mean "the whole graph"
        with pytest.raises(ToolError, match="node_ids is empty"):
            await client.call_tool("get_graph", {"sketch_id": "sk1", "node_ids": []})


async def test_get_graph_blank_filters_are_no_filter(mock_server):
    server, api = mock_server
    api.graph_nodes, api.graph_edges = big_graph(node_total=5, edge_total=4)
    async with Client(server) as client:
        # blank type/substring filters are ignored, not treated as match-everything
        for args in ({"node_type": "  "}, {"label_contains": ""}, {"node_type": ""}):
            g = await call(client, "get_graph", {"sketch_id": "sk1", **args})
            assert g["node_count"] == 5 and "filters" not in g
        # a real filter echoes what it applied
        g = await call(client, "get_graph", {"sketch_id": "sk1", "node_type": "MfaMethod"})
        assert g["filters"] == {"node_type": "MfaMethod"} and g["total_nodes"] == 5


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
