"""Builds and runs the Flowsint MCP server.

Thin hand-written tool surface (24 tools) over Flowsint's FastAPI REST API —
deliberately not a 1:1 API copy. Endpoint payloads were verified against the
upstream source (flowsint-api/app/api/routes/, flowsint-core graph types,
flowsint-types): auth is OAuth2 password-form -> JWT; nodes are GraphNode
objects (nodeType/nodeLabel/nodeProperties); enricher/flow launches take
{node_ids, sketch_id, params?} and return a Celery task id.

The server starts fine without a reachable Flowsint instance; the HTTP client
is built lazily on the first tool call from FLOWSINT_BASE_URL /
FLOWSINT_USERNAME / FLOWSINT_PASSWORD (see .env.example).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .client import FlowsintAPIError, FlowsintClient, FlowsintError, build_flowsint_client

# Required fields that are nested FlowsintType models instead of scalars
# (upstream has no str->model coercion): a lone required field listed here
# gets `value` wrapped into the nested model's own required field instead of
# assigned raw — a bare string would fail deserialization of the whole sketch.
NESTED_REQUIRED: Dict[str, Dict[str, str]] = {
    "cryptowallettransaction": {"source": "address"},
    "cryptonft": {"wallet": "address"},
}

# Required (non-optional, no-default) fields per built-in Flowsint type,
# keyed by canonical lowercase type — extracted from the upstream
# flowsint-types models (AST scan of Field(...) without default). add_node
# auto-fills a lone required field from `value` and rejects types whose
# remaining required fields it cannot guess: missing required fields make
# upstream's graph deserialization fail for the ENTIRE sketch (HTTP 500).
# Types upstream's GET /api/types never lists (affiliation, script, whois)
# are intentionally absent — they cannot be added through this wrapper.
REQUIRED_FIELDS: Dict[str, List[str]] = {
    "alias": ["alias"],
    "asn": ["asn_str"],
    "bankaccount": ["account_number"],
    "breach": ["name"],
    "cidr": ["network"],
    "credential": ["username"],
    "creditcard": ["card_number"],
    "cryptonft": ["wallet", "contract_address", "token_id"],
    "cryptowallet": ["address"],
    "cryptowallettransaction": ["source"],
    "device": ["device_id"],
    "dnsrecord": ["value", "record_type"],
    "document": ["title"],
    "domain": ["domain"],
    "email": ["email"],
    "file": ["filename"],
    "gravatar": ["src", "hash"],
    "individual": [],
    "ip": ["address"],
    "leak": ["name"],
    "location": ["address", "city", "country", "zip"],
    "malware": ["name"],
    "message": ["message_id", "content"],
    "organization": ["name"],
    "phone": ["number"],
    "phrase": ["text"],
    "port": ["number"],
    "reputationscore": ["entity_id"],
    "riskprofile": ["entity_id"],
    "session": ["session_id"],
    "socialaccount": [],
    "sslcertificate": ["subject"],
    "technology": ["name"],
    "username": ["value"],
    "weapon": ["name"],
    "website": ["url"],
    "webtracker": ["tracker_id"],
}

# Long-running (Celery-dispatching) calls get a more generous timeout.
LAUNCH_TIMEOUT = 120.0

MAX_GRAPH_NODES = 150
MAX_GRAPH_EDGES = 400
# Ceiling for an explicit get_graph page size: keeps one call from dumping a
# whole large graph into agent context. Paging (offset/next_offset) always
# reaches the rest, so nothing stays unreachable because of it.
GRAPH_PAGE_MAX = 1000
MAX_TEXT = 400  # truncation for free-text fields in list views

INSTRUCTIONS = """\
Flowsint is an OSINT investigation platform: investigations contain sketches;
sketches contain a graph of IOC nodes (ip, domain, email, …) connected by
relations. Enrichers and flows query external data sources and write results
into the sketch graph. Typical IOC triage: create_investigation ->
create_sketch -> add_node -> launch_enricher -> get_scan_status ->
get_sketch_logs -> get_graph.
WARNING: launch_enricher and run_flow cause outbound requests to
third-party/target infrastructure (OPSEC-sensitive). delete_investigation
and delete_sketch are DESTRUCTIVE and permanent; delete_nodes and
delete_relations are soft deletes. Node/edge lists are
compacted; `count` shows the real size when `truncated` is true.
Investigations and sketches both take their display field as `name`. Node
types are canonical lowercase registry keys (`ip`, `domain`, … — see
list_node_types), NOT the PascalCase enricher categories. Node
ids are Neo4j element ids, only stable for the current graph — re-read
get_graph after enricher runs; deleted ids get REUSED by later writes, so
after any node/type surgery diff node+edge counts and the anchor node
(graph loss is silent — no FAILED log entries). Annotate nodes via
update_node (`note` with
evidence/timestamp, `nodeColor`, repaired `nodeProperties`). Custom types:
never rename or delete a type while its nodes exist (Flowsint 1.2.14 has no
referential check — affected sketches 500); use the create-migrate-delete
recipe. Scan status
COMPLETED does not imply enricher success — check get_sketch_logs for FAILED events.
Node/edge lists are compacted AND paged: `count` is the real size, `truncated`
plus `next_offset`/`next_edge_offset` say how to fetch the rest (get_graph
`offset`/`limit`), and `node_type`/`label_contains`/`node_ids` narrow a large
graph down to the nodes you need instead of paging through all of it.
"""


def _truncate(text: Any, limit: int = MAX_TEXT) -> Any:
    if isinstance(text, str) and len(text) > limit:
        return text[:limit] + "…[truncated]"
    return text


def _truncate_any(value: Any, limit: int = MAX_TEXT) -> Any:
    """Truncate any value so dict/list log payloads can't blow up context."""
    if isinstance(value, (dict, list)):
        dumped = json.dumps(value, ensure_ascii=False)
        if len(dumped) > limit:
            return {"truncated": dumped[:limit] + "…"}
    elif isinstance(value, str) and len(value) > limit:
        return value[:limit] + "…[truncated]"
    return value


def _pick(item: Dict[str, Any], keys: List[str]) -> Dict[str, Any]:
    return {k: _truncate(item.get(k)) for k in keys if item.get(k) is not None}


def _cap(items: Any, limit: int) -> Any:
    """Wrap a list in a compact envelope so agent context never explodes."""
    if not isinstance(items, list):
        return items
    return {
        "count": len(items),
        "truncated": len(items) > limit,
        "items": items[:limit],
    }


def _sketch_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize upstream sketch `title` to `name` (investigations use name)."""
    if "title" in item:
        item["name"] = item.pop("title")
    return item


mcp = FastMCP("flowsint", instructions=INSTRUCTIONS)

_client: Optional[FlowsintClient] = None

# Canonical node-type info from GET /api/types (lowercase keys, custom types
# included): key -> {"label": str, "required": [field names]}. Fetched once
# and cached for the process lifetime.
_TYPE_REGISTRY: Optional[Dict[str, Dict[str, Any]]] = None


def _get_client() -> FlowsintClient:
    """Lazy shared client so the server starts without credentials."""
    global _client
    if _client is None:
        _client = build_flowsint_client()
    return _client


def _node_type_registry(refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    """Canonical node types (key -> label + required fields) from the live registry.

    Only a non-empty registry is cached; an empty/malformed answer yields {}
    (callers fall back to the static REQUIRED_FIELDS map) so it can never
    poison the cache for the process.
    """
    global _TYPE_REGISTRY
    if _TYPE_REGISTRY is None or refresh:
        client = _get_client()
        leaves = client.get("/api/types", params={"flat": "true"})
        fetched: Dict[str, Dict[str, Any]] = {}
        for x in (leaves if isinstance(leaves, list) else []):
            if isinstance(x, dict) and x.get("key"):
                required = [
                    str(f["name"])
                    for f in (x.get("fields") or [])
                    if isinstance(f, dict) and f.get("required") and f.get("name")
                ]
                fetched[str(x["key"])] = {
                    "label": str(x.get("label", x["key"])),
                    "required": required,
                }
        if fetched:
            _TYPE_REGISTRY = fetched
    return _TYPE_REGISTRY or {}


# -- auth / connection -------------------------------------------------------


@mcp.tool()
def whoami() -> Dict[str, Any]:
    """Check the Flowsint connection and show the logged-in account.

    Performs login if needed and returns the profile from GET /api/auth/me.
    Use this first to verify FLOWSINT_BASE_URL and credentials are correct.
    FLOWSINT_USERNAME must be the account's registration EMAIL (the API
    authenticates against Profile.email, not a username).
    """
    me = _get_client().get("/api/auth/me")
    if isinstance(me, dict):
        return _pick(me, ["id", "email", "username", "name", "created_at"])
    return {"profile": me}


# -- investigations ----------------------------------------------------------


@mcp.tool()
def list_investigations() -> Dict[str, Any]:
    """List investigations the account can access (id, name, role, status)."""
    data = _get_client().get("/api/investigations")
    items = [_pick(x, ["id", "name", "description", "status", "current_user_role", "updated_at"]) for x in data]
    return _cap(items, 50)


@mcp.tool()
def create_investigation(name: str, description: str = "") -> Dict[str, Any]:
    """Create a new investigation. Returns its id, needed for create_sketch.

    Both investigations and sketches take their display field as `name`
    (the wrapper maps it to the upstream `title` for sketches).
    """
    return _pick(
        _get_client().post("/api/investigations/create", json={"name": name, "description": description}),
        ["id", "name", "description", "status", "current_user_role"],
    )


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))
def delete_investigation(investigation_id: str) -> Dict[str, Any]:
    """DESTRUCTIVE: delete an investigation INCLUDING all its sketches,
    analyses and graph data (permanent: Neo4j cleanup + DB cascade, not a
    soft delete). Requires OWNER role, plain editor/admin is not enough.

    investigation_id comes from list_investigations. Use sparingly; prefer
    delete_nodes/delete_relations to clean up single sketches.
    """
    _get_client().request("DELETE", f"/api/investigations/{investigation_id}")
    return {"status": "investigation deleted", "investigation_id": investigation_id}


# -- sketches ----------------------------------------------------------------


@mcp.tool()
def list_sketches(investigation_id: Optional[str] = None) -> Dict[str, Any]:
    """List sketches, optionally only those of one investigation.

    Sketch display field is `name` (upstream calls it `title`).
    """
    client = _get_client()
    if investigation_id:
        data = client.get(f"/api/investigations/{investigation_id}/sketches")
    else:
        data = client.get("/api/sketches")
    items = [_sketch_view(_pick(x, ["id", "title", "description", "investigation_id", "updated_at"])) for x in data]
    return _cap(items, 50)


@mcp.tool()
def create_sketch(name: str, investigation_id: str, description: str = "") -> Dict[str, Any]:
    """Create a sketch (graph workspace) inside an investigation.

    investigation_id must come from list_investigations or create_investigation.
    The display field is `name` here, like for investigations (the wrapper
    maps it to the upstream `title` field).
    """
    result = _get_client().post(
        "/api/sketches/create",
        json={"title": name, "description": description, "investigation_id": investigation_id},
    )
    return _sketch_view(_pick(result, ["id", "title", "description", "investigation_id"]))


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))
def delete_sketch(sketch_id: str) -> Dict[str, Any]:
    """DESTRUCTIVE: delete a sketch including its whole graph (permanent:
    DB row cascade plus Neo4j graph cleanup).

    sketch_id comes from list_sketches. The parent investigation stays.
    Prefer delete_nodes/delete_relations to empty a sketch instead.
    """
    _get_client().request("DELETE", f"/api/sketches/{sketch_id}")
    return {"status": "sketch deleted", "sketch_id": sketch_id}


# -- graph --------------------------------------------------------------------


@mcp.tool()
def add_node(
    sketch_id: str,
    node_type: str,
    value: str,
    properties: Optional[Dict[str, Any]] = None,
    x: float = 100.0,
    y: float = 100.0,
) -> Dict[str, Any]:
    """Add an entity node (IOC) to a sketch graph.

    node_type must be a canonical Flowsint type key — lowercase, e.g. ip,
    domain, email, website, organization, username, asn, cidr, dnsrecord,
    phrase (see list_node_types; PascalCase like Ip/Domain is auto-normalized,
    unknown types are rejected with the valid list). Upstream stores the type
    unvalidated, and the UI only renders icons for canonical keys — that is
    why validation happens here. NOTE: enricher categories (list_enrichers)
    are a DIFFERENT namespace (PascalCase) — do not mix them up.

    `value` is stored in the type's single required field (ip->address,
    domain->domain, malware->name, …). Types with several required fields
    (dnsrecord, location, message, …) or custom types need them passed via
    `properties` — the tool refuses instead of creating a node that upstream
    cannot deserialize, which would break the ENTIRE sketch graph (HTTP 500
    on get_graph). It also read-back-checks each added node and reports a
    repair hint if it fails. Returns the upstream envelope
    {"status": "node added", "node": {...}} — the node's id is in `node.id`,
    needed for add_relation and launch_enricher.

    Note: the backend assigns node ids itself (Neo4j element ids, format
    "4:<sketch-uuid>:<n>", MERGE on type+label+sketch); they are only stable
    for the current graph, so re-read get_graph after enricher runs or rebuilds.
    Older graphs may still contain PascalCase nodes (e.g. "Ip") from before
    this validation — MERGE matches on type+label, so adding the canonical
    type for the same label creates a second node; delete_nodes the legacy one.
    """
    canonical = node_type.strip().lower()
    try:
        registry = _node_type_registry()
    except FlowsintError:
        registry = {}
    if not registry:
        # Registry unreachable or empty — fall back to the built-in type set
        # with the static REQUIRED_FIELDS map so common types still work
        # (deliberately uncached: next call retries the live registry).
        registry = {k: {"label": k, "required": []} for k in REQUIRED_FIELDS}
    if canonical not in registry:
        raise FlowsintError(
            f"Unknown node_type {node_type!r}. Canonical keys are: "
            f"{sorted(registry)}. Use list_node_types for the current registry "
            "(custom types included); node types are lowercase, enricher "
            "categories are a different namespace."
        )
    required = registry[canonical].get("required") or REQUIRED_FIELDS.get(canonical, [])
    # `or` also re-applies the static map when the live registry reports no
    # required fields — deliberate fail-safe: over-demanding beats corrupting
    # the sketch graph if upstream flags go stale.
    props: Dict[str, Any] = dict(properties or {})
    missing = [f for f in required if f not in props]
    if len(missing) == 1:
        # Single required field (the common case: ip->address, malware->name,
        # …): fill it from `value`, wrapped for nested-model fields.
        field = missing[0]
        nested = NESTED_REQUIRED.get(canonical, {}).get(field)
        props[field] = {nested: value} if nested else value
    elif len(missing) > 1:
        raise FlowsintError(
            f"node_type {canonical!r} requires fields {missing} that cannot all "
            f"come from a single value — pass them via `properties`, e.g. "
            f"properties={{{missing[0]!r}: {value!r}, ...rest}}. "
            "Creating the node without required fields would break graph "
            "deserialization for the whole sketch (upstream HTTP 500)."
        )
    payload: Dict[str, Any] = {
        # GraphNode.id is a REQUIRED key in the upstream Pydantic model
        # (Optional[str] without default) — omitting it 422s; null is valid.
        # Neo4j assigns the real element id via MERGE/elementId() regardless.
        "id": None,
        "nodeLabel": value,
        "nodeType": canonical,
        "nodeProperties": props,
        "nodeMetadata": {},
        "x": x,
        "y": y,
    }
    client = _get_client()
    result = client.post(f"/api/sketches/{sketch_id}/nodes/add", json=payload)
    # Read-back guard: upstream only fails when the stored node cannot be
    # deserialized (missing required fields) — by then the WHOLE sketch's
    # /graph breaks with 500, so surface it here with a repair hint.
    node = result.get("node") if isinstance(result, dict) else None
    node_id = node.get("id") if isinstance(node, dict) else None
    if node_id:
        try:
            client.get(f"/api/sketches/{sketch_id}/nodes/{node_id}")
        except FlowsintAPIError as exc:
            raise FlowsintError(
                f"Node was added but failed read-back ({exc}). The sketch may "
                f"not deserialize — repair it via PUT /api/sketches/{sketch_id}/"
                f"nodes/edit (set the missing fields in nodeProperties) or "
                f"delete_nodes([{node_id!r}])."
            ) from exc
    return result


@mcp.tool()
def list_node_types(refresh: bool = False) -> Dict[str, Any]:
    """List canonical node types (the ontology for add_node's node_type).

    Keys are the canonical lowercase types stored in the graph (ip, domain,
    email, …) including published custom types; `label` is display-only and
    `required_fields` lists the properties add_node must ensure — a lone
    required field is auto-filled from `value`, multi-required types need
    explicit `properties`. Set refresh=true to re-read the registry (e.g.
    after adding a custom type).
    """
    registry = _node_type_registry(refresh=refresh)
    items = [
        {
            "key": k,
            "label": v.get("label", k),
            "required_fields": v.get("required") or REQUIRED_FIELDS.get(k, []),
        }
        for k, v in sorted(registry.items())
    ]
    return _cap(items, 100)


# Valid custom-type category values. Upstream places published custom types
# by matching category against the category definitions' `type` field —
# which is INCONSISTENT upstream: global/person/organization have no
# suffix there (their *_category spellings are only the UI `key`), the
# others carry it. Any value outside this list stores fine but keeps the
# type invisible in GET /api/types (verified live + against upstream main).
CUSTOM_TYPE_CATEGORIES = [
    "global", "person", "organization",
    "contact_category", "network_category", "security_category",
    "files_category", "financial_category", "leak_category",
    "crypto_category", "custom_types_category",
]


def _custom_type_view(item: Dict[str, Any]) -> Dict[str, Any]:
    return _pick(
        item,
        ["id", "name", "status", "category", "color", "icon", "checksum", "description"],
    )


@mcp.tool()
def list_custom_types(status: Optional[str] = None) -> Dict[str, Any]:
    """List custom entity types (id, name, status, category, checksum).

    status filter: draft | published | archived (omit for all). Only
    published types show up in list_node_types/add_node.
    """
    if status is not None and status not in ("draft", "published", "archived"):
        raise FlowsintError(f"status must be draft|published|archived, got {status!r}.")
    params = {"status": status} if status else None
    data = _get_client().get("/api/custom-types", params=params)
    return _cap([_custom_type_view(x) for x in data if isinstance(x, dict)], 100)


def _check_schema_shape(schema: Any, where: str) -> None:
    """Reject non-JSON-Schema shapes: upstream 1.2.14 only checks that the
    body is JSON, a flat {"field": {...}} schema stores fine but is silently
    discarded (required_fields ends up empty, validation still passes)."""
    if (
        not isinstance(schema, dict)
        or schema.get("type") != "object"
        or ("properties" not in schema and "required" not in schema)
    ):
        raise FlowsintError(
            f"{where}: schema must be a JSON Schema object like "
            '{"type": "object", "properties": {"field": {"type": "string"}}, '
            f'"required": ["field"]}}. Flowsint 1.2.14 silently discards flat '
            '{"field": {...} } shapes (required_fields ends up empty and '
            "validate_custom_type passes anything) — verified live 11.12."
        )


@mcp.tool()
def create_custom_type(
    name: str,
    schema: Dict[str, Any],
    description: Optional[str] = None,
    status: str = "draft",
    category: str = "custom_types_category",
) -> Dict[str, Any]:
    """Create a custom entity type from a JSON-Schema definition.

    `schema` is a JSON Schema object (`{"type":"object","properties":{…},
    "required":[…]}`) — the wrapper rejects flat `{"field":{…}}` shapes
    because upstream 1.2.14 only checks JSON syntax and silently discards
    them (required_fields ends up empty, validation passes anything).
    Lands as `status="draft"`; a type is only
    usable via add_node once `published` (use update_custom_type).
    `category` MUST be one of: global, person, organization,
    contact_category, network_category, security_category, files_category,
    financial_category, leak_category, crypto_category,
    custom_types_category — any other value stores fine but hides the type
    from /api/types forever (upstream does not validate it; verified
    live). Use a single-word PascalCase name (`FirewallRule`): upstream
    1.2.14 silently strips whitespace from type names on save, so spaced
    names become hidden renames later (see update_custom_type). color/icon
    cannot be set here (upstream create drops them) — set them via
    update_custom_type. After publishing, call list_node_types(refresh=true)
    to pick it up.
    """
    if status not in ("draft", "published", "archived"):
        raise FlowsintError(f"status must be draft|published|archived, got {status!r}.")
    if category not in CUSTOM_TYPE_CATEGORIES:
        raise FlowsintError(
            f"Unknown category {category!r}. Valid: {CUSTOM_TYPE_CATEGORIES}. "
            "Anything else stores the type but hides it from /api/types."
        )
    _check_schema_shape(schema, "create_custom_type")
    body: Dict[str, Any] = {
        "name": name,
        # upstream CustomTypeCreate uses alias "schema" for json_schema
        "schema": schema,
        "status": status,
        "category": category,
    }
    if description is not None:
        body["description"] = description
    return _custom_type_view(_get_client().post("/api/custom-types", json=body))


def _custom_type_usage(name: str) -> List[Dict[str, Any]]:
    """Sketches holding nodes of this custom type (name -> nodeType string,
    matched case-insensitively like upstream's type resolution).

    Tolerates sketches whose /graph already 500s (the exact broken state
    this scan describes) — they are reported via graph_error instead of
    killing the guard message. A malformed sketches list yields an
    explicit unknown entry so callers fail closed, never a false clean
    bill. Result is capped; `usage_total`-style counts stay in messages.
    """
    needle = name.strip().lower()
    sketches = _get_client().get("/api/sketches")
    if not isinstance(sketches, list):
        return [{"sketch_scan": "unknown — unexpected /api/sketches response"}]
    hits: List[Dict[str, Any]] = []
    for s in sketches:
        sid = s.get("id") if isinstance(s, dict) else None
        if not sid:
            continue
        try:
            data = _get_client().get(f"/api/sketches/{sid}/graph")
        except FlowsintAPIError as exc:
            hits.append({"sketch_id": sid, "graph_error": f"/graph currently fails ({exc})"})
            continue
        nodes = (data.get("nds") or data.get("nodes") or []) if isinstance(data, dict) else []
        count = sum(
            1 for n in nodes
            if isinstance(n, dict) and str(n.get("nodeType", "")).strip().lower() == needle
        )
        if count:
            hits.append({
                "sketch_id": sid,
                "sketch": s.get("title") or s.get("name"),
                "nodes_of_type": count,
            })
    return hits[:10]


@mcp.tool()
def update_custom_type(
    custom_type_id: str,
    name: Optional[str] = None,
    schema: Optional[Dict[str, Any]] = None,
    description: Optional[str] = None,
    status: Optional[str] = None,
    category: Optional[str] = None,
    color: Optional[str] = None,
    icon: Optional[str] = None,
) -> Dict[str, Any]:
    """Update a custom type; only the fields you pass change.

    Main use: flip status draft->published to make a type usable in
    add_node, and fix `category` (must be one of CUSTOM_TYPE_CATEGORIES —
    a wrong category is the known way types vanish from /api/types).
    After publishing/repairing, list_node_types(refresh=true).

    RENAMES ARE BLOCKED (Flowsint 1.2.14 bug): node types resolve by
    name string only, no referential check — renaming orphans every
    existing node of the type and every affected sketch then 500s on
    get_graph. To rename, use the safe recipe: create_custom_type under
    the new name -> migrate nodes via update_node/PUT nodes/edit ->
    delete_custom_type the old one once empty. Type names must be a
    single word (upstream strips whitespace on save — a hidden rename).
    """
    if status is not None and status not in ("draft", "published", "archived"):
        raise FlowsintError(f"status must be draft|published|archived, got {status!r}.")
    if schema is not None:
        _check_schema_shape(schema, "update_custom_type")
    if category is not None and category not in CUSTOM_TYPE_CATEGORIES:
        raise FlowsintError(
            f"Unknown category {category!r}. Valid: {CUSTOM_TYPE_CATEGORIES}."
        )
    current = _get_client().get(f"/api/custom-types/{custom_type_id}")
    current_name = str(current.get("name", "")) if isinstance(current, dict) else ""
    warning = None
    if name is not None:
        if any(c.isspace() for c in name):
            raise FlowsintError(
                f"Type name {name!r} contains whitespace. Flowsint 1.2.14 strips "
                "whitespace from type names on save (hidden rename) — use a "
                "single-word name like 'FirewallRule'."
            )
        if name.strip().lower() != current_name.strip().lower():
            usage = _custom_type_usage(current_name)
            raise FlowsintError(
                f"Renaming custom type {current_name!r} -> {name!r} is blocked: "
                "Flowsint 1.2.14 resolves node types by name string only, with "
                "no referential check — a rename orphans every existing node of "
                "the type and each affected sketch answers HTTP 500 on get_graph. "
                f"Blast radius: {usage if usage else 'no nodes of this type found in current sketches'}. "
                "Safe rename recipe: create_custom_type under the new name -> "
                "publish it (update_custom_type status='published') -> migrate "
                "nodes via update_node (PUT nodes/edit, also rewrite "
                "nodeProperties to the new schema) -> delete_custom_type the "
                "old one once it has no nodes left."
            )
        if name != current_name:
            warning = (
                f"Sent name {name!r} differs from stored {current_name!r} only by "
                "case; upstream lowercases for resolution, verify with "
                "list_node_types(refresh=true)."
            )
    elif any(c.isspace() for c in current_name):
        warning = (
            f"Stored type name {current_name!r} contains whitespace: Flowsint "
            "1.2.14 strips whitespace on EVERY save — this fields-only update is "
            "itself a hidden rename and will orphan existing nodes (affected "
            "sketches 500 on get_graph). Safe path: delete/migrate the type's "
            "nodes first (delete_nodes), then fix via the rename recipe "
            "(new single-word type + nodes/edit migration), or accept the "
            "rebuild. Blast radius of the implicit rename: "
            f"{_custom_type_usage(current_name)}."
        )
    body: Dict[str, Any] = {}
    if name is not None:
        body["name"] = name
    if schema is not None:
        body["schema"] = schema
    if description is not None:
        body["description"] = description
    if status is not None:
        body["status"] = status
    if category is not None:
        body["category"] = category
    if color is not None:
        body["color"] = color
    if icon is not None:
        body["icon"] = icon
    if not body:
        raise FlowsintError("pass at least one field to change.")
    result = _custom_type_view(
        _get_client().request("PUT", f"/api/custom-types/{custom_type_id}", json=body)
    )
    if warning:
        result["warning"] = warning
    return result


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))
def delete_custom_type(custom_type_id: str) -> Dict[str, Any]:
    """DESTRUCTIVE: delete a custom entity type (upstream hard delete, 204).

    Blocked while nodes of the type exist: Flowsint 1.2.14 deletes without
    any referential check, and every sketch holding such nodes then 500s
    on get_graph (unresolvable nodes). The guard reports the blast radius
    (sketch ids + node counts). Safe order: delete_nodes those nodes (or
    migrate them via update_node) -> then delete the type; or keep it
    with update_custom_type status="archived".
    """
    current = _get_client().get(f"/api/custom-types/{custom_type_id}")
    current_name = str(current.get("name", "")) if isinstance(current, dict) else ""
    usage = _custom_type_usage(current_name)
    if usage:
        raise FlowsintError(
            f"Custom type {current_name!r} is in use — delete blocked "
            f"(Flowsint 1.2.14 has no referential check; deleting it 500s every "
            f"affected sketch's /graph). Blast radius: {usage}. Delete or "
            "migrate those nodes first (delete_nodes / update_node), or "
            "archive instead (update_custom_type status='archived')."
        )
    _get_client().request("DELETE", f"/api/custom-types/{custom_type_id}")
    return {"status": "custom type deleted", "custom_type_id": custom_type_id}


@mcp.tool()
def validate_custom_type(custom_type_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Dry-run: validate a node-properties payload against a custom type.

    Returns {valid: bool, errors: [...]}. Upstream has no schema-only
    dry-run endpoint — schemas are validated on create/update (400 there);
    this checks a concrete payload against an existing type, e.g. before
    add_node. custom_type_id comes from list_custom_types.
    """
    return _get_client().post(
        f"/api/custom-types/{custom_type_id}/validate", json={"payload": payload}
    )


@mcp.tool()
def add_relation(
    sketch_id: str,
    source_id: str,
    target_id: str,
    label: str = "RELATED_TO",
    relation_type: str = "one-way",
) -> Dict[str, Any]:
    """Connect two existing nodes in a sketch.

    source_id/target_id are node ids from add_node or get_graph.
    relation_type: "one-way" or "two-way". label is free text
    (e.g. "RESOLVES_TO", "HOSTS", "OWNED_BY").
    """
    if relation_type not in ("one-way", "two-way"):
        raise FlowsintError(f'relation_type must be "one-way" or "two-way", got {relation_type!r}.')
    return _get_client().post(
        f"/api/sketches/{sketch_id}/relations/add",
        json={"source": source_id, "target": target_id, "type": relation_type, "label": label},
    )


# GraphNode top-level fields (everything else in `updates` is a node
# property and must be sent under nodeProperties — upstream flattens
# updates and does `SET n += $props`, so a bare property key lands as a
# junk top-level Neo4j property that nothing reads (silent no-op,
# verified live 11.12.). nodeMetadata is top-level but excluded from
# read-back comparison: flatten merges its dot-keys partially, so a
# partial metadata update would false-alarm against the stored dict.)
GRAPH_NODE_TOP_LEVEL_KEYS = {
    "nodeLabel", "nodeType", "nodeColor", "nodeSize", "nodeIcon",
    "nodeImage", "nodeFlag", "nodeShape", "nodeMetadata", "nodeProperties",
    "x", "y",
}
GRAPH_NODE_PROTECTED_KEYS = {"id", "sketch_id", "created_at", "deleted_at"}


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
def update_node(sketch_id: str, node_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
    """Update fields of an existing node (merge-semantics, not a replace).

    node_id is a Neo4j element id from get_graph/add_node. `updates` is
    merged into the stored node — typical uses: `note` (evidence + UTC
    timestamp + verdict), `nodeColor` (hex like "#e5484d"), x/y position,
    or repairing `nodeProperties`/`nodeType` on nodes that break graph
    deserialization. Bare property keys (note, name, asn, …) are routed
    into `nodeProperties` for you — sending them raw upstream lands them
    as unread junk top-level properties (silent no-op, fixed here).
    Upstream merges flattened dot-keys, so only the nodeProperties keys
    you send change (partial merge is fine). Display name is `nodeLabel`
    (alias `label`). After the write the tool reads the node back and adds
    a `warning` if values did not land or the node no longer deserializes.
    When changing `nodeType`, verify with
    get_graph afterwards — an unknown type writes fine but
    breaks graph deserialization.
    """
    if not updates:
        raise FlowsintError("updates must not be empty — pass the fields to change.")
    if "label" in updates:
        if "nodeLabel" in updates:
            raise FlowsintError("pass either label or nodeLabel, not both — same field (display name).")
        updates = {**{k: v for k, v in updates.items() if k != "label"}, "nodeLabel": updates["label"]}
    top: Dict[str, Any] = {}
    props: Dict[str, Any] = {}
    for key, value in updates.items():
        if key in GRAPH_NODE_PROTECTED_KEYS:
            raise FlowsintError(
                f"updates must not contain {key!r} — node identity and bookkeeping "
                "fields (id, sketch_id, created_at, deleted_at) are upstream-managed."
            )
        if key in GRAPH_NODE_TOP_LEVEL_KEYS:
            top[key] = value
        else:
            props[key] = value
    explicit = top.get("nodeProperties")
    if explicit is not None and not isinstance(explicit, dict):
        raise FlowsintError(
            "nodeProperties must be an object — pass the property keys to merge."
        )
    if props:
        top["nodeProperties"] = {**props, **(explicit or {})}
    client = _get_client()
    result = client.request(
        "PUT",
        f"/api/sketches/{sketch_id}/nodes/edit",
        json={"nodeId": node_id, "updates": top},
    )
    # Read-back guard (vault 11.12.): upstream updates can silently no-op or
    # break node deserialization while returning "node updated" — verify the
    # sent values actually landed and warn otherwise.
    warning = None
    try:
        rb = client.get(f"/api/sketches/{sketch_id}/nodes/{node_id}")
        nodes = rb.get("nds") if isinstance(rb, dict) else None
        node = next(
            (n for n in (nodes or []) if isinstance(n, dict) and n.get("id") == node_id),
            None,
        )
        if node is None:
            warning = (
                f"Update reported success but node {node_id!r} was not found on "
                "read-back — check get_graph; the sketch may not deserialize."
            )
        else:
            rb_props = node.get("nodeProperties") or {}
            mismatched = [
                k for k, v in top.items()
                if k not in ("nodeProperties", "nodeMetadata") and node.get(k) != v
            ] + [
                f"nodeProperties.{k}"
                for k, v in (top.get("nodeProperties") or {}).items()
                if rb_props.get(k) != v
            ]
            if mismatched:
                warning = (
                    f"Update reported success but these fields did NOT land: "
                    f"{mismatched}. Upstream merge semantics are quirky — re-check "
                    "with get_graph(include_properties=true)."
                )
    except FlowsintError as exc:  # covers API errors AND timeouts/transport failures
        warning = (
            f"Update sent but read-back failed ({exc}) — the node may no longer "
            "deserialize (broken nodeType/nodeProperties); check get_graph and "
            "repair via update_node or delete_nodes."
        )
    if warning and isinstance(result, dict):
        result["warning"] = warning
    return result


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))
def delete_nodes(sketch_id: str, node_ids: List[str]) -> Dict[str, Any]:
    """DESTRUCTIVE: delete nodes (and their edges) from a sketch graph.

    node_ids are Neo4j element ids from get_graph/add_node. Use this to clean
    up duplicates from test runs. Upstream soft-deletes (deleted_at flag):
    nodes and their edges disappear from the graph but are not purged.
    """
    if not node_ids:
        raise FlowsintError("node_ids must not be empty — pass ids from get_graph.")
    return _get_client().request("DELETE", f"/api/sketches/{sketch_id}/nodes", json={"nodeIds": node_ids})


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True))
def delete_relations(sketch_id: str, relation_ids: List[str]) -> Dict[str, Any]:
    """DESTRUCTIVE: delete relations (edges) from a sketch graph.

    relation_ids are edge ids from get_graph (the `id` field of edges).
    Nodes stay; only the connections are removed (soft delete via
    deleted_at flag).
    """
    if not relation_ids:
        raise FlowsintError("relation_ids must not be empty — pass edge ids from get_graph.")
    return _get_client().request("DELETE", f"/api/sketches/{sketch_id}/relationships", json={"relationshipIds": relation_ids})


def _graph_window(
    items: List[Dict[str, Any]],
    *,
    offset: int,
    limit: Optional[int],
    default_limit: int,
    name: str,
) -> Tuple[List[Dict[str, Any]], Optional[int], Optional[str]]:
    """Page a node/edge list: returns (page, next_offset, warning).

    `next_offset` is None on the last page — the caller then knows the list it
    holds is complete. Oversized limits are clamped and REPORTED (never
    silently), so the compacted-list contract stays honest.
    """
    if offset < 0:
        raise FlowsintError(f"{name}: offset must be >= 0, got {offset}.")
    if limit is not None and limit < 1:
        raise FlowsintError(
            f"{name}: limit must be >= 1 (omit it for the default {default_limit}), got {limit}."
        )
    effective = default_limit if limit is None else limit
    warning: Optional[str] = None
    if effective > GRAPH_PAGE_MAX:
        warning = (
            f"{name}: limit {effective} clamped to the page ceiling {GRAPH_PAGE_MAX}; "
            f"continue with offset={offset + GRAPH_PAGE_MAX} to get the rest."
        )
        effective = GRAPH_PAGE_MAX
    page = items[offset:offset + effective]
    if warning is None and items and offset >= len(items):
        warning = f"{name}: offset {offset} is past the last of {len(items)} items — empty page."
    nxt = offset + len(page)
    return page, (nxt if nxt < len(items) else None), warning


@mcp.tool()
def get_graph(
    sketch_id: str,
    include_properties: bool = False,
    limit: Optional[int] = None,
    offset: int = 0,
    edge_limit: Optional[int] = None,
    edge_offset: int = 0,
    node_type: Optional[str] = None,
    label_contains: Optional[str] = None,
    node_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Read a sketch graph in compact form: nodes (id/label/type/color) and
    edges (id/source/target/label). `nodeColor` appears when set via
    update_node, so color schemes are verifiable through MCP. Set
    include_properties=true for full node data (properties, size/icon/shape,
    position).

    Nothing is silently dropped — graphs are PAGED. `node_count`/`edge_count`
    are the real (post-filter) totals, `nodes_truncated`/`edges_truncated`
    say the page is not the end, and `next_offset`/`next_edge_offset` give the
    offset to call again with (None = you have everything). Page sizes: 150
    nodes / 400 edges by default, raise them with `limit`/`edge_limit`
    (ceiling 1000 — larger requests are clamped and reported in `warning`);
    `offset`/`edge_offset` skip items.

    Filters narrow the NODE set before paging: `node_type` (exact,
    case-insensitive — "ip" matches the stored "Ip"), `label_contains`
    (case-insensitive substring of nodeLabel), `node_ids` (element ids). With
    any filter active, edges are scoped to those touching a matching node and
    the unfiltered graph size is reported as `total_nodes`/`total_edges`.
    To inspect one specific node of a large sketch (its nodeIcon, nodeColor,
    note, nodeProperties), use `node_ids=[...]` with `include_properties=true`
    — paging alone would make recently created nodes unreachable. A blank
    `node_type`/`label_contains` means "no filter"; an empty `node_ids` list
    is rejected rather than silently returning everything.
    """
    data = _get_client().get(f"/api/sketches/{sketch_id}/graph")
    if not isinstance(data, dict):
        return _cap(data, MAX_GRAPH_NODES)
    # Upstream sketch_service.get_graph returns {"nds": [...], "rls": [...]}
    # (not nodes/edges); accept both spellings defensively.
    nodes = data.get("nds") or data.get("nodes") or []
    edges = data.get("rls") or data.get("edges") or []
    # nodeColor/size/icon/... are top-level GraphNode fields upstream
    # (neo4j_dict_to_graph_node), NOT inside nodeProperties.
    node_view = [
        _pick(
            n,
            ["id", "nodeLabel", "nodeType", "nodeColor", "nodeSize", "nodeIcon",
             "nodeShape", "nodeFlag", "nodeImage", "x", "y", "nodeProperties"]
            if include_properties
            else ["id", "nodeLabel", "nodeType", "nodeColor"],
        )
        for n in nodes
    ]
    edge_view = [_pick(e, ["id", "source", "target", "label"]) for e in edges]

    total_nodes, total_edges = len(node_view), len(edge_view)
    applied: Dict[str, Any] = {}
    if node_ids is not None:
        if not node_ids:
            raise FlowsintError(
                "node_ids is empty — omit it to read the whole graph, or pass ids from get_graph."
            )
        wanted = {str(i) for i in node_ids}
        node_view = [n for n in node_view if str(n.get("id")) in wanted]
        applied["node_ids"] = len(wanted)
    if node_type and node_type.strip():
        needle = node_type.strip().casefold()
        node_view = [
            n for n in node_view if str(n.get("nodeType", "")).strip().casefold() == needle
        ]
        applied["node_type"] = node_type
    if label_contains and label_contains.strip():
        needle = label_contains.strip().casefold()
        node_view = [n for n in node_view if needle in str(n.get("nodeLabel", "")).casefold()]
        applied["label_contains"] = label_contains
    if applied:
        matched = {str(n.get("id")) for n in node_view}
        edge_view = [
            e for e in edge_view
            if str(e.get("source")) in matched or str(e.get("target")) in matched
        ]

    node_page, next_offset, warn_nodes = _graph_window(
        node_view, offset=offset, limit=limit, default_limit=MAX_GRAPH_NODES, name="nodes"
    )
    edge_page, next_edge_offset, warn_edges = _graph_window(
        edge_view, offset=edge_offset, limit=edge_limit, default_limit=MAX_GRAPH_EDGES, name="edges"
    )
    out: Dict[str, Any] = {
        "node_count": len(node_view),
        "edge_count": len(edge_view),
        "nodes_truncated": next_offset is not None,
        "edges_truncated": next_edge_offset is not None,
        "offset": offset,
        "next_offset": next_offset,
        "edge_offset": edge_offset,
        "next_edge_offset": next_edge_offset,
        "nodes": node_page,
        "edges": edge_page,
    }
    if applied:
        out["filters"] = applied
        out["total_nodes"] = total_nodes
        out["total_edges"] = total_edges
    warnings = [w for w in (warn_nodes, warn_edges) if w]
    if warnings:
        out["warning"] = "; ".join(warnings)
    return out


# -- enrichers / flows ---------------------------------------------------------


@mcp.tool()
def list_enrichers(category: Optional[str] = None) -> Dict[str, Any]:
    """List available enrichers: name, category, description, inputs/outputs.

    Use the `name` for launch_enricher. The category filter is applied
    case-insensitively (upstream categories are inconsistently cased, e.g.
    "Ip" vs "IP"). Entries flagged `test_artifact` are dummy/transform
    enrichers with no real OSINT data source.
    """
    client = _get_client()
    data = client.get("/api/enrichers")
    if category:
        needle = category.casefold()
        data = [x for x in data if isinstance(x, dict) and str(x.get("category", "")).casefold() == needle]
    items = [_pick(x, ["name", "category", "description", "inputs", "outputs", "required_params"]) for x in data]
    for item in items:
        if "dummy" in str(item.get("name", "")).lower():
            item["test_artifact"] = True
    return _cap(items, 100)


@mcp.tool()
def launch_enricher(
    enricher_name: str,
    sketch_id: str,
    node_ids: List[str],
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run an enricher on specific nodes of a sketch. Returns a task id.

    COSTLY / OPSEC-SENSITIVE: the enricher performs OUTBOUND requests to
    third-party and target-controlled infrastructure (DNS lookups, WHOIS,
    HTTP fetches, breach APIs). The queried party may log the request source.
    Only run this when actively investigating and after considering
    operational security. Results are written into the sketch graph;
    follow up with get_scan_status(task id), get_sketch_logs and get_graph.

    enricher_name comes from list_enrichers; node_ids from add_node/get_graph;
    params are the enricher-specific parameters shown by list_enrichers.
    """
    if not node_ids:
        raise FlowsintError("node_ids must not be empty — pick at least one node from get_graph/add_node.")
    return _get_client().post(
        f"/api/enrichers/{enricher_name}/launch",
        json={"node_ids": node_ids, "sketch_id": sketch_id, "params": params or {}},
        timeout=LAUNCH_TIMEOUT,
    )


@mcp.tool()
def run_flow(
    sketch_id: str,
    flow_id: Optional[str] = None,
    node_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Launch a saved enrichment flow on nodes of a sketch, or list flows.

    COSTLY / OPSEC-SENSITIVE: flows chain multiple enrichers and perform
    OUTBOUND requests to third-party and target-controlled infrastructure.
    Consider operational security before launching.

    Without flow_id this lists available flows (id, name, description) so you
    can pick one. With flow_id (+ node_ids) it launches the flow and returns
    a task id; watch progress via get_scan_status and get_sketch_logs.
    """
    client = _get_client()
    if not flow_id:
        data = client.get("/api/flows")
        items = [_pick(x, ["id", "name", "description", "category"]) for x in data]
        return {"note": "Pass flow_id (and node_ids) to launch one of these.", **_cap(items, 50)}
    if not node_ids:
        raise FlowsintError("node_ids must not be empty when launching a flow — get ids from get_graph/add_node.")
    return client.post(
        f"/api/flows/{flow_id}/launch",
        json={"node_ids": node_ids, "sketch_id": sketch_id},
        timeout=LAUNCH_TIMEOUT,
    )


@mcp.tool()
def get_sketch_logs(sketch_id: str, limit: int = 50) -> Dict[str, Any]:
    """Read recent enricher/flow log entries for a sketch (newest work first).

    Entries carry {id, created_at, type (INFO/WARNING/SUCCESS/FAILED/…),
    payload (the log content, e.g. enricher findings)}. Long payloads are
    truncated. Use this after launch_enricher/run_flow; for task state use
    get_scan_status.
    """
    effective_limit = max(1, min(limit, 200))
    data = _get_client().get(
        f"/api/events/sketch/{sketch_id}/logs", params={"limit": effective_limit}
    )
    if not isinstance(data, list):
        return _cap(data, effective_limit)
    items = [_pick(x, ["id", "created_at", "type", "payload", "content"]) for x in data]
    for item in items:
        for key in ("payload", "content"):
            if key in item:
                item[key] = _truncate_any(item[key])
    return _cap(items, effective_limit)


@mcp.tool()
def get_scan_status(scan_id: Optional[str] = None, sketch_id: Optional[str] = None) -> Dict[str, Any]:
    """Check enricher/flow task status (the scan record behind a launch).

    Pass scan_id = the task id returned by launch_enricher/run_flow for one
    task, or sketch_id to list all scans of a sketch (scan_id wins if both are
    given). status transitions: PENDING -> RUNNING -> COMPLETED / FAILED.
    CAVEAT: COMPLETED means the task ran to the end, NOT that every enricher
    step succeeded — enricher-internal failures (e.g. missing vault secrets)
    surface only as FAILED entries in get_sketch_logs. Always check the logs
    for FAILED before trusting scan results.
    """
    client = _get_client()
    if scan_id:
        data = client.get(f"/api/scans/{scan_id}")
        return _pick(data, ["id", "sketch_id", "status"]) if isinstance(data, dict) else {"scan": data}
    if sketch_id:
        data = client.get(f"/api/scans/sketch/{sketch_id}")
        items = [_pick(x, ["id", "sketch_id", "status"]) for x in data]
        return _cap(items, 50)
    raise FlowsintError("Pass scan_id (task id from launch_enricher/run_flow) or sketch_id.")


def build_server() -> FastMCP:
    load_dotenv()  # picks up .env in the current working directory, if present
    return mcp


def main() -> None:
    build_server().run()  # stdio transport by default - agent clients spawn this as a subprocess


if __name__ == "__main__":
    main()
