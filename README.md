# Flowsint MCP

MCP-Server für die OSINT-Plattform [Flowsint](https://github.com/flowsint/flowsint) —
IOC-Anreicherung (IP → ASN/CIDR/Reverse-DNS, Domain → Subdomains/WHOIS,
Email → Breaches) über eine schlanke, handgeschriebene Tool-Oberfläche
(24 Tools statt 1:1-API-Kopie).

Endpunkte und Payload-Formate sind gegen den Upstream-Quellcode verifiziert
(`flowsint-api/app/api/routes/`, Graph-Typen in `flowsint-core`,
Entitätstypen in `flowsint-types`).

## Tech

- Python ≥ 3.11, [FastMCP](https://gofastmcp.com) (`fastmcp>=4`), HTTP via `httpx2`
- Auth: OAuth2-Password-Login (`POST /api/auth/token`) mit JWT-Cache und
  Auto-Relogin bei 401
- Fehler: FastAPI-`{detail}`-Meldungen werden lesbar durchgereicht; Timeouts;
  keine Secrets in Logs/Fehlermeldungen
- `.env`-Dateien werden automatisch geladen (`python-dotenv`)

## Setup

```bash
uv sync --extra dev          # installiert inkl. Dev-Extras (pytest)
cp .env.example .env           # Zugangsdaten eintragen ( .env ist git-ignored )
```

Konfiguration über Umgebungsvariablen:

| Variable | Pflicht | Bedeutung |
|---|---|---|
| `FLOWSINT_BASE_URL` | nein (Default `http://localhost:5173`) | Browser-Proxy (nginx) empfohlen; direkte API wäre `http://127.0.0.1:5001` |
| `FLOWSINT_USERNAME` | ja | **Register-E-Mail** des Flowsint-Accounts (API authentifiziert gegen `Profile.email` — ein Username ohne E-Mail scheitert mit „Incorrect email or password") |
| `FLOWSINT_PASSWORD` | ja | Passwort dazu |
| `FLOWSINT_TIMEOUT` | nein (30 s) | HTTP-Timeout; Enricher/Flow-Launch nutzt 120 s |

Ohne laufende Flowsint-Instanz startet der Server trotzdem und liefert die
Tool-Liste; erst Tool-Aufrufe brauchen die API.

Account anlegen: Web-UI der Instanz oder `POST /api/auth/register`
(`{"email": "...", "password": "..."}`) — lokal testen mit:

```bash
uv run python scripts/register_example.py   # registriert nur gegen eine Loopback-Testinstanz
```

## Starten

```bash
uv run flowsint-mcp            # stdio-MCP-Server
```

## Selbsttest

```bash
uv run pytest -q                        # Client-Logik + Tool-End-to-End gegen gemockte API
uv run python scripts/list_tools.py     # Tool-Liste ohne Flowsint-Kontakt
uv run python scripts/smoke_test.py     # echter MCP-Client in-process, whoami gegen gemockte API
```

Mit laufender lokaler Flowsint-Instanz (`http://localhost:5173`) und gesetzten
Credentials prüft `FLOWSINT_SMOKE_LIVE=1 uv run python scripts/smoke_test.py`
zusätzlich den echten Login.

## Tools

| Tool | Zweck |
|---|---|
| `whoami` | Verbindung/Logind prüfen |
| `list_investigations` / `create_investigation` | Investigations verwalten |
| `delete_investigation` | **destruktiv/permanent**: Investigation inkl. aller Sketches löschen (nur Owner) |
| `list_sketches` / `create_sketch` | Sketches (Graph-Arbeitsbereiche); Display-Feld `name` wie bei Investigations |
| `delete_sketch` | **destruktiv/permanent**: Sketch inkl. Graph löschen |
| `add_node` | IOC-Knoten anlegen; `node_type` = kanonischer Lowercase-Key (`ip`, `domain`, …), validiert gegen die Typ-Registry; Pflichtfelder werden aus `value` gefüllt bzw. eingefordert (fehlende Pflichtfelder sprengen sonst den ganzen Sketch) |
| `list_node_types` | kanonische Node-Typen inkl. Custom-Types + Pflichtfelder (Ontologie via `GET /api/types`) |
| `list_custom_types` / `create_custom_type` / `update_custom_type` | Custom-Types verwalten (JSON-Schema-Form erzwungen — flache Schemas verwirft Flowsint 1.2.14 kommentarlos; draft→published schaltet Typ frei; `category`-Guard; **Rename blockiert** — Flowsint-1.2.14-Bug: Name-String-Resolution orphanet Nodes → Sketch-500er) |
| `delete_custom_type` | **destruktiv**: Custom-Type löschen (hart, 204) — Guard blockiert, solange Nodes des Typs existieren (Blast-Radius im Fehler) |
| `validate_custom_type` | Payload-Trockenlauf gegen bestehenden Custom-Type (`{valid, errors}`) |
| `add_relation` | Knoten verbinden (one-way/two-way, Label) |
| `update_node` | Node-Felder merge-update (`note`, `nodeColor`, Position, `nodeProperties`-Reparatur) — nackte Property-Keys werden automatisch unter `nodeProperties` geroutet (upstream sonst Silent no-op), Read-back-Guard meldet nicht-angelandete Werte |
| `delete_nodes` / `delete_relations` | **destruktiv**: Nodes/Edges löschen (Element-IDs aus `get_graph`, Soft-Delete) — z. B. Duplikate aufräumen |
| `get_graph` | Graph kompakt lesen (Nodes/Edges inkl. `nodeColor`); **gepaged statt hart gekappt**: `limit`/`offset` (Nodes) und `edge_limit`/`edge_offset` (Edges), `next_offset`/`next_edge_offset` zeigen den nächsten Aufruf; Filter `node_type`, `label_contains`, `node_ids` (gefilterte Edges = nur die der Treffer; `total_nodes`/`total_edges` = ungefiltert); `include_properties` für Vollständigkeit — gezielter Einzelnode-Les (`node_ids` + `include_properties`) auch in großen Sketches |
| `list_enrichers` | verfügbare Enricher inkl. Inputs/Outputs/Params |
| `launch_enricher` | **teuer/OPSEC**: Enricher startet ausgehende Requests an Ziel-/Dritt-Infrastruktur |
| `run_flow` | **teuer/OPSEC**: Flow (Enricher-Kette) starten; ohne `flow_id` werden Flows gelistet |
| `get_sketch_logs` | Logs nach Enricher/Flow-Launch lesen (Events mit `payload`-Inhalt) |
| `get_scan_status` | Task-Status (`PENDING`/`RUNNING`/`COMPLETED`/`FAILED`) per Task-ID oder pro Sketch — `COMPLETED` heißt nur „Task durchgelaufen", Enricher-Fehler stehen als `FAILED` in den Logs |

Typischer Triage-Ablauf: `create_investigation` → `create_sketch` →
`add_node` → `launch_enricher` → `get_scan_status` → `get_sketch_logs` →
`get_graph`.

## Registrierung beim Agent-Client

### OpenCode — `opencode.json`

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "flowsint": {
      "type": "local",
      "command": ["uv", "run", "--directory", "/pfad/zu/FlowsintMCP", "flowsint-mcp"],
      "environment": {
        "FLOWSINT_BASE_URL": "http://localhost:5173",
        "FLOWSINT_USERNAME": "du@example.com",
        "FLOWSINT_PASSWORD": "DEIN-PASSWORT"
      },
      "enabled": true
    }
  }
}
```

Alternativ kann die `.env` im Projektverzeichnis genutzt und `environment`
weggelassen werden — der Server lädt sie beim Start.

### Claude Desktop — `claude_desktop_config.json`

```json
{
  "mcpServers": {
    "flowsint": {
      "command": "uv",
      "args": ["run", "--directory", "/pfad/zu/FlowsintMCP", "flowsint-mcp"],
      "env": {
        "FLOWSINT_BASE_URL": "http://localhost:5173",
        "FLOWSINT_USERNAME": "du@example.com",
        "FLOWSINT_PASSWORD": "DEIN-PASSWORT"
      }
    }
  }
}
```

Hinweise zum Flowsint-Deployment (im Live-Betrieb verifiziert):

- Im Standard-compose lauscht der Browser-Proxy (nginx) auf Port 5173 und
  routet nur `/api/` auf den API-Container; die API selbst ist an
  `127.0.0.1:5001` gebunden.
- nginx-Host-Allowlist (`flowsint-app/nginx.conf`, `map $http_host
  $is_flowsint_host`) muss den verwendeten Hostnamen enthalten, sonst 403.
- Agent-Sandboxes mit Egress-Proxy/Corporate-DNS: Zielfirewall/Split-DNS und
  `HTTPS_PROXY` können Requests blockieren (502/ProxyError) — ggf. Hosts-Eintrag
  oder Proxy-Allowlist nötig.
- Neo4j hinter dem API-Reapp wirft sporadisch HTTP 500 (`defunct
  connection`) — Request erneut versuchen.

## Sicherheit

- `.env` ist git-ignored — niemals Passwörter committen.
- Passwort und JWT erscheinen in keiner Fehlermeldung und keinem Log.
- `launch_enricher`/`run_flow` erzeugen ausgehende Requests, die die
  angefragte Infrastruktur sehen kann (OPSEC — Tool-Beschreibungen warnen).
