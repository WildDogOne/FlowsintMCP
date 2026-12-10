# Flowsint MCP

MCP-Server für die OSINT-Plattform [Flowsint](https://github.com/flowsint/flowsint) —
IOC-Anreicherung (IP → ASN/CIDR/Reverse-DNS, Domain → Subdomains/WHOIS,
Email → Breaches) über eine schlanke, handgeschriebene Tool-Oberfläche
(12 Tools statt 1:1-API-Kopie).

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
| `FLOWSINT_USERNAME` | ja | Email des Flowsint-Accounts |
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
| `list_sketches` / `create_sketch` | Sketches (Graph-Arbeitsbereiche) |
| `add_node` | IOC-Knoten anlegen (Typ + value, z. B. `Domain`/`example.com`) |
| `add_relation` | Knoten verbinden (one-way/two-way, Label) |
| `get_graph` | Graph kompakt lesen (Nodes/Edges, getrimmt) |
| `list_enrichers` | verfügbare Enricher inkl. Inputs/Outputs/Params |
| `launch_enricher` | **teuer/OPSEC**: Enricher startet ausgehende Requests an Ziel-/Dritt-Infrastruktur |
| `run_flow` | **teuer/OPSEC**: Flow (Enricher-Kette) starten; ohne `flow_id` werden Flows gelistet |
| `get_sketch_logs` | Logs nach Enricher/Flow-Launch lesen |

Typischer Triage-Ablauf: `create_investigation` → `create_sketch` →
`add_node` → `launch_enricher` → `get_sketch_logs` → `get_graph`.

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

Hinweise zum Flowsint-Deployment: Im Standard-compose lauscht der
Browser-Proxy (nginx) auf Port 5173 und routet nur `/api/` auf den
API-Container; die API selbst ist an `127.0.0.1:5001` gebunden. nginx lässt
standardmäßig nur `localhost` in der Host-Allowlist zu.

## Sicherheit

- `.env` ist git-ignored — niemals Passwörter committen.
- Passwort und JWT erscheinen in keiner Fehlermeldung und keinem Log.
- `launch_enricher`/`run_flow` erzeugen ausgehende Requests, die die
  angefragte Infrastruktur sehen kann (OPSEC — Tool-Beschreibungen warnen).
