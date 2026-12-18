# GhostCrawl
**Cyber threat-intelligence & public-source monitoring.** Version 0.2.0 — first working vertical slice.

## What works now vs. what is planned

| Area | Status |
|---|---|
| FastAPI backend, SQLite database, dashboard served at `/` | ✅ working |
| **CISA KEV collector** (public JSON feed, no API key) | ✅ working |
| Findings list: search, severity/status filters, paging, detail view | ✅ working |
| Analyst review (Verified / Archived + note, with history) | ✅ working |
| Evidence: source record stored with SHA-256 hash | ✅ working |
| Indicator extraction (CVE, IPv4, domain, URL, hashes; refang/defang) | ✅ built and tested; KEV uses CVE only |
| URLhaus, ThreatFox, MISP, CERT Kenya, vendor RSS | ⏳ planned (shown as PLANNED in the UI) |
| Scheduler, reports, authentication, PostgreSQL | ⏳ planned |

The full original design document is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start (VS Code)

Requires Python 3.10+.

```bash
# Linux / macOS
python3 -m venv .venv && source .venv/bin/activate
# Windows (PowerShell)
#   python -m venv .venv ; .venv\Scripts\Activate.ps1

pip install -r backend/requirements.txt
cp .env.example .env          # Windows: copy .env.example .env
uvicorn backend.main:app --reload
```

Open <http://127.0.0.1:8000/> and press **Run CISA KEV scan**.
Or press **F5** in VS Code and choose "GhostCrawl (uvicorn, reload)". Select the `.venv` interpreter first (Ctrl+Shift+P → "Python: Select Interpreter").

* API docs: <http://127.0.0.1:8000/docs>
* Health: <http://127.0.0.1:8000/api/health>
* Run from the **project root** (the folder containing `backend/`).

### Offline mode
No internet? Put this in `.env` and scans will read the bundled sample file instead:
```
KEV_FEED_URL=file:data/sample_kev.json
```
The sample is a 4-record test fixture, not real CISA data.

### Tests
```bash
pytest
```

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Backend status and version |
| `GET /api/stats` | Dashboard counters and last scan |
| `GET /api/sources` | Source registry |
| `POST /api/scans` `{"source":"cisa-kev"}` | Start a collection (202; 409 if one is running) |
| `GET /api/scans`, `GET /api/scans/{id}` | Scan history / progress and log |
| `GET /api/findings?q=&severity=&status=&limit=&offset=` | Search and page findings |
| `GET /api/findings/{id}` | Full finding with indicators and review history |
| `POST /api/findings/{id}/review` | `{"status": "Verified", "note": "..."}` |
| `GET /api/activity` | Recent scans and reviews |

## Project layout
```
backend/
  main.py            app, security headers, static dashboard
  config.py          settings from .env
  api/               routers: health, sources, scans, findings, stats
  collectors/        base.py, cisa_kev.py (fetch)
  parsers/           kev.py (parse + normalise)
  intelligence/      indicators.py (extract/refang/defang), classifier.py (severity)
  database/          models.py, connection.py
  services/          collection_service.py (idempotent upsert), seed.py
  tests/             pytest suite + fixtures
frontend/            index.html, css/style.css, js/app.js
data/                SQLite DB is created here (git-ignored)
```

## How a scan works
1. `POST /api/scans` creates a scan row and returns immediately.
2. A background task fetches the feed (identifying itself with `COLLECTOR_USER_AGENT`, 25 MB cap, timeout).
3. Records are validated, normalised, given a provisional severity and an evidence hash.
4. New findings are inserted; changed ones are updated; **analyst status is never overwritten**. Re-running a scan is safe.
5. The dashboard polls the scan and shows its log.

## Security notes (read before exposing this beyond localhost)
* There is **no authentication yet** — keep `APP_HOST=127.0.0.1`. Auth is the next planned step.
* The dashboard renders all data with DOM text nodes (never `innerHTML`), shows indicators defanged, and never turns them into links. A strict Content-Security-Policy blocks inline scripts/styles.
* State-changing endpoints require a JSON body, which browsers won't send cross-site without a CORS preflight.
* Severity is a provisional review priority, not a verdict. Findings are leads, not proof. See the responsible-use rules in `docs/ARCHITECTURE.md`.

## Suggested next steps
1. Add a LICENSE and a data-retention note.
2. Authentication + rate limiting.
3. Second collector (ThreatFox/URLhaus — needs a free abuse.ch auth key; check their terms).
4. Scheduler (APScheduler), then reports.
