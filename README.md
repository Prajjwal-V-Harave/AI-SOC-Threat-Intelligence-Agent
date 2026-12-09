# AI-Powered SOC Threat Intelligence Agent

Ingest security logs, detect threats with **deterministic, explainable rules**, correlate detections into
**incidents**, enrich them with **RAG over a threat-intelligence knowledge base**, have **Gemini** explain them,
chat with an investigation assistant, and export **Markdown/PDF incident reports** - all in a React SOC dashboard.

**Key principle:** the detection engine never asks an LLM whether an attack happened. Rules decide, using evidence
from real events: exact event IDs, thresholds, observed values and severity-calculation steps are stored with every
detection. Gemini only explains and contextualises. No Gemini key? The app runs in a clearly **labelled MOCK mode**.

## Architecture

```
Logs (CSV/JSON) -> parse/normalise -> SQLite (LogEvent)
   -> detection engine (9 rules) -> Detection (evidence, thresholds, reasoning, severity steps)
   -> correlation by (category, source) -> Incident (+ status history, notes)
   -> RAG: ChromaDB over data/knowledge_base/*.md (local hashing embeddings, or Gemini embeddings)
   -> analysis: Gemini via LangChain (structured output, Pydantic-validated) | offline MOCK
   -> chat assistant, Markdown/PDF reports, dashboard
```

| Rule id | Detects | Category |
|---|---|---|
| `brute_force` | >=10 failures/5 min per (IP, user); Critical if followed by a success | Credential Access |
| `success_after_failures` | success within 10 min after >=5 failures | Credential Access |
| `repeated_failed_login` | 5-9 failures in 10 min | Credential Access |
| `password_spraying` | one IP failing against >=5 distinct users in 10 min | Credential Access |
| `unusual_auth` | off-hours success from an IP not in the user's business-hours baseline | Suspicious Login |
| `port_scan` | >=15 distinct ports or >=10 distinct hosts in 60 s | Reconnaissance |
| `suspicious_ip` | >=25 denies in 10 min, <=3 ports, no allows (external source) | Suspicious Network Activity |
| `unusual_traffic` | >=500 MB internal->external in 1 h (Critical at >=1 GB) | Data Exfiltration |
| `privilege_escalation` | >=2 of sudo-to-root / account created / privileged-group add by one user in 30 min | Privilege Escalation |

Thresholds are constants at the top of `backend/app/detection/rules/*.py`. The demo datasets contain seeded attacks,
benign baselines and just-below-threshold cases (`backend/data/sample_logs/manifest.json`); the test suite uses that
manifest as an oracle.

## Run it

### Backend (Python 3.12+)
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
copy .env.example .env              # macOS/Linux: cp .env.example .env
uvicorn app.main:app --reload --port 8000
```
API docs: http://127.0.0.1:8000/docs

### Frontend (Node 18+)
```powershell
cd frontend
npm install
npm run dev                          # http://localhost:5173 (proxies /api to :8000)
```
Open the dashboard and click **Load demo & run detection**.

### Enable Gemini (optional)
Put `GEMINI_API_KEY=...` in `backend/.env` and restart; `/api/v1/health` then reports `analysis_mode: gemini`.
If Gemini fails at request time (network, quota, bad output) that request falls back to labelled MOCK output; if
Gemini embeddings fail, the knowledge base falls back to local embeddings. `FORCE_MOCK_ANALYSIS=true` forces offline mode.

## Tests
```powershell
cd backend ; python -m pytest            # backend unit + integration
cd frontend ; npm run build              # frontend build check
```
Gemini calls are tested with a fake LangChain model. **A live Gemini call has not been exercised.**

## Main API (prefix `/api/v1`)
- `POST /demo/run` - load demo logs, detect, analyse (idempotent)
- `POST /logs/upload`, `POST /logs/demo`, `GET|DELETE /logs/datasets[/{id}]`, `GET /logs/datasets/{id}/events[/{event_id}]`
- `POST /detections/run/{dataset_id}`, `GET /detections`, `GET /detections/{id}`, `GET /detections/rules`
- `GET /incidents`, `GET /incidents/{id}`, `PATCH /incidents/{id}/status`, `POST /incidents/{id}/notes`
- `POST /incidents/{id}/analyze`, `POST /incidents/{id}/chat`
- `POST /incidents/{id}/reports?format=md|pdf`, `GET /incidents/{id}/reports/{rid}/download`
- `GET /dashboard/summary`, `GET /knowledge/stats`, `GET /knowledge/search?q=`

## Known limitations
- No authentication or multi-user support (single-analyst local tool; CORS limited to the dev origins).
- Correlation is per dataset by (category, source IP or user); no cross-dataset or kill-chain correlation yet.
- Rules assume UTC timestamps and a fixed 07:00-19:00 UTC "business hours" window.
- Schema is created with `create_all` (no Alembic migrations).
- Not verified on Windows; the commands above are written for it but untested there.
