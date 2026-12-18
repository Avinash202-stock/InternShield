# InternShield

![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-44%20passing-brightgreen) ![Focus](https://img.shields.io/badge/focus-phishing%20detection-red)

**Paste a job or internship email. Find out in seconds whether it is a scam.**

Students and job seekers are flooded with fake offers that demand registration fees, OTPs and ID numbers. InternShield analyses email text with transparent rules, inspects links **without ever opening them**, computes a 0-100 risk score, classifies it Low / Medium / High, highlights the exact phrases that triggered the score, and tells the user what to do next. It needs no access to anyone's mailbox.

## Features
- Fraud keyword and pattern detection (fees, OTP/password requests, guaranteed selection, urgency, WhatsApp/Telegram shift, executable attachments, secrecy).
- Lexical URL analysis: raw IPs, shorteners, punycode, `@` tricks, non-HTTPS, risky TLDs, free hosting, brand look-alikes and typosquats.
- Sender checks: free-mail recruiters, impersonated company domains.
- Explainable score (noisy-OR of rule weights) and per-finding MITRE ATT&CK mapping and advice.
- **Web UI:** annotated email viewer, searchable history with a detail drawer, dashboard, demo controls.
- Privacy by design: raw bodies are never stored; only a redacted, defanged preview and hash.

## Architecture
```mermaid
flowchart LR
  U[User / Simulator] -->|paste email| UI[Web UI]
  UI -->|JSON| API[Flask API + validation]
  API --> D[Detector: rules + URL + sender]
  D --> S[Risk scorer]
  S --> DB[(SQLite: redacted results)]
  S --> API
  DB --> API
  API --> UI
```
More diagrams (sequence, ASCII data flow) are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Layer | Choice | Why |
|---|---|---|
| Engine | Python stdlib | Zero heavy deps, auditable rules |
| API | Flask + gunicorn | Tiny, fast local setup |
| Storage | SQLite | No server to run, parameterised SQL |
| UI | Vanilla HTML/CSS/JS | No build step, CSP-friendly, works offline |

## Quickstart
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
PYTHONPATH=src python -m internshield                    # Windows PowerShell: $env:PYTHONPATH="src"; python -m internshield
# open http://127.0.0.1:5000
python scripts/demo_simulator.py --reset                 # in a second terminal: live demo events
```
Docker: `docker compose up --build` then open http://127.0.0.1:5000.

## Usage
- **Web UI:** *Check an email*, choose a sample or paste your own.
- **API:** `curl -X POST localhost:5000/api/analyze -H 'Content-Type: application/json' -d '{"sender":"hr@x.com","subject":"Offer","body":"Pay the registration fee and share your OTP"}'`
- Endpoints: `POST /api/analyze`, `GET /api/analyses?level=&q=&limit=`, `GET /api/analyses/<id>`, `GET /api/stats`, `GET /api/samples`, `POST /api/demo/seed|reset`, `GET /api/health`.

## Screenshots
Capture these into `docs/screenshots/` (see the README there): `analyze-high.png`, `history.png`, `drawer.png`, `dashboard.png`.

## Testing
`pytest -q` -> `44 passed`. Lint: `ruff check src tests scripts`.

## Roadmap
v1.1: `.eml` upload, per-rule tuning UI, auth + rate limiting. v2.0: optional ML classifier alongside rules, browser extension, multi-language rules.

## Ethical use and legal disclaimer
For education, defence and authorised lab use only. Results are advisory, not a guarantee; always verify offers through the company's official channels. The samples are synthetic; brand names appear only to demonstrate impersonation detection and imply no affiliation.
