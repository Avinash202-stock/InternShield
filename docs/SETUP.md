# Setup and Troubleshooting
**Linux/macOS:** `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt && PYTHONPATH=src python -m internshield`
**Windows (PowerShell):** `py -m venv .venv; .venv\Scripts\Activate.ps1; pip install -r requirements-dev.txt; $env:PYTHONPATH="src"; python -m internshield`
**Docker (all OS):** `docker compose up --build`. **Verify:** `curl localhost:5000/api/health` returns `{"status":"ok"}`; `pytest -q` shows `44 passed`.

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: internshield` | Set `PYTHONPATH=src` (not needed in Docker) |
| Port 5000 busy (macOS AirPlay) | `INTERNSHIELD_PORT=5050` and pass `--base-url http://127.0.0.1:5050` to the simulator |
| Simulator says cannot reach server | Start the server first |
| Empty history | Dashboard > Load demo emails |
| Docker DB permission error | `docker compose down -v` then up again |
