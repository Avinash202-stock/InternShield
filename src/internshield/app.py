"""Flask API + static web UI. Validation is strict; responses are JSON with proper codes."""
import json
import logging
import sys
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from . import __version__
from .config import ROOT, Config
from .detector import analyze
from .storage import Store

log = logging.getLogger("internshield")
WEB = ROOT / "web"


def _err(msg: str, code: int):
    return jsonify({"error": msg}), code


def create_app(config: Config | None = None) -> Flask:
    cfg = config or Config.from_env()
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format='{"ts":"%(asctime)s","lvl":"%(levelname)s","msg":"%(message)s"}')
    app = Flask(__name__, static_folder=str(WEB / "static"), static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_body_chars * 4 + 4096
    store = Store(cfg.db_path)

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        # HSTS tells browsers to always use HTTPS for this origin.  The header is
        # harmless over plain HTTP (ignored by browsers in that context) but essential
        # when served behind an HTTPS reverse-proxy or load-balancer.
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(404)
    def nf(_): return _err("Not found", 404)

    @app.errorhandler(405)
    def na(_): return _err("Method not allowed", 405)

    @app.errorhandler(413)
    def big(_): return _err("Request too large", 413)

    @app.errorhandler(Exception)
    def boom(e):
        log.exception("unhandled error")  # details go to logs, never to the client
        return _err("Internal error", 500)

    @app.get("/")
    def index():
        return send_from_directory(WEB, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "version": __version__})

    @app.get("/api/config")
    def public_config():
        return jsonify({"demo_mode": cfg.demo_mode, "max_body_chars": cfg.max_body_chars, "version": __version__})

    def _fields(data):
        if not isinstance(data, dict):
            return None, "JSON object required"
        out = {}
        for k, mx in (("subject", 300), ("sender", 320), ("body", cfg.max_body_chars)):
            v = data.get(k, "")
            if not isinstance(v, str):
                return None, f"'{k}' must be a string"
            if len(v) > mx:
                return None, f"'{k}' exceeds {mx} characters"
            out[k] = v
        if not out["body"].strip():
            return None, "'body' is required"
        return out, None

    def _analyze_store(f):
        res = analyze(f["subject"], f["sender"], f["body"], cfg.medium_threshold, cfg.high_threshold)
        res["id"] = store.add(f["subject"], f["sender"], f["body"], res)
        log.info("analysis id=%s score=%s level=%s", res["id"], res["score"], res["level"])
        return res

    @app.post("/api/analyze")
    def api_analyze():
        if not request.is_json:
            return _err("Content-Type must be application/json", 415)
        f, e = _fields(request.get_json(silent=True))
        if e:
            return _err(e, 400)
        return jsonify(_analyze_store(f)), 200

    @app.get("/api/analyses")
    def api_list():
        level = request.args.get("level") or None
        if level not in (None, "Low Risk", "Medium Risk", "High Risk"):
            return _err("Invalid level", 400)
        q = (request.args.get("q") or "")[:100] or None
        try:
            limit = max(1, min(200, int(request.args.get("limit", 50))))
            offset = max(0, int(request.args.get("offset", 0)))
        except ValueError:
            return _err("limit/offset must be integers", 400)
        return jsonify(store.list(level, q, limit, offset))

    @app.get("/api/analyses/<int:id_>")
    def api_get(id_):
        d = store.get(id_)
        return jsonify(d) if d else _err("Not found", 404)

    @app.delete("/api/analyses/<int:id_>")
    def api_delete(id_):
        deleted = store.delete(id_)
        return jsonify({"deleted": True}) if deleted else _err("Not found", 404)

    @app.get("/api/stats")
    def api_stats():
        return jsonify(store.stats())

    def _samples():
        """Load sample emails from disk.  Returns an empty list if the file is missing."""
        try:
            return json.loads(Path(cfg.samples_path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            log.warning("samples file not found: %s", cfg.samples_path)
            return []
        except (OSError, json.JSONDecodeError) as exc:
            log.error("could not load samples: %s", exc)
            return []

    @app.get("/api/samples")
    def api_samples():
        return jsonify([{k: s[k] for k in ("id", "label", "subject", "sender", "body")} for s in _samples()])

    @app.post("/api/demo/seed")
    def demo_seed():
        if not cfg.demo_mode:
            return _err("Demo mode disabled", 403)
        # Read once; use the same list for both seeding and the response count so
        # the numbers can never diverge (TOCTOU) and we avoid a second disk read.
        samples = _samples()
        for s in samples:
            _analyze_store({k: s[k] for k in ("subject", "sender", "body")})
        return jsonify({"seeded": len(samples)})

    @app.post("/api/demo/reset")
    def demo_reset():
        if not cfg.demo_mode:
            return _err("Demo mode disabled", 403)
        store.clear()
        return jsonify({"reset": True})

    return app


def main():
    cfg = Config.from_env()
    create_app(cfg).run(host=cfg.host, port=cfg.port, debug=False)


if __name__ == "__main__":
    main()
