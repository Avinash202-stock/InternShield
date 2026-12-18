import json
from pathlib import Path

import pytest

from internshield.app import create_app
from internshield.config import Config

# Load sample data once so test counts are always in sync with emails.json.
_SAMPLES_PATH = Path(__file__).resolve().parents[1] / "data" / "samples" / "emails.json"
_SAMPLES = json.loads(_SAMPLES_PATH.read_text(encoding="utf-8"))
_EXPECTED_SEEDED = len(_SAMPLES)
_EXPECTED_HIGH = sum(1 for s in _SAMPLES if s["expected"] == "High Risk")


@pytest.fixture()
def client(tmp_path):
    app = create_app(Config(db_path=str(tmp_path / "t.db"), max_body_chars=2000))
    return app.test_client()


GOOD = {"subject": "Offer", "sender": "a@b.com", "body": "Pay the registration fee and share your OTP urgently"}


def test_health(client):
    assert client.get("/api/health").json["status"] == "ok"


def test_analyze_roundtrip(client):
    r = client.post("/api/analyze", json=GOOD)
    assert r.status_code == 200 and r.json["level"] == "High Risk"
    d = client.get(f"/api/analyses/{r.json['id']}").json
    assert "body" not in d["result"]  # privacy: raw body never persisted


@pytest.mark.parametrize("payload,code", [({}, 400), ({"body": 5}, 400), ({"body": "x" * 2001}, 400), ([], 400), ({"body": "ok", "subject": "s" * 301}, 400)])
def test_validation(client, payload, code):
    assert client.post("/api/analyze", json=payload).status_code == code


def test_content_type_and_size(client):
    assert client.post("/api/analyze", data="x", content_type="text/plain").status_code == 415
    assert client.post("/api/analyze", data="x" * 20000, content_type="application/json").status_code == 413


def test_filter_search_and_injection(client):
    client.post("/api/analyze", json=GOOD)
    client.post("/api/analyze", json={"body": "Hello, interview on Monday"})
    assert len(client.get("/api/analyses?level=High Risk").json) == 1
    assert client.get("/api/analyses?level=bogus").status_code == 400
    assert client.get("/api/analyses?q=' OR 1=1 --").json == []
    assert client.get("/api/analyses?limit=abc").status_code == 400


def test_xss_payload_stays_inert_json(client):
    r = client.post("/api/analyze", json={"subject": "<script>alert(1)</script>", "body": "<img src=x onerror=alert(1)> urgent"})
    assert r.content_type.startswith("application/json")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_not_found_and_stats(client):
    assert client.get("/api/analyses/999").status_code == 404
    assert client.get("/nope").status_code == 404
    client.post("/api/analyze", json=GOOD)
    assert client.get("/api/stats").json["total"] == 1


def test_demo_seed_and_reset(client):
    assert client.post("/api/demo/seed").json["seeded"] == _EXPECTED_SEEDED
    assert client.get("/api/stats").json["by_level"]["High Risk"] == _EXPECTED_HIGH
    client.post("/api/demo/reset")
    assert client.get("/api/stats").json["total"] == 0


def test_demo_disabled(tmp_path):
    c = create_app(Config(db_path=str(tmp_path / "d.db"), demo_mode=False)).test_client()
    assert c.post("/api/demo/reset").status_code == 403


def test_index_served(client):
    assert b"InternShield" in client.get("/").data



def test_stats_empty_db(tmp_path):
    """stats() must return 0 avg_score and zeroed counts on a fresh empty database."""
    c = create_app(Config(db_path=str(tmp_path / "empty.db"))).test_client()
    s = c.get("/api/stats").json
    assert s["total"] == 0 and s["avg_score"] == 0.0
    assert s["by_level"] == {"Low Risk": 0, "Medium Risk": 0, "High Risk": 0}


def test_hsts_header_present(client):
    """Strict-Transport-Security must appear on every response."""
    assert "Strict-Transport-Security" in client.get("/api/health").headers


def test_config_threshold_guard():
    """from_env() must correct inverted medium/high thresholds and emit a warning."""
    import os
    env = {"INTERNSHIELD_MEDIUM": "70", "INTERNSHIELD_HIGH": "40"}
    with pytest.warns(UserWarning, match="Resetting high"):
        old = {k: os.environ.pop(k, None) for k in env}
        try:
            os.environ.update(env)
            cfg = Config.from_env()
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    assert cfg.high_threshold > cfg.medium_threshold


def test_samples_missing_returns_empty(tmp_path):
    """When samples_path does not exist, /api/samples returns [] without crashing."""
    c = create_app(Config(db_path=str(tmp_path / "s.db"), samples_path=str(tmp_path / "missing.json"))).test_client()
    assert c.get("/api/samples").json == []
    # demo/seed on a missing samples file seeds 0 records gracefully
    assert c.post("/api/demo/seed").json["seeded"] == 0
