#!/usr/bin/env python3
"""Stream the synthetic sample emails into a running InternShield server so the web UI
updates live. Stdlib only. Usage: python scripts/demo_simulator.py [--delay 2] [--reset] [--only High]"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples" / "emails.json"
COL = {"High Risk": "\033[91m", "Medium Risk": "\033[93m", "Low Risk": "\033[92m"}


def call(base, path, payload=None, method="POST"):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(payload).encode() if payload is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:5000")
    ap.add_argument("--delay", type=float, default=2.0)
    ap.add_argument("--reset", action="store_true", help="clear stored analyses first")
    ap.add_argument("--only", choices=["Benign", "Suspicious", "Malicious"])
    a = ap.parse_args()
    try:
        if a.reset:
            call(a.base_url, "/api/demo/reset")
            print("Cleared previous analyses.")
        for s in json.loads(SAMPLES.read_text(encoding="utf-8")):
            if a.only and s["label"] != a.only:
                continue
            r = call(a.base_url, "/api/analyze", {k: s[k] for k in ("subject", "sender", "body")})
            ok = "OK " if r["level"] == s["expected"] else "MISS"
            print(f"{COL[r['level']]}{r['level']:<12}\033[0m {r['score']:>3}  [{ok}] {s['subject'][:55]}")
            time.sleep(a.delay)
    except (urllib.error.URLError, ConnectionError) as e:
        print(f"Cannot reach {a.base_url}: {e}. Start the server first: python -m internshield", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
