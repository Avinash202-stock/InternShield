import json
from pathlib import Path

import pytest

from internshield.detector import analyze, analyze_url, brand_findings

SAMPLES = json.loads((Path(__file__).parents[1] / "data/samples/emails.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("s", SAMPLES, ids=[s["id"] for s in SAMPLES])
def test_samples_match_expected_level(s):
    assert analyze(s["subject"], s["sender"], s["body"])["level"] == s["expected"]


def test_fee_and_otp_detected():
    r = analyze(body="Pay the registration fee today. Share your OTP with us.")
    ids = {f["id"] for f in r["findings"]}
    assert {"FEE_REQUEST", "CRED_REQUEST"} <= ids


def test_negation_does_not_trigger_fee():
    assert analyze(body="We never charge any registration fee.")["score"] == 0


def test_score_bounds_and_noisy_or():
    r = analyze(body="urgent immediately pay registration fee guaranteed selection share otp whatsapp gift card")
    assert 0 <= r["score"] <= 100 and r["level"] == "High Risk"


def test_empty_and_whitespace():
    assert analyze(body="   ")["score"] == 0


@pytest.mark.parametrize("url,flag", [
    ("http://192.168.1.5/x", "IP_HOST"), ("http://3232235777/x", "IP_HOST"), ("https://bit.ly/abc", "SHORTENER"),
    ("https://xn--gogle-9ua.com", "PUNYCODE"), ("https://good.com@evil.xyz/", "USERINFO"),
    ("http://example.com", "NO_HTTPS"), ("https://jobs.example.top", "SUSPICIOUS_TLD"),
    ("https://a.b.c.d.example.com", "MANY_SUBDOMAINS"), ("https://x.com/verify/login", "CRED_PATH"),
])
def test_url_flags(url, flag):
    assert flag in {f[0] for f in analyze_url(url)["flags"]}


def test_official_domain_is_clean():
    assert analyze_url("https://www.infosys.com/careers")["flags"] == []


@pytest.mark.parametrize("host", ["g00gle.com", "googel-careers.com", "tcs-hiring.co.in", "microsft.com"])
def test_brand_impersonation(host):
    assert brand_findings(host)


def test_malformed_url_does_not_crash():
    assert analyze(body="visit http://[::1 now")["score"] >= 0


def test_urls_are_never_fetched(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    analyze(body="see http://evil.xyz/login and http://1.2.3.4")


def test_huge_and_hostile_input():
    r = analyze(subject="\x00\x1b[31m", body=("A" * 50000) + "<script>alert(1)</script> \u202e")
    assert r["score"] >= 0


def test_unicode_normalisation_catches_fullwidth():
    assert any(f["id"] == "URGENCY" for f in analyze(body="ＵＲＧＥＮＴ reply")["findings"])
