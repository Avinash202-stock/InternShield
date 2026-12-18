# GitHub Publishing Checklist
```bash
git init && git add . && git commit -m "feat: initial release of InternShield v1.0.0"
git branch -M main && git remote add origin https://github.com/<you>/internshield.git && git push -u origin main
```
**Description:** Explainable fake job/internship email detector with a web dashboard. **Topics:** phishing-detection, cybersecurity, email-security, social-engineering, fraud-detection, flask, blue-team, mitre-attack, devsecops, python.
**Resume bullets:** (1) Built InternShield, a Flask/SQLite phishing detector scoring job emails 0-100 using explainable rules and lexical URL analysis. (2) Mapped detections to MITRE ATT&CK and added privacy-preserving storage, CSP hardening and a non-root Docker image. (3) Wrote 44 pytest cases (SQLi, XSS, no-network guarantees) with CI running ruff, bandit and pip-audit.
**LinkedIn draft:** "Fake internship emails cost students real money. I built InternShield: paste an email, get a risk score, the exact suspicious phrases, and what to do next, without opening a single link. Rules are explainable, data stays private. Code: <link> #cybersecurity #phishing"
