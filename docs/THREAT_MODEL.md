# Threat Model, Mapping and Limitations
**Assets:** user trust in the verdict; stored analyses; the analyst's browser. **Trust boundary:** every email byte is untrusted input. **Entry points:** `POST /api/analyze`, query params, the UI.
**Actors:** scammers crafting evasive emails; a malicious user attacking the app; a local attacker reading the DB.

| STRIDE | Threat | Control |
|---|---|---|
| Spoofing | Fake brand domains fool users | Brand/typosquat/homoglyph checks |
| Tampering | SQL injection | Parameterised SQL, tested |
| Repudiation | No audit trail | Structured JSON logs of each analysis |
| Info disclosure | PII stored, XSS exfiltration | No raw body stored, redaction, `textContent`, CSP |
| DoS | Huge or regex-heavy input | Size limits, linear patterns, 413/400 |
| Elevation | Container escape | Non-root, read-only FS, caps dropped |
| SSRF | Link scanning hits internal hosts | URLs are never fetched (tested) |

**Mappings:** MITRE ATT&CK T1566 (.002 link), T1598, T1656, T1204.002; OWASP Top 10 A03 Injection, A05 Misconfiguration, A09 Logging; NIST CSF 2.0 Detect/Protect; CWE-79, CWE-89, CWE-918, CWE-20.

## Honest limitations
- **False negatives:** well-written spear-phishing with no trigger phrases, image-only emails, non-English text, new scam wording, compromised legitimate domains.
- **False positives:** real recruiters using WhatsApp or urgency; legitimate payment-themed notices. Mitigation: weights are modest, negation guard, official-domain allowlist, and the score is explained so a human decides.
- Attackers can evade keywords with paraphrase or obfuscation. Rules need regular tuning; v2 adds ML.
- No header authentication (SPF/DKIM/DMARC) in v1 since users paste text only.
