# Demo Kit
## Pre-demo checklist (10 min before)
Server running; `python scripts/demo_simulator.py --reset --delay 0` once to confirm 8 `[OK ]` lines, then Dashboard > Clear all analyses; browser zoom 125%, terminal font large; second tab on Dashboard; `pytest -q` green; offline copy of this repo and screenshots ready.

## Script (about 7 minutes)
| Time | Show | Do | Say |
|---|---|---|---|
| 0:00 | Check an email | Open page | "Students lose money to fake internships. InternShield checks an email without touching your inbox or opening any link." |
| 0:45 | Sample: Infosys interview | Pick sample, Check | "Real offer: score 0. Note it says it never charges fees, and the rule understands the negation." |
| 1:45 | Sample: Google Internship | Pick, Check | "99, High Risk. Highlights show the fee demand, OTP request, guaranteed selection, and a raw IP link. g00gle swaps zeros for o's." |
| 3:30 | Findings and advice | Scroll | "Every point maps to MITRE ATT&CK and gives plain-language advice." |
| 4:15 | Terminal + Dashboard | Run `python scripts/demo_simulator.py --reset --delay 3`, open History | "Events arrive live, history refreshes every 3 seconds." |
| 5:30 | History drawer, filter High Risk | Click a row, search "fee" | "Stored data is only a redacted preview and hash, so privacy is preserved." |
| 6:30 | Dashboard, tests | Show KPIs; run `pytest -q` | "44 tests including SQLi, XSS and no-network checks." |

## Backup plan
Server dies: restart it, or `docker compose up`. No browser: use `curl` with the README example and `scripts/demo_simulator.py` output. Total failure: show `docs/screenshots/` and the test run.

## Q&A prep
1. **False positives?** Modest weights, negation guard, official-domain allowlist, explainable evidence so users judge. 2. **Evasion?** Yes, paraphrase beats keywords; mitigated by URL/sender signals and planned ML layer. 3. **Why rules, not ML?** Transparency, no training data needed, explainable to students; ML is on the roadmap. 4. **Scale?** Stateless engine; swap SQLite for Postgres, run gunicorn workers behind a load balancer. 5. **SOC integration?** JSON API plus structured logs; ATT&CK tags ease SIEM mapping. 6. **Privacy/compliance?** No mailbox access, no raw body storage, redaction, local-only by default (GDPR data minimisation). 7. **Why not visit URLs?** Avoids SSRF, tracking, malware contact; trade-off is no live reputation check. 8. **Header spoofing?** v1 takes pasted text; v1.1 `.eml` parsing adds SPF/DKIM/DMARC. 9. **UI choices?** Highlighted evidence lowers cognitive load; severity uses colour plus text for accessibility. 10. **Auth?** Not in v1; documented gap, deploy behind an authenticating proxy.

## Slide outline
1 Title: InternShield tagline. 2 Problem: scam stats-free story, victims, losses. 3 Users and scope. 4 Architecture diagram. 5 Detection: keywords, URLs, sender. 6 Scoring: noisy-OR, thresholds. 7 Live demo. 8 Security and privacy design. 9 Testing and limitations. 10 Roadmap and Q&A.
