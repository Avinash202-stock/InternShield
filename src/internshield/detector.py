"""Rule-based detection engine.

Design notes
* Pure functions, no network I/O: URLs are analysed lexically and NEVER fetched
  (prevents SSRF, tracking pixels, and accidental malware contact).
* Each rule has a weight in (0,1). Scores combine via noisy-OR:
  score = 1 - prod(1 - w). Many weak signals add up, but one cannot exceed 100,
  and a single weak signal alone never reaches High.
* Negation guard: "we never ask for a registration fee" must not trigger the fee rule.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse

LEVELS = ("Low Risk", "Medium Risk", "High Risk")


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    pattern: re.Pattern
    weight: float
    title: str
    advice: str
    mitre: str


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


RULES = [
    Rule("FEE_REQUEST", "Financial fraud",
         _r(r"\b(registration|processing|training|security|refundable|application|kit|verification|onboarding|joining)\s+(fees?|deposits?|charges?)\b"
            r"|\bpay\b[^.\n]{0,60}\b(fees?|deposit|amount)\b"),
         0.45, "Asks you to pay a fee or deposit",
         "Genuine employers never charge candidates. Do not pay anything to get a job or internship.",
         "T1566 Phishing / T1656 Impersonation"),
    Rule("CRED_REQUEST", "Identity theft",
         _r(r"\b(send|share|provide|submit|enter|reply with|confirm|give)\b[^.\n]{0,50}\b(otp|password|pin|cvv|aadhaar|aadhar|pan\s*(card|number)?|bank\s+account|account\s+number|card\s+number|ssn|passport)\b"),
         0.50, "Requests OTP, password or sensitive ID details",
         "Never share OTPs, passwords, card or bank details, or ID numbers by email. Real recruiters ask for documents only after a verified offer.",
         "T1598 Phishing for Information"),
    Rule("PAY_METHOD", "Financial fraud",
         _r(r"\b(gift\s*cards?|bitcoin|crypto(currency)?|western\s+union|paytm|phonepe|gpay|google\s+pay|upi)\b"),
         0.30, "Mentions untraceable or informal payment methods",
         "Requests for UPI, wallets, gift cards or crypto are a strong scam sign. Stop and verify the sender.",
         "T1566 Phishing"),
    Rule("GUARANTEED", "Too good to be true",
         _r(r"\bguaranteed\s+(selection|job|placement|offer)\b|\b100\s*%\s*(selection|placement|job)\b|\bno\s+interview\b|\bwithout\s+(an\s+)?interview\b|\bselected\s+without\b"),
         0.30, "Guarantees selection or skips the interview",
         "Real hiring involves screening or an interview. A guaranteed job offer is a red flag.",
         "T1656 Impersonation"),
    Rule("UNREALISTIC_PAY", "Too good to be true",
         _r(r"\bearn\s+(up\s+to\s+)?(₹|rs\.?|inr|\$|usd)?\s?\d[\d,]*\s*(/|per\s+)\s*(day|week|hour)\b"),
         0.20, "Promises unrealistic earnings",
         "High pay for little work or no experience is a common bait. Compare against the company's real postings.",
         "T1656 Impersonation"),
    Rule("URGENCY", "Pressure tactics",
         _r(r"\burgent(ly)?\b|\bimmediately\b|\bwithin\s+\d+\s*(hours?|hrs?)\b|\blast\s+chance\b|\bact\s+now\b|\bexpires?\s+today\b|\blimited\s+seats\b|\btoday\s+only\b"),
         0.20, "Uses urgency to rush you",
         "Scammers rush you so you skip checks. Take time to verify through the company's official website.",
         "T1566 Phishing"),
    Rule("OFFPLATFORM", "Channel shift",
         _r(r"\b(whatsapp|telegram)\b"),
         0.20, "Moves the conversation to WhatsApp or Telegram",
         "Official hiring uses company email and portals. Be wary of chat-app-only recruiters.",
         "T1566 Phishing"),
    Rule("SECRECY", "Pressure tactics",
         _r(r"\bdo\s+not\s+(tell|share)\b|\bkeep\s+this\s+(secret|private|confidential)\b|\bdon'?t\s+(tell|share)\b"),
         0.15, "Asks you to keep the offer secret",
         "Legitimate employers do not ask you to hide an offer from family or friends.",
         "T1656 Impersonation"),
    Rule("ATTACHMENT", "Malware delivery",
         _r(r"\b[\w\-]+\.(exe|scr|bat|vbs|apk|jar|iso|js)\b"),
         0.40, "References an executable-style attachment",
         "Never open .exe, .apk, .bat or similar files from a recruiter. Job documents are PDF or DOCX.",
         "T1204.002 Malicious File"),
    Rule("UNSOLICITED", "Social engineering",
         _r(r"\byou\s+(have\s+been|are)\s+(selected|shortlisted|chosen)\b"),
         0.10, "Claims you were selected without an application",
         "Ask yourself whether you applied. Unsolicited selection is a common lure.",
         "T1598 Phishing for Information"),
    Rule("GENERIC_GREETING", "Social engineering",
         _r(r"\bdear\s+(candidate|applicant|student|sir\s*/\s*madam|sir|madam|user)\b"),
         0.08, "Generic greeting instead of your name",
         "Mass-mailed scams rarely use your real name.",
         "T1566 Phishing"),

    # ── Hindi / Hinglish scam patterns ────────────────────────────────────────
    # These cover common fraud phrases used in Indian job/internship scam emails.
    Rule("HI_FEE_REQUEST", "Financial fraud (Hindi/Hinglish)",
         _r(r"\b(registration|processing|training|security|refundable|verification|joining)\s*(fees?|shulk|charge|paisa|rupay?e?|amount)\b"
            r"|\b(fees?|shulk|charge|paisa|rupay?e?)\s*(bhej|jama|kar(o|na|en)?|dena|deposit)\b"
            r"|\b(paytm|upi|neft|imps|transfer)\s*(kar|karo|karna|kijiye)\b"),
         0.45, "Asks for a fee or payment (Hindi/Hinglish pattern)",
         "Asली employer कभी registration fee नहीं लेते। कोई भी payment मत करो।",
         "T1566 Phishing / T1656 Impersonation"),

    Rule("HI_URGENCY", "Pressure tactics (Hindi/Hinglish)",
         _r(r"\b(abhi|jaldi|turant|turat|foran|aaj|kal\s+tak|sirf\s+aaj|last\s+chance|limited\s+seats|seaton?\s+limited)\b"),
         0.20, "Urgency pressure in Hindi/Hinglish",
         "Scammers hurry you to prevent careful thinking. Take your time to verify.",
         "T1566 Phishing"),

    Rule("HI_GUARANTEED", "Too good to be true (Hindi/Hinglish)",
         _r(r"\b(pakka\s+selection|100\s*%\s*pakka|guaranteed\s*naukri|confirm\s*ho\s*gaya|select\s*ho\s*gaye?)\b"),
         0.30, "Guarantees job/selection in Hindi/Hinglish",
         "Real recruiters never guarantee selection without an interview process.",
         "T1656 Impersonation"),

    Rule("HI_CRED_REQUEST", "Identity theft (Hindi/Hinglish)",
         _r(r"\b(otp|password|pin|aadhaar|aadhar|pan\s*card)\s*(bhejo|share\s*karo|dena|batao|provide\s*karo|enter\s*karo)\b"),
         0.50, "Requests OTP/password/ID in Hindi/Hinglish",
         "OTP, password, ya koi bhi ID number किसी को mat batao.",
         "T1598 Phishing for Information"),
]

NEGATION = re.compile(r"\b(no|not|never|without|zero|don'?t|do\s+not|neither)\b[^.\n]{0,25}$", re.IGNORECASE)

FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "rediffmail.com", "proton.me", "protonmail.com", "aol.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "ow.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "work", "tk", "gq", "ml", "cf", "ga", "icu", "buzz", "rest", "shop", "live"}
FREE_HOSTING = ("wixsite.com", "weebly.com", "000webhostapp.com", "blogspot.com", "netlify.app", "github.io", "godaddysites.com")
BRANDS = {
    "tcs": "tcs.com", "infosys": "infosys.com", "wipro": "wipro.com", "google": "google.com",
    "microsoft": "microsoft.com", "amazon": "amazon.com", "accenture": "accenture.com",
    "deloitte": "deloitte.com", "linkedin": "linkedin.com", "naukri": "naukri.com",
    "internshala": "internshala.com", "cognizant": "cognizant.com",
}
TWO_PART_TLDS = {"co.in", "co.uk", "com.au", "org.in", "ac.in", "net.in"}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s"})
CRED_PATH = re.compile(r"login|verify|signin|update-?account|payment|\bpay\b|secure|confirm", re.IGNORECASE)


def sanitize(text: str) -> str:
    """Normalise unicode and drop control chars so downstream rules see stable text."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")


def _edit_distance(a: str, b: str) -> int:
    """Optimal-string-alignment distance: insert/delete/substitute/adjacent-swap each cost 1."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _sld(domain: str) -> str:
    """Second-level label of an already-registrable domain (tcs-careers.co.in -> tcs-careers)."""
    return domain.split(".")[0]


def brand_findings(host: str) -> list[tuple[str, float, str]]:
    """Detect brand impersonation / typosquatting / homoglyph domains."""
    dom = registrable(host)
    if dom in BRANDS.values():
        return []  # exact official domain
    sld = _sld(dom)
    norm = sld.translate(HOMOGLYPH)
    tokens = set(re.split(r"[-_]", norm))
    for brand, official in BRANDS.items():
        if norm != sld and (brand in tokens or norm == brand):
            return [("LOOKALIKE_DOMAIN", 0.60, f"Digit/letter swap imitates '{brand}'")]
        if brand in tokens or (len(brand) >= 5 and norm.startswith(brand)):
            return [("BRAND_IN_DOMAIN", 0.50, f"Domain embeds '{brand}' but is not {official}")]
        if len(brand) >= 5 and any(_edit_distance(t, brand) == 1 for t in tokens | {norm}):
            return [("LOOKALIKE_DOMAIN", 0.55, f"Domain is one character from '{brand}'")]
    return []


URL_INFO = {
    "IP_HOST": ("Link points to a raw IP address", "Legitimate companies use domain names, not IP links."),
    "SHORTENER": ("Link uses a URL shortener that hides the destination", "Do not click shortened links in job emails; ask for the full company URL."),
    "PUNYCODE": ("Link uses punycode (look-alike characters)", "Look-alike characters can fake a trusted domain. Type the official address yourself."),
    "USERINFO": ("Link hides its real host with an '@'", "Everything before '@' is ignored by browsers; the real site is after it."),
    "NO_HTTPS": ("Link is not encrypted (http)", "Do not enter personal data on non-HTTPS pages."),
    "SUSPICIOUS_TLD": ("Link uses a high-abuse domain ending", "Cheap TLDs like .xyz/.top are heavily abused for scams."),
    "MANY_SUBDOMAINS": ("Link has an unusually long subdomain chain", "Long chains hide the real domain at the end."),
    "CRED_PATH": ("Link path asks you to log in, verify or pay", "Open the official site yourself rather than following login/payment links."),
    "FREE_HOSTING": ("Link is hosted on a free website builder", "Real companies host careers pages on their own domain."),
    "BRAND_IN_DOMAIN": ("Link impersonates a known brand", "Check that the registered domain exactly matches the company's official site."),
    "LOOKALIKE_DOMAIN": ("Link is a look-alike of a known brand", "Check that the registered domain exactly matches the company's official site."),
    "MALFORMED": ("Link is malformed", "Malformed links are often used to evade filters."),
}
URL_WEIGHT = {"IP_HOST": .5, "SHORTENER": .3, "PUNYCODE": .4, "USERINFO": .45, "NO_HTTPS": .2, "SUSPICIOUS_TLD": .3,
              "MANY_SUBDOMAINS": .2, "CRED_PATH": .25, "FREE_HOSTING": .2, "MALFORMED": .2}


def analyze_url(raw: str) -> dict:
    """Lexical-only URL inspection. Returns {url, host, flags:[(id, weight, detail)]}."""
    url = raw.rstrip(".,;:!?")
    flags: list[tuple[str, float, str]] = []
    try:
        p = urlparse(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower()
    except ValueError:
        return {"url": url, "host": "", "flags": [("MALFORMED", URL_WEIGHT["MALFORMED"], "")]}
    if not host:
        return {"url": url, "host": "", "flags": [("MALFORMED", URL_WEIGHT["MALFORMED"], "")]}
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = host.isdigit()  # decimal-encoded IPs such as http://3232235777
    if is_ip:
        flags.append(("IP_HOST", URL_WEIGHT["IP_HOST"], host))
    else:
        if host in SHORTENERS:
            flags.append(("SHORTENER", URL_WEIGHT["SHORTENER"], host))
        if "xn--" in host:
            flags.append(("PUNYCODE", URL_WEIGHT["PUNYCODE"], host))
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            flags.append(("SUSPICIOUS_TLD", URL_WEIGHT["SUSPICIOUS_TLD"], host))
        if len(host.split(".")) >= 5:
            flags.append(("MANY_SUBDOMAINS", URL_WEIGHT["MANY_SUBDOMAINS"], host))
        if host.endswith(FREE_HOSTING):
            flags.append(("FREE_HOSTING", URL_WEIGHT["FREE_HOSTING"], host))
        for fid, w, d in brand_findings(host):
            flags.append((fid, w, d))
    if p.username is not None or "@" in (p.netloc or ""):
        flags.append(("USERINFO", URL_WEIGHT["USERINFO"], ""))
    if p.scheme == "http":
        flags.append(("NO_HTTPS", URL_WEIGHT["NO_HTTPS"], ""))
    if CRED_PATH.search((p.path or "") + "?" + (p.query or "")):
        flags.append(("CRED_PATH", URL_WEIGHT["CRED_PATH"], p.path))
    return {"url": url, "host": host, "flags": flags}


def _sender_findings(sender: str) -> list[dict]:
    out = []
    m = re.search(r"@([A-Za-z0-9.\-]+)", sender or "")
    if not m:
        return out
    dom = registrable(m.group(1).lower())
    if dom in FREE_MAIL:
        out.append(_mk("FREE_MAIL_SENDER", "Sender identity", 0.15, "Recruiter writes from a free email provider",
                       "Companies recruit from their own domain. Confirm the recruiter on the official careers page.",
                       "T1656 Impersonation", dom))
    for fid, w, d in brand_findings(dom):
        out.append(_mk("SENDER_" + fid, "Sender identity", w, "Sender domain impersonates a known brand",
                       "Check that the sender's domain exactly matches the company's official domain.",
                       "T1656 Impersonation", f"{dom}: {d}"))
    return out


def _mk(rid, cat, w, title, advice, mitre, evidence, count=1):
    return {"id": rid, "category": cat, "weight": w, "title": title, "advice": advice,
            "mitre": mitre, "evidence": evidence[:120], "count": count}


def analyze(subject: str = "", sender: str = "", body: str = "",
            medium: int = 30, high: int = 60) -> dict:
    """Analyse an email and return score (0-100), level, findings, URLs, spans, recommendations."""
    subject, sender, body = sanitize(subject or ""), sanitize(sender or ""), sanitize(body or "")
    findings, spans = [], []
    for scope, text, off in (("subject", subject, None), ("body", body, 0)):
        for rule in RULES:
            hits = []
            for m in rule.pattern.finditer(text):
                if NEGATION.search(text[max(0, m.start() - 30):m.start()]):
                    continue
                hits.append(m)
            if not hits:
                continue
            existing = next((f for f in findings if f["id"] == rule.id), None)
            if existing:
                existing["count"] += len(hits)
            else:
                findings.append(_mk(rule.id, rule.category, rule.weight, rule.title, rule.advice,
                                    rule.mitre, hits[0].group(0), len(hits)))
            if off is not None:
                spans += [{"start": m.start(), "end": m.end(), "rule": rule.id} for m in hits]
    findings += _sender_findings(sender)

    urls = []
    seen = set()
    for m in URL_RE.finditer(body + "\n" + subject):
        info = analyze_url(m.group(0))
        if info["url"] in seen:
            continue
        seen.add(info["url"])
        urls.append(info)
    for m in URL_RE.finditer(body):
        spans.append({"start": m.start(), "end": m.start() + len(m.group(0).rstrip(".,;:!?")), "rule": "URL"})
    for u in urls:
        for fid, w, d in u["flags"]:
            title, advice = URL_INFO[fid]
            ex = next((f for f in findings if f["id"] == "URL_" + fid), None)
            if ex:
                ex["count"] += 1
            else:
                findings.append(_mk("URL_" + fid, "Suspicious link", w, title, advice,
                                    "T1566.002 Spearphishing Link", d or u["url"]))
        u["flags"] = [{"id": f, "weight": w, "detail": d, "title": URL_INFO[f][0]} for f, w, d in u["flags"]]

    p = 1.0
    for f in findings:
        p *= 1 - f["weight"]
    score = max(0, min(100, round(100 * (1 - p))))
    level = LEVELS[2] if score >= high else LEVELS[1] if score >= medium else LEVELS[0]
    findings.sort(key=lambda f: -f["weight"])
    spans.sort(key=lambda s: (s["start"], -s["end"]))
    clean, last = [], -1
    for s in spans:  # drop overlaps so the UI can highlight linearly
        if s["start"] >= last:
            clean.append(s)
            last = s["end"]
    return {"score": score, "level": level, "findings": findings, "urls": urls, "spans": clean,
            "recommendations": _recommendations(level, findings), "body": body,
            "summary": _summary(level, score, findings)}


def _recommendations(level: str, findings: list[dict]) -> list[str]:
    recs = []
    for f in findings:
        if f["advice"] not in recs:
            recs.append(f["advice"])
    if level == LEVELS[2]:
        recs.insert(0, "Do not reply, click links, open attachments or pay anything. Report the email as phishing and delete it.")
    elif level == LEVELS[1]:
        recs.insert(0, "Verify this offer independently via the company's official website or phone before engaging.")
    else:
        recs.append("No strong warning signs found, but still verify the recruiter before sharing personal documents.")
    return recs[:8]


def _summary(level: str, score: int, findings: list[dict]) -> str:
    if not findings:
        return f"{level} ({score}/100): no known fraud indicators were found."
    top = ", ".join(f["title"].lower() for f in findings[:2])
    return f"{level} ({score}/100): {len(findings)} warning sign(s), led by: {top}."
