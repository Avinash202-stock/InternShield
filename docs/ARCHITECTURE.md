# Architecture
```
 Pasted email / simulator
          |
          v
 [Web UI] --JSON--> [Flask API: size, type, schema validation]
                          |
                          v
        [sanitize: NFKC + strip control chars]
                          |
        +-----------------+------------------+
        v                 v                  v
   keyword rules     URL analyser      sender checks
   (negation-aware)  (lexical only)    (free-mail, lookalike)
        +-----------------+------------------+
                          v
              noisy-OR score -> level -> advice
                          |
                          v
        [SQLite: redacted preview + hash + result JSON]
                          |
                          v
        Web UI: annotated email, history, dashboard
```
```mermaid
sequenceDiagram
  participant A as Analyst
  participant UI as Web UI
  participant API as API
  participant D as Detector
  participant DB as SQLite
  A->>UI: Paste scam email, click Check
  UI->>API: POST /api/analyze
  API->>API: validate type and size
  API->>D: analyze(subject, sender, body)
  D-->>API: score 99, High Risk, findings, spans
  API->>DB: store redacted preview + result
  API-->>UI: JSON result
  UI-->>A: Highlighted phrases, links, advice
```
