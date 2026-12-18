"""SQLite persistence. All SQL is parameterised. Raw email bodies are NOT stored by
default: only a redacted preview + SHA-256, which supports the privacy-first design."""
import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  subject TEXT NOT NULL,
  sender TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  preview TEXT NOT NULL,
  score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
  level TEXT NOT NULL,
  result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_level ON analyses(level);
CREATE INDEX IF NOT EXISTS idx_created ON analyses(created_at DESC);
"""


def redact(text: str, limit: int = 240) -> str:
    """Mask emails/phone numbers and defang links so previews are safe to display and store."""
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "[email]", text)
    text = re.sub(r"\+?\d[\d\s-]{8,}\d", "[number]", text)
    text = re.sub(r"https?://", "hxxp://", text, flags=re.IGNORECASE)
    return " ".join(text.split())[:limit]


class Store:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        # For in-memory stores the same connection is reused for the lifetime of
        # the Store; row_factory is set here once so every query returns Row objects.
        if path == ":memory:":
            self._mem: sqlite3.Connection | None = sqlite3.connect(
                ":memory:", check_same_thread=False
            )
            self._mem.row_factory = sqlite3.Row
        else:
            self._mem = None
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        if self._mem is not None:
            return self._mem
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def _run(self, sql, args=(), fetch="all", commit=False):
        c = self._conn()
        try:
            cur = c.execute(sql, args)
            rows = cur.fetchall() if fetch == "all" else cur.fetchone() if fetch == "one" else cur.lastrowid
            if commit:
                c.commit()
            return rows
        finally:
            if self._mem is None:
                c.close()

    def add(self, subject: str, sender: str, body: str, result: dict) -> int:
        stored = {k: v for k, v in result.items() if k != "body"}  # never persist full body
        stored["preview"] = redact(body)
        return self._run(
            "INSERT INTO analyses(created_at,subject,sender,content_hash,preview,score,level,result_json) VALUES(?,?,?,?,?,?,?,?)",
            (datetime.now(UTC).isoformat(timespec="seconds"), subject[:300], redact(sender, 120),
             hashlib.sha256(body.encode()).hexdigest(), stored["preview"], result["score"], result["level"],
             json.dumps(stored)), fetch="id", commit=True)

    @staticmethod
    def _row(r) -> dict:
        return {"id": r["id"], "created_at": r["created_at"], "subject": r["subject"], "sender": r["sender"],
                "score": r["score"], "level": r["level"], "preview": r["preview"],
                "findings": len(json.loads(r["result_json"])["findings"])}

    def list(self, level=None, q=None, limit=50, offset=0) -> list[dict]:
        sql, args = "SELECT * FROM analyses WHERE 1=1", []
        if level:
            sql += " AND level=?"
            args.append(level)
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += " AND (subject LIKE ? ESCAPE '\\' OR sender LIKE ? ESCAPE '\\' OR preview LIKE ? ESCAPE '\\')"
            args += [like, like, like]
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        return [self._row(r) for r in self._run(sql, args)]

    def get(self, id_: int):
        r = self._run("SELECT * FROM analyses WHERE id=?", (id_,), fetch="one")
        if not r:
            return None
        d = self._row(r)
        d["result"] = json.loads(r["result_json"])
        return d

    def stats(self) -> dict:
        rows = self._run("SELECT level, COUNT(*) n, AVG(score) a FROM analyses GROUP BY level")
        by = {r["level"]: r["n"] for r in rows}
        total = sum(by.values())
        # AVG() on an empty table returns a Row with a=NULL; guard against None explicitly.
        avg_row = self._run("SELECT AVG(score) a FROM analyses", fetch="one")
        avg: float = (avg_row["a"] if avg_row is not None else None) or 0
        cats: dict[str, int] = {}
        for r in self._run("SELECT result_json FROM analyses ORDER BY id DESC LIMIT 1000"):
            for f in json.loads(r["result_json"])["findings"]:
                cats[f["title"]] = cats.get(f["title"], 0) + 1
        top = sorted(cats.items(), key=lambda kv: -kv[1])[:6]
        return {"total": total, "avg_score": round(avg, 1),
                "by_level": {k: by.get(k, 0) for k in ("Low Risk", "Medium Risk", "High Risk")},
                "top_indicators": [{"title": t, "count": c} for t, c in top]}

    def delete(self, id_: int) -> bool:
        """Delete a single analysis by ID. Returns True if a row was removed."""
        self._run("DELETE FROM analyses WHERE id=?", (id_,), commit=True)
        # SQLite changes() returns the row count of the last DML statement.
        changed = self._run("SELECT changes() n", fetch="one")
        return bool(changed and changed["n"])

    def clear(self) -> None:
        self._run("DELETE FROM analyses", commit=True)
