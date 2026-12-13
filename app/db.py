"""SQLite storage: two tables, `scans` and `findings`.

Every function opens its own short-lived connection, so it is safe to call
from the web threads and the background worker threads at the same time.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import get_settings
from .skills.base import SEVERITY_ORDER

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repo_name TEXT NOT NULL,
    status TEXT NOT NULL,              -- queued | running | done | failed
    progress TEXT,                     -- human-readable current step
    created_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,                        -- set when status = failed
    summary TEXT,                      -- AI summary (never findings)
    summary_status TEXT,               -- ok | unavailable
    skills_run TEXT,                   -- JSON list
    skill_errors TEXT                  -- JSON object: skill -> error message
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    skill TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    sev_rank INTEGER NOT NULL,
    title TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER,
    evidence TEXT NOT NULL,            -- JSON
    fix TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, sev_rank);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    path = get_settings().data_dir / "scans.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


def recover_interrupted_scans() -> int:
    """A restart kills background work, so scans left queued/running can never finish."""
    with connect() as conn:
        cur = conn.execute(
            "UPDATE scans SET status='failed', finished_at=?, error=? "
            "WHERE status IN ('queued','running')",
            (now(), "Scan interrupted because the server restarted. Please upload again."))
        return cur.rowcount


def create_scan(repo_name: str, scan_id: str | None = None) -> str:
    scan_id = scan_id or uuid.uuid4().hex
    with connect() as conn:
        conn.execute("INSERT INTO scans (id, repo_name, status, created_at) VALUES (?,?,?,?)",
                     (scan_id, repo_name, "queued", now()))
    return scan_id


def set_running(scan_id: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE scans SET status='running', progress='Starting...' WHERE id=?", (scan_id,))


def set_progress(scan_id: str, text: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE scans SET progress=? WHERE id=?", (text, scan_id))


def set_failed(scan_id: str, error: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE scans SET status='failed', finished_at=?, error=?, progress=NULL WHERE id=?",
                     (now(), error[:500], scan_id))


def save_result(scan_id: str, findings, skills_run, skill_errors, summary, summary_status) -> None:
    """Store findings and mark the scan done, in ONE transaction."""
    with connect() as conn:
        conn.executemany(
            "INSERT INTO findings (scan_id, skill, rule_id, severity, sev_rank, title, file, line, evidence, fix) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(scan_id, f.skill, f.rule_id, f.severity, SEVERITY_ORDER[f.severity], f.title,
              f.file, f.line, json.dumps(f.evidence), f.fix) for f in findings])
        conn.execute(
            "UPDATE scans SET status='done', finished_at=?, progress=NULL, summary=?, summary_status=?, "
            "skills_run=?, skill_errors=? WHERE id=?",
            (now(), summary, summary_status, json.dumps(skills_run), json.dumps(skill_errors), scan_id))


def _counts(conn, scan_ids):
    counts = {sid: {s: 0 for s in SEVERITY_ORDER} for sid in scan_ids}
    for row in conn.execute("SELECT scan_id, severity, COUNT(*) AS n FROM findings GROUP BY scan_id, severity"):
        if row["scan_id"] in counts:
            counts[row["scan_id"]][row["severity"]] = row["n"]
    return counts


def _scan_dict(row, counts) -> dict:
    d = dict(row)
    d["skills_run"] = json.loads(d["skills_run"]) if d["skills_run"] else []
    d["skill_errors"] = json.loads(d["skill_errors"]) if d["skill_errors"] else {}
    d["counts"] = counts
    d["total_findings"] = sum(counts.values())
    return d


def get_scan(scan_id: str) -> dict | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return _scan_dict(row, _counts(conn, [scan_id])[scan_id]) if row else None


def list_scans() -> list[dict]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC, rowid DESC").fetchall()
        counts = _counts(conn, [r["id"] for r in rows])
        return [_scan_dict(r, counts[r["id"]]) for r in rows]


def list_findings(scan_id: str, severity: str | None = None) -> list[dict]:
    query, args = "SELECT * FROM findings WHERE scan_id=?", [scan_id]
    if severity:
        query, args = query + " AND severity=?", args + [severity]
    query += " ORDER BY sev_rank, file, line"
    with connect() as conn:
        out = []
        for r in conn.execute(query, args):
            d = dict(r)
            d["evidence"] = json.loads(d["evidence"])
            d.pop("sev_rank")
            out.append(d)
        return out
