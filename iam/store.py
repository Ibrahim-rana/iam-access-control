"""SQLite records: requests, approvals, reviews, and an audit log that shows if anyone edits it."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY, employee_id TEXT, group_name TEXT, reason TEXT, requested_by TEXT,
  created TEXT, expires TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS approvals(
  request_id INTEGER, stage TEXT, approver TEXT, decision TEXT, at TEXT, PRIMARY KEY(request_id, stage));
CREATE TABLE IF NOT EXISTS reviews(
  id INTEGER PRIMARY KEY, kind TEXT, started TEXT, due TEXT, closed TEXT);
CREATE TABLE IF NOT EXISTS review_items(
  id INTEGER PRIMARY KEY, review_id INTEGER, username TEXT, access TEXT, reviewer TEXT,
  decision TEXT, comment TEXT, decided_by TEXT, decided_at TEXT, applied INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at TEXT, actor TEXT, action TEXT, target TEXT, detail TEXT, prev TEXT, hash TEXT);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def run(self, sql: str, *args) -> int:
        with self.db:
            return self.db.execute(sql, args).lastrowid

    def rows(self, sql: str, *args) -> list[sqlite3.Row]:
        return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, *args) -> sqlite3.Row | None:
        return self.db.execute(sql, args).fetchone()

    # ---- audit log: each line holds a hash of itself plus the line before it
    @staticmethod
    def _hash(prev: str, *fields: str) -> str:
        return hashlib.sha256(json.dumps([prev, *fields]).encode()).hexdigest()

    def log(self, actor: str, action: str, target: str, **detail) -> None:
        last = self.one("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
        prev = last["hash"] if last else "start"
        fields = (now(), actor, action, target, json.dumps(detail, sort_keys=True))
        self.run("INSERT INTO audit(at,actor,action,target,detail,prev,hash) VALUES(?,?,?,?,?,?,?)",
                 *fields, prev, self._hash(prev, *fields))

    def verify_audit(self) -> tuple[bool, str]:
        prev, n = "start", 0
        for n, r in enumerate(self.rows("SELECT * FROM audit ORDER BY id"), 1):
            if r["prev"] != prev or r["hash"] != self._hash(prev, r["at"], r["actor"], r["action"], r["target"], r["detail"]):
                return False, f"The audit log was changed at entry {r['id']}"
            prev = r["hash"]
        return True, f"Audit log is intact: {n} entries, last hash {prev[:16]}"
