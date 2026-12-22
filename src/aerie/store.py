"""SQLite event store (WAL, time-indexed).

``insert_events`` is the single choke point for event storage: anything
touching a PROTECTED device is dropped here and only its presence is noted.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .events import Alert, Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity INTEGER NOT NULL DEFAULT 1,
    src_ip TEXT, src_port INTEGER,
    dst_ip TEXT, dst_port INTEGER,
    proto TEXT,
    summary TEXT NOT NULL,
    data TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_src ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ix_events_dst ON events(dst_ip, ts);
CREATE INDEX IF NOT EXISTS ix_events_source ON events(source, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity INTEGER NOT NULL,
    summary TEXT NOT NULL,
    src_ip TEXT, dst_ip TEXT,
    mitre TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',      -- open | ack | resolved
    evidence TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_key ON alerts(key, last_ts);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status, last_ts);
CREATE INDEX IF NOT EXISTS ix_alerts_src ON alerts(src_ip);

CREATE TABLE IF NOT EXISTS cursors (
    name TEXT PRIMARY KEY,
    inode INTEGER, offset INTEGER, extra TEXT
);

CREATE TABLE IF NOT EXISTS baseline (
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    PRIMARY KEY (kind, value)
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT
);

-- PROTECTED: uptime only. Nothing else about the device is stored.
CREATE TABLE IF NOT EXISTS protected_uptime (
    ts REAL NOT NULL,
    state TEXT NOT NULL              -- up | down
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    args TEXT,
    result TEXT
);
"""


class Store:
    def __init__(self, path: Path | str, guard=None):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.guard = guard
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False,
                                  isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        from . import storage
        storage.init(self.db)
        self.protected_last_seen: float | None = None

    def close(self) -> None:
        self.db.close()

    # -- events ------------------------------------------------------------
    def insert_events(self, events: list[Event]) -> list[Event]:
        """Store events, dropping any that involve a PROTECTED device.
        Returns the stored events (with ids)."""
        return self.ingest(events)[0]

    def ingest(self, events: list[Event], skip=None) -> tuple[list[Event], list[Event]]:
        """Drop events involving a PROTECTED device, store the rest except
        those ``skip(e)`` says need not be kept (duplicates). Returns
        (stored, passed-but-not-stored); only the stored ones get ids."""
        kept: list[Event] = []
        unstored: list[Event] = []
        for e in events:
            if self.guard and self.guard.involves_protected(
                    e.src_ip, e.dst_ip, e.data.get("src_mac"), e.data.get("dst_mac"),
                    e.data.get("mac")):
                self.protected_last_seen = max(self.protected_last_seen or 0, e.ts)
                continue
            if skip and skip(e):
                unstored.append(e)
                continue
            kept.append(e)
        if not kept:
            return kept, unstored
        with self._lock:
            self.db.execute("BEGIN")
            try:
                for e in kept:
                    cur = self.db.execute(
                        "INSERT INTO events(ts,source,kind,severity,src_ip,src_port,"
                        "dst_ip,dst_port,proto,summary,data) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (e.ts, e.source, e.kind, e.severity, e.src_ip, e.src_port,
                         e.dst_ip, e.dst_port, e.proto, e.summary,
                         json.dumps(e.data, separators=(",", ":")) if e.data else None))
                    e.id = cur.lastrowid
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return kept, unstored

    def query_events(self, since: float | None = None, until: float | None = None,
                     source: str | None = None, ip: str | None = None,
                     min_severity: int | None = None, text: str | None = None,
                     after_id: int | None = None, limit: int = 100) -> list[dict]:
        where, args = [], []
        if since is not None:
            where.append("ts >= ?"); args.append(since)
        if until is not None:
            where.append("ts <= ?"); args.append(until)
        if source:
            where.append("source = ?"); args.append(source)
        if ip:
            where.append("(src_ip = ? OR dst_ip = ?)"); args += [ip, ip]
        if min_severity:
            where.append("severity >= ?"); args.append(min_severity)
        if text:
            where.append("summary LIKE ?"); args.append(f"%{text}%")
        if after_id is not None:
            where.append("id > ?"); args.append(after_id)
        sql = "SELECT * FROM events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        order = "ASC" if after_id is not None else "DESC"
        sql += f" ORDER BY id {order} LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self.db.execute(sql, args).fetchall()
        return [_row(r) for r in rows]

    def count_events(self, ip: str, since: float) -> dict[str, int]:
        with self._lock:
            rows = self.db.execute(
                "SELECT source, COUNT(*) n FROM events WHERE ts >= ? AND "
                "(src_ip = ? OR dst_ip = ?) GROUP BY source", (since, ip, ip)).fetchall()
        return {r["source"]: r["n"] for r in rows}

    def prune(self, retention_days: float, now: float | None = None) -> int:
        cutoff = (now or time.time()) - retention_days * 86400
        with self._lock:
            n = self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            self.db.execute("DELETE FROM protected_uptime WHERE ts < ?", (cutoff,))
        return n

    # -- alerts ------------------------------------------------------------
    def upsert_alert(self, a: Alert, dedupe_window: float) -> tuple[int, bool]:
        """Insert, or merge into an open alert with the same key. Returns (id, is_new)."""
        with self._lock:
            row = self.db.execute(
                "SELECT id, severity, count FROM alerts WHERE key = ? AND status != 'resolved' "
                "AND last_ts >= ? ORDER BY id DESC LIMIT 1",
                (a.key, a.ts - dedupe_window)).fetchone()
            ev = json.dumps(a.evidence, separators=(",", ":"), default=str)
            if row:
                self.db.execute(
                    "UPDATE alerts SET last_ts = MAX(last_ts, ?), count = ?, "
                    "severity = MAX(severity, ?), summary = ?, evidence = ? WHERE id = ?",
                    (a.ts, max(row["count"], a.count) if a.count > 1 else row["count"] + 1,
                     a.severity, a.summary, ev, row["id"]))
                return row["id"], False
            cur = self.db.execute(
                "INSERT INTO alerts(key,rule,severity,summary,src_ip,dst_ip,mitre,count,"
                "first_ts,last_ts,evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (a.key, a.rule, a.severity, a.summary, a.src_ip, a.dst_ip, a.mitre,
                 a.count, a.ts, a.ts, ev))
            return cur.lastrowid, True

    def query_alerts(self, status: str | None = None, min_severity: int | None = None,
                     ip: str | None = None, limit: int = 100) -> list[dict]:
        where, args = [], []
        if status == "active":
            where.append("status != 'resolved'")
        elif status:
            where.append("status = ?"); args.append(status)
        if min_severity:
            where.append("severity >= ?"); args.append(min_severity)
        if ip:
            where.append("(src_ip = ? OR dst_ip = ?)"); args += [ip, ip]
        sql = "SELECT * FROM alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY severity DESC, last_ts DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [_row(r, "evidence") for r in self.db.execute(sql, args).fetchall()]

    def get_alert(self, alert_id: int) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return _row(r, "evidence") if r else None

    def set_alert_status(self, alert_id: int, status: str, actor: str) -> bool:
        if status not in ("open", "ack", "resolved"):
            raise ValueError(status)
        with self._lock:
            n = self.db.execute("UPDATE alerts SET status = ? WHERE id = ?",
                                (status, alert_id)).rowcount
        self.audit(actor, f"alert.{status}", {"id": alert_id}, "ok" if n else "not found")
        return bool(n)

    # -- cursors / kv / baseline ------------------------------------------
    def get_cursor(self, name: str) -> tuple[int | None, int, str | None]:
        with self._lock:
            r = self.db.execute("SELECT inode, offset, extra FROM cursors WHERE name = ?",
                                (name,)).fetchone()
        return (r["inode"], r["offset"], r["extra"]) if r else (None, 0, None)

    def set_cursor(self, name: str, inode: int | None, offset: int,
                   extra: str | None = None) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO cursors VALUES (?,?,?,?)",
                            (name, inode, offset, extra))

    def kv_get(self, k: str, default: str | None = None) -> str | None:
        with self._lock:
            r = self.db.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
        return r["v"] if r else default

    def kv_set(self, k: str, v: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES (?,?)", (k, v))

    def baseline_seen(self, kind: str, value: str, ts: float) -> bool:
        """Record a baseline value. Returns True if it was new."""
        with self._lock:
            n = self.db.execute(
                "UPDATE baseline SET last_ts = MAX(last_ts, ?) WHERE kind = ? AND value = ?",
                (ts, kind, value)).rowcount
            if n:
                return False
            self.db.execute("INSERT INTO baseline VALUES (?,?,?,?)", (kind, value, ts, ts))
            return True

    def baseline_started(self, kind: str) -> float | None:
        with self._lock:
            r = self.db.execute("SELECT MIN(first_ts) m FROM baseline WHERE kind = ?",
                                (kind,)).fetchone()
        return r["m"]

    # -- protected / audit -------------------------------------------------
    def protected_state(self) -> tuple[str | None, float | None]:
        with self._lock:
            r = self.db.execute(
                "SELECT state, ts FROM protected_uptime ORDER BY ts DESC LIMIT 1").fetchone()
        return (r["state"], r["ts"]) if r else (None, None)

    def protected_record(self, state: str, ts: float) -> None:
        with self._lock:
            self.db.execute("INSERT INTO protected_uptime VALUES (?, ?)", (ts, state))

    def audit(self, actor: str, action: str, args: dict | None, result: str) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO audit(ts,actor,action,args,result) VALUES (?,?,?,?,?)",
                (time.time(), actor, action, json.dumps(args or {}, default=str), result))

    def stats(self) -> dict:
        with self._lock:
            r = self.db.execute(
                "SELECT COUNT(*) n, MIN(ts) a, MAX(ts) b FROM events").fetchone()
            by = self.db.execute(
                "SELECT source, COUNT(*) n, MAX(ts) last FROM events GROUP BY source").fetchall()
            al = self.db.execute(
                "SELECT status, COUNT(*) n FROM alerts GROUP BY status").fetchall()
        return {"events": r["n"], "first": r["a"], "last": r["b"],
                "sources": {x["source"]: {"n": x["n"], "last": x["last"]} for x in by},
                "alerts": {x["status"]: x["n"] for x in al}}


def _row(r: sqlite3.Row, json_col: str = "data") -> dict:
    d = dict(r)
    if d.get(json_col):
        d[json_col] = json.loads(d[json_col])
    return d
