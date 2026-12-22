"""Forensic cases: evidence kept when something could endanger a device at home.

A case opens by itself from a safety alert (or a serious alert caused by a
device on the LAN). It copies the hour before, keeps copying the suspect's
activity for a day after the last alert, and is never pruned with normal events.
Each entry is hashed together with the one before it, so later edits or gaps
show up in ``verify``. (Someone with full access to this account could rebuild
the chain; an exported copy kept elsewhere is the stronger proof.)

Cases only read and copy. They never contact, scan or block anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path

from .events import CRITICAL, HIGH, SEVERITY_NAMES
from .rules.safety import SAFETY_RULES, lan_host, own_ips

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY, opened_ts REAL NOT NULL, last_ts REAL NOT NULL,
  suspect TEXT NOT NULL, title TEXT NOT NULL, severity INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'          -- open | closed
);
CREATE TABLE IF NOT EXISTS case_items (
  case_id INTEGER NOT NULL, seq INTEGER NOT NULL, ts REAL NOT NULL,
  kind TEXT NOT NULL, event_id INTEGER, body TEXT NOT NULL, hash TEXT NOT NULL,
  PRIMARY KEY (case_id, seq)
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_case_event ON case_items(case_id, event_id)
  WHERE event_id IS NOT NULL;
"""
LOOKBACK = 3600
FOLLOW = 86400
MAX_LOOKBACK, MAX_ITEMS = 1000, 10000


def suspect_of(a, own=frozenset()) -> str | None:
    """Who to follow for this alert, or None when it does not call for a case."""
    if a.rule == "gateway_change" or a.rule in SAFETY_RULES:
        return a.src_ip or a.dst_ip or "unknown"
    # Suricata's "high" signatures often fire on this computer's own routine
    # traffic. They stay alerts; only critical ones open a case on ourselves.
    if a.src_ip in own and a.rule == "suricata" and a.severity < CRITICAL:
        return None
    if a.severity >= HIGH and a.rule != "protected" and lan_host(a.src_ip):
        return a.src_ip
    return None


class Cases:
    def __init__(self, store, guard, own: set[str] | None = None):
        self.store, self.guard = store, guard
        self._own = own
        with store._lock:
            store.db.executescript(SCHEMA)

    # -- writing --------------------------------------------------------
    def _add(self, cid: int, kind: str, ts: float, body: dict, event_id: int | None = None) -> bool:
        ts = float(ts)
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        with self.store._lock:
            db = self.store.db
            # The app (notes) and the collector both write: one at a time, or the chain breaks.
            db.execute("BEGIN IMMEDIATE")
            try:
                r = db.execute("SELECT seq, hash FROM case_items WHERE case_id=? "
                               "ORDER BY seq DESC LIMIT 1", (cid,)).fetchone()
                seq, prev = (r["seq"] + 1, r["hash"]) if r else (1, "")
                skip = (seq > MAX_ITEMS and kind == "event") or (event_id is not None and db.execute(
                    "SELECT 1 FROM case_items WHERE case_id=? AND event_id=?",
                    (cid, event_id)).fetchone())
                if not skip:
                    db.execute("INSERT INTO case_items VALUES (?,?,?,?,?,?,?)",
                               (cid, seq, ts, kind, event_id, text,
                                _hash(prev, cid, seq, ts, kind, text)))
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return not skip

    def _device(self, ip: str) -> dict | None:
        from .names import name_map
        d = name_map(self.store, self.guard).get(ip)
        return {"ip": ip, **d} if d else None

    def on_alerts(self, results) -> list[int]:
        """``results`` is Engine.process output. Returns ids of newly opened cases."""
        opened = []
        for aid, new, a in results:
            who = suspect_of(a, own_ips() if self._own is None else self._own)
            if not who or self.guard.involves_protected(who):
                continue
            with self.store._lock:
                r = self.store.db.execute(
                    "SELECT * FROM cases WHERE suspect=? AND status='open'", (who,)).fetchone()
                if r:
                    cid = r["id"]
                    self.store.db.execute(
                        "UPDATE cases SET last_ts=MAX(last_ts,?), severity=MAX(severity,?) WHERE id=?",
                        (a.ts, a.severity, cid))
                else:
                    cid = self.store.db.execute(
                        "INSERT INTO cases(opened_ts,last_ts,suspect,title,severity) VALUES (?,?,?,?,?)",
                        (a.ts, a.ts, who, a.summary, a.severity)).lastrowid
                    opened.append(cid)
            if r and not new:
                continue
            self._add(cid, "alert", a.ts, {
                "alert_id": aid, "rule": a.rule, "severity": a.severity, "summary": a.summary,
                "src_ip": a.src_ip, "dst_ip": a.dst_ip, "mitre": a.mitre, "evidence": a.evidence})
            if not r:
                dev = self._device(who)
                if dev:
                    self._add(cid, "device", a.ts, dev)
                past = self.store.query_events(ip=who, since=a.ts - LOOKBACK, limit=MAX_LOOKBACK)
                for e in reversed(past):
                    self._add(cid, "event", e["ts"], e, e["id"])
        return opened

    def collect(self, events) -> None:
        """Copy new activity by anyone under an open case."""
        with self.store._lock:
            live = {r["suspect"]: (r["id"], r["last_ts"]) for r in self.store.db.execute(
                "SELECT id, suspect, last_ts FROM cases WHERE status='open'")}
        if not live:
            return
        for e in events:
            for who in {e.src_ip, e.dst_ip} & live.keys():
                cid, last = live[who]
                if e.ts <= last + FOLLOW:
                    self._add(cid, "event", e.ts, vars(e), e.id)

    def note(self, cid: int, text: str, actor: str) -> None:
        self._add(cid, "note", time.time(), {"actor": actor, "text": text[:2000]})

    def close(self, cid: int, actor: str) -> bool:
        if not self.get(cid):
            return False
        self.note(cid, "case closed", actor)
        with self.store._lock:
            self.store.db.execute("UPDATE cases SET status='closed' WHERE id=?", (cid,))
        self.store.audit(actor, "case.close", {"id": cid}, "ok")
        return True

    # -- reading --------------------------------------------------------
    def list(self) -> list[dict]:
        with self.store._lock:
            rows = self.store.db.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM case_items i WHERE i.case_id=c.id) items "
                "FROM cases c ORDER BY status='closed', last_ts DESC").fetchall()
        return [dict(r) for r in rows]

    def get(self, cid: int) -> dict | None:
        c = next((c for c in self.list() if c["id"] == cid), None)
        if c:
            with self.store._lock:
                rows = self.store.db.execute(
                    "SELECT * FROM case_items WHERE case_id=? ORDER BY seq", (cid,)).fetchall()
            c["timeline"] = [{**dict(r), "body": json.loads(r["body"])} for r in rows]
            c["intact"] = self._intact(cid, rows)
        return c

    @staticmethod
    def _intact(cid: int, rows) -> bool:
        prev = ""
        for n, r in enumerate(rows, 1):
            if r["seq"] != n or r["hash"] != _hash(prev, cid, n, r["ts"], r["kind"], r["body"]):
                return False
            prev = r["hash"]
        return True

    def export(self, cid: int, directory: Path, actor: str) -> Path | None:
        """One JSON file with everything, readable only by this user."""
        c = self.get(cid)
        if not c:
            return None
        directory.mkdir(parents=True, exist_ok=True)
        p = directory / f"case-{cid}-{datetime.now():%Y%m%d-%H%M%S}.json"
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump({**c, "severity": SEVERITY_NAMES[c["severity"]], "exported_ts": time.time()},
                      f, indent=2, default=str)
        self.store.audit(actor, "case.export", {"id": cid, "file": str(p)}, "ok")
        return p


def _hash(prev: str, cid: int, seq: int, ts: float, kind: str, body: str) -> str:
    return hashlib.sha256(f"{prev}|{cid}|{seq}|{ts!r}|{kind}|{body}".encode()).hexdigest()
