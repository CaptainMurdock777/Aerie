"""Storage rules: keep Aerie from filling the disk.

What is kept, and for how long:

  every event, in full ........ 14 days   (store.retention_days)
  daily traffic totals ........ 1 year    (per device, per peer and port)
  daily DNS totals ............ 1 year    (per device, per name)
  alerts ...................... 1 year
  forensic cases .............. until you delete them; never touched here
  audit log ................... never touched here

Duplicates: Suricata and Zeek both describe the same connections, DNS
lookups, TLS and HTTP. While Zeek is working, Suricata's copy still goes to
the rules but is not stored. If Zeek stops, Suricata's copy is stored again.

Size cap: when Aerie's data passes ``max_gb``, the oldest full events go
first, then the oldest daily totals, then the oldest alerts. Cases and the
audit log are never removed to make room.

Low disk: a warning below ``disk_warn_gb`` free; below ``disk_critical_gb``
Aerie also cuts full events down to the last ``emergency_days``.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

from .events import HIGH, WARNING, Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic_daily (
    day TEXT NOT NULL,               -- local date, YYYY-MM-DD
    device TEXT NOT NULL,            -- the home-network side
    peer TEXT NOT NULL,
    port INTEGER NOT NULL,           -- the server port
    proto TEXT NOT NULL,
    dir TEXT NOT NULL,               -- out: device started it; in: peer did
    conns INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,      -- sent by the device
    bytes_in INTEGER NOT NULL,       -- received by the device
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    PRIMARY KEY (day, device, peer, port, proto, dir)
);
CREATE INDEX IF NOT EXISTS ix_traffic_device ON traffic_daily(device, day);

CREATE TABLE IF NOT EXISTS dns_daily (
    day TEXT NOT NULL,
    device TEXT NOT NULL,
    query TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (day, device, query)
);
CREATE INDEX IF NOT EXISTS ix_dns_device ON dns_daily(device, day);

CREATE TABLE IF NOT EXISTS rollup_days (
    day TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    conns INTEGER NOT NULL,
    source TEXT NOT NULL
);
"""

# Suricata kind -> the Zeek kind that covers it.
DUPLICATES = {"flow": "conn", "dns": "dns", "tls": "tls", "http": "http"}
ZEEK_FRESH = 900          # seconds: Zeek counts as working if seen this recently
SETTLE = 2 * 3600         # roll a day up only this long after it ends
GB = 1024 ** 3

# Tables the size cap may shrink, in the order it shrinks them.
_CAP_ORDER = (("events", "ts"), ("traffic_daily", "day"), ("dns_daily", "day"),
              ("alerts", "last_ts"))


class Dedupe:
    """Says which Suricata events need not be stored because Zeek has them."""

    def __init__(self, enabled: bool = True, clock=time.time):
        self.enabled = enabled
        self.clock = clock
        self.zeek_seen: dict[str, float] = {}
        self.skipped = 0

    def note(self, events) -> None:
        now = self.clock()
        for e in events:
            if e.source == "zeek":
                self.zeek_seen[e.kind] = now

    def skip(self, e) -> bool:
        if not self.enabled or e.source != "suricata":
            return False
        zk = DUPLICATES.get(e.kind)
        if zk is None:
            return False
        seen = self.zeek_seen.get(zk)
        if seen is None or self.clock() - seen > ZEEK_FRESH:
            return False
        self.skipped += 1
        return True


def init(db: sqlite3.Connection) -> None:
    db.executescript(SCHEMA)


def _day(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def _day_bounds(day: str) -> tuple[float, float]:
    d = datetime.strptime(day, "%Y-%m-%d")
    return d.timestamp(), (d + timedelta(days=1)).timestamp()


# -- daily totals --------------------------------------------------------------
def rollup(store, nets, now: float | None = None) -> list[str]:
    """Write daily totals for every finished day that has events and no
    totals yet. Returns the days written."""
    now = now or time.time()
    done_before = _day(now - SETTLE)          # days strictly before this are finished
    with store._lock:
        db = store.db
        init(db)
        r = db.execute("SELECT MIN(ts) m FROM events").fetchone()
        if r["m"] is None:
            return []
        have = {x["day"] for x in db.execute("SELECT day FROM rollup_days")}
    out = []
    day = _day(r["m"])
    while day < done_before:
        if day not in have and _has_events(store, day):
            _rollup_day(store, nets, day, now)
            out.append(day)
        day = (datetime.strptime(day, "%Y-%m-%d") + timedelta(days=1)).strftime("%Y-%m-%d")
    return out


def _has_events(store, day: str) -> bool:
    """A day with no events at all means the collector was off: no totals,
    so a quiet day is never confused with a missing one."""
    t0, t1 = _day_bounds(day)
    with store._lock:
        return store.db.execute("SELECT 1 FROM events WHERE ts >= ? AND ts < ? LIMIT 1",
                                (t0, t1)).fetchone() is not None


def _rollup_day(store, nets, day: str, now: float) -> None:
    t0, t1 = _day_bounds(day)
    db = store.db
    with store._lock:
        n = db.execute("SELECT COUNT(*) n FROM events WHERE ts >= ? AND ts < ? AND "
                       "source='zeek' AND kind='conn'", (t0, t1)).fetchone()["n"]
        # Zeek if it ran that day; Suricata's flows otherwise. Never both.
        if n:
            src, kind = "zeek", "conn"
            up, down = "$.orig_bytes", "$.resp_bytes"
        else:
            src, kind = "suricata", "flow"
            up, down = "$.bytes_toserver", "$.bytes_toclient"
        rows = db.execute(
            f"SELECT src_ip, dst_ip, IFNULL(dst_port, 0) port, IFNULL(proto, '') proto, "
            f"COUNT(*) c, SUM(IFNULL(json_extract(data, '{up}'), 0)) up, "
            f"SUM(IFNULL(json_extract(data, '{down}'), 0)) down, MIN(ts) a, MAX(ts) b "
            f"FROM events WHERE ts >= ? AND ts < ? AND source = ? AND kind = ? "
            f"AND src_ip IS NOT NULL AND dst_ip IS NOT NULL "
            f"GROUP BY src_ip, dst_ip, port, proto", (t0, t1, src, kind)).fetchall()
        dns = db.execute(
            "SELECT src_ip, LOWER(json_extract(data, '$.query')) q, COUNT(*) c FROM events "
            "WHERE ts >= ? AND ts < ? AND kind = 'dns' AND source = ? AND src_ip IS NOT NULL "
            "AND json_extract(data, '$.query') IS NOT NULL GROUP BY src_ip, q",
            (t0, t1, "zeek" if n else "suricata")).fetchall()
        tr: dict[tuple, list] = {}
        conns = 0
        for x in rows:
            if nets.is_local(x["src_ip"]):
                key = (x["src_ip"], x["dst_ip"], x["port"], x["proto"], "out")
                sent, got = x["up"], x["down"]
            elif nets.is_local(x["dst_ip"]):
                key = (x["dst_ip"], x["src_ip"], x["port"], x["proto"], "in")
                sent, got = x["down"], x["up"]
            else:
                continue
            conns += x["c"]
            v = tr.get(key)
            if v:
                v[0] += x["c"]; v[1] += sent; v[2] += got
                v[3] = min(v[3], x["a"]); v[4] = max(v[4], x["b"])
            else:
                tr[key] = [x["c"], sent, got, x["a"], x["b"]]
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM traffic_daily WHERE day = ?", (day,))
            db.execute("DELETE FROM dns_daily WHERE day = ?", (day,))
            db.executemany("INSERT INTO traffic_daily VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           [(day, *k[:4], k[4], int(v[0]), int(v[1]), int(v[2]), v[3], v[4])
                            for k, v in tr.items()])
            db.executemany("INSERT INTO dns_daily VALUES (?,?,?,?)",
                           [(day, x["src_ip"], x["q"], x["c"]) for x in dns
                            if nets.is_local(x["src_ip"])])
            db.execute("INSERT OR REPLACE INTO rollup_days VALUES (?,?,?,?)",
                       (day, now, conns, src))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise


# -- size ------------------------------------------------------------------
def used_bytes(db: sqlite3.Connection) -> int:
    """Bytes holding data. Space freed by deletes is reused before the file
    grows, so this, not the file size, is what the cap measures."""
    pc = db.execute("PRAGMA page_count").fetchone()[0]
    fl = db.execute("PRAGMA freelist_count").fetchone()[0]
    ps = db.execute("PRAGMA page_size").fetchone()[0]
    return (pc - fl) * ps


def enforce(store, cfg: dict, now: float | None = None) -> dict:
    """Apply retention, then the size cap. Returns what was removed."""
    now = now or time.time()
    s = cfg["store"]
    out = {"events": 0, "traffic_daily": 0, "dns_daily": 0, "alerts": 0, "cap": False}
    keep_day = _day(now - s["totals_days"] * 86400)
    with store._lock:
        db = store.db
        init(db)
        out["events"] = store.prune(s["retention_days"], now)
        out["traffic_daily"] = db.execute("DELETE FROM traffic_daily WHERE day < ?",
                                          (keep_day,)).rowcount
        out["dns_daily"] = db.execute("DELETE FROM dns_daily WHERE day < ?",
                                      (keep_day,)).rowcount
        db.execute("DELETE FROM rollup_days WHERE day < ?", (keep_day,))
        out["alerts"] = db.execute("DELETE FROM alerts WHERE last_ts < ?",
                                   (now - s["alert_days"] * 86400,)).rowcount
        cap = float(s["max_gb"]) * GB
        if cap > 0 and used_bytes(db) > cap:
            out["cap"] = True
            target = cap * 0.9
            for table, col in _CAP_ORDER:
                while used_bytes(db) > target:
                    n = _drop_oldest(db, table, col, now)
                    if not n:
                        break
                    out[table] += n
                if used_bytes(db) <= target:
                    break
    return out


def _drop_oldest(db, table: str, col: str, now: float) -> int:
    """Remove the oldest slice of a table. Full events keep their last day."""
    r = db.execute(f"SELECT MIN({col}) m FROM {table}").fetchone()
    if r[0] is None:
        return 0
    if col == "day":
        return db.execute(f"DELETE FROM {table} WHERE day = ?", (r[0],)).rowcount
    cut = r[0] + 6 * 3600
    if table == "events":
        cut = min(cut, now - 86400)
        if cut <= r[0]:
            return 0
    return db.execute(f"DELETE FROM {table} WHERE {col} < ?", (cut,)).rowcount


# -- disk ------------------------------------------------------------------
def disk_free(path: str) -> tuple[int, int]:
    """(free, total) bytes on the filesystem holding ``path``."""
    p = Path(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    u = shutil.disk_usage(p)
    return u.free, u.total


def check_disk(store, cfg: dict, now: float | None = None) -> tuple[Alert | None, int]:
    """Low-disk warning. Below the critical level, also cut full events to
    ``emergency_days``. Returns (alert or None, events removed)."""
    now = now or time.time()
    s = cfg["store"]
    if store.path == ":memory:":
        return None, 0
    free, _ = disk_free(store.path)
    gb = free / GB
    if gb >= s["disk_warn_gb"]:
        return None, 0
    logs = dir_size(cfg["sources"]["suricata_eve"], parent=True)
    extra = f" · Suricata's own logs use {logs / GB:.1f} GB" if logs > GB else ""
    if gb < s["disk_critical_gb"]:
        n = store.prune(s["emergency_days"], now)
        return Alert(now, "disk_low", HIGH,
                     f"Disk almost full — {gb:.1f} GB free. Aerie cut its full event "
                     f"history to {s['emergency_days']} days; cases kept{extra}",
                     key="disk_low:critical", evidence={"free_bytes": free, "removed": n}), n
    return Alert(now, "disk_low", WARNING, f"Disk getting full — {gb:.1f} GB free{extra}",
                 key="disk_low:warn", evidence={"free_bytes": free}), 0


def dir_size(path: str, parent: bool = False, depth: int = 0) -> int:
    """Total size of the files in a directory, ``depth`` levels down. With
    ``parent``, the directory holding ``path``. Unreadable parts count 0."""
    d = Path(path).parent if parent else Path(path)
    total = 0
    try:
        with os.scandir(d) as it:
            for e in it:
                try:
                    if e.is_file(follow_symlinks=False):
                        total += e.stat(follow_symlinks=False).st_size
                    elif depth > 0 and e.is_dir(follow_symlinks=False):
                        total += dir_size(e.path, depth=depth - 1)
                except OSError:
                    pass
    except OSError:
        return 0
    return total


# -- report ----------------------------------------------------------------
def report(store, cfg: dict, skipped: int | None = None) -> dict:
    s = cfg["store"]
    with store._lock:
        db = store.db
        init(db)
        used = used_bytes(db)
        counts = {}
        for t in ("events", "traffic_daily", "dns_daily", "alerts", "cases", "case_items"):
            try:
                counts[t] = db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.OperationalError:
                counts[t] = 0
        ev = db.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
        days = db.execute("SELECT MIN(day), MAX(day), COUNT(*) FROM rollup_days").fetchone()
    try:
        size = sum(os.path.getsize(store.path + x) for x in ("", "-wal")
                   if os.path.exists(store.path + x))
    except OSError:
        size = 0
    free, total = disk_free(store.path) if store.path != ":memory:" else (0, 0)
    span = (ev[1] - ev[0]) / 86400 if ev[0] else 0
    return {"file_bytes": size, "used_bytes": used, "cap_bytes": int(float(s["max_gb"]) * GB),
            "disk_free": free, "disk_total": total,
            "disk_warn": int(s["disk_warn_gb"] * GB), "disk_critical": int(s["disk_critical_gb"] * GB),
            "counts": counts, "events_first": ev[0], "events_days": span,
            "totals_first": days[0], "totals_last": days[1], "totals_days": days[2],
            "per_day": used / span if span >= 1 else None,
            "retention_days": s["retention_days"], "totals_keep": s["totals_days"],
            "alert_days": s["alert_days"], "skip_duplicates": s["skip_duplicates"],
            "skipped": skipped,
            "suricata_logs": dir_size(cfg["sources"]["suricata_eve"], parent=True),
            # current/ plus one folder per past day
            "zeek_logs": dir_size(cfg["sources"]["zeek_dir"], parent=True, depth=1)}
