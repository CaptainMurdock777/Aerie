"""Service layer: the one read/act API over the store.

The desktop app uses it now; the MCP server and REST API (Phase 5) use the
same functions, so there is one source of truth. Nothing here calls out to
the network or to any AI service.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from collections import Counter, defaultdict

from . import config, names as names_mod, storage, router as router_mod
from .cases import Cases
from .enrich import Geo, Nets
from .events import SEVERITY_NAMES
from .guard import Guard
from .store import Store

FLOW_KINDS = ("conn", "flow")
INGEST_UNIT = "aerie-ingest.service"


class Service:
    def __init__(self, cfg: config.Config, store: Store | None = None,
                 guard: Guard | None = None, geo: Geo | None = None):
        self.cfg = cfg
        self.guard = guard or Guard()
        self.store = store or Store(cfg.db_path, guard=self.guard)
        self.nets = Nets(cfg["network"]["local_nets"])
        self.geo = geo or Geo(cfg["geoip"])
        self.cases = Cases(self.store, self.guard)

    # -- reads --------------------------------------------------------------
    def events(self, after_id: int | None = None, limit: int = 200, **flt) -> list[dict]:
        return self.store.query_events(after_id=after_id, limit=limit, **flt)

    def last_event_id(self) -> int:
        with self.store._lock:
            r = self.store.db.execute("SELECT MAX(id) m FROM events").fetchone()
        return r["m"] or 0

    def alerts(self, status: str | None = "active", min_severity: int | None = None,
               ip: str | None = None, limit: int = 200) -> list[dict]:
        return self.store.query_alerts(status=status, min_severity=min_severity,
                                       ip=ip, limit=limit)

    def alerts_changed(self, since_ts: float) -> list[dict]:
        """Alerts created or updated at or after ``since_ts`` (event time)."""
        with self.store._lock:
            rows = self.store.db.execute(
                "SELECT * FROM alerts WHERE last_ts >= ? ORDER BY last_ts", (since_ts,)
            ).fetchall()
        return [_alert(r) for r in rows]

    def alert(self, alert_id: int) -> dict | None:
        return self.store.get_alert(alert_id)

    def pivot(self, ip: str, hours: float = 24, limit: int = 300) -> dict:
        since = time.time() - hours * 3600
        return {"ip": ip,
                "name": self.name_of(ip),
                "geo": self.geo.lookup(ip) if self.nets.is_external(ip) else None,
                "local": self.nets.is_local(ip),
                "counts": self.store.count_events(ip, since),
                "alerts": self.store.query_alerts(ip=ip, limit=100),
                "events": self.store.query_events(ip=ip, since=since, limit=limit)}

    def names(self) -> dict[str, dict]:
        """ip -> {name, src, mac, vendor, label, ...} (see names.name_map)."""
        self.guard.reload()
        return names_mod.name_map(self.store, self.guard)

    def name_of(self, ip: str) -> dict | None:
        return self.names().get(ip)

    def set_name(self, ip: str, name: str | None, actor: str) -> dict:
        """Give a device your own name (empty removes it). Audited."""
        self.guard.reload()
        try:
            key = names_mod.set_label(self.store, self.guard, ip, name)
        except PermissionError:
            self.store.audit(actor, "name.set", {"ip": "PROTECTED"}, "refused: protected")
            return {"ok": False, "error": "protected device"}
        self.store.audit(actor, "name.set", {"key": key, "name": name or None}, "ok")
        return {"ok": True, "key": key}

    # -- forensic cases and the hands-off rule -----------------------------
    def export_case(self, case_id: int, actor: str) -> str | None:
        p = self.cases.export(case_id, config.data_dir() / "cases", actor)
        return str(p) if p else None

    # -- router (read-only) --------------------------------------------------
    def router(self) -> dict | None:
        """Latest view of the router, or None when it was never connected."""
        raw = self.store.kv_get(router_mod.KV)
        r = json.loads(raw) if raw else None
        if r:
            self.guard.reload()
            r["devices"] = [d for d in r.get("devices", [])
                            if not self.guard.involves_protected(d["ip"], d["mac"])]
            r["connected"] = router_mod.load_login() is not None
        return r

    def router_connect(self, password: str, actor: str) -> dict:
        """Try the login once; keep it only if it works. Talks to the router."""
        from .rules.safety import GatewayWatch
        gw = GatewayWatch(self.store)
        cur = gw.current()
        try:
            if not cur:
                raise router_mod.RouterError("router not found on this network")
            r = router_mod.fetch(gw, {"host": cur[0], "mac": cur[1], "password": password})
        except router_mod.RouterError as ex:
            self.store.audit(actor, "router.connect", {}, f"error: {ex}")
            return {"ok": False, "error": str(ex)}
        except Exception as ex:     # noqa: BLE001 - name the kind only, never the content
            self.store.audit(actor, "router.connect", {}, f"error: {type(ex).__name__}")
            return {"ok": False, "error": f"unexpected reply ({type(ex).__name__})"}
        router_mod.save_login(*cur, password)
        router_mod.remember(self.store, self.guard, r)
        self.store.audit(actor, "router.connect", {"model": r["model"]}, "ok")
        return {"ok": True, "error": None, "devices": len(r["devices"])}

    def router_forget(self, actor: str) -> bool:
        ok = router_mod.forget_login()
        self.store.audit(actor, "router.forget", {}, "ok" if ok else "not connected")
        return ok

    def clearance(self) -> dict:
        """Devices the user lets Aerie touch. Everything else is hands-off."""
        return self.guard.clearance()

    def clear_device(self, ip: str, allow: bool, actor: str) -> dict:
        """User action only (CLI/app). Must never be exposed to MCP or rules."""
        try:
            if allow:
                self.guard.allow(ip, (self.name_of(ip) or {}).get("mac"))
            elif not self.guard.revoke(ip):
                return {"ok": False, "error": "it was not cleared"}
        except (PermissionError, ValueError) as ex:
            self.store.audit(actor, "clearance", {"allow": allow}, str(ex))
            return {"ok": False, "error": str(ex)}
        self.store.audit(actor, "clearance", {"ip": ip, "allow": allow}, "ok")
        return {"ok": True}

    def add_gear(self, ip: str, actor: str) -> None:
        self.guard.add_gear(ip, (self.name_of(ip) or {}).get("mac"))
        self.store.audit(actor, "gear.add", {"ip": ip}, "ok")

    def host(self) -> dict | None:
        raw = self.store.kv_get("host")
        return json.loads(raw) if raw else None

    def protected(self) -> dict:
        """One word only: up, down, or unset. Nothing else about the device."""
        self.guard.reload()
        if not self.guard.configured:
            return {"state": "unset"}
        state, _ = self.store.protected_state()
        return {"state": state or "unknown"}

    def status(self) -> dict:
        raw = self.store.kv_get("daemon")
        d = json.loads(raw) if raw else None
        alive = False
        if d:
            try:
                os.kill(d["pid"], 0)
                alive = time.time() - d["ts"] < 30
            except (ProcessLookupError, PermissionError):
                alive = False
        s = self.store.stats()
        return {"ingest": {"alive": alive, "ts": d and d["ts"], "started": d and d["started"],
                           "pid": d and d["pid"]},
                "sources": (d or {}).get("sources", {}),
                "rules": len((d or {}).get("rules", [])),
                "rule_errors": len((d or {}).get("rule_errors", [])),
                "geoip": bool((d or {}).get("geoip")),
                "ioc": sum((d or {}).get("ioc", {}).values()) if d else 0,
                "events": s["events"], "alerts": s["alerts"],
                "protected": self.protected(),
                "cases": sum(c["status"] == "open" for c in self.cases.list()),
                "cleared": len(self.guard.clearance()["devices"]),
                "storage": self.storage(max_age=60),
                "mcp": False, "ai": False}

    def storage(self, max_age: float = 0) -> dict:
        """How much Aerie keeps, for how long, and how much disk is left.
        ``max_age``: reuse a report this many seconds old (it counts rows)."""
        hit = getattr(self, "_storage", None)
        if hit and time.time() - hit[0] < max_age:
            return hit[1]
        raw = self.store.kv_get("daemon")
        skipped = (json.loads(raw).get("storage") or {}).get("skipped") if raw else None
        r = storage.report(self.store, self.cfg, skipped)
        self._storage = (time.time(), r)
        return r

    # -- aggregates for charts ---------------------------------------------
    def charts(self, now: float | None = None, minutes: int = 60, top_window: int = 900,
               top_n: int = 8) -> dict:
        now = now or time.time()
        since = now - minutes * 60
        with self.store._lock:
            db = self.store.db
            epm = db.execute(
                "SELECT CAST(ts / 60 AS INTEGER) m, COUNT(*) n FROM events WHERE ts >= ? "
                "GROUP BY m", (since,)).fetchall()
            sev = db.execute(
                "SELECT severity, COUNT(*) n FROM alerts WHERE status != 'resolved' "
                "GROUP BY severity").fetchall()
            t0 = now - top_window
            src = db.execute(
                "SELECT src_ip ip, COUNT(*) n FROM events WHERE ts >= ? AND src_ip IS NOT NULL "
                "GROUP BY src_ip ORDER BY n DESC LIMIT ?", (t0, top_n)).fetchall()
            ports = db.execute(
                "SELECT dst_port p, COUNT(*) n FROM events WHERE ts >= ? AND dst_port IS NOT NULL "
                "AND kind IN ('conn','flow','alert') GROUP BY dst_port ORDER BY n DESC LIMIT ?",
                (t0, top_n)).fetchall()
            proto = db.execute(
                "SELECT COALESCE(proto, '?') p, COUNT(*) n FROM events WHERE ts >= ? "
                "AND kind IN ('conn','flow') GROUP BY p ORDER BY n DESC LIMIT ?",
                (t0, top_n)).fetchall()
        first = int(since // 60) + 1
        per = {r["m"]: r["n"] for r in epm}
        return {
            "epm": [[m * 60, per.get(m, 0)] for m in range(first, int(now // 60) + 1)],
            "severity": {SEVERITY_NAMES[r["severity"]]: r["n"] for r in sev},
            "top_src": [[r["ip"], r["n"]] for r in src],
            "top_ports": [[r["p"], r["n"]] for r in ports],
            "proto": [[r["p"], r["n"]] for r in proto],
        }

    def network(self, window: int = 300, now: float | None = None,
                peers_per_host: int = 12) -> list[dict]:
        """Local hosts and who each is talking to right now."""
        now = now or time.time()
        with self.store._lock:
            rows = self.store.db.execute(
                "SELECT src_ip, dst_ip, dst_port, COUNT(*) n, MAX(ts) last FROM events "
                "WHERE ts >= ? AND kind IN ('conn','flow') AND src_ip IS NOT NULL "
                "AND dst_ip IS NOT NULL GROUP BY src_ip, dst_ip, dst_port",
                (now - window,)).fetchall()
        hosts: dict[str, dict] = defaultdict(lambda: {"n": 0, "peers": Counter(), "last": 0})
        for r in rows:
            src, dst = r["src_ip"], r["dst_ip"]
            if self.nets.is_local(src):
                local, peer = src, dst
            elif self.nets.is_local(dst):
                local, peer = dst, src
            else:
                continue
            h = hosts[local]
            h["n"] += r["n"]
            h["last"] = max(h["last"], r["last"])
            h["peers"][(peer, r["dst_port"])] += r["n"]
        out = []
        for ip, h in sorted(hosts.items(), key=lambda kv: -kv[1]["n"]):
            peers = []
            for (peer, port), n in h["peers"].most_common(peers_per_host):
                ext = self.nets.is_external(peer)
                g = self.geo.lookup(peer) if ext else None
                peers.append({"ip": peer, "port": port, "n": n, "ext": ext,
                              "cc": g.get("cc") if g else None})
            out.append({"ip": ip, "n": h["n"], "last": h["last"],
                        "npeers": len(h["peers"]), "peers": peers})
        return out

    def geo_points(self, events: list[dict]) -> list[dict]:
        """External IPs in ``events`` with a location (needs GeoLite2 City)."""
        if not self.geo.available:
            return []
        seen: dict[str, dict] = {}
        for e in events:
            for ip in (e.get("src_ip"), e.get("dst_ip")):
                if not ip or ip in seen or not self.nets.is_external(ip):
                    continue
                g = self.geo.lookup(ip)
                if g and g.get("lat") is not None:
                    seen[ip] = {"ip": ip, "lat": g["lat"], "lon": g["lon"], "cc": g.get("cc"),
                                "sev": e.get("severity", 1)}
        return list(seen.values())

    def recent_geo(self, minutes: int = 15) -> list[dict]:
        evs = self.store.query_events(since=time.time() - minutes * 60, limit=5000)
        return self.geo_points(evs)

    # -- actions ------------------------------------------------------------
    def set_alert_status(self, alert_id: int, status: str, actor: str) -> bool:
        return self.store.set_alert_status(alert_id, status, actor=actor)

    def ingest_control(self, action: str, actor: str) -> dict:
        """start | stop | restart the ingest user service (no root)."""
        if action not in ("start", "stop", "restart"):
            raise ValueError(action)
        try:
            r = subprocess.run(["systemctl", "--user", action, INGEST_UNIT],
                               capture_output=True, text=True, timeout=30)
            ok, err = r.returncode == 0, r.stderr.strip()[:200]
        except (OSError, subprocess.TimeoutExpired) as ex:
            ok, err = False, str(ex)[:200]
        self.store.audit(actor, f"ingest.{action}", {}, "ok" if ok else f"error: {err}")
        return {"ok": ok, "error": None if ok else err}

    def audit(self, actor: str, action: str, args: dict | None, result: str) -> None:
        self.store.audit(actor, action, args, result)


def _alert(r) -> dict:
    d = dict(r)
    if d.get("evidence"):
        d["evidence"] = json.loads(d["evidence"])
    return d
