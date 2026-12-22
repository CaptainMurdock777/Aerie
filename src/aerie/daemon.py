"""Ingest daemon: follow all sources, store events, run rules, watch the
PROTECTED device, poll host state. One process, one main loop.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import time
from pathlib import Path

from . import config, storage, router
from .cases import Cases
from .enrich import IOC, Geo, Nets
from .events import PROTECTED, SEVERITY_NAMES
from .guard import Guard
from .hoststate import HostState
from .names import NameBook
from .parsers import fail2ban, suricata
from .parsers.syslog import auth_event, split_journal, split_line, syslog_event
from .parsers.zeek import ZeekParser
from .protected import ProtectedWatch
from .rules.engine import Ctx, Engine
from .rules.safety import GatewayWatch
from .store import Store
from .tailer import FileTail, JournalTail

log = logging.getLogger("aerie")


class Source:
    """A tail plus a line -> Event function."""

    def __init__(self, name, tail, parse):
        self.name, self.tail, self.parse = name, tail, parse
        self.lines = 0
        self.last = None

    @property
    def error(self):
        return self.tail.error


def build_sources(cfg, store) -> list[Source]:
    s = cfg["sources"]
    out: list[Source] = []
    out.append(Source("suricata", FileTail("suricata", s["suricata_eve"], store),
                      suricata.parse_line))
    zdir = Path(s["zeek_dir"])
    for name in s["zeek_logs"]:
        zp = ZeekParser(name, str(zdir / f"{name}.log"))
        out.append(Source(f"zeek.{name}", FileTail(f"zeek.{name}", str(zdir / f"{name}.log"), store),
                          zp.feed))
    out.append(Source("fail2ban", FileTail("fail2ban", s["fail2ban_log"], store),
                      fail2ban.parse_line))

    def from_file(line, fn):
        p = split_line(line)
        return fn(*p) if p else None

    use_journal = s.get("journald", True)
    if os.path.exists(s["auth_log"]) or not use_journal:
        out.append(Source("auth", FileTail("auth", s["auth_log"], store),
                          lambda l: from_file(l, lambda ts, h, prog, msg: auth_event(ts, prog, msg))))
    else:
        out.append(Source("auth", JournalTail("auth.journal", store,
                                              ["_COMM=sshd", "+", "_COMM=sshd-session",
                                               "+", "SYSLOG_IDENTIFIER=sudo"]),
                          lambda l: (lambda p: auth_event(p[0], p[2], p[3]) if p else None)(
                              split_journal(l))))
    if os.path.exists(s["syslog"]) or not use_journal:
        out.append(Source("syslog", FileTail("syslog", s["syslog"], store),
                          lambda l: from_file(l, syslog_event)))
    else:
        out.append(Source("syslog", JournalTail("syslog.journal", store, [], ["-p", "warning"]),
                          lambda l: (lambda p: syslog_event(*p) if p else None)(split_journal(l))))
    return out


class Daemon:
    def __init__(self, cfg: config.Config):
        self.cfg = cfg
        self.guard = Guard()
        self.store = Store(cfg.db_path, guard=self.guard)
        self.nets = Nets(cfg["network"]["local_nets"])
        self.geo = Geo(cfg["geoip"])
        self.ioc = IOC()
        self.engine = Engine(Ctx(cfg, self.store, self.nets, self.geo, self.ioc))
        self.sources = build_sources(cfg, self.store)
        self.host = HostState(self.store, cfg["host"]["top_n"])
        self.watch = ProtectedWatch(self.guard, self.store, cfg["protected"]["offline_after"])
        self.names = NameBook(self.store, self.guard, self.nets)
        if not self.names.devices and not self.names.ip_names:
            n = self.names.backfill(cfg["sources"]["zeek_dir"],
                                    since_events=time.time() - cfg["store"]["retention_days"] * 86400)
            log.info("names: backfilled from %d records", n)
        self.cases = Cases(self.store, self.guard)
        self.gateway = GatewayWatch(self.store)
        self.dedupe = storage.Dedupe(cfg["store"]["skip_duplicates"])
        self.router = router.RouterWatch(self.gateway)
        self.running = True
        self.started = time.time()

    def stop(self, *_):
        self.running = False

    def notify(self, alert_id: int, alert) -> None:
        """Immediate delivery hook. Phase 1: log line (journald when run under
        systemd). The dashboard (Phase 2) pushes over WebSocket."""
        level = logging.CRITICAL if alert.severity >= PROTECTED else logging.WARNING
        log.log(level, "ALERT %s #%d %s %s", SEVERITY_NAMES[alert.severity].upper(),
                alert_id, alert.src_ip or "-", alert.summary)

    def write_status(self) -> None:
        st = {"pid": os.getpid(), "ts": time.time(), "started": self.started,
              "sources": {s.name: {"lines": s.lines, "last": s.last, "error": s.error}
                          for s in self.sources},
              "rules": [r.name for r in self.engine.rules],
              "rule_errors": self.engine.errors,
              "geoip": self.geo.available,
              "ioc": {"domains": len(self.ioc.domains), "ips": len(self.ioc.ips)},
              "names": {"devices": len(self.names.devices), "addresses": len(self.names.ip_names)},
              "storage": {"skipped": self.dedupe.skipped}}
        self.store.kv_set("daemon", json.dumps(st))

    def housekeep(self, now: float) -> None:
        """Hourly: daily totals for finished days, then retention and the cap."""
        try:
            days = storage.rollup(self.store, self.nets, now)
            if days:
                log.info("daily totals written: %s", ", ".join(days))
        except Exception as ex:        # totals trouble must not stop pruning
            log.error("rollup: %r", ex)
        r = storage.enforce(self.store, self.cfg, now)
        self.names.prune(self.cfg["store"]["retention_days"])
        gone = {k: v for k, v in r.items() if k != "cap" and v}
        if gone:
            log.info("storage: removed %s%s", gone, " (size cap)" if r["cap"] else "")

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        for s in self.sources:
            if isinstance(s.tail, JournalTail):
                s.tail.start()
        self.router.start()
        poll = self.cfg["sources"]["poll_interval"]
        host_every = self.cfg["host"]["poll_interval"]
        prot_every = self.cfg["protected"]["check_interval"]
        next_host = next_prot = next_status = next_prune = next_arp = next_disk = 0.0
        log.info("aerie ingest started; db=%s", self.cfg.db_path)
        while self.running:
            t0 = time.time()
            batch = []
            for s in self.sources:
                lines = s.tail.poll()
                if not lines:
                    continue
                s.lines += len(lines)
                s.last = t0
                for line in lines:
                    try:
                        e = s.parse(line)
                    except Exception as ex:
                        log.debug("parse error %s: %r", s.name, ex)
                        continue
                    if e:
                        batch.append(e)
            if t0 >= next_host:
                try:
                    batch += self.host.poll()
                except Exception as ex:
                    log.warning("host poll: %r", ex)
                ge = self.gateway.check(t0)
                if ge:
                    batch.append(ge)
                next_host = t0 + host_every
            if batch:
                self.dedupe.note(batch)
                stored, unstored = self.store.ingest(batch, self.dedupe.skip)
                self.names.observe(stored)
                # The rules see duplicates too; only storage skips them.
                results = self.engine.process(stored + unstored if unstored else stored)
                for aid, new, a in results:
                    if new:
                        self.notify(aid, a)
                try:
                    for cid in self.cases.on_alerts(results):
                        log.warning("CASE #%d opened", cid)
                    self.cases.collect(stored)
                except Exception as ex:      # evidence trouble must not stop ingest
                    log.error("cases: %r", ex)
            if t0 >= next_prot:
                a = self.watch.check(t0)
                if a:
                    aid, _ = self.store.upsert_alert(a, self.cfg["alerts"]["dedupe_window"])
                    self.notify(aid, a)
                next_prot = t0 + prot_every
            rr = self.router.take()
            if rr:
                rr = router.remember(self.store, self.guard, rr)
                if rr["ok"]:
                    self.names.observe_router(rr["devices"], t0)
                else:
                    log.warning("router: %s", rr["error"])
            if t0 >= next_arp:
                self.names.poll_arp(t0)
                next_arp = t0 + 60
            if t0 >= next_status:
                self.ioc.reload()
                self.write_status()
                next_status = t0 + 5
            if t0 >= next_prune:
                self.housekeep(t0)
                next_prune = t0 + 3600
            if t0 >= next_disk:
                a, n = storage.check_disk(self.store, self.cfg, t0)
                if a:
                    aid, new = self.store.upsert_alert(a, self.cfg["alerts"]["dedupe_window"])
                    if new:
                        self.notify(aid, a)
                    if n:
                        log.warning("disk low: cut %d events", n)
                next_disk = t0 + 600
            time.sleep(max(0.05, poll - (time.time() - t0)))
        self.router.stop()
        for s in self.sources:
            if isinstance(s.tail, JournalTail):
                s.tail.stop()
        self.write_status()
        log.info("aerie ingest stopped")
