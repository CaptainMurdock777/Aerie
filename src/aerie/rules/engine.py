"""Rules engine: stateful in-memory windows over the normalized event stream.

Each rule sees every stored event (PROTECTED traffic is already dropped by the
store) and returns zero or more Alerts. All logic is local; no network calls.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

from ..events import CRITICAL, HIGH, INFO, WARNING, Alert, Event
from ..enrich import registered_domain


class Ctx:
    def __init__(self, cfg, store, nets, geo, ioc):
        self.cfg, self.store, self.nets, self.geo, self.ioc = cfg, store, nets, geo, ioc


class Window:
    """Per-key time window of (ts, value) pairs."""

    MAX_KEYS = 50000

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.d: dict = defaultdict(deque)

    def add(self, key, ts: float, value=None) -> deque:
        q = self.d[key]
        q.append((ts, value))
        while q and q[0][0] < ts - self.seconds:
            q.popleft()
        if len(self.d) > self.MAX_KEYS:
            self.gc(ts)
        return q

    def get(self, key, ts: float) -> deque:
        q = self.d.get(key)
        if not q:
            return deque()
        while q and q[0][0] < ts - self.seconds:
            q.popleft()
        return q

    def gc(self, now: float) -> None:
        for k in [k for k, q in self.d.items() if not q or q[-1][0] < now - self.seconds]:
            del self.d[k]

    @staticmethod
    def distinct(q: deque) -> set:
        return {v for _, v in q}


class Rule:
    name = "rule"
    mitre: str | None = None

    def __init__(self, ctx: Ctx, opts: dict):
        self.ctx, self.opts = ctx, opts

    def on_event(self, e: Event) -> list[Alert]:
        return []

    def gc(self, now: float) -> None:
        for v in vars(self).values():
            if isinstance(v, Window):
                v.gc(now)


# -- authentication ---------------------------------------------------------

class SSHBruteForce(Rule):
    name, mitre = "ssh_bruteforce", "T1110.001"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 300))
        self.total: dict[str, int] = {}

    def on_event(self, e):
        if e.kind != "ssh_fail" or not e.src_ip:
            return []
        q = self.w.add(e.src_ip, e.ts)
        if e.src_ip in self.total:
            self.total[e.src_ip] += 1
        elif len(q) >= self.opts.get("threshold", 10):
            self.total[e.src_ip] = len(q)
        else:
            return []
        n = self.total[e.src_ip]
        if len(self.total) > 10000:
            self.total.pop(next(iter(self.total)))
        return [Alert(e.ts, self.name, HIGH, f"SSH brute force — {n} attempts",
                      key=f"{self.name}:{e.src_ip}", src_ip=e.src_ip, mitre=self.mitre,
                      count=n, evidence={"attempts": n})]


class PasswordSpray(Rule):
    name, mitre = "password_spray", "T1110.003"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 600))

    def on_event(self, e):
        if e.kind != "ssh_fail" or not e.src_ip:
            return []
        q = self.w.add(e.src_ip, e.ts, e.data.get("user"))
        users = Window.distinct(q)
        if len(users) < self.opts.get("users", 5):
            return []
        return [Alert(e.ts, self.name, HIGH, f"Password spray — {len(users)} users",
                      key=f"{self.name}:{e.src_ip}", src_ip=e.src_ip, mitre=self.mitre,
                      count=len(users), evidence={"users": sorted(users)[:50]})]


class LoginAfterFail(Rule):
    name, mitre = "login_after_fail", "T1078"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 3600))

    def on_event(self, e):
        if not e.src_ip:
            return []
        if e.kind == "ssh_fail":
            self.w.add(e.src_ip, e.ts, e.data.get("user"))
            return []
        if e.kind != "ssh_ok":
            return []
        q = self.w.get(e.src_ip, e.ts)
        if len(q) < self.opts.get("failures", 5):
            return []
        user = e.data.get("user", "?")
        return [Alert(e.ts, self.name, CRITICAL, f"Login after {len(q)} fails — {user}",
                      key=f"{self.name}:{e.src_ip}:{user}", src_ip=e.src_ip,
                      mitre=self.mitre, count=1,
                      evidence={"failures": len(q), "user": user,
                                "tried": sorted(Window.distinct(q) - {None})[:50]})]


# -- reconnaissance ---------------------------------------------------------

def _is_conn(e: Event) -> bool:
    return e.source == "zeek" and e.kind == "conn"


class PortScan(Rule):
    name, mitre = "port_scan", "T1046"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 60))

    def on_event(self, e):
        if not _is_conn(e) or not (e.src_ip and e.dst_ip and e.dst_port is not None):
            return []
        q = self.w.add((e.src_ip, e.dst_ip), e.ts, e.dst_port)
        ports = Window.distinct(q)
        if len(ports) < self.opts.get("ports", 25):
            return []
        return [Alert(e.ts, self.name, WARNING, f"Port scan — {len(ports)} ports",
                      key=f"{self.name}:{e.src_ip}:{e.dst_ip}", src_ip=e.src_ip,
                      dst_ip=e.dst_ip, mitre=self.mitre, count=len(ports),
                      evidence={"ports": sorted(ports)[:100]})]


class HostSweep(Rule):
    name, mitre = "host_sweep", "T1018"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 60))

    def on_event(self, e):
        if not _is_conn(e) or not (e.src_ip and e.dst_ip):
            return []
        q = self.w.add((e.src_ip, e.dst_port), e.ts, e.dst_ip)
        hosts = Window.distinct(q)
        if len(hosts) < self.opts.get("hosts", 15):
            return []
        return [Alert(e.ts, self.name, WARNING,
                      f"Host sweep — {len(hosts)} hosts :{e.dst_port}",
                      key=f"{self.name}:{e.src_ip}:{e.dst_port}", src_ip=e.src_ip,
                      mitre=self.mitre, count=len(hosts),
                      evidence={"port": e.dst_port, "hosts": sorted(hosts)[:100]})]


# -- passthrough ------------------------------------------------------------

class SuricataAlert(Rule):
    name = "suricata"

    def on_event(self, e):
        if e.source != "suricata" or e.kind != "alert":
            return []
        a = e.data.get("alert", {})
        sid = a.get("signature_id", "?")
        sig = e.summary or ""
        if sid in self.opts.get("ignore_sids", ()) or \
                sig.startswith(tuple(self.opts.get("ignore_prefixes", ()))):
            return []
        sev, key = e.severity, f"{self.name}:{sid}:{e.src_ip}:{e.dst_ip}"
        if sig.startswith(tuple(self.opts.get("info_prefixes", ()))):
            # Informational signatures: one alert per signature and source,
            # not one per remote peer.
            sev, key = INFO, f"{self.name}:{sid}:{e.src_ip}"
        return [Alert(e.ts, self.name, sev, e.summary,
                      key=key, src_ip=e.src_ip,
                      dst_ip=e.dst_ip, mitre=e.data.get("mitre"),
                      evidence={"sid": sid, "category": a.get("category"),
                                "dst_port": e.dst_port, "event_id": e.id})]


class ZeekNotice(Rule):
    name = "zeek_notice"
    MITRE = {"Scan::Port_Scan": "T1046", "Scan::Address_Scan": "T1018",
             "SSH::Password_Guessing": "T1110"}

    def on_event(self, e):
        if e.source != "zeek" or e.kind != "notice":
            return []
        note = e.data.get("note", "notice")
        return [Alert(e.ts, self.name, e.severity, e.summary[:80],
                      key=f"{self.name}:{note}:{e.src_ip}", src_ip=e.src_ip,
                      dst_ip=e.dst_ip, mitre=self.MITRE.get(note),
                      evidence={"note": note, "msg": e.data.get("msg"), "event_id": e.id})]


# -- host / baseline --------------------------------------------------------

class NewListenPort(Rule):
    name = "new_listen_port"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.had_baseline = ctx.store.baseline_started("listen") is not None

    def on_event(self, e):
        if e.source != "host" or e.kind != "listen_open":
            return []
        port = e.dst_port
        # Loopback listeners on ephemeral ports get a new port each start, and
        # unconnected UDP sockets on ephemeral ports are mostly clients (DNS,
        # QUIC, WebRTC). Baseline both by process instead of by port.
        if (_is_loopback(e.dst_ip) or (e.proto or "").startswith("udp")) and \
                isinstance(port, int) and port >= self.opts.get("ephemeral_from", 32768):
            port = "ephemeral"
        val = f"{e.proto}/{port}/{e.data.get('proc') or '?'}"
        new = self.ctx.store.baseline_seen("listen", val, e.ts)
        if not new or (e.data.get("initial") and not self.had_baseline):
            return []
        proc = e.data.get("proc") or "?"
        return [Alert(e.ts, self.name, WARNING, f"New port :{e.dst_port} {proc}",
                      key=f"{self.name}:{val}", dst_ip=e.dst_ip,
                      evidence={"addr": e.dst_ip, "port": e.dst_port, "proto": e.proto,
                                "proc": proc, "pid": e.data.get("pid")})]


def _is_loopback(addr) -> bool:
    return addr in ("127.0.0.1", "::1", "localhost") or str(addr).startswith("127.")


class _Outbound(Rule):
    """Shared: local -> external flows, with a learning period."""
    kind_name = ""

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.known: set[str] = set()
        self.learn_until: float | None = None

    def _learning(self, ts: float) -> bool:
        if self.learn_until is None:
            start = self.ctx.store.baseline_started(self.kind_name) or ts
            self.learn_until = start + self.opts.get("learn_hours", 24) * 3600
        return ts < self.learn_until

    def _flow(self, e) -> bool:
        return (e.kind in ("conn", "flow") and e.source in ("zeek", "suricata")
                and self.ctx.nets.is_local(e.src_ip) and self.ctx.nets.is_external(e.dst_ip))

    def _seen(self, value: str, ts: float) -> bool:
        if value in self.known:
            return False
        if len(self.known) > 200000:
            self.known.clear()
        self.known.add(value)
        return self.ctx.store.baseline_seen(self.kind_name, value, ts)


class NewCountry(_Outbound):
    name, mitre, kind_name = "new_country", "T1071", "country"

    def on_event(self, e):
        if not self.ctx.geo.available or not self._flow(e):
            return []
        g = self.ctx.geo.lookup(e.dst_ip)
        cc = g and g.get("cc")
        if not cc or not self._seen(cc, e.ts) or self._learning(e.ts):
            return []
        return [Alert(e.ts, self.name, WARNING, f"New country {cc}",
                      key=f"{self.name}:{cc}", src_ip=e.src_ip, dst_ip=e.dst_ip,
                      mitre=self.mitre, evidence={"cc": cc, "dst_port": e.dst_port})]


class RareDestination(_Outbound):
    name, mitre, kind_name = "rare_destination", "T1071", "dest_net"

    def on_event(self, e):
        if not self._flow(e):
            return []
        net = _netkey(e.dst_ip)
        if not self._seen(net, e.ts) or self._learning(e.ts):
            return []
        return [Alert(e.ts, self.name, INFO, f"Rare destination {net}",
                      key=f"{self.name}:{net}", src_ip=e.src_ip, dst_ip=e.dst_ip,
                      mitre=self.mitre, evidence={"net": net, "dst_port": e.dst_port})]


def _netkey(ip: str) -> str:
    if ":" in ip:
        return ":".join(ip.split(":")[:3]) + "::/48"
    return ".".join(ip.split(".")[:3]) + ".0/24"


# -- DNS --------------------------------------------------------------------

def _dns_name(e: Event) -> str | None:
    return e.data.get("query") if e.kind == "dns" else None


class DNSLong(Rule):
    name, mitre = "dns_long", "T1071.004"

    def on_event(self, e):
        q = _dns_name(e)
        if not q:
            return []
        labels = q.rstrip(".").split(".")
        longest = max((len(x) for x in labels), default=0)
        if longest < self.opts.get("label_len", 50) and len(q) < self.opts.get("name_len", 120):
            return []
        dom = registered_domain(q)
        return [Alert(e.ts, self.name, WARNING, f"Long DNS name — {dom}",
                      key=f"{self.name}:{e.src_ip}:{dom}", src_ip=e.src_ip,
                      mitre=self.mitre,
                      evidence={"domain": dom, "sample": q[:255], "longest_label": longest})]


class DNSVolume(Rule):
    name, mitre = "dns_volume", "T1071.004"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.w = Window(opts.get("window", 60))

    def on_event(self, e):
        q = _dns_name(e)
        if not q or not e.src_ip:
            return []
        dom = registered_domain(q)
        n = len(self.w.add((e.src_ip, dom), e.ts))
        if n < self.opts.get("queries", 300):
            return []
        return [Alert(e.ts, self.name, WARNING, f"DNS volume — {n}/min {dom}",
                      key=f"{self.name}:{e.src_ip}:{dom}", src_ip=e.src_ip,
                      mitre=self.mitre, count=n, evidence={"domain": dom, "per_window": n})]


class IOCMatch(Rule):
    name, mitre = "ioc", "T1071"

    def on_event(self, e):
        ioc = self.ctx.ioc
        name = _dns_name(e) or e.data.get("sni") or e.data.get("host") or e.data.get("hostname")
        hit = ioc.match_domain(name) if name else None
        if hit:
            return [Alert(e.ts, self.name, HIGH, f"IOC domain — {hit}",
                          key=f"{self.name}:{e.src_ip}:{hit}", src_ip=e.src_ip,
                          dst_ip=e.dst_ip, mitre=self.mitre,
                          evidence={"indicator": hit, "seen_as": name, "via": e.kind})]
        for ip in (e.dst_ip, e.src_ip):
            if ioc.match_ip(ip):
                other = e.src_ip if ip == e.dst_ip else e.dst_ip
                return [Alert(e.ts, self.name, HIGH, f"IOC IP — {ip}",
                              key=f"{self.name}:{other}:{ip}", src_ip=other, dst_ip=ip,
                              mitre=self.mitre, evidence={"indicator": ip, "via": e.kind})]
        return []


# -- fail2ban correlation ---------------------------------------------------

class Fail2banBan(Rule):
    name, mitre = "fail2ban", "T1110"

    def on_event(self, e):
        if e.source != "fail2ban" or e.kind != "ban" or not e.src_ip:
            return []
        counts = self.ctx.store.count_events(e.src_ip, e.ts - 86400)
        counts.pop("fail2ban", None)
        other = sum(counts.values())
        jail = e.data.get("jail", "?")
        summary = f"Banned [{jail}]" + (f" — {other} events" if other else "")
        return [Alert(e.ts, self.name, HIGH if other else WARNING, summary,
                      key=f"{self.name}:{jail}:{e.src_ip}", src_ip=e.src_ip,
                      mitre=self.mitre, evidence={"jail": jail, "activity_24h": counts})]


RULES = [SSHBruteForce, PasswordSpray, LoginAfterFail, PortScan, HostSweep,
         SuricataAlert, ZeekNotice, NewListenPort, NewCountry, RareDestination,
         DNSLong, DNSVolume, IOCMatch, Fail2banBan]


class Engine:
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        from .safety import RULES as SAFETY      # it builds on Rule/Window above
        self.rules = [R(ctx, ctx.cfg.rule(R.name)) for R in RULES + SAFETY
                      if ctx.cfg.rule(R.name).get("enabled")]
        self.dedupe = ctx.cfg["alerts"]["dedupe_window"]
        self._last_gc = time.time()
        self.errors: dict[str, str] = {}

    def process(self, events: list[Event]) -> list[tuple[int, bool, Alert]]:
        out = []
        for e in events:
            for r in self.rules:
                try:
                    alerts = r.on_event(e)
                except Exception as ex:       # one bad rule must not stop ingest
                    self.errors[r.name] = repr(ex)[:200]
                    continue
                for a in alerts:
                    aid, new = self.ctx.store.upsert_alert(a, self.dedupe)
                    out.append((aid, new, a))
        now = time.time()
        if now - self._last_gc > 300:
            for r in self.rules:
                r.gc(now)
            self._last_gc = now
        return out
