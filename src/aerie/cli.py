"""soc — command line for Aerie."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from . import config
from .events import SEVERITY_BY_NAME, SEVERITY_NAMES
from .guard import Guard
from .store import Store

_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_RGB = {1: (121, 148, 159), 2: (249, 205, 87), 3: (251, 165, 60), 4: (255, 49, 49),
        5: (255, 49, 49)}


def _c(text: str, rgb: tuple | None, bold: bool = False) -> str:
    if not _TTY or not rgb:
        return text
    return f"\x1b[{'1;' if bold else ''}38;2;{rgb[0]};{rgb[1]};{rgb[2]}m{text}\x1b[0m"


GREEN, CYAN, MUTED, PURPLE = (0, 255, 102), (56, 217, 239), (121, 148, 159), (189, 0, 255)


def _t(ts: float | None, full: bool = False) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%m-%d %H:%M:%S" if full else "%H:%M:%S")


def _ago(ts: float | None) -> str:
    if not ts:
        return "-"
    d = time.time() - ts
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if d >= n:
            return f"{int(d // n)}{unit}"
    return f"{int(d)}s"


def _sev(v: str) -> int:
    if v.isdigit():
        return int(v)
    return SEVERITY_BY_NAME[v.lower()]


def _store(cfg) -> Store:
    return Store(cfg.db_path)


def _ep(e: dict) -> str:
    def hp(ip, port):
        if not ip:
            return ""
        return f"{ip}:{port}" if port is not None else ip
    a, b = hp(e["src_ip"], e["src_port"]), hp(e["dst_ip"], e["dst_port"])
    return f"{a} → {b}" if a and b else a or b


def _print_event(e: dict) -> None:
    sev = e["severity"]
    print(f"{_c(_t(e['ts']), MUTED)} {_c('●', _RGB[sev])} "
          f"{_c(e['source'][:8].ljust(8), CYAN)} {e['summary'][:90]}  {_c(_ep(e), MUTED)}")


def _print_alert(a: dict) -> None:
    sev = a["severity"]
    st = {"open": "", "ack": _c(" ack", CYAN), "resolved": _c(" ✓", GREEN)}[a["status"]]
    who = a["src_ip"] or a["dst_ip"] or ""
    mitre = f" {_c(a['mitre'], PURPLE)}" if a["mitre"] else ""
    print(f"{_c('#' + str(a['id']), MUTED):>6} {_c('■', _RGB[sev])} {who:<16} "
          f"{a['summary']}{mitre}  {_c(_t(a['last_ts'], True), MUTED)}{st}")


# -- commands ---------------------------------------------------------------

def cmd_run(args, cfg):
    from .daemon import Daemon
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    Daemon(cfg).run()


def cmd_gui(args, cfg):
    if args.install:
        from .gui.desktop import install
        for p in install():
            print(p)
        return
    from .gui.main import run
    sys.exit(run(cfg))


def cmd_setup(args, cfg):
    from . import setup
    from .gui.desktop import install as desktop_install
    if args.remove:
        print("collector service removed" if setup.remove_service() else "collector service was not installed")
        return
    rows = setup.check(cfg)
    for ok, what, fix in rows:
        print(f"  {_c('ok', _RGB[1]) if ok else _c('--', _RGB[3])}  {what}"
              + ("" if ok else f"\n        {fix}"))
    if args.check:
        return
    print(f"\ncollector service: {setup.install_service(start=not args.no_start)}")
    if not args.no_menu:
        for p in desktop_install():
            print(f"app menu: {p}")
    print("\nDone. Lines marked -- above are optional or need root; Aerie prints them, never runs them."
          "\nStatus: soc status · logs: journalctl --user -u aerie-ingest")


def cmd_tail(args, cfg):
    st = _store(cfg)
    kw = dict(source=args.source, ip=args.ip, text=args.grep,
              min_severity=_sev(args.severity) if args.severity else None)
    rows = list(reversed(st.query_events(limit=args.n, **kw)))
    for e in rows:
        _print_event(e)
    if not args.follow:
        return
    last = rows[-1]["id"] if rows else (st.query_events(limit=1) or [{"id": 0}])[0]["id"]
    try:
        while True:
            time.sleep(1)
            for e in st.query_events(after_id=last, limit=500, **kw):
                _print_event(e)
                last = e["id"]
    except KeyboardInterrupt:
        pass


def cmd_alerts(args, cfg):
    st = _store(cfg)
    status = None if args.all else (args.status or "active")
    rows = st.query_alerts(status=status, ip=args.ip, limit=args.n,
                           min_severity=_sev(args.severity) if args.severity else None)
    for a in rows:
        _print_alert(a)


def cmd_alert(args, cfg):
    st = _store(cfg)
    a = st.get_alert(args.id)
    if not a:
        sys.exit("not found")
    _print_alert(a)
    print(f"  {_c('rule', MUTED)} {a['rule']}  {_c('count', MUTED)} {a['count']}  "
          f"{_c('first', MUTED)} {_t(a['first_ts'], True)}")
    for k, v in (a.get("evidence") or {}).items():
        print(f"  {_c(k, MUTED)} {json.dumps(v) if isinstance(v, (list, dict)) else v}")


def cmd_set_status(status):
    def run(args, cfg):
        st = _store(cfg)
        for i in args.ids:
            ok = st.set_alert_status(i, status, actor=f"cli:{getpass.getuser()}")
            print(f"#{i} {status if ok else 'not found'}")
    return run


def cmd_pivot(args, cfg):
    st = _store(cfg)
    for a in st.query_alerts(ip=args.ip, limit=20):
        _print_alert(a)
    since = time.time() - args.hours * 3600
    for e in reversed(st.query_events(ip=args.ip, since=since, limit=args.n)):
        _print_event(e)


def cmd_names(args, cfg):
    """Local devices Aerie can name (and, with --all, internet addresses)."""
    import ipaddress
    from .service import Service
    svc = Service(cfg)
    nm = svc.names()
    def key(ip):
        try:
            a = ipaddress.ip_address(ip)
            return (a.version, int(a))
        except ValueError:
            return (9, 0)
    rows = [(ip, d) for ip, d in nm.items() if args.all or svc.nets.is_local(ip)]
    for ip, d in sorted(rows, key=lambda r: key(r[0])):
        mine = " *" if d.get("label") else ""
        print(f"{ip:<18} {(d.get('name') or '-')[:34]:<34} {d.get('src', ''):<7} "
              f"{d.get('mac') or '':<17} {d.get('vendor') or ''}{mine}")
    print(f"\n{len(rows)} addresses · * = your name · soc name <ip> <name> to set one")


def cmd_name(args, cfg):
    from .service import Service
    r = Service(cfg).set_name(args.ip, " ".join(args.name), actor="local:cli")
    print("ok" if r["ok"] else f"refused: {r['error']}")


def cmd_case(args, cfg):
    from .service import Service
    svc, actor = Service(cfg), f"cli:{getpass.getuser()}"
    if args.ccmd in (None, "list"):
        rows = svc.cases.list()
        for c in rows:
            nm = (svc.name_of(c["suspect"]) or {}).get("name") or ""
            print(f"#{c['id']:<4} {_c('■', _RGB[c['severity']])} {c['status']:<6} {c['suspect']:<16} "
                  f"{nm[:24]:<24} {c['title']}  {_c(str(c['items']) + ' entries · ' + _t(c['last_ts'], True), MUTED)}")
        if not rows:
            print("no cases: nothing suspicious has been recorded")
        return
    c = svc.cases.get(args.id)
    if not c:
        sys.exit("not found")
    if args.ccmd == "show":
        print(f"case #{c['id']} {c['status']}  {c['title']}\n  suspect {c['suspect']}  opened "
              f"{_t(c['opened_ts'], True)}  evidence {'intact' if c['intact'] else 'ALTERED'}")
        for i in c["timeline"][-args.n:]:
            b = i["body"]
            text = b.get("summary") or b.get("text") or f"{b.get('name') or '-'} {b.get('mac') or ''}"
            ep = _ep(b) if i["kind"] == "event" else ""
            print(f"  {_c(_t(i['ts'], True), MUTED)} {i['kind']:<6} {text[:90]}  {_c(ep, MUTED)}")
    elif args.ccmd == "export":
        print(svc.export_case(args.id, actor))
    elif args.ccmd == "note":
        svc.cases.note(args.id, " ".join(args.text), actor)
        print("noted")
    elif args.ccmd == "close":
        svc.cases.close(args.id, actor)
        print("closed (evidence kept)")


def cmd_router(args, cfg):
    from .service import Service
    svc, actor = Service(cfg), f"cli:{getpass.getuser()}"
    if args.rcmd == "connect":
        r = svc.router_connect(getpass.getpass("Router admin password (not shown): "), actor)
        if not r["ok"]:
            sys.exit(r["error"])
        print(f"connected, read-only · {r['devices']} devices")
        return
    if args.rcmd == "forget":
        print("password deleted" if svc.router_forget(actor) else "was not connected")
        return
    r = svc.router()
    if not r:
        sys.exit("not connected. Run: soc router connect")
    nm = svc.names()
    print(f"{r.get('model') or 'router'} · read-only · updated {_ago(r.get('ts'))} ago · access control "
          f"{ {True: 'on', False: 'off'}.get(r.get('access_control'), 'unknown')}")
    if r.get("error"):
        print(_c(f"last try failed: {r['error']}", _RGB[3]))
    for d in r["devices"]:
        name = (nm.get(d["ip"]) or {}).get("name") or d["name"] or "-"
        print(f"{d['ip'] or '-':<16} {name[:30]:<30} {d['mac'] or '-':<17} {d['link'] or '':<9} {d['access'] or ''}")


def cmd_handsoff(args, cfg):
    from .service import Service
    svc, actor = Service(cfg), f"cli:{getpass.getuser()}"
    if args.hcmd in ("allow", "revoke"):
        if args.hcmd == "allow":
            if not sys.stdin.isatty():
                sys.exit("refused: only you can clear a device, at a terminal")
            d = svc.name_of(args.ip) or {}
            print(f"{args.ip}  {d.get('name') or 'UNKNOWN DEVICE'}  {d.get('mac') or ''}")
            if input("Sure this is NOT a medical device or its monitor/phone? Type yes: ").strip() != "yes":
                sys.exit("not cleared")
        r = svc.clear_device(args.ip, args.hcmd == "allow", actor)
        print("ok" if r["ok"] else r["error"])
    elif args.hcmd == "gear":
        svc.add_gear(args.ip, actor)
        print("network equipment: always hands-off")
    elif args.hcmd == "trust-router":
        from .rules.safety import GatewayWatch
        cur = GatewayWatch(svc.store).trust()
        svc.store.audit(actor, "router.trust", {"router": cur}, "ok" if cur else "not found")
        print(f"trusted: {cur[0]} {cur[1]}" if cur else "router not found")
    else:
        d, nm = svc.clearance(), svc.names()
        print("Aerie may touch: " + ("" if d["devices"] else "nothing (every device is hands-off)"))
        for ip, mac in d["devices"].items():
            print(f"  {ip:<16} {mac}  {(nm.get(ip) or {}).get('name') or ''}")
        if d["gear"]:
            print("Network equipment, never touched:")
        for ip, mac in d["gear"].items():
            print(f"  {ip:<16} {mac or '-'}  {(nm.get(ip) or {}).get('name') or ''}")


def cmd_status(args, cfg):
    st = _store(cfg)
    g = Guard()
    raw = st.kv_get("daemon")
    d = json.loads(raw) if raw else None
    alive = False
    if d:
        try:
            os.kill(d["pid"], 0)
            alive = time.time() - d["ts"] < 30
        except (ProcessLookupError, PermissionError):
            alive = False
    dot = lambda ok: _c("●", GREEN if ok else MUTED)
    # PROTECTED first: it outranks everything
    if g.configured:
        state, _ = st.protected_state()
        word = {"up": _c("up", GREEN, True), "down": _c("DOWN", _RGB[5], True)}.get(
            state, _c("—", MUTED))
        print(f"PROTECTED {word}")
    print(f"{dot(alive)} ingest {_ago(d['ts']) if d else '-'}")
    if d:
        for name, s in d["sources"].items():
            ok = not s["error"]
            extra = _c(s["error"], _RGB[2]) if s["error"] else _c(_ago(s["last"]), MUTED)
            print(f"  {dot(ok and s['last'])} {name:<14} {s['lines']:>8}  {extra}")
        print(f"  {dot(True)} rules {len(d['rules'])}"
              + (f"  {_c('errors ' + str(len(d['rule_errors'])), _RGB[3])}" if d["rule_errors"] else ""))
        print(f"  {dot(d['geoip'])} geoip   {dot(d['ioc']['domains'] + d['ioc']['ips'])} "
              f"ioc {d['ioc']['domains'] + d['ioc']['ips']}")
    s = st.stats()
    al = s["alerts"]
    print(f"{_c('events', MUTED)} {s['events']}  {_c('alerts', MUTED)} "
          f"{al.get('open', 0)}/{al.get('ack', 0)}/{al.get('resolved', 0)}")
    h = st.kv_get("host")
    if h:
        h = json.loads(h)
        mem = h["mem"]
        used = (mem["total"] - mem["available"]) / mem["total"] * 100
        disk = h["disk"]["used"] / h["disk"]["total"] * 100
        print(f"{_c('load', MUTED)} {' '.join(map(str, h['load']))}  "
              f"{_c('mem', MUTED)} {used:.0f}%  {_c('disk', MUTED)} {disk:.0f}%  "
              f"{_c('listen', MUTED)} {len(h['listen'])}  {_c('estab', MUTED)} {h['estab_n']}")


def _gb(n: float | None) -> str:
    if not n:
        return "0"
    return f"{n / 1024**3:.1f} GB" if n >= 1024**3 else f"{n / 1024**2:.0f} MB"


def cmd_storage(args, cfg):
    from .service import Service
    r = Service(cfg).storage()
    c = r["counts"]
    over = r["cap_bytes"] and r["used_bytes"] > r["cap_bytes"] * 0.9
    print(f"{_c('Aerie data', MUTED)}  {_gb(r['used_bytes'])} of {_gb(r['cap_bytes'])} cap"
          + (_c("  near the cap", _RGB[3]) if over else "")
          + _c(f"   (file {_gb(r['file_bytes'])})", MUTED))
    low = r["disk_free"] < r["disk_warn"]
    print(f"{_c('disk free ', MUTED)}  {_c(_gb(r['disk_free']), _RGB[3] if low else GREEN)}"
          f" of {_gb(r['disk_total'])}")
    if r["per_day"]:
        print(f"{_c('growth    ', MUTED)}  about {_gb(r['per_day'])} a day")
    print()
    print(f"  full events     {c['events']:>9,}   {r['events_days']:.1f} days, keeps {r['retention_days']}")
    td = r["totals_days"] or 0
    span = f"{r['totals_first']} to {r['totals_last']}" if td else "first ones after midnight"
    print(f"  daily totals    {c['traffic_daily']:>9,}   {td} days ({span}), keeps {r['totals_keep']}")
    print(f"  alerts          {c['alerts']:>9,}   keeps {r['alert_days']} days")
    print(f"  cases           {c['cases']:>9,}   kept until you delete them")
    if r["skip_duplicates"]:
        sk = r["skipped"]
        print(f"  duplicates      {_c('not stored', GREEN)}"
              + (f"   {sk:,} skipped since the collector started" if sk is not None else ""))
    print()
    print(_c("outside Aerie (not touched by it):", MUTED))
    print(f"  Suricata logs   {_gb(r['suricata_logs'])}   /var/log/suricata")
    print(f"  Zeek logs       {_gb(r['zeek_logs'])}")


def cmd_protect(args, cfg):
    g = Guard()
    if args.pcmd == "add":
        if not (args.ip or args.mac):
            sys.exit("--ip and/or --mac")
        g.add_device(ip=args.ip, mac=args.mac)
        print("PROTECTED")
    elif args.pcmd == "segment":
        g.add_segment(args.cidr)
        print("PROTECTED")
    elif args.pcmd == "phrase":
        p1 = getpass.getpass("phrase: ")
        p2 = getpass.getpass("again: ")
        if p1 != p2:
            sys.exit("mismatch")
        g.set_override_phrase(p1)
        print("set")
    else:
        if not g.configured:
            print(_c("PROTECTED —", MUTED))
            return
        state, _ = _store(cfg).protected_state()
        print("PROTECTED " + {"up": "up", "down": "DOWN"}.get(state, "—"))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="soc")
    ap.add_argument("-c", "--config", help="config.toml path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="run ingest daemon")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("gui", help="open the Aerie desktop app")
    p.add_argument("--install", action="store_true",
                   help="add Aerie to the desktop app menu")
    p.set_defaults(fn=cmd_gui)

    p = sub.add_parser("setup", help="install Aerie for this user on this machine (no root)")
    p.add_argument("--check", action="store_true", help="only report what is missing")
    p.add_argument("--no-start", action="store_true", help="install the collector but do not start it")
    p.add_argument("--no-menu", action="store_true", help="do not add Aerie to the app menu")
    p.add_argument("--remove", action="store_true", help="stop and remove the collector service")
    p.set_defaults(fn=cmd_setup)

    p = sub.add_parser("names", help="device and address names")
    p.add_argument("--all", action="store_true", help="include internet addresses")
    p.set_defaults(fn=cmd_names)

    p = sub.add_parser("name", help="give a device your own name (no name = remove)")
    p.add_argument("ip")
    p.add_argument("name", nargs="*")
    p.set_defaults(fn=cmd_name)

    p = sub.add_parser("status")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("storage", help="how much Aerie keeps, and disk space left")
    p.set_defaults(fn=cmd_storage)

    p = sub.add_parser("tail")
    p.add_argument("-f", "--follow", action="store_true")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("-s", "--source")
    p.add_argument("--severity")
    p.add_argument("--ip")
    p.add_argument("-g", "--grep")
    p.set_defaults(fn=cmd_tail)

    p = sub.add_parser("alerts")
    p.add_argument("--all", action="store_true")
    p.add_argument("--status", choices=["open", "ack", "resolved"])
    p.add_argument("--severity")
    p.add_argument("--ip")
    p.add_argument("-n", type=int, default=50)
    p.set_defaults(fn=cmd_alerts)

    p = sub.add_parser("alert")
    p.add_argument("id", type=int)
    p.set_defaults(fn=cmd_alert)

    for name, status in (("ack", "ack"), ("resolve", "resolved"), ("reopen", "open")):
        p = sub.add_parser(name)
        p.add_argument("ids", type=int, nargs="+")
        p.set_defaults(fn=cmd_set_status(status))

    p = sub.add_parser("pivot")
    p.add_argument("ip")
    p.add_argument("--hours", type=float, default=24)
    p.add_argument("-n", type=int, default=100)
    p.set_defaults(fn=cmd_pivot)

    p = sub.add_parser("case", help="forensic cases")
    cs = p.add_subparsers(dest="ccmd")
    cs.add_parser("list")
    for name in ("show", "export", "note", "close"):
        c = cs.add_parser(name)
        c.add_argument("id", type=int)
        if name == "show":
            c.add_argument("-n", type=int, default=60)
        if name == "note":
            c.add_argument("text", nargs="+")
    p.set_defaults(fn=cmd_case)

    p = sub.add_parser("router", help="the router's own device list (read-only)")
    rs = p.add_subparsers(dest="rcmd")
    rs.add_parser("show")
    rs.add_parser("connect", help="enter the router password once")
    rs.add_parser("forget", help="delete the saved password")
    p.set_defaults(fn=cmd_router)

    p = sub.add_parser("handsoff", help="what Aerie may touch (default: nothing)")
    hs = p.add_subparsers(dest="hcmd")
    hs.add_parser("list")
    hs.add_parser("trust-router", help="accept the router's current hardware address")
    for name in ("allow", "revoke", "gear"):
        hs.add_parser(name).add_argument("ip")
    p.set_defaults(fn=cmd_handsoff)

    p = sub.add_parser("protect")
    ps = p.add_subparsers(dest="pcmd")
    pa = ps.add_parser("add")
    pa.add_argument("--ip")
    pa.add_argument("--mac")
    pg = ps.add_parser("segment")
    pg.add_argument("cidr")
    ps.add_parser("phrase")
    ps.add_parser("status")
    p.set_defaults(fn=cmd_protect)

    args = ap.parse_args(argv)
    cfg = config.load(Path(args.config).expanduser() if args.config else None)
    args.fn(args, cfg)


if __name__ == "__main__":
    main()
