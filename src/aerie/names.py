"""Device and address names, learned passively. Nothing here sends a packet.

Local devices (keyed by MAC, since DHCP moves IPs around):
  * DHCP: the name a device announces when it asks for an address (Zeek dhcp.log)
  * mDNS: ``something.local`` answers seen on the LAN
  * MAC vendor from the IEEE OUI list; randomized (private) MACs are marked
  * the kernel ARP table and Zeek's DHCP leases tie MACs to current IPs
  * the default gateway is labelled as the router
Internet addresses: the name they were looked up as (DNS answers) or the
TLS server name (SNI). Well-known multicast/broadcast addresses get plain
names. A name the user sets always wins.

The PROTECTED device is never recorded: any IP or MAC the guard covers is
skipped before anything is stored.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import re
import sys
import time
from pathlib import Path

from .protected import read_arp

log = logging.getLogger(__name__)

OUI_FILES = ("/usr/share/ieee-data/oui.txt", "/usr/share/arp-scan/ieee-oui.txt")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  mac TEXT PRIMARY KEY,
  hostname TEXT, hostname_src TEXT,
  vendor TEXT, ip TEXT,
  first_ts REAL, last_ts REAL
);
CREATE INDEX IF NOT EXISTS devices_ip ON devices(ip);
CREATE TABLE IF NOT EXISTS ip_names (
  ip TEXT PRIMARY KEY, name TEXT, src TEXT, ts REAL
);
CREATE TABLE IF NOT EXISTS labels (
  key TEXT PRIMARY KEY, name TEXT, ts REAL
);
"""

SPECIAL = {
    "255.255.255.255": "broadcast",
    "224.0.0.1": "all hosts (multicast)",
    "224.0.0.2": "all routers (multicast)",
    "224.0.0.22": "IGMP (multicast)",
    "224.0.0.251": "mDNS (multicast)",
    "224.0.0.252": "LLMNR (multicast)",
    "239.255.255.250": "SSDP / UPnP (multicast)",
    "239.255.255.251": "multicast",
    "0.0.0.0": "unassigned (0.0.0.0)",
    "ff02::1": "all nodes (multicast)",
    "ff02::2": "all routers (multicast)",
    "ff02::16": "MLDv2 (multicast)",
    "ff02::fb": "mDNS (multicast)",
    "ff02::1:3": "LLMNR (multicast)",
    "ff02::c": "SSDP (multicast)",
    "::": "unassigned (::)",
}


def norm_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    m = mac.strip().lower().replace("-", ":")
    return m if len(m) == 17 else None


def is_random_mac(mac: str) -> bool:
    """Locally administered bit set: phones and laptops use these as
    'private Wi-Fi addresses'; there is no real vendor behind them."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


def load_oui(paths=OUI_FILES) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in paths:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if "(base 16)" in line:              # IEEE oui.txt
                        pre, _, name = line.partition("(base 16)")
                    elif line[:6].isalnum() and line[6:7] == "\t":   # arp-scan ieee-oui.txt
                        pre, name = line[:6], line[7:]
                    else:
                        continue
                    out[pre.strip().lower()] = name.strip()
        except OSError:
            continue
        if out:
            break
    return out


_SUFFIX = re.compile(r"[\s,.]*\b(co\.?\s*,?\s*ltd|inc|incorporated|corporat(e|ion)|corp|llc|ltd|"
                     r"limited|gmbh|ag|s\.?a|b\.?v|technolog(y|ies)|electric|electronics|"
                     r"international|co)\.?$", re.I)


def short_vendor(v: str | None) -> str | None:
    """'Hui Zhou Gaoshengda Technology Co.,LTD' -> 'Hui Zhou Gaoshengda'."""
    if not v:
        return None
    v = v.strip()
    for _ in range(4):
        n = _SUFFIX.sub("", v).strip(" ,.")
        if n == v or not n:
            break
        v = n
    if v.isupper() and len(v) > 4:
        v = v.title()
    return v


_MDNS_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
_HEXISH = re.compile(r"^[0-9a-f]{8,}$", re.I)


def mdns_hostname(q: str) -> str | None:
    """'Kitchen-Speaker.local' -> 'Kitchen-Speaker'; service records,
    random ids and placeholders are rejected."""
    if not q.endswith(".local"):
        return None
    label = q[: -len(".local")]
    if (not _MDNS_OK.match(label) or _HEXISH.match(label)
            or re.match(r"^(none|localhost|unknown|android)(-\d+)?$", label, re.I)):
        return None
    return label


PUBLIC_DNS = {"8.8.8.8": "Google DNS", "8.8.4.4": "Google DNS", "1.1.1.1": "Cloudflare DNS",
              "1.0.0.1": "Cloudflare DNS", "9.9.9.9": "Quad9 DNS", "149.112.112.112": "Quad9 DNS",
              "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
              "100.100.100.100": "Tailscale DNS", "fd7a:115c:a1e0::53": "Tailscale DNS"}
# vendor -> what the device most likely is (only for unnamed devices)
FRIENDLY = {"Sony Interactive Entertainment": "PlayStation", "Vizio": "Vizio TV",
            "Espressif": "smart-home device (Espressif)", "Roku": "Roku", "Sonos": "Sonos speaker",
            "Amazon": "Amazon device", "Google": "Google device", "Nintendo": "Nintendo console",
            "Ring": "Ring device", "Tuya Smart": "smart-home device (Tuya)",
            "Hon Hai Precision Ind": "device with a Foxconn Wi-Fi chip"}
PORT_ROLES = {53: "DNS server", 853: "DNS server (TLS)", 123: "time server (NTP)"}


def resolvers(paths=("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")) -> set[str]:
    out = set()
    for p in paths:
        try:
            with open(p) as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver" and not parts[1].startswith("127."):
                        out.add(parts[1].split("%")[0])
        except OSError:
            continue
    return out


def default_gateway(path: str = "/proc/net/route") -> str | None:
    try:
        with open(path) as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 0x2:
                    # the kernel writes the address in the CPU's own byte order
                    raw = bytes.fromhex(p[2])
                    return str(ipaddress.IPv4Address(raw[::-1] if sys.byteorder == "little" else raw))
    except (OSError, ValueError):
        pass
    return None


def _answers(v) -> list[str]:
    if not v:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x for x in str(v).split(",") if x]


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


class NameBook:
    """Learns names from events (daemon side) and writes them to the store."""

    def __init__(self, store, guard, nets, oui: dict[str, str] | None = None,
                 arp_path: str = "/proc/net/arp", route_path: str = "/proc/net/route"):
        self.store, self.guard, self.nets = store, guard, nets
        self.oui = load_oui() if oui is None else oui
        self.arp_path, self.route_path = arp_path, route_path
        with store._lock:
            store.db.executescript(SCHEMA)
        self.devices: dict[str, dict] = {}
        self.ip_names: dict[str, tuple[str, str]] = {}
        self._load()

    def _load(self):
        with self.store._lock:
            for r in self.store.db.execute("SELECT * FROM devices"):
                self.devices[r["mac"]] = dict(r)
            for r in self.store.db.execute("SELECT ip, name, src FROM ip_names"):
                self.ip_names[r["ip"]] = (r["name"], r["src"])

    # -- helpers --------------------------------------------------------
    def _blocked(self, *addrs) -> bool:
        return self.guard.involves_protected(*addrs)

    def vendor(self, mac: str) -> str | None:
        if is_random_mac(mac):
            return "private address"
        return short_vendor(self.oui.get(mac.replace(":", "")[:6]))

    def _device(self, mac: str, ts: float, ip: str | None = None,
                hostname: str | None = None, src: str | None = None) -> None:
        mac = norm_mac(mac)
        if not mac or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            return
        if self._blocked(mac, ip):
            return
        d = self.devices.get(mac)
        new = d is None
        if new:
            d = {"mac": mac, "hostname": None, "hostname_src": None, "vendor": self.vendor(mac),
                 "ip": None, "first_ts": ts, "last_ts": ts}
            self.devices[mac] = d
        changed = new
        if ip and ip != d["ip"] and self.nets.is_local(ip):
            d["ip"] = ip
            changed = True
        # DHCP names beat mDNS names (the device chose it for the network)
        if hostname and (d["hostname"] is None or src == "dhcp" or d["hostname_src"] != "dhcp") \
                and hostname != d["hostname"]:
            d["hostname"], d["hostname_src"] = hostname[:64], src
            changed = True
        if ts - (d["last_ts"] or 0) > 300:
            d["last_ts"] = ts
            changed = True
        if changed:
            with self.store._lock:
                self.store.db.execute(
                    "INSERT INTO devices(mac, hostname, hostname_src, vendor, ip, first_ts, last_ts) "
                    "VALUES (?,?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET hostname=excluded.hostname, "
                    "hostname_src=excluded.hostname_src, vendor=excluded.vendor, ip=excluded.ip, "
                    "last_ts=excluded.last_ts",
                    (mac, d["hostname"], d["hostname_src"], d["vendor"], d["ip"], d["first_ts"],
                     d["last_ts"]))
                # one IP belongs to one device at a time
                if ip and d["ip"] == ip:
                    self.store.db.execute("UPDATE devices SET ip = NULL WHERE ip = ? AND mac != ?",
                                          (ip, mac))
                    for m, o in self.devices.items():
                        if m != mac and o["ip"] == ip:
                            o["ip"] = None

    def _ip_name(self, ip: str, name: str, src: str, ts: float) -> None:
        if not ip or not name or self._blocked(ip):
            return
        name = name.rstrip(".")[:120]
        old = self.ip_names.get(ip)
        # TLS server name beats a DNS answer (it is what the client asked for)
        if old and (old == (name, src) or (old[1] == "tls" and src in ("dns", "port"))
                    or (old[1] == "dns" and src == "port")):
            return
        self.ip_names[ip] = (name, src)
        with self.store._lock:
            self.store.db.execute(
                "INSERT INTO ip_names(ip, name, src, ts) VALUES (?,?,?,?) ON CONFLICT(ip) DO "
                "UPDATE SET name=excluded.name, src=excluded.src, ts=excluded.ts",
                (ip, name, src, ts))

    # -- learning -------------------------------------------------------
    def observe(self, events) -> None:
        for e in events:
            kind = e.kind if hasattr(e, "kind") else e["kind"]
            get = (lambda k: getattr(e, k)) if hasattr(e, "kind") else e.get
            data = get("data") or {}
            ts = get("ts")
            try:
                if kind == "dhcp":
                    self._device(data.get("mac"), ts, get("src_ip"),
                                 data.get("host_name") or data.get("client_fqdn"), "dhcp")
                elif kind == "dns":
                    self._dns(data, ts)
                elif kind == "tls" and data.get("sni") and get("dst_ip"):
                    if self.nets.is_external(get("dst_ip")):
                        self._ip_name(get("dst_ip"), data["sni"], "tls", ts)
                elif kind in ("conn", "flow"):
                    dst, port = get("dst_ip"), get("dst_port")
                    if port in PORT_ROLES and dst and dst not in self.ip_names \
                            and self.nets.is_external(dst):
                        self._ip_name(dst, PORT_ROLES[port], "port", ts)
                    for ip_k, mac_k in (("src_ip", "src_mac"), ("dst_ip", "dst_mac")):
                        ip = get(ip_k)
                        if data.get(mac_k) and ip and self.nets.is_local(ip):
                            self._device(data[mac_k], ts, ip)
            except Exception as ex:   # noqa: BLE001 - a bad record must not stop ingest
                log.debug("names: %r", ex)

    def observe_router(self, devices: list[dict], ts: float) -> None:
        """The router's own device list. Its names fill gaps only; a name the
        device announced itself is better."""
        for d in devices:
            mac = norm_mac(d.get("mac"))
            if not mac:
                continue
            have = self.devices.get(mac, {}).get("hostname")
            name = d.get("name")
            if have or not name or _is_ip(name) or norm_mac(name):
                name = None
            self._device(mac, ts, d.get("ip"), name, "router")

    def _dns(self, data: dict, ts: float) -> None:
        q = data.get("query")
        if not q or data.get("rcode") not in (None, "NOERROR"):
            return
        for a in _answers(data.get("answers")):
            if not _is_ip(a):
                continue
            if q.endswith(".local"):
                host = mdns_hostname(q)
                if host and self.nets.is_local(a):
                    mac = self._mac_for(a)
                    if mac:
                        self._device(mac, ts, a, host, "mdns")
                    else:
                        self._ip_name(a, host, "mdns", ts)
            elif self.nets.is_external(a):
                self._ip_name(a, q, "dns", ts)

    def _mac_for(self, ip: str) -> str | None:
        for m, d in self.devices.items():
            if d["ip"] == ip:
                return m
        return None

    def poll_arp(self, now: float | None = None) -> None:
        now = now or time.time()
        for ip, mac in read_arp(self.arp_path):
            self._device(mac, now, ip)
        gw = default_gateway(self.route_path)
        if gw and not self._blocked(gw):
            self._ip_name(gw, "router (gateway)", "route", now)
        for ip in resolvers():
            if ip != gw and not self._blocked(ip):
                self._ip_name(ip, PUBLIC_DNS.get(ip, "DNS server (yours)"), "route", now)

    # -- backfill -------------------------------------------------------
    def backfill(self, zeek_dir: str | None, days: int = 30, since_events: float | None = None) -> int:
        """One-time fill on an empty table: archived Zeek dhcp logs plus the
        DNS/TLS events already in the store."""
        n = 0
        if zeek_dir:
            from .parsers.zeek import ZeekParser
            root = Path(zeek_dir).parent        # /opt/zeek/logs/current -> /opt/zeek/logs
            cutoff = time.time() - days * 86400
            files = sorted(root.glob("*/dhcp.*.log.gz")) + [Path(zeek_dir) / "dhcp.log"]
            for f in files:
                try:
                    if f.stat().st_mtime < cutoff:
                        continue
                    p = ZeekParser("dhcp")
                    with (gzip.open(f, "rt", errors="replace") if f.suffix == ".gz"
                          else open(f, errors="replace")) as fh:
                        evs = [e for e in (p.feed(l) for l in fh) if e]
                    self.observe(evs)
                    n += len(evs)
                except OSError:
                    continue
        if since_events is not None:
            with self.store._lock:
                rows = self.store.db.execute(
                    "SELECT kind, ts, src_ip, dst_ip, data FROM events WHERE ts >= ? AND "
                    "kind IN ('dns','tls') ORDER BY id", (since_events,)).fetchall()
            evs = []
            for r in rows:
                d = dict(r)
                d["data"] = json.loads(d["data"]) if d["data"] else {}
                evs.append(d)
            self.observe(evs)
            n += len(evs)
        return n

    def prune(self, retention_days: float) -> None:
        cutoff = time.time() - retention_days * 86400
        with self.store._lock:
            self.store.db.execute("DELETE FROM ip_names WHERE ts < ? AND src IN ('dns','tls')", (cutoff,))
            self.ip_names = {r["ip"]: (r["name"], r["src"]) for r in
                             self.store.db.execute("SELECT ip, name, src FROM ip_names")}


# -- read side (desktop app, CLI, later MCP) ------------------------------------

def ensure_schema(store) -> None:
    with store._lock:
        store.db.executescript(SCHEMA)


def name_map(store, guard) -> dict[str, dict]:
    """ip -> {name, src, mac, vendor, hostname, label} for every address we
    can name. The user's label wins, then DHCP/mDNS hostname, then the
    DNS/TLS name, then a special-address name, then the vendor."""
    ensure_schema(store)
    with store._lock:
        devs = store.db.execute("SELECT * FROM devices WHERE ip IS NOT NULL").fetchall()
        ipn = store.db.execute("SELECT ip, name, src FROM ip_names").fetchall()
        labels = {r["key"]: r["name"] for r in store.db.execute("SELECT key, name FROM labels")}
    out: dict[str, dict] = {}
    for ip, name in {**SPECIAL, **PUBLIC_DNS}.items():
        out[ip] = {"name": name, "src": "special"}
    for r in ipn:
        out[r["ip"]] = {"name": r["name"], "src": r["src"]}
    for r in devs:
        if guard.involves_protected(r["ip"], r["mac"]):
            continue
        cur = out.get(r["ip"], {})
        name = r["hostname"] or (cur.get("name") if cur.get("src") == "route" else None) \
            or (FRIENDLY.get(r["vendor"]) or f"{r['vendor']} device"
                if r["vendor"] and r["vendor"] != "private address" else None)
        src = r["hostname_src"] if r["hostname"] else cur.get("src") or "vendor"
        out[r["ip"]] = {"name": name, "src": src, "mac": r["mac"], "vendor": r["vendor"],
                        "hostname": r["hostname"]}
        if cur.get("src") == "route":
            out[r["ip"]]["role"] = "router"
    for key, name in labels.items():
        kind, _, val = key.partition(":")
        if kind == "mac":
            for ip, d in out.items():
                if d.get("mac") == val:
                    d["label"] = name
        elif kind == "ip":
            out.setdefault(val, {"src": "label"})["label"] = name
    for d in out.values():
        if d.get("label"):
            d["name"] = d["label"]
    for ip in list(out):
        if guard.involves_protected(ip) or not out[ip].get("name") and not out[ip].get("mac"):
            out.pop(ip)
    return out


def set_label(store, guard, ip: str, name: str | None, mac: str | None = None) -> str:
    """Name a device. Keyed by MAC when known (IPs move), else by IP.
    An empty name removes the label. Returns the key used."""
    ensure_schema(store)
    if guard.involves_protected(ip, mac):
        raise PermissionError("protected device")
    if not mac:
        with store._lock:
            r = store.db.execute("SELECT mac FROM devices WHERE ip = ?", (ip,)).fetchone()
        mac = r["mac"] if r else None
    key = f"mac:{mac}" if mac else f"ip:{ip}"
    with store._lock:
        if name:
            store.db.execute("INSERT INTO labels(key, name, ts) VALUES (?,?,?) ON CONFLICT(key) "
                             "DO UPDATE SET name=excluded.name, ts=excluded.ts",
                             (key, name.strip()[:64], time.time()))
        else:
            store.db.execute("DELETE FROM labels WHERE key = ?", (key,))
    return key
