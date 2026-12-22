"""Medical safety watch: passive rules for things on the home network that
could harm a pacemaker monitor or another medical device.

The device has not been identified, so these watch the whole LAN for the
ways one could be reached: someone impersonating the router, a second DHCP
server, a device probing its neighbours, or medical-device attack signatures.
Nothing here sends a packet.

What this cannot see: traffic between other devices that never reaches this
computer, cellular links, and the implant's own short-range radio.
"""
from __future__ import annotations

import ipaddress
import re

from ..events import CRITICAL, HIGH, INFO, WARNING, Alert, Event
from ..guard import mac_tail
from ..names import default_gateway, load_oui
from ..protected import read_arp
from .engine import Rule, Window

MEDICAL_VENDOR = re.compile(
    r"medtronic|biotronik|boston scientific|st\.? jude|abbott|philips lifeline|microport|"
    r"livanova|zoll medical|irhythm|guidant", re.I)
MEDICAL_DOMAINS = ("medtronic.com", "merlin.net", "biotronik.com", "bostonscientific.com",
                   "lifeline.com")
MEDICAL_SIG = re.compile(
    r"medtronic|conexus|carelink|biotronik|merlin@home|pacemaker|defibrillator|"
    r"\bdicom\b|\bhl7\b|infusion pump|medical device", re.I)
SAFETY_RULES = ("gateway_change", "rogue_dhcp", "lan_probe", "medical_threat")


LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                         "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def lan_host(ip: str | None) -> bool:
    """A single private address: not multicast, broadcast, loopback or internet."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    if a.version == 4 and str(a).endswith(".255"):
        return False
    return any(a.version == n.version and a in n for n in LAN)


def own_ips(path: str = "/proc/net/fib_trie") -> set[str]:
    out, last = set(), None
    try:
        with open(path) as f:
            for line in f:
                if "|--" in line:
                    last = line.split()[-1]
                elif "/32 host LOCAL" in line and last:
                    out.add(last)
    except OSError:
        pass
    return out


class GatewayWatch:
    """Notes when the router's IP answers from a different hardware address.
    Reads the kernel's own table. The first address seen is the trusted one;
    it only changes when the user says so (``soc handsoff trust-router``)."""

    def __init__(self, store, arp_path="/proc/net/arp", route_path="/proc/net/route"):
        self.store, self.arp_path, self.route_path = store, arp_path, route_path
        self.last: tuple | None = None

    def current(self) -> tuple[str, str] | None:
        gw = default_gateway(self.route_path)
        mac = next((m for ip, m in read_arp(self.arp_path) if ip == gw), None) if gw else None
        return (gw, mac) if mac else None

    def trust(self) -> tuple[str, str] | None:
        cur = self.current()
        if cur:
            self.store.kv_set(f"router_mac:{cur[0]}", cur[1])
        return cur

    def is_trusted(self, cur: tuple[str, str]) -> bool:
        return self.store.kv_get(f"router_mac:{cur[0]}") == cur[1]

    def check(self, now: float) -> Event | None:
        cur = self.current()
        if not cur:
            return None
        gw, mac = cur
        want = self.store.kv_get(f"router_mac:{gw}")
        if want is None:
            self.trust()
            want = mac
        prev, self.last = self.last, cur
        if cur == prev or (mac == want and prev is None):
            return None
        ok = mac == want
        return Event(now, "host", "gateway_mac",
                     f"router address {'back to normal' if ok else 'CHANGED'} {mac}",
                     src_ip=gw, severity=INFO if ok else CRITICAL,
                     data={"mac": mac, "expected": want, "ok": ok})


class GatewayChange(Rule):
    name, mitre = "gateway_change", "T1557.002"

    def on_event(self, e):
        if e.kind != "gateway_mac" or e.data.get("ok"):
            return []
        mac, want = e.data["mac"], e.data["expected"]
        # Same last half: most likely the extender rewriting the address.
        sev = WARNING if mac_tail(mac) == mac_tail(want) else CRITICAL
        return [Alert(e.ts, self.name, sev, "Router hardware address changed — possible interception",
                      key=f"{self.name}:{mac}", src_ip=e.src_ip, mitre=self.mitre,
                      evidence={"now": mac, "expected": want, "event_id": e.id})]


class RogueDHCP(Rule):
    """Another machine handing out addresses can redirect every device."""
    name, mitre = "rogue_dhcp", "T1557.003"

    def on_event(self, e):
        if e.kind != "dhcp" or not e.dst_ip:
            return []
        gw = self.opts.get("server") or default_gateway()
        if not gw or e.dst_ip == gw:
            return []
        return [Alert(e.ts, self.name, HIGH, f"Unknown DHCP server {e.dst_ip}",
                      key=f"{self.name}:{e.dst_ip}", src_ip=e.dst_ip, dst_ip=e.src_ip,
                      mitre=self.mitre, evidence={"server": e.dst_ip, "router": gw,
                                                  "client_mac": e.data.get("mac"), "event_id": e.id})]


class LanProbe(Rule):
    """One device trying many neighbours, or many ports on one neighbour."""
    name, mitre = "lan_probe", "T1046"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.hosts = Window(opts.get("window", 60))
        self.ports = Window(opts.get("window", 60))

    def on_event(self, e):
        if e.source != "zeek" or e.kind != "conn" or e.proto == "icmp" \
                or not (lan_host(e.src_ip) and lan_host(e.dst_ip)):
            return []
        hosts = Window.distinct(self.hosts.add(e.src_ip, e.ts, e.dst_ip))
        ports = Window.distinct(self.ports.add((e.src_ip, e.dst_ip), e.ts, e.dst_port))
        if len(hosts) >= self.opts.get("hosts", 8):
            what, n = f"{len(hosts)} devices", len(hosts)
        elif len(ports) >= self.opts.get("ports", 15):
            what, n = f"{len(ports)} ports on {e.dst_ip}", len(ports)
        else:
            return []
        return [Alert(e.ts, self.name, HIGH, f"Home network being probed — {what}",
                      key=f"{self.name}:{e.src_ip}", src_ip=e.src_ip, mitre=self.mitre, count=n,
                      evidence={"devices": sorted(hosts)[:100],
                                "ports": sorted(p for p in ports if p is not None)[:100]})]


class MedicalThreat(Rule):
    """Detection signatures that name a medical device or protocol."""
    name = "medical_threat"

    def on_event(self, e):
        if e.kind not in ("alert", "notice"):
            return []
        text = " ".join(str(x) for x in (e.summary, e.data.get("msg"),
                                         (e.data.get("alert") or {}).get("signature")) if x)
        if not MEDICAL_SIG.search(text):
            return []
        return [Alert(e.ts, self.name, CRITICAL, f"Medical-device signature — {e.summary[:80]}",
                      key=f"{self.name}:{e.summary[:80]}:{e.src_ip}", src_ip=e.src_ip,
                      dst_ip=e.dst_ip, evidence={"event_id": e.id})]


class MedicalSeen(Rule):
    """Informational: a device that looks medical showed up. It is hands-off
    already; this only helps the user recognise it."""
    name = "medical_seen"

    def __init__(self, ctx, opts):
        super().__init__(ctx, opts)
        self.oui = {k: v for k, v in load_oui().items() if MEDICAL_VENDOR.search(v)}
        self.own = own_ips()

    def on_event(self, e):
        what = who = None
        for m in (e.data.get("mac"), e.data.get("src_mac"), e.data.get("dst_mac")):
            v = self.oui.get(m.replace(":", "").lower()[:6]) if m else None
            if v:
                what, who = v, m
        name = (e.data.get("query") or e.data.get("sni") or "").lower().rstrip(".")
        if not what and name and e.src_ip not in self.own:   # not our own web browsing
            d = next((d for d in MEDICAL_DOMAINS if name == d or name.endswith("." + d)), None)
            if d:
                what, who = d, e.src_ip
        if not what:
            return []
        return [Alert(e.ts, self.name, INFO, f"Possible medical device — {what}",
                      key=f"{self.name}:{who}:{what}", src_ip=e.src_ip,
                      evidence={"match": what, "device": who, "event_id": e.id})]


RULES = [GatewayChange, RogueDHCP, LanProbe, MedicalThreat, MedicalSeen]
