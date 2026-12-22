"""Suricata eve.json parser (alert, flow, dns, tls, http)."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime

from ..events import CRITICAL, HIGH, INFO, WARNING, Event

KEEP = {"alert", "flow", "dns", "tls", "http"}
# Drop bulky fields; never keep payloads.
DROP = {"payload", "payload_printable", "packet", "packet_info", "stream", "metadata"}
SEV = {1: CRITICAL, 2: HIGH, 3: WARNING}


def parse_ts(s: str) -> float:
    # 2024-05-01T12:34:56.789012+0000
    if s.endswith("Z"):
        s = s[:-1] + "+0000"
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def _mitre(meta: dict | None) -> str | None:
    if not meta:
        return None
    for k in ("mitre_technique_id", "mitre_attack_technique_id"):
        v = meta.get(k)
        if v:
            return v[0] if isinstance(v, list) else v
    return None


def _ip(v: str | None) -> str | None:
    """Suricata writes IPv6 in full (fe80:0000:...); Zeek compresses it.
    Normalise so one address has one spelling across sources."""
    if not v or ":" not in v:
        return v
    try:
        return ipaddress.ip_address(v).compressed
    except ValueError:
        return v


def parse_line(line: str) -> Event | None:
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        return None
    et = r.get("event_type")
    if et not in KEEP:
        return None
    try:
        ts = parse_ts(r["timestamp"])
    except (KeyError, ValueError):
        return None
    base = dict(src_ip=_ip(r.get("src_ip")), src_port=r.get("src_port"),
                dst_ip=_ip(r.get("dest_ip")), dst_port=r.get("dest_port"),
                proto=(r.get("app_proto") or r.get("proto") or "").lower() or None)
    data = {k: v for k, v in r.items()
            if k not in DROP and k not in ("timestamp", "src_ip", "src_port",
                                           "dest_ip", "dest_port", "event_type")}

    if et == "alert":
        a = r.get("alert", {})
        sev = SEV.get(a.get("severity"), WARNING)
        data["mitre"] = _mitre(r.get("metadata") or a.get("metadata"))
        return Event(ts, "suricata", "alert", a.get("signature", "Suricata alert")[:120],
                     severity=sev, data=data, **base)
    if et == "dns":
        d = r.get("dns", {})
        name = d.get("rrname") or (d.get("queries") or [{}])[0].get("rrname", "")
        rtype = d.get("rrtype") or (d.get("queries") or [{}])[0].get("rrtype", "")
        if d.get("type") == "answer":
            return None   # queries are enough for detection; halves volume
        data = {"query": name, "qtype": rtype}
        return Event(ts, "suricata", "dns", f"{rtype} {name}"[:200], data=data, **base)
    if et == "tls":
        t = r.get("tls", {})
        data = {k: t.get(k) for k in ("sni", "version", "subject", "issuerdn", "ja3", "ja3s")
                if t.get(k)}
        if isinstance(data.get("ja3"), dict):
            data["ja3"] = data["ja3"].get("hash")
        if isinstance(data.get("ja3s"), dict):
            data["ja3s"] = data["ja3s"].get("hash")
        return Event(ts, "suricata", "tls", f"TLS {t.get('sni', '')}".strip(), data=data, **base)
    if et == "http":
        h = r.get("http", {})
        data = {k: h.get(k) for k in ("hostname", "url", "http_method", "status",
                                      "http_user_agent", "length") if h.get(k) is not None}
        return Event(ts, "suricata", "http",
                     f"{h.get('http_method', '')} {h.get('hostname', '')}{h.get('url', '')}"[:200],
                     data=data, **base)
    # flow
    f = r.get("flow", {})
    data = {k: f.get(k) for k in ("pkts_toserver", "pkts_toclient", "bytes_toserver",
                                  "bytes_toclient", "state", "reason") if k in f}
    return Event(ts, "suricata", "flow", f"flow {base['proto'] or ''}".strip(),
                 severity=INFO, data=data, **base)
