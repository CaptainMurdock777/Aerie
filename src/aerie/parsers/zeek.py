"""Zeek log parser: conn, dns, http, ssl, notice, dhcp. Handles TSV (with #fields
header) and JSON log formats."""
from __future__ import annotations

import json

from ..events import HIGH, WARNING, Event


def _num(v):
    if v in (None, "-", "(empty)"):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return float(v)
        except (TypeError, ValueError):
            return None


def _s(v):
    return None if v in (None, "-", "(empty)") else v


class ZeekParser:
    """Stateful per-file parser (TSV header changes across rotations)."""

    def __init__(self, log: str, path: str | None = None):
        self.log = log
        self.path = path
        self.fields: list[str] | None = None
        self.sep = "\t"
        self._header_tried = False

    def _read_header(self) -> None:
        """Picking up mid-file (after a restart) misses the #fields line at
        the top. Read it from there instead of dropping every line."""
        if not self.path or self._header_tried:
            return
        self._header_tried = True           # once: never reopen the file per line
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                for _ in range(32):
                    line = f.readline()
                    if not line.startswith("#"):
                        break
                    self.feed(line)
        except OSError:
            pass

    def feed(self, line: str) -> Event | None:
        line = line.rstrip("\n")
        if not line:
            return None
        if line.startswith("#"):
            if line.startswith("#separator"):
                sep = line.split(" ", 1)[1].strip()
                self.sep = sep.encode().decode("unicode_escape")
            elif line.startswith("#fields"):
                self.fields = line.split(self.sep)[1:]
            return None
        if line.startswith("{"):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                return None
        else:
            if not self.fields:
                self._read_header()
            if not self.fields:
                return None
            vals = line.split(self.sep)
            if len(vals) != len(self.fields):
                return None
            r = dict(zip(self.fields, vals))
        return self._event(r)

    def _event(self, r: dict) -> Event | None:
        ts = _num(r.get("ts"))
        if ts is None:
            return None
        base = dict(src_ip=_s(r.get("id.orig_h")), src_port=_num(r.get("id.orig_p")),
                    dst_ip=_s(r.get("id.resp_h")), dst_port=_num(r.get("id.resp_p")),
                    proto=_s(r.get("proto")))
        uid = _s(r.get("uid"))
        log = self.log
        if log == "conn":
            data = {"uid": uid, "service": _s(r.get("service")),
                    "state": _s(r.get("conn_state")),
                    "duration": _num(r.get("duration")),
                    "orig_bytes": _num(r.get("orig_bytes")),
                    "resp_bytes": _num(r.get("resp_bytes")),
                    "local_orig": _s(r.get("local_orig")),
                    "src_mac": _s(r.get("orig_l2_addr")),
                    "dst_mac": _s(r.get("resp_l2_addr"))}
            data = {k: v for k, v in data.items() if v is not None}
            svc = data.get("service") or base["proto"] or ""
            return Event(ts, "zeek", "conn", f"{svc} {data.get('state', '')}".strip(),
                         data=data, **base)
        if log == "dns":
            q = _s(r.get("query")) or ""
            data = {"uid": uid, "query": q, "qtype": _s(r.get("qtype_name")),
                    "rcode": _s(r.get("rcode_name")), "answers": _s(r.get("answers"))}
            data = {k: v for k, v in data.items() if v is not None}
            return Event(ts, "zeek", "dns", f"{data.get('qtype', '')} {q}".strip()[:200],
                         data=data, **base)
        if log == "http":
            data = {"uid": uid, "method": _s(r.get("method")), "host": _s(r.get("host")),
                    "uri": _s(r.get("uri")), "status": _num(r.get("status_code")),
                    "user_agent": _s(r.get("user_agent")),
                    "req_bytes": _num(r.get("request_body_len")),
                    "username": _s(r.get("username"))}
            data = {k: v for k, v in data.items() if v is not None}
            return Event(ts, "zeek", "http",
                         f"{data.get('method', '')} {data.get('host', '')}{data.get('uri', '')}"
                         .strip()[:200], data=data, **base)
        if log == "ssl":
            data = {"uid": uid, "sni": _s(r.get("server_name")), "version": _s(r.get("version")),
                    "ja3": _s(r.get("ja3")), "ja3s": _s(r.get("ja3s")),
                    "established": _s(r.get("established")),
                    "validation": _s(r.get("validation_status"))}
            data = {k: v for k, v in data.items() if v is not None}
            return Event(ts, "zeek", "tls", f"TLS {data.get('sni', '')}".strip(),
                         data=data, **base)
        if log == "dhcp":
            mac = _s(r.get("mac"))
            ip = _s(r.get("assigned_addr")) or _s(r.get("client_addr")) or _s(r.get("requested_addr"))
            if not mac:
                return None
            data = {"mac": mac, "host_name": _s(r.get("host_name")),
                    "client_fqdn": _s(r.get("client_fqdn")),
                    "msg_types": _s(r.get("msg_types")), "lease": _num(r.get("lease_time"))}
            data = {k: v for k, v in data.items() if v is not None}
            if isinstance(data.get("msg_types"), list):
                data["msg_types"] = ",".join(data["msg_types"])
            name = data.get("host_name") or data.get("client_fqdn") or mac
            return Event(ts, "zeek", "dhcp", f"DHCP {data.get('msg_types', '')} {name}".strip()[:200],
                         src_ip=ip, dst_ip=_s(r.get("server_addr")), proto="udp", data=data)
        if log == "notice":
            note = _s(r.get("note")) or "notice"
            msg = _s(r.get("msg")) or ""
            src = _s(r.get("src")) or base["src_ip"]
            dst = _s(r.get("dst")) or base["dst_ip"]
            sev = HIGH if "Scan" in note or "Attack" in note else WARNING
            return Event(ts, "zeek", "notice", f"{note} {msg}".strip()[:200],
                         src_ip=src, dst_ip=dst, src_port=base["src_port"],
                         dst_port=_num(r.get("p")) or base["dst_port"],
                         proto=base["proto"], severity=sev,
                         data={"note": note, "msg": msg, "sub": _s(r.get("sub"))})
        return None

