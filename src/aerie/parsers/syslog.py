"""Syslog-format parsing (auth.log, syslog, journald JSON) and auth/sudo
message extraction."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from ..events import HIGH, INFO, WARNING, Event

# "2024-05-01T12:34:56.123456+00:00 host prog[pid]: msg"
_RFC = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
                  r"(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s?(.*)$")
# "May  1 12:34:56 host prog[pid]: msg"
_BSD = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s+(\S+)\s+([^\s:\[]+)"
                  r"(?:\[\d+\])?:\s?(.*)$")


def split_line(line: str, now: float | None = None) -> tuple[float, str, str, str] | None:
    line = line.rstrip("\n")
    m = _RFC.match(line)
    if m:
        s = m.group(1).replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(s).timestamp()
        except ValueError:
            return None
        return ts, m.group(2), m.group(3), m.group(4)
    m = _BSD.match(line)
    if m:
        now = now or time.time()
        year = datetime.fromtimestamp(now).year
        try:
            dt = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        ts = dt.timestamp()
        if ts > now + 86400:          # December log read in January
            ts = dt.replace(year=year - 1).timestamp()
        return ts, m.group(2), m.group(3), m.group(4)
    return None


def split_journal(line: str) -> tuple[float, str, str, str, int] | None:
    """journalctl -o json line -> (ts, host, prog, msg, priority)."""
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        return None
    msg = r.get("MESSAGE")
    if isinstance(msg, list):     # non-UTF8 messages arrive as byte arrays
        msg = bytes(msg).decode("utf-8", "replace")
    if not msg:
        return None
    try:
        ts = int(r["__REALTIME_TIMESTAMP"]) / 1e6
    except (KeyError, ValueError):
        return None
    prog = r.get("SYSLOG_IDENTIFIER") or r.get("_COMM") or "?"
    try:
        pri = int(r.get("PRIORITY", 6))
    except ValueError:
        pri = 6
    return ts, r.get("_HOSTNAME", ""), prog, msg, pri


_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_SSH = [
    ("ssh_fail", re.compile(
        rf"^Failed (?P<method>\S+) for (?:(?P<invalid>invalid user) )?(?P<user>\S*) from {_IP} port (?P<port>\d+)")),
    ("ssh_ok", re.compile(
        rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP} port (?P<port>\d+)")),
    ("ssh_invalid", re.compile(
        rf"^Invalid user (?P<user>\S*) from {_IP}(?: port (?P<port>\d+))?")),
    ("ssh_maxauth", re.compile(
        rf"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from {_IP} port (?P<port>\d+)")),
]
_SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<runas>\S+) ; COMMAND=(?P<cmd>.*)$")
_SUDO_FAIL = re.compile(r"^\s*(?P<user>\S+) : (?P<n>\d+) incorrect password attempts?")


def auth_event(ts: float, prog: str, msg: str) -> Event | None:
    if prog in ("sshd", "sshd-session"):
        for kind, rx in _SSH:
            m = rx.match(msg)
            if not m:
                continue
            g = m.groupdict()
            user = g.get("user") or "?"
            port = int(g["port"]) if g.get("port") else None
            data = {"user": user}
            if g.get("method"):
                data["method"] = g["method"]
            if g.get("invalid"):
                data["invalid_user"] = True
            if kind == "ssh_ok":
                return Event(ts, "auth", kind, f"SSH login {user}", src_ip=g["ip"],
                             src_port=port, dst_port=22, proto="ssh", data=data)
            if kind == "ssh_invalid":
                data["invalid_user"] = True
            return Event(ts, "auth", kind if kind != "ssh_maxauth" else "ssh_fail",
                         f"SSH fail {user}", src_ip=g["ip"], src_port=port, dst_port=22,
                         proto="ssh", severity=INFO, data=data)
        return None
    if prog == "sudo":
        m = _SUDO_FAIL.match(msg)
        if m:
            return Event(ts, "auth", "sudo_fail", f"sudo fail {m['user']}", severity=WARNING,
                         data={"user": m["user"], "attempts": int(m["n"])})
        m = _SUDO_CMD.match(msg)
        if m:
            return Event(ts, "auth", "sudo", f"sudo {m['user']}→{m['runas']}",
                         data={"user": m["user"], "runas": m["runas"], "cmd": m["cmd"][:300]})
    return None


_INTERESTING = re.compile(r"(?i)\b(error|fail(ed|ure)?|denied|refused|segfault|"
                          r"oom|out of memory|panic|warning|attack|invalid)\b")


def syslog_event(ts: float, host: str, prog: str, msg: str,
                 priority: int | None = None) -> Event | None:
    """Generic syslog: keep only warning-and-worse (journald priority <= 4) or
    lines matching problem keywords (plain files carry no priority)."""
    if priority is not None:
        if priority > 4:
            return None
        sev = HIGH if priority <= 2 else WARNING if priority <= 3 else INFO
    else:
        if not _INTERESTING.search(msg):
            return None
        sev = INFO
    return Event(ts, "syslog", "log", f"{prog}: {msg}"[:200], severity=sev,
                 data={"prog": prog, "host": host})
