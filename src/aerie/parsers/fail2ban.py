"""fail2ban.log parser."""
from __future__ import annotations

import re
from datetime import datetime

from ..events import INFO, WARNING, Event

# 2024-05-01 12:34:56,789 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 1.2.3.4
_RX = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d+)\s+fail2ban\.\S+\s*\[\d+\]:\s+"
                 r"(\w+)\s+\[(?P<jail>[^\]]+)\]\s+(?P<act>Ban|Unban|Restore Ban|Found)\s+"
                 r"(?P<ip>[0-9a-fA-F:.]+)")


def parse_line(line: str) -> Event | None:
    m = _RX.match(line)
    if not m:
        return None
    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp() + int(m.group(2)) / 1000
    act = m["act"]
    if act == "Found":
        return None     # sshd failures already come from auth; skip duplicates
    kind = {"Ban": "ban", "Restore Ban": "ban", "Unban": "unban"}[act]
    return Event(ts, "fail2ban", kind, f"{act} [{m['jail']}]", src_ip=m["ip"],
                 severity=WARNING if kind == "ban" else INFO, data={"jail": m["jail"]})
