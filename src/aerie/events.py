"""Normalized event and alert records."""
from __future__ import annotations

from dataclasses import dataclass, field

# Severity scale. PROTECTED sits above CRITICAL: a protected device going
# offline outranks any attack alert.
INFO, WARNING, HIGH, CRITICAL, PROTECTED = 1, 2, 3, 4, 5
SEVERITY_NAMES = {INFO: "info", WARNING: "warning", HIGH: "high",
                  CRITICAL: "critical", PROTECTED: "protected"}
SEVERITY_BY_NAME = {v: k for k, v in SEVERITY_NAMES.items()}


@dataclass
class Event:
    ts: float
    source: str                 # suricata | zeek | auth | fail2ban | syslog | host | soc
    kind: str                   # alert, flow, dns, http, tls, conn, ssh_fail, ...
    summary: str
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    proto: str | None = None
    severity: int = INFO
    data: dict = field(default_factory=dict)
    id: int | None = None


@dataclass
class Alert:
    ts: float
    rule: str
    severity: int
    summary: str                # few words: "SSH brute force — 142 attempts"
    key: str                    # dedupe key
    src_ip: str | None = None
    dst_ip: str | None = None
    mitre: str | None = None
    evidence: dict = field(default_factory=dict)
    count: int = 1
