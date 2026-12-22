"""Configuration: XDG paths, TOML config with defaults."""
from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path

APP = "aerie"


def _xdg(var: str, default: str) -> Path:
    v = os.environ.get(var)
    return Path(v) if v else Path.home() / default


def config_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / APP


def data_dir() -> Path:
    return _xdg("XDG_DATA_HOME", ".local/share") / APP


def state_dir() -> Path:
    return _xdg("XDG_STATE_HOME", ".local/state") / APP


DEFAULTS: dict = {
    "store": {
        "path": "",               # empty -> data_dir()/events.db
        # Storage rules (storage.py). Cases and the audit log are never removed.
        "retention_days": 14,     # every event, in full
        "totals_days": 365,       # daily traffic and DNS totals per device
        "alert_days": 365,
        "max_gb": 5,              # cap on Aerie's data; oldest full events go first
        "skip_duplicates": True,  # don't store Suricata's copy of what Zeek records
        "disk_warn_gb": 10,       # alert below this much free disk
        "disk_critical_gb": 2,    # below this, also cut full events to emergency_days
        "emergency_days": 3,
    },
    "sources": {
        "suricata_eve": "/var/log/suricata/eve.json",
        "zeek_dir": "",           # empty -> first of ZEEK_DIRS that exists
        "zeek_logs": ["conn", "dns", "http", "ssl", "notice", "dhcp"],
        "auth_log": "/var/log/auth.log",
        "fail2ban_log": "/var/log/fail2ban.log",
        "syslog": "/var/log/syslog",
        # used when auth_log / syslog files are absent (journald-only systems)
        "journald": True,
        "poll_interval": 1.0,
    },
    "host": {
        "poll_interval": 10,
        "top_n": 8,
    },
    "geoip": {
        "country_db": "/var/lib/GeoIP/GeoLite2-Country.mmdb",
        "city_db": "/var/lib/GeoIP/GeoLite2-City.mmdb",
    },
    "network": {
        "local_nets": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                       "100.64.0.0/10", "fc00::/7", "fe80::/10"],
    },
    "protected": {
        "check_interval": 30,
        "offline_after": 900,     # seconds without passive sighting
    },
    "rules": {
        "ssh_bruteforce":     {"enabled": True, "threshold": 10, "window": 300},
        "password_spray":     {"enabled": True, "users": 5, "window": 600},
        "login_after_fail":   {"enabled": True, "failures": 5, "window": 3600},
        "port_scan":          {"enabled": True, "ports": 25, "window": 60},
        "host_sweep":         {"enabled": True, "hosts": 15, "window": 60},
        "suricata":           {
            "enabled": True,
            "ignore_sids": [],
            # Decoder/stream anomalies: capture artefacts (common on Wi-Fi),
            # not attacks. Still stored as events.
            "ignore_prefixes": ["SURICATA STREAM", "SURICATA IPv4 wrong IP version",
                                "SURICATA IPv6 wrong IP version"],
            # Alerted at info severity, one per signature and source.
            "info_prefixes": ["ET INFO"],
        },
        "zeek_notice":        {"enabled": True},
        "new_listen_port":    {"enabled": True, "ephemeral_from": 32768},
        "new_country":        {"enabled": True, "learn_hours": 24},
        "rare_destination":   {"enabled": False, "learn_hours": 72},
        "dns_long":           {"enabled": True, "label_len": 50, "name_len": 120},
        "dns_volume":         {"enabled": True, "queries": 300, "window": 60},
        "ioc":                {"enabled": True},
        "fail2ban":           {"enabled": True},
        # Medical safety watch (rules/safety.py): passive, opens forensic cases.
        "gateway_change":     {"enabled": True},
        "rogue_dhcp":         {"enabled": True, "server": ""},   # empty -> the router
        "lan_probe":          {"enabled": True, "hosts": 8, "ports": 15, "window": 60},
        "medical_threat":     {"enabled": True},
        "medical_seen":       {"enabled": True},
    },
    "alerts": {
        "dedupe_window": 3600,
    },
    "app": {
        # The desktop app (soc gui). It opens no network port.
        # Terminal panel: full shell access to this host. Off by default.
        "terminal": False,
        "terminal_max_tabs": 8,
        "konsole_profile": "",     # empty -> Konsole's default profile from konsolerc
        "world_geojson": "",       # empty -> data_dir()/world.geojson if present
        # Desktop notification at or above this severity (0 = never).
        "notify_severity": 3,      # 3 = high
    },
}


# Where Zeek keeps its live logs, by how it was installed: zeekctl from the
# zeek.org / openSUSE packages, a source build, Debian's own package.
ZEEK_DIRS = ("/opt/zeek/logs/current", "/usr/local/zeek/logs/current",
             "/var/spool/zeek", "/var/log/zeek/current", "/var/log/zeek")


def find_zeek_dir() -> str:
    for d in ZEEK_DIRS:
        if Path(d).is_dir():
            return d
    return ZEEK_DIRS[0]


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Config(dict):
    @property
    def db_path(self) -> Path:
        p = self["store"]["path"]
        return Path(p).expanduser() if p else data_dir() / "events.db"

    def rule(self, name: str) -> dict:
        return self["rules"].get(name, {"enabled": False})


def load(path: Path | None = None) -> Config:
    path = path or config_dir() / "config.toml"
    over: dict = {}
    if path.exists():
        with open(path, "rb") as f:
            over = tomllib.load(f)
    cfg = Config(_merge(DEFAULTS, over))
    if not cfg["sources"]["zeek_dir"]:
        cfg["sources"]["zeek_dir"] = find_zeek_dir()
    return cfg
