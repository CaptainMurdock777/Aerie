"""Local-only enrichment: address classification, GeoIP (optional local
MaxMind DB), IOC lists. Nothing here touches the network."""
from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path

from . import config


class Nets:
    def __init__(self, cidrs: list[str]):
        self.nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]

    @lru_cache(maxsize=65536)
    def is_local(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
            return True
        return any(a.version == n.version and a in n for n in self.nets)

    def is_external(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return a.is_global and not self.is_local(ip)


class Geo:
    """Optional. Uses python3-maxminddb if installed and a DB file exists."""

    def __init__(self, cfg: dict):
        self.reader = None
        self.city = False
        try:
            import maxminddb  # Debian: python3-maxminddb
        except ImportError:
            return
        for key, is_city in (("city_db", True), ("country_db", False)):
            p = cfg.get(key)
            if p and os.path.exists(p):
                try:
                    self.reader = maxminddb.open_database(p)
                    self.city = is_city
                    return
                except Exception:
                    continue

    @property
    def available(self) -> bool:
        return self.reader is not None

    @lru_cache(maxsize=65536)
    def lookup(self, ip: str) -> dict | None:
        if not self.reader:
            return None
        try:
            r = self.reader.get(ip)
        except (ValueError, Exception):
            return None
        if not r:
            return None
        out = {"cc": (r.get("country") or r.get("registered_country") or {}).get("iso_code")}
        if self.city and "location" in r:
            out["lat"] = r["location"].get("latitude")
            out["lon"] = r["location"].get("longitude")
            out["city"] = (r.get("city") or {}).get("names", {}).get("en")
        return out


class IOC:
    """Plain-text IOC lists in ~/.config/aerie/ioc/{domains,ips}.txt.
    One entry per line; '#' comments. Domain entries match subdomains."""

    def __init__(self, directory: Path | None = None):
        self.dir = directory or config.config_dir() / "ioc"
        self.domains: set[str] = set()
        self.ips: set[str] = set()
        self._mtimes: dict[str, float] = {}
        self.reload()

    def _load(self, name: str) -> set[str] | None:
        p = self.dir / name
        try:
            m = p.stat().st_mtime
        except FileNotFoundError:
            return set() if name in self._mtimes else None
        if self._mtimes.get(name) == m:
            return None
        self._mtimes[name] = m
        out = set()
        for line in p.read_text(errors="replace").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(line.rstrip("."))
        return out

    def reload(self) -> None:
        d = self._load("domains.txt")
        if d is not None:
            self.domains = d
        i = self._load("ips.txt")
        if i is not None:
            self.ips = i

    def match_domain(self, name: str | None) -> str | None:
        if not name or not self.domains:
            return None
        parts = name.lower().rstrip(".").split(".")
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in self.domains:
                return cand
        return None

    def match_ip(self, ip: str | None) -> bool:
        return bool(ip) and ip in self.ips


def registered_domain(name: str) -> str:
    """Cheap eTLD+1 approximation (no public suffix list dependency)."""
    parts = name.lower().rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in (
            "co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
