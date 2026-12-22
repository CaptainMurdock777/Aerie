"""PROTECTED device guard, and the hands-off rule.

HANDS OFF BY DEFAULT. Aerie may watch anything but may touch nothing: every
scan or action is refused unless the user has personally cleared that one
device (``soc handsoff allow``). The medical device in this house has not been
identified, so an unknown device is always treated as if it could be it.

A clearance is for one IP *and* the exact MAC it had when cleared. If the
address now belongs to another MAC, or the MAC is unknown, it is refused.
Ranges, hostnames, internet addresses and network gear are always refused:
changing the router, extender or DNS could cut a device off without touching it.

Single source of truth for which targets the SOC may never act on, scan, or
record. Every action path (block, scan, ARP, firewall, response, MCP) must call
``check_action`` / ``check_scan`` before doing anything. Ingest calls
``involves_protected`` to drop events touching a protected device.

The protected list lives in its own file (protected.json, mode 0600) and is
added to by ``soc protect add``. Removing an entry requires editing the file
by hand; no code path removes one.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
from pathlib import Path

from . import config

PROTECTED_FILE = "protected.json"
CLEARANCE_FILE = "clearance.json"
_MAC_RE = re.compile(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}")


class ProtectedTargetError(PermissionError):
    """Raised when an action would touch a PROTECTED device or its segment."""


def _norm_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


class NotClearedError(ProtectedTargetError):
    """Raised when the target is not a device the user has cleared."""


def mac_tail(mac: str | None) -> str:
    """Last three octets. The Wi-Fi extender rewrites the first three, so one
    device can show up under two MACs that share only this part."""
    return _norm_mac(mac)[-8:] if mac else ""


class Guard:
    def __init__(self, path: Path | None = None):
        self.path = path or config.config_dir() / PROTECTED_FILE
        self.clear_path = self.path.with_name(CLEARANCE_FILE)
        self._lock = threading.Lock()
        self._mtime = None
        self.ips: set[str] = set()
        self.macs: set[str] = set()
        self.segments: list = []
        self.override_hash: str | None = None
        self.reload()

    # -- persistence -------------------------------------------------------
    def reload(self) -> None:
        with self._lock:
            if not self.path.exists():
                self.ips, self.macs, self.segments = set(), set(), []
                self.override_hash = None
                self._mtime = None
                return
            st = self.path.stat()
            if st.st_mtime == self._mtime:
                return
            data = json.loads(self.path.read_text() or "{}")
            self.ips = {str(ipaddress.ip_address(d["ip"]))
                        for d in data.get("devices", []) if d.get("ip")}
            self.macs = {_norm_mac(d["mac"])
                         for d in data.get("devices", []) if d.get("mac")}
            self.segments = [ipaddress.ip_network(s, strict=False)
                             for s in data.get("segments", [])]
            self.override_hash = data.get("override_sha256")
            self._mtime = st.st_mtime

    def _write(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)
        self._mtime = None
        self.reload()

    # -- clearance (what the user allows Aerie to touch) -------------------
    def clearance(self) -> dict:
        """{"devices": {ip: mac}, "gear": {ip: mac}}. Read fresh every time:
        a revoked clearance must take effect at once. Unreadable = nothing cleared."""
        try:
            d = json.loads(self.clear_path.read_text())
            return {"devices": dict(d.get("devices", {})), "gear": dict(d.get("gear", {}))}
        except (OSError, ValueError, TypeError, AttributeError):
            return {"devices": {}, "gear": {}}

    def _write_clearance(self, d: dict) -> None:
        self.clear_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.clear_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(d, f, indent=2)
        os.replace(tmp, self.clear_path)

    def _is_gear(self, d: dict, ip: str | None, mac: str | None) -> bool:
        return ip in d["gear"] or bool(mac) and mac_tail(mac) in {
            mac_tail(m) for m in d["gear"].values() if m}

    def add_gear(self, ip: str, mac: str | None) -> None:
        """Network equipment: can never be cleared."""
        d = self.clearance()
        ip = str(ipaddress.ip_address(ip))
        d["gear"][ip] = _norm_mac(mac) if mac else None
        d["devices"] = {i: m for i, m in d["devices"].items() if not self._is_gear(d, i, m)}
        self._write_clearance(d)

    def allow(self, ip: str, mac: str | None) -> None:
        """The user clears one device. Callers: the CLI/app on a user's action only."""
        self.reload()
        ip = str(ipaddress.ip_address(ip))
        if not mac:
            raise NotClearedError("refused: hardware address unknown, cannot tell which device this is")
        mac = _norm_mac(mac)
        if self.involves_protected(ip, mac):
            raise ProtectedTargetError("refused: PROTECTED device")
        d = self.clearance()
        if self._is_gear(d, ip, mac):
            raise NotClearedError("refused: network equipment is always hands-off")
        d["devices"][ip] = mac
        self._write_clearance(d)

    def revoke(self, ip: str) -> bool:
        d = self.clearance()
        hit = d["devices"].pop(str(ipaddress.ip_address(ip)), None) is not None
        if hit:
            self._write_clearance(d)
        return hit

    def _check_cleared(self, ip: str, mac: str | None) -> None:
        d = self.clearance()
        if self._is_gear(d, ip, mac):
            raise NotClearedError("refused: network equipment is always hands-off")
        want = d["devices"].get(ip)
        if not want:
            raise NotClearedError("refused: hands-off (you have not cleared this device)")
        if not mac or _norm_mac(mac) != want:
            raise NotClearedError("refused: this address may now be a different device")

    def _read(self) -> dict:
        if self.path.exists():
            return json.loads(self.path.read_text() or "{}")
        return {}

    def add_device(self, ip: str | None = None, mac: str | None = None) -> None:
        if not ip and not mac:
            raise ValueError("ip or mac required")
        if ip:
            ip = str(ipaddress.ip_address(ip))
        if mac:
            mac = _norm_mac(mac)
        data = self._read()
        devs = data.setdefault("devices", [])
        devs.append({k: v for k, v in (("ip", ip), ("mac", mac)) if v})
        self._write(data)

    def add_segment(self, cidr: str) -> None:
        net = ipaddress.ip_network(cidr, strict=False)
        data = self._read()
        segs = data.setdefault("segments", [])
        if str(net) not in segs:
            segs.append(str(net))
        self._write(data)

    def set_override_phrase(self, phrase: str) -> None:
        if len(phrase) < 12:
            raise ValueError("override phrase must be at least 12 characters")
        data = self._read()
        data["override_sha256"] = hashlib.sha256(phrase.encode()).hexdigest()
        self._write(data)

    @property
    def configured(self) -> bool:
        return bool(self.ips or self.macs or self.segments)

    # -- checks ------------------------------------------------------------
    def is_protected_ip(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if str(addr) in self.ips:
            return True
        return any(addr.version == n.version and addr in n for n in self.segments)

    def is_protected_mac(self, mac: str | None) -> bool:
        if not mac:
            return False
        return _norm_mac(mac) in self.macs or mac_tail(mac) in {mac_tail(m) for m in self.macs}

    def involves_protected(self, *addrs: str | None) -> bool:
        for a in addrs:
            if a and (self.is_protected_ip(a) or self.is_protected_mac(a)):
                return True
        return False

    def check_scan(self, target: str, mac: str | None = None) -> None:
        """Refuse any scan/probe unless the target is one device the user cleared.
        ``mac`` is the hardware address the target has right now."""
        self._check_protected(target)
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses != 1:
            raise NotClearedError("refused: ranges cannot be scanned, one cleared device at a time")
        if mac and self.is_protected_mac(mac):
            raise ProtectedTargetError("refused: PROTECTED device")
        self._check_cleared(str(net.network_address), mac)

    def _check_protected(self, target: str) -> None:
        self.reload()
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            # hostnames are refused: we cannot prove they are not protected
            raise ProtectedTargetError(f"refused: target must be an IP or CIDR: {target}")
        for ip in self.ips:
            a = ipaddress.ip_address(ip)
            if a.version == net.version and a in net:
                raise ProtectedTargetError("refused: target includes a PROTECTED device")
        for seg in self.segments:
            if seg.version == net.version and seg.overlaps(net):
                raise ProtectedTargetError("refused: target overlaps a PROTECTED segment")

    def check_action(self, target: str, actor: str, override: str | None = None,
                     mac: str | None = None) -> None:
        """Refuse block/quarantine/rate-limit/DNS/DHCP/ARP actions on anything
        the user has not cleared. ``target`` is an IP; ``mac`` is its current MAC.

        PROTECTED targets: only actor == "user-ui" with the correct override
        phrase may pass. Rules, auto-response, AI/MCP: always refused.
        """
        self.reload()
        if _MAC_RE.fullmatch(target.strip()):
            if self.is_protected_mac(target):
                raise ProtectedTargetError("refused: PROTECTED device")
            raise NotClearedError("refused: give the IP and its current hardware address")
        try:
            self._check_protected(target)
            hit = self.is_protected_mac(mac)
        except ProtectedTargetError:
            hit = True       # protected, or not verifiable (hostname): refuse
        if not hit:
            self.check_scan(target, mac)
            return
        if actor == "user-ui" and override and self.override_hash:
            given = hashlib.sha256(override.encode()).hexdigest()
            if hmac.compare_digest(given, self.override_hash):
                return
        raise ProtectedTargetError("refused: PROTECTED device")
