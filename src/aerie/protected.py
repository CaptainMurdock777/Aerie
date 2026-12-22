"""PROTECTED presence watch — passive only.

Evidence of presence, neither of which sends a single packet:
  * traffic involving the device seen in Zeek/Suricata (noted by the store
    while it drops those events), and
  * a complete entry for its IP/MAC in this host's kernel neighbour table
    (/proc/net/arp).

Stored: up/down transitions with timestamps. Nothing else.
"""
from __future__ import annotations

import time

from .events import PROTECTED, Alert

ARP_COMPLETE = 0x2


def read_arp(path: str = "/proc/net/arp") -> list[tuple[str, str]]:
    out = []
    try:
        with open(path) as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 4 and int(p[2], 16) & ARP_COMPLETE:
                    out.append((p[0], p[3].lower()))
    except OSError:
        pass
    return out


class ProtectedWatch:
    def __init__(self, guard, store, offline_after: float, arp_path: str = "/proc/net/arp"):
        self.guard, self.store = guard, store
        self.offline_after = offline_after
        self.arp_path = arp_path
        v = store.kv_get("protected_last_seen")
        if v and store.protected_last_seen is None:
            store.protected_last_seen = float(v)

    def state(self) -> str | None:
        """'up' | 'down' | None (not configured / never seen)."""
        if not self.guard.configured:
            return None
        s, _ = self.store.protected_state()
        return s

    def check(self, now: float | None = None) -> Alert | None:
        now = now or time.time()
        self.guard.reload()
        if not self.guard.configured:
            return None
        for ip, mac in read_arp(self.arp_path):
            if self.guard.is_protected_ip(ip) or self.guard.is_protected_mac(mac):
                self.store.protected_last_seen = now
                break
        seen = self.store.protected_last_seen
        if seen:
            self.store.kv_set("protected_last_seen", repr(seen))
        prev, _ = self.store.protected_state()
        if seen is None:
            return None                       # never seen yet: no claim either way
        cur = "up" if now - seen <= self.offline_after else "down"
        if cur == prev:
            return None
        self.store.protected_record(cur, now if cur == "up" else seen + self.offline_after)
        if cur == "down":
            return Alert(now, "protected", PROTECTED, "PROTECTED offline",
                         key="protected:offline", evidence={"last_seen": seen})
        return None
