"""Live host state for the machine running Aerie: listening ports,
established connections, top processes, load, memory, disk.

Snapshots go to kv('host'); only listening-port changes become events.
Reads /proc and runs ``ss``; nothing here needs root (process names for
sockets owned by other users are simply unavailable).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time

from .events import INFO, Event

_PROC = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')
CLK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def _split_addr(s: str) -> tuple[str, int | None]:
    host, _, port = s.rpartition(":")
    if "%" in host:              # [fe80::1]%wlan0 -> zone id goes first
        host = host.split("%", 1)[0]
    host = host.strip("[]")
    try:
        return host, int(port)
    except ValueError:
        return host, None


def _ss(args: list[str]) -> list[str]:
    try:
        r = subprocess.run(["ss", "-H", *args], capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    return r.stdout.splitlines()


def parse_ss_listen(lines: list[str]) -> list[dict]:
    """``ss -Htulnp`` lines -> [{proto, addr, port, proc, pid}]"""
    out = []
    for line in lines:
        f = line.split()
        if len(f) < 5:
            continue
        proto = f[0]
        addr, port = _split_addr(f[4])
        m = _PROC.search(line)
        out.append({"proto": proto, "addr": addr, "port": port,
                     "proc": m.group(1) if m else None,
                     "pid": int(m.group(2)) if m else None})
    return out


def parse_ss_estab(lines: list[str]) -> list[dict]:
    """``ss -Htnp state established`` lines (no State column)."""
    out = []
    for line in lines:
        f = line.split()
        if len(f) < 4:
            continue
        laddr, lport = _split_addr(f[2])
        raddr, rport = _split_addr(f[3])
        m = _PROC.search(line)
        out.append({"laddr": laddr, "lport": lport, "raddr": raddr, "rport": rport,
                    "proc": m.group(1) if m else None})
    return out


class HostState:
    def __init__(self, store, top_n: int = 8):
        self.store, self.top_n = store, top_n
        self.listen: dict[tuple, dict] | None = None
        self._cpu_prev: dict[int, int] = {}
        self._t_prev: float | None = None
        self.hostname = os.uname().nodename

    def _procs(self) -> list[dict]:
        now = time.monotonic()
        dt = (now - self._t_prev) if self._t_prev else None
        cur: dict[int, int] = {}
        rows = []
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/stat") as f:
                    st = f.read()
                with open(f"/proc/{pid}/statm") as f:
                    rss = int(f.read().split()[1]) * PAGE
            except (OSError, IndexError, ValueError):
                continue
            r = st.rfind(")")
            name = st[st.find("(") + 1:r]
            fields = st[r + 2:].split()
            ticks = int(fields[11]) + int(fields[12])
            p = int(pid)
            cur[p] = ticks
            cpu = None
            if dt and p in self._cpu_prev:
                cpu = (ticks - self._cpu_prev[p]) / CLK / dt * 100
            rows.append({"pid": p, "name": name, "cpu": round(cpu, 1) if cpu is not None else 0.0,
                         "rss": rss})
        self._cpu_prev, self._t_prev = cur, now
        by_cpu = sorted(rows, key=lambda x: x["cpu"], reverse=True)[:self.top_n]
        by_mem = sorted(rows, key=lambda x: x["rss"], reverse=True)[:self.top_n]
        return by_cpu, by_mem, len(rows)

    @staticmethod
    def _mem() -> dict:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) * 1024
        return {"total": info["MemTotal"], "available": info.get("MemAvailable", 0)}

    def poll(self) -> list[Event]:
        ts = time.time()
        listen = parse_ss_listen(_ss(["-tulnp"]))
        estab = parse_ss_estab(_ss(["-tnp", "state", "established"]))
        by_cpu, by_mem, nproc = self._procs()
        load = os.getloadavg()
        du = shutil.disk_usage("/")
        snap = {"ts": ts, "host": self.hostname, "load": [round(x, 2) for x in load],
                "cpus": os.cpu_count(), "mem": self._mem(),
                "disk": {"total": du.total, "used": du.used},
                "listen": listen, "estab": estab[:200], "estab_n": len(estab),
                "top_cpu": by_cpu, "top_mem": by_mem, "procs": nproc}
        self.store.kv_set("host", json.dumps(snap, separators=(",", ":")))

        events = []
        now_map = {(x["proto"], x["addr"], x["port"]): x for x in listen}
        initial = self.listen is None
        prev = self.listen or {}
        for k, x in now_map.items():
            if k not in prev:
                events.append(Event(ts, "host", "listen_open",
                                    f"Listen {x['proto']} :{x['port']} {x['proc'] or ''}".strip(),
                                    dst_ip=x["addr"], dst_port=x["port"], proto=x["proto"],
                                    severity=INFO,
                                    data={"proc": x["proc"], "pid": x["pid"], "initial": initial}))
        for k, x in prev.items():
            if k not in now_map:
                events.append(Event(ts, "host", "listen_close",
                                    f"Closed {x['proto']} :{x['port']} {x['proc'] or ''}".strip(),
                                    dst_ip=x["addr"], dst_port=x["port"], proto=x["proto"],
                                    data={"proc": x["proc"]}))
        self.listen = now_map
        return events
