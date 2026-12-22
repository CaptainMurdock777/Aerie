"""`soc setup`: install Aerie for this user on this machine.

Works from wherever the project folder is. Never uses sudo: anything that
needs root (packages, groups) is printed for the user to run, not run.
"""
from __future__ import annotations

import grp
import importlib.util
import os
import platform
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # the project folder
UNIT = "aerie-ingest.service"
TEMPLATE = ROOT / "packaging" / "systemd" / "aerie-ingest.user.service"

# python module -> Debian package. All are architecture-independent or built
# for every Debian architecture (amd64, arm64, armhf, ...).
PACKAGES = {
    "PyQt6": ("python3-pyqt6", "desktop app"),
    "PyQt6.QtCharts": ("python3-pyqt6.qtcharts", "charts panel"),
    "PyQt6.QtSvg": ("python3-pyqt6.qtsvg", "icons"),
    "pyte": ("python3-pyte", "terminal panel"),
    "maxminddb": ("python3-maxminddb", "map / countries (optional)"),
    "pynetgear": ("python3-pynetgear", "router view, Netgear only (optional)"),
}


def _unit_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd" / "user"


def unit_text() -> str:
    soc = ROOT / "scripts" / "soc"
    return re.sub(r"^ExecStart=.*$", f"ExecStart={soc} run", TEMPLATE.read_text(), flags=re.M)


def _has(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def check(cfg) -> list[tuple[bool, str, str]]:
    """(ok, what, how to fix) for everything Aerie needs. Reads only."""
    out = []
    v = sys.version_info
    out.append((v >= (3, 11), f"Python {v.major}.{v.minor} ({platform.machine()})",
                "Aerie needs Python 3.11 or newer (Debian 12 / Ubuntu 22.04 or later)"))
    for mod, (pkg, what) in PACKAGES.items():
        out.append((_has(mod), f"{pkg}: {what}", f"sudo apt install {pkg}"))
    s = cfg["sources"]
    for path, what in ((s["suricata_eve"], "Suricata alerts"), (s["zeek_dir"], "Zeek logs"),
                       (s["auth_log"], "login log")):
        p = Path(path)
        ok = p.exists() and os.access(p, os.R_OK)
        if not p.exists() and what == "login log" and s.get("journald") and shutil.which("journalctl"):
            out.append((True, "login log: from journald (no auth.log on this system)", ""))
            continue
        fix = ("not installed, or set its path in ~/.config/aerie/config.toml" if not p.exists()
               else "readable by the adm group: sudo usermod -aG adm $USER (then log in again)")
        out.append((ok, f"{what}: {path}", fix))
    user = pwd.getpwuid(os.getuid()).pw_name
    groups = {g.gr_name for g in grp.getgrall() if user in g.gr_mem}
    groups.add(grp.getgrgid(os.getgid()).gr_name)
    for g in ("adm", "systemd-journal"):
        out.append((g in groups, f"group {g}", f"sudo usermod -aG {g} {user} (then log in again)"))
    linger = Path("/var/lib/systemd/linger") / user
    out.append((linger.exists(), "starts at boot without logging in (lingering)",
                f"sudo loginctl enable-linger {user}"))
    return out


def install_service(start: bool = True) -> Path:
    d = _unit_dir()
    d.mkdir(parents=True, exist_ok=True)
    p = d / UNIT
    p.write_text(unit_text())
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        if start:
            subprocess.run(["systemctl", "--user", "enable", "--now", UNIT], check=False)
    return p


def remove_service() -> bool:
    p = _unit_dir() / UNIT
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "--user", "disable", "--now", UNIT],
                       check=False, capture_output=True)
    if p.exists():
        p.unlink()
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        return True
    return False
