"""Add Aerie to the desktop's application menu (per user, no root)."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]          # the project folder


def _data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")


def install() -> list[Path]:
    apps = _data_home() / "applications"
    icons = _data_home() / "icons/hicolor/scalable/apps"
    apps.mkdir(parents=True, exist_ok=True)
    icons.mkdir(parents=True, exist_ok=True)
    icon = icons / "aerie.svg"
    shutil.copyfile(Path(__file__).with_name("aerie.svg"), icon)
    entry = apps / "aerie.desktop"
    entry.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Aerie\n"
        "GenericName=Security Operations Center\n"
        "Comment=Watch this computer and the home network\n"
        f"Exec={ROOT / 'scripts' / 'soc'} gui\n"
        "Icon=aerie\n"
        "Terminal=false\n"
        "Categories=System;Security;Monitor;\n"
        "Keywords=soc;security;network;ids;suricata;zeek;\n"
        "StartupNotify=true\n"
        "StartupWMClass=aerie\n")
    # refresh the menu caches if the tools exist (harmless if not)
    for cmd in (["update-desktop-database", str(apps)], ["kbuildsycoca6"]):
        if shutil.which(cmd[0]):
            subprocess.run(cmd, capture_output=True, timeout=60)
    return [entry, icon]
