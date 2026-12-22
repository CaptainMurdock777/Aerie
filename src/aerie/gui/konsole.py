"""Read Konsole's profile so Aerie's terminal panel looks and behaves like
the KDE Plasma terminal on this machine.

Font, cursor, scrollback, columns and selection behaviour come from the
profile. Colours do not: the terminal uses Aerie's HUD palette.
"""
from __future__ import annotations

import configparser
import os
from pathlib import Path

# Konsole's own defaults (used when no profile is found).
DEFAULTS = {
    "font_family": "Hack",
    "font_pt": 10,
    "font_weight": 400,
    "cursor": "block",
    "cursor_blink": False,
    "columns": 110,
    "scrollback": 1000,
    "copy_on_select": True,
    "trim_trailing": True,
    "font_line_chars": False,
    "links": True,
    "profile": None,
}

_CURSOR = {"0": "block", "1": "bar", "2": "underline"}

# Aerie HUD palette for the 16 ANSI colours. The severity colours
# (#F9CD57, #FBA53C, #FF3131) are reserved for alerts, so ANSI red and
# yellow use HUD-tinted hues instead.
THEME = {
    "background": "#0D1117",
    "foreground": "#EEF4F0",
    "cursor": "#00FF66",
    "cursorAccent": "#0D1117",
    "selectionBackground": "#38D9EF55",
    "selectionForeground": "#EEF4F0",
    "black": "#1A2330", "brightBlack": "#79949F",
    "red": "#FF4D8D", "brightRed": "#FF85B0",
    "green": "#00FF66", "brightGreen": "#6BFFA3",
    "yellow": "#D7F75B", "brightYellow": "#E8FF94",
    "blue": "#4D8DFF", "brightBlue": "#85B0FF",
    "magenta": "#BD00FF", "brightMagenta": "#D466FF",
    "cyan": "#38D9EF", "brightCyan": "#7FE8F6",
    "white": "#C9D6D0", "brightWhite": "#FFFFFF",
}


def _konsole_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local/share")
    return Path(base) / "konsole"


def default_profile_path() -> Path | None:
    cfg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    rc = Path(cfg) / "konsolerc"
    name = None
    if rc.exists():
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(rc)
            name = cp.get("Desktop Entry", "DefaultProfile", fallback=None)
        except configparser.Error:
            name = None
    if name:
        p = _konsole_dir() / name
        if p.exists():
            return p
    profiles = sorted(_konsole_dir().glob("*.profile"))
    return profiles[0] if profiles else None


def _bool(v: str | None, default: bool) -> bool:
    if v is None:
        return default
    return v.strip().lower() in ("true", "1", "yes")


def load_profile(path: str | Path | None = None) -> dict:
    """Konsole profile -> terminal panel settings (plus the HUD theme)."""
    out = dict(DEFAULTS)
    p = Path(path).expanduser() if path else default_profile_path()
    if p and p.exists():
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.optionxform = str
        try:
            cp.read(p)
        except configparser.Error:
            cp = None
        if cp is not None:
            out["profile"] = p.stem
            font = cp.get("Appearance", "Font", fallback=None)
            if font:
                parts = font.split(",")
                out["font_family"] = parts[0] or out["font_family"]
                try:
                    out["font_pt"] = float(parts[1])
                except (IndexError, ValueError):
                    pass
                try:  # Qt5: weight 50 = normal, 75 = bold; Qt6: 400 / 700
                    w = int(parts[4])
                    out["font_weight"] = 700 if w in (75, 700) else 400
                except (IndexError, ValueError):
                    pass
            out["font_line_chars"] = _bool(
                cp.get("Appearance", "UseFontLineChararacters", fallback=None)
                or cp.get("Appearance", "UseFontLineCharacters", fallback=None), False)
            out["cursor"] = _CURSOR.get(cp.get("Cursor Options", "CursorShape", fallback="0"),
                                        "block")
            out["cursor_blink"] = _bool(
                cp.get("Terminal Features", "BlinkingCursorEnabled", fallback=None), False)
            try:
                out["columns"] = int(cp.get("General", "TerminalColumns", fallback="110"))
            except ValueError:
                pass
            mode = cp.get("Scrolling", "HistoryMode", fallback="1")
            if mode == "0":
                out["scrollback"] = 0
            elif mode == "2":          # unlimited in Konsole; bounded here to cap memory
                out["scrollback"] = 100000
            else:
                try:
                    out["scrollback"] = int(cp.get("Scrolling", "HistorySize", fallback="1000"))
                except ValueError:
                    pass
            out["copy_on_select"] = _bool(
                cp.get("Interaction Options", "AutoCopySelectedText", fallback=None), False)
            out["trim_trailing"] = _bool(
                cp.get("Interaction Options", "TrimTrailingSpacesInSelectedText",
                       fallback=None), False)
            out["links"] = _bool(
                cp.get("Interaction Options", "UnderlineLinksEnabled", fallback=None), True)
    out["theme"] = THEME
    return out
