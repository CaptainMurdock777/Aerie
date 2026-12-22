"""Aerie HUD look for Qt: palette, stylesheet, fonts and line icons."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from PyQt6.QtCore import QByteArray, QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPixmap
from PyQt6.QtSvg import QSvgRenderer

BG = "#0D1117"
PANEL = "#10161e"
PANEL2 = "#0b1016"
LINE = "#1e2b37"
LINE2 = "#2a3b4a"
GREEN = "#00FF66"
PURPLE = "#BD00FF"
CYAN = "#38D9EF"
TEXT = "#EEF4F0"
MUTED = "#79949F"
WARN = "#F9CD57"
HIGH = "#FBA53C"
CRIT = "#FF3131"

# severity number -> colour (1 info .. 5 protected)
SEV_COLOR = {1: MUTED, 2: WARN, 3: HIGH, 4: CRIT, 5: PURPLE}
SEV_NAME = {1: "info", 2: "warning", 3: "high", 4: "critical", 5: "protected"}

FONT = "Hack"
ICON_DIR = Path(__file__).parent

# 16x16 line icons (stroke only), the same set the old dashboard used.
ICONS = {
    "feed": '<path d="M2 3h12M2 6.5h12M2 10h8M2 13.5h10"/>',
    "map": '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2.2 2 2.2 10 0 12M8 2c-2.2 2-2.2 10 0 12"/>',
    "chart": '<path d="M2 14V2M2 14h12M5 11V8M8 11V5M11 11V7"/>',
    "alert": '<path d="M8 2 14.5 13.5h-13Z"/><path d="M8 6.5v3.2M8 11.4v.6"/>',
    "net": '<circle cx="8" cy="3.5" r="1.8"/><circle cx="3" cy="12.5" r="1.8"/>'
           '<circle cx="13" cy="12.5" r="1.8"/><path d="M7 5 4 11M9 5l3 6M4.8 12.5h6.4"/>',
    "host": '<rect x="2" y="2.5" width="12" height="8"/><path d="M5.5 13.5h5M8 10.5v3"/>',
    "term": '<rect x="1.5" y="2.5" width="13" height="11"/><path d="M4 6l2.5 2L4 10M8 10.5h4"/>',
    "pulse": '<path d="M1 8.5h3l2-5 3 9 2-4h4"/>',
    "pause": '<path d="M5.5 3v10M10.5 3v10"/>',
    "play": '<path d="M5 3l8 5-8 5Z"/>',
    "stop": '<rect x="4" y="4" width="8" height="8"/>',
    "redo": '<path d="M13 8a5 5 0 1 1-1.5-3.6M13 2.5V5h-2.5"/>',
    "filter": '<path d="M2 3h12L9.5 8.5V13l-3 1.5v-6Z"/>',
    "x": '<path d="M4 4l8 8M12 4l-8 8"/>',
    "min": '<path d="M4 10l4-4 4 4"/>',
    "check": '<path d="M3 8.5l3 3 7-7"/>',
    "check2": '<path d="M1.5 8.5l3 3 6.5-7M7.5 11.5l7-7"/>',
    "undo": '<path d="M3 8a5 5 0 1 0 1.5-3.6M3 2.5V5h2.5"/>',
    "target": '<circle cx="8" cy="8" r="5"/><path d="M8 1v4M8 11v4M1 8h4M11 8h4"/>',
    "plus": '<path d="M8 3v10M3 8h10"/>',
    "search": '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5 14 14"/>',
    "up": '<path d="M4 9.5 8 5.5l4 4"/>',
    "down": '<path d="M4 6.5l4 4 4-4"/>',
    "router": '<rect x="1.5" y="9" width="13" height="4.5"/><path d="M4 11.2h1M7 11.2h1M4 9V3M12 9V3"/>',
    "case": '<path d="M1.5 4h4.5l1.5 2h7v7.5h-13Z"/><path d="M5 9.5h6"/>',
    "quit": '<path d="M6 2.5H2.5v11H6M10 5l3 3-3 3M13 8H6"/>',
}


@lru_cache(maxsize=256)
def icon_pixmap(name: str, color: str, px: int = 16, ratio: float = 1.0) -> QPixmap:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" '
           f'stroke="{color}" stroke-width="1.4">{ICONS[name]}</svg>')
    r = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(int(px * ratio), int(px * ratio))
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    r.render(p, QRectF(0, 0, px * ratio, px * ratio))
    p.end()
    pm.setDevicePixelRatio(ratio)
    return pm


def icon(name: str, color: str = MUTED, on: str | None = None, px: int = 16) -> QIcon:
    ic = QIcon()
    for ratio in (1.0, 2.0):
        ic.addPixmap(icon_pixmap(name, color, px, ratio), QIcon.Mode.Normal, QIcon.State.Off)
        ic.addPixmap(icon_pixmap(name, TEXT, px, ratio), QIcon.Mode.Active, QIcon.State.Off)
        if on:
            ic.addPixmap(icon_pixmap(name, on, px, ratio), QIcon.Mode.Normal, QIcon.State.On)
            ic.addPixmap(icon_pixmap(name, on, px, ratio), QIcon.Mode.Active, QIcon.State.On)
    return ic


def app_icon() -> QIcon:
    return QIcon(str(ICON_DIR / "aerie.svg"))


def load_fonts() -> None:
    for f in Path("/usr/share/fonts/truetype/hack").glob("Hack-*.ttf"):
        QFontDatabase.addApplicationFont(str(f))


def mono(pt: float = 9.0, bold: bool = False) -> QFont:
    f = QFont(FONT)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setPointSizeF(pt)
    if bold:
        f.setBold(True)
    return f


def alpha(hex_color: str, a: float) -> QColor:
    c = QColor(hex_color)
    c.setAlphaF(a)
    return c


def alpha_css(hex_color: str, a: float) -> str:
    c = QColor(hex_color)
    return f"rgba({c.red()},{c.green()},{c.blue()},{a})"


STYLESHEET = f"""
* {{ font-family: "{FONT}"; font-size: 9pt; color: {TEXT}; }}
QMainWindow, QDialog, #central {{ background: {BG}; }}
QToolTip {{ background: {PANEL}; color: {TEXT}; border: 1px solid {CYAN}; padding: 3px 6px; }}

/* panels */
#panel {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 0px; }}
#panelHead {{ background: transparent; border-bottom: 1px solid {LINE}; }}
#panelTitle {{ color: {TEXT}; font-size: 9.5pt; letter-spacing: 1px; }}
#muted, QLabel[muted="true"] {{ color: {MUTED}; }}

/* rail and bar */
#rail {{ background: {BG}; border-right: 1px solid {LINE}; }}
#topbar {{ background: {BG}; border-bottom: 1px solid {LINE}; }}

/* icon buttons: rounded square, thin ring, neon on hover / checked */
QToolButton {{ background: transparent; border: 1px solid {alpha_css(CYAN, .18)};
    border-radius: 6px; padding: 3px; }}
QToolButton:hover {{ border-color: {CYAN}; background: {alpha_css(CYAN, .06)}; }}
QToolButton:checked {{ border-color: {alpha_css(GREEN, .67)}; background: {alpha_css(GREEN, .08)}; }}
QToolButton:disabled {{ border-color: {LINE}; }}
QToolButton#flat {{ border: none; }}

QPushButton {{ background: {alpha_css(CYAN, .05)}; border: 1px solid {alpha_css(CYAN, .3)};
    border-radius: 5px; padding: 4px 12px; }}
QPushButton:hover {{ border-color: {CYAN}; background: {alpha_css(CYAN, .12)}; }}
QPushButton:disabled {{ color: {MUTED}; border-color: {LINE}; }}
QPushButton#danger {{ border-color: {alpha_css(CRIT, .5)}; }}
QPushButton#danger:hover {{ border-color: {CRIT}; background: {alpha_css(CRIT, .12)}; }}
QPushButton#good {{ border-color: {alpha_css(GREEN, .5)}; }}
QPushButton#good:hover {{ border-color: {GREEN}; background: {alpha_css(GREEN, .1)}; }}

QLineEdit, QComboBox, QSpinBox {{ background: {PANEL2}; border: 1px solid {LINE2}; border-radius: 4px;
    padding: 3px 6px; selection-background-color: {alpha_css(CYAN, .35)}; }}
QLineEdit:focus, QComboBox:focus {{ border-color: {CYAN}; }}
QComboBox QAbstractItemView {{ background: {PANEL}; border: 1px solid {LINE2};
    selection-background-color: {alpha_css(CYAN, .2)}; }}

/* tables and trees */
QTableView, QTreeView, QListView {{ background: transparent; border: none;
    alternate-background-color: {alpha_css("#ffffff", .015)};
    selection-background-color: {alpha_css(CYAN, .14)}; selection-color: {TEXT};
    gridline-color: transparent; outline: 0; }}
QHeaderView::section {{ background: {PANEL}; color: {MUTED}; border: none;
    border-bottom: 1px solid {LINE}; padding: 2px 6px; }}
QTreeView::branch {{ background: transparent; }}

/* thin technical scrollbars */
QScrollBar:vertical {{ background: transparent; width: 7px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 7px; margin: 0; }}
QScrollBar::handle {{ background: {alpha_css(LINE2, .8)}; border-radius: 3px; min-height: 24px; min-width: 24px; }}
QScrollBar::handle:hover {{ background: {alpha_css(CYAN, .55)}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QSplitter::handle {{ background: {BG}; }}
QSplitter::handle:hover {{ background: {alpha_css(CYAN, .35)}; }}

QTabBar {{ background: {BG}; }}
QTabBar::tab {{ background: {PANEL2}; color: {MUTED}; border: 1px solid {LINE};
    border-bottom: none; padding: 3px 10px; margin-right: 2px; min-width: 80px; }}
QTabBar::tab:selected {{ background: {BG}; color: {TEXT}; border-top: 2px solid {GREEN}; }}
QTabBar::tab:hover {{ color: {TEXT}; }}
QTabBar::close-button {{ subcontrol-position: right; }}
QTabWidget::pane {{ border: none; }}

QMenu {{ background: {PANEL}; border: 1px solid {LINE2}; padding: 3px; }}
QMenu::item {{ padding: 4px 18px; }}
QMenu::item:selected {{ background: {alpha_css(CYAN, .15)}; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 3px 6px; }}
QCheckBox::indicator {{ width: 12px; height: 12px; border: 1px solid {LINE2}; border-radius: 3px; }}
QCheckBox::indicator:checked {{ background: {GREEN}; border-color: {GREEN}; }}
"""
