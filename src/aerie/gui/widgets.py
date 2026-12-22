"""Small building blocks: panels, pills, LEDs, segmented bars, chips."""
from __future__ import annotations

import time

from PyQt6.QtCore import QPoint, QRect, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen
from PyQt6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QLayout, QSizePolicy, QToolButton,
                             QVBoxLayout, QWidget, QWIDGETSIZE_MAX)

from . import theme

SOURCE_TAG = {"suricata": "su", "zeek": "zk", "auth": "au", "syslog": "sys", "host": "hst",
              "fail2ban": "f2b", "protected": "pro", "aerie": "ae"}


def source_tag(src: str) -> str:
    return SOURCE_TAG.get(src.split(".")[0], src[:3])


def hms(ts: float | None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "—"


def when(ts: float | None) -> str:
    if not ts:
        return "—"
    if time.time() - ts < 86400:
        return hms(ts)
    return time.strftime("%m-%d %H:%M", time.localtime(ts))


def ago(ts: float | None) -> str:
    if not ts:
        return "never"
    d = max(0, time.time() - ts)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if d >= n:
            return f"{int(d // n)}{unit} ago"
    return f"{int(d)}s ago"


def human_bytes(n: float) -> str:
    for u in ("B", "K", "M", "G", "T"):
        if n < 1024 or u == "T":
            return f"{n:.0f}{u}" if u in ("B", "K", "M") else f"{n:.1f}{u}"
        n /= 1024
    return str(n)


class Led(QWidget):
    def __init__(self, color: str = theme.MUTED, size: int = 7, parent=None):
        super().__init__(parent)
        self.color, self.sz = color, size
        self.setFixedSize(size + 2, size + 2)

    def set_color(self, color: str):
        if color != self.color:
            self.color = color
            self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QColor(self.color)
        if self.color != theme.MUTED:
            glow = QColor(c)
            glow.setAlpha(70)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(glow)
            p.drawEllipse(0, 0, self.sz + 2, self.sz + 2)
        p.setBrush(c)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(1, 1, self.sz, self.sz)


class Pill(QFrame):
    """Rounded glass pill: optional LED, optional icon, text. Clickable."""
    clicked = pyqtSignal()

    def __init__(self, text: str = "", led: str | None = None, icon: str | None = None,
                 clickable: bool = False, parent=None):
        super().__init__(parent)
        self.setObjectName("pill")
        self._click = clickable
        lay = QHBoxLayout(self)
        lay.setContentsMargins(9, 1, 9, 1)
        lay.setSpacing(6)
        self.led = Led(led) if led else None
        if self.led:
            lay.addWidget(self.led)
        if icon:
            ic = QLabel()
            ic.setPixmap(theme.icon_pixmap(icon, theme.MUTED, 12, self.devicePixelRatioF()))
            lay.addWidget(ic)
        self.label = QLabel(text)
        lay.addWidget(self.label)
        self.setFixedHeight(22)
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._hover = False
        self.setStyleSheet("QFrame#pill{background:rgba(255,255,255,0.035);border:1px solid "
                           "rgba(255,255,255,0.08);border-top-color:rgba(255,255,255,0.15);"
                           "border-radius:10px;} QLabel{font-size:8.5pt;letter-spacing:0.5px;}")

    def setText(self, t: str):
        self.label.setText(t)

    def mouseReleaseEvent(self, e):
        if self._click and e.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()

    def enterEvent(self, e):
        if self._click:
            self.setStyleSheet(self.styleSheet().replace("rgba(255,255,255,0.08)", theme.CYAN))

    def leaveEvent(self, e):
        if self._click:
            self.setStyleSheet(self.styleSheet().replace(theme.CYAN, "rgba(255,255,255,0.08)"))


class Panel(QFrame):
    """HUD panel: title row (icon, title, extra controls, collapse) + body."""
    collapsedChanged = pyqtSignal(bool)

    def __init__(self, key: str, title: str, icon: str, parent=None):
        super().__init__(parent)
        self.key = key
        self.setObjectName("panel")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.head = QWidget(objectName="panelHead")
        self.head.setFixedHeight(28)
        hl = QHBoxLayout(self.head)
        hl.setContentsMargins(8, 0, 4, 0)
        hl.setSpacing(6)
        ic = QLabel()
        ic.setPixmap(theme.icon_pixmap(icon, theme.MUTED, 13, 2.0))
        hl.addWidget(ic)
        t = QLabel(title, objectName="panelTitle")
        hl.addWidget(t)
        hl.addStretch(1)
        self.tools = QHBoxLayout()
        self.tools.setSpacing(4)
        hl.addLayout(self.tools)
        self.btn_collapse = self.tool("min", "Collapse")
        self.btn_collapse.clicked.connect(self.toggle_collapsed)
        outer.addWidget(self.head)
        self.body = QWidget()
        self.body_lay = QVBoxLayout(self.body)
        self.body_lay.setContentsMargins(6, 4, 6, 6)
        self.body_lay.setSpacing(4)
        outer.addWidget(self.body, 1)
        self.collapsed = False

    def tool(self, icon: str, tip: str, checkable: bool = False) -> QToolButton:
        b = QToolButton()
        b.setIcon(theme.icon(icon, on=theme.GREEN if checkable else None, px=12))
        b.setIconSize(QSize(12, 12))
        b.setFixedSize(22, 22)
        b.setToolTip(tip)
        b.setCheckable(checkable)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tools.addWidget(b)
        return b

    def add_tool_widget(self, w: QWidget):
        self.tools.insertWidget(0, w)

    def set_collapsed(self, on: bool):
        self.collapsed = on
        self.body.setVisible(not on)
        self.setMaximumHeight(self.head.height() + 2 if on else QWIDGETSIZE_MAX)
        self.btn_collapse.setIcon(theme.icon("down" if on else "min", px=12))
        self.btn_collapse.setToolTip("Expand" if on else "Collapse")
        self.collapsedChanged.emit(on)

    def toggle_collapsed(self):
        self.set_collapsed(not self.collapsed)


class SegBar(QWidget):
    """Segmented meter (HUD style)."""

    def __init__(self, segments: int = 20, parent=None):
        super().__init__(parent)
        self.n, self.v = segments, 0.0
        self.setFixedHeight(9)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_value(self, v: float):
        self.v = max(0.0, min(1.0, v))
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        w = self.width() / self.n
        on = round(self.v * self.n)
        col = theme.GREEN if self.v < .75 else theme.WARN if self.v < .9 else theme.CRIT
        for i in range(self.n):
            c = QColor(col) if i < on else QColor(theme.LINE2)
            if i >= on:
                c.setAlpha(120)
            p.fillRect(int(i * w) + 1, 0, max(1, int(w) - 2), self.height(), c)


class Chip(QLabel):
    def __init__(self, text: str, tip: str = "", parent=None):
        super().__init__(text, parent)
        self.setToolTip(tip)
        self.setStyleSheet(f"QLabel{{border:1px solid {theme.LINE2};border-radius:8px;"
                           f"padding:0px 7px;background:rgba(255,255,255,0.02);font-size:8.5pt;}}")


class FlowLayout(QLayout):
    """Wraps child widgets onto new lines (for chips)."""

    def __init__(self, parent=None, spacing: int = 4):
        super().__init__(parent)
        self.items = []
        self.sp = spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self.items.append(item)

    def count(self):
        return len(self.items)

    def itemAt(self, i):
        return self.items[i] if 0 <= i < len(self.items) else None

    def takeAt(self, i):
        return self.items.pop(i) if 0 <= i < len(self.items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, w):
        return self._do(QRect(0, 0, w, 0), True)

    def setGeometry(self, r):
        super().setGeometry(r)
        self._do(r, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        s = QSize()
        for it in self.items:
            s = s.expandedTo(it.minimumSize())
        return s

    def clear(self):
        while self.items:
            it = self.items.pop()
            if it.widget():
                it.widget().deleteLater()

    def _do(self, r: QRect, test: bool) -> int:
        x, y, line_h = r.x(), r.y(), 0
        for it in self.items:
            hint = it.sizeHint()
            nx = x + hint.width() + self.sp
            if nx - self.sp > r.right() and line_h > 0:
                x, y = r.x(), y + line_h + self.sp
                nx, line_h = x + hint.width() + self.sp, 0
            if not test:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x, line_h = nx, max(line_h, hint.height())
        return y + line_h - r.y()


def sev_pen(sev: int) -> QPen:
    return QPen(QColor(theme.SEV_COLOR.get(sev, theme.MUTED)))


# -- names ----------------------------------------------------------------------

NAME_SRC = {
    "label": "your name for it",
    "dhcp": "the name the device gave itself (DHCP)",
    "mdns": "announced on the local network (mDNS)",
    "tls": "last website seen at this address (TLS) — shared hosting can serve many",
    "dns": "last name looked up for this address (DNS) — shared hosting can serve many",
    "port": "its role, from the traffic going to it",
    "router": "the name your router has for it",
    "route": "from this computer's network settings",
    "vendor": "the maker, from its hardware (MAC) address",
    "special": "a reserved address",
}


class Names:
    """Shared ip -> name lookup for every panel (updated by the poller)."""

    def __init__(self):
        self.map: dict[str, dict] = {}
        self.enabled = True

    def get(self, ip: str | None) -> str | None:
        if not ip or not self.enabled:
            return None
        d = self.map.get(ip)
        return d.get("name") if d else None

    def show(self, ip: str | None, port=None) -> str:
        """'iPhone' when named (port dropped), else 'ip:port'."""
        n = self.get(ip)
        if n:
            return n
        if not ip:
            return "—"
        if port is None:
            return ip
        return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"

    def tip(self, ip: str | None) -> str:
        if not ip:
            return ""
        d = self.map.get(ip)
        if not d:
            return f"{ip}\nno name known yet — right-click to name it"
        lines = [f"{d.get('name') or ip}", ip]
        if d.get("mac"):
            lines.append(f"MAC {d['mac']}" + (f" · {d['vendor']}" if d.get("vendor") else ""))
        if d.get("label") and d.get("hostname"):
            lines.append(f"calls itself {d['hostname']}")
        src = "label" if d.get("label") else d.get("src")
        if src in NAME_SRC:
            lines.append(f"name: {NAME_SRC[src]}")
        return "\n".join(lines)


NAMES = Names()
