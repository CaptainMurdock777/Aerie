"""World map panel: country outlines (Natural Earth, local file) and pulsing
points for external addresses (needs the local GeoLite2 City database)."""
from __future__ import annotations

import json
import math
import time
from pathlib import Path

from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import QWidget

from .. import config
from . import theme
from .widgets import NAMES, Panel, Pill

LAT_TOP, LAT_BOT = 78.0, -58.0
POINT_TTL = 900


def world_path(cfg) -> Path | None:
    p = cfg["app"].get("world_geojson")
    path = Path(p).expanduser() if p else config.data_dir() / "world.geojson"
    return path if path.is_file() else None


def load_world(path: Path | None) -> list[list[list[tuple[float, float]]]]:
    """GeoJSON -> list of polygons (each a list of rings of (lon, lat))."""
    if not path:
        return []
    try:
        d = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    out = []
    for f in d.get("features", [d]):
        g = f.get("geometry") or f
        if not g:
            continue
        polys = ([g["coordinates"]] if g.get("type") == "Polygon"
                 else g["coordinates"] if g.get("type") == "MultiPolygon" else [])
        for poly in polys:
            out.append([[(float(x), float(y)) for x, y, *_ in ring] for ring in poly])
    return out


class MapCanvas(QWidget):
    pivot = pyqtSignal(str)

    def __init__(self, world):
        super().__init__()
        self.world = world
        self.points: dict[str, dict] = {}
        self.base: QPixmap | None = None
        self.setMouseTracking(True)
        self.anim = QTimer(self, interval=60)
        self.anim.timeout.connect(self.update)

    def proj(self, lon: float, lat: float) -> QPointF:
        w, h = self.width(), self.height()
        lat = max(LAT_BOT, min(LAT_TOP, lat))
        # equirectangular, fitted to the panel keeping 2:1-ish aspect
        sx = w / 360
        sy = h / (LAT_TOP - LAT_BOT)
        s = min(sx, sy)
        ox = (w - 360 * s) / 2
        oy = (h - (LAT_TOP - LAT_BOT) * s) / 2
        return QPointF(ox + (lon + 180) * s, oy + (LAT_TOP - lat) * s)

    def resizeEvent(self, e):
        self.base = None
        super().resizeEvent(e)

    def _draw_base(self):
        ratio = self.devicePixelRatioF()
        pm = QPixmap(int(self.width() * ratio), int(self.height() * ratio))
        pm.setDevicePixelRatio(ratio)
        pm.fill(QColor(theme.PANEL))
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        for lon in range(-180, 181, 30):
            p.setPen(QPen(theme.alpha(theme.CYAN, .07), 1))
            p.drawLine(self.proj(lon, LAT_TOP), self.proj(lon, LAT_BOT))
        for lat in range(-60, 76, 30):
            p.setPen(QPen(theme.alpha(theme.CYAN, .15 if lat == 0 else .07), 1))
            p.drawLine(self.proj(-180, lat), self.proj(180, lat))
        path = QPainterPath()
        path.setFillRule(Qt.FillRule.OddEvenFill)
        for poly in self.world:
            for ring in poly:
                if len(ring) < 3:
                    continue
                path.moveTo(self.proj(*ring[0]))
                for pt in ring[1:]:
                    path.lineTo(self.proj(*pt))
                path.closeSubpath()
        p.setPen(QPen(theme.alpha(theme.CYAN, .35), 0.7))
        p.setBrush(theme.alpha(theme.CYAN, .05))
        p.drawPath(path)
        p.end()
        self.base = pm

    def add_points(self, pts: list[dict]):
        now = time.time()
        for pt in pts:
            pt = dict(pt)
            pt["t"] = now
            old = self.points.get(pt["ip"])
            if old:
                pt["sev"] = max(pt.get("sev", 1), old.get("sev", 1))
            self.points[pt["ip"]] = pt
        if pts and not self.anim.isActive():
            self.anim.start()

    def paintEvent(self, e):
        if self.base is None:
            self._draw_base()
        p = QPainter(self)
        p.drawPixmap(0, 0, self.base)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        now = time.time()
        pulsing = False
        for ip in list(self.points):
            pt = self.points[ip]
            age = now - pt["t"]
            if age > POINT_TTL:
                del self.points[ip]
                continue
            c = QColor(theme.SEV_COLOR.get(pt.get("sev", 1), theme.CYAN)
                       if pt.get("sev", 1) >= 2 else theme.CYAN)
            xy = self.proj(pt["lon"], pt["lat"])
            fade = max(0.25, 1 - age / POINT_TTL)
            if age < 6:
                pulsing = True
                r = 3 + (age % 1.5) / 1.5 * 12
                ring = QColor(c)
                ring.setAlphaF(max(0.0, 0.6 * (1 - (age % 1.5) / 1.5)))
                p.setPen(QPen(ring, 1.2))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(xy, r, r)
            c.setAlphaF(fade)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(c)
            p.drawEllipse(xy, 2.6, 2.6)
        if not pulsing:
            self.anim.setInterval(1000)        # idle: repaint only to fade points
        else:
            self.anim.setInterval(60)
        if not self.points:
            self.anim.stop()
        p.end()

    def _point_at(self, pos):
        best, bd = None, 64.0
        for pt in self.points.values():
            xy = self.proj(pt["lon"], pt["lat"])
            d = (xy.x() - pos.x()) ** 2 + (xy.y() - pos.y()) ** 2
            if d < bd:
                best, bd = pt, d
        return best

    def mouseMoveEvent(self, e):
        pt = self._point_at(e.position())
        self.setToolTip(f"{NAMES.show(pt['ip'])}  {pt['ip']}  {pt.get('cc') or ''}\nclick to pivot"
                        if pt else "")
        self.setCursor(Qt.CursorShape.PointingHandCursor if pt else Qt.CursorShape.ArrowCursor)

    def mousePressEvent(self, e):
        pt = self._point_at(e.position())
        if pt:
            self.pivot.emit(pt["ip"])


class MapPanel(Panel):
    def __init__(self, cfg):
        super().__init__("map", "Map", "map")
        self.canvas = MapCanvas(load_world(world_path(cfg)))
        self.pivot = self.canvas.pivot
        self.body_lay.setContentsMargins(0, 0, 0, 0)
        self.body_lay.addWidget(self.canvas, 1)
        self.geo_pill = Pill("GeoIP", led=theme.MUTED)
        self.geo_pill.setToolTip("Points need the local GeoLite2 City database (not installed)")
        self.add_tool_widget(self.geo_pill)

    def set_geoip(self, on: bool):
        self.geo_pill.led.set_color(theme.GREEN if on else theme.MUTED)
        self.geo_pill.setToolTip("GeoLite2 City loaded" if on else
                                 "Points need the local GeoLite2 City database (not installed)")
