"""Charts panel (QtCharts): events/min, alerts by severity, protocols,
top sources and top destination ports."""
from __future__ import annotations

from PyQt6.QtCharts import QAreaSeries, QChart, QChartView, QLineSeries, QPieSeries, QValueAxis
from PyQt6.QtCore import QMargins, QPointF, QRectF, Qt
from PyQt6.QtGui import QBrush, QColor, QLinearGradient, QPainter, QPen
from PyQt6.QtWidgets import QGridLayout, QLabel, QSizePolicy, QWidget

from . import theme
from .widgets import NAMES, Panel, hms

PROTO_COLORS = [theme.GREEN, theme.CYAN, theme.PURPLE, "#4D8DFF", "#D7F75B", "#FF4D8D",
                theme.MUTED, "#6BFFA3"]


def _chart(title: str) -> QChart:
    c = QChart()
    c.setBackgroundVisible(False)
    c.setPlotAreaBackgroundVisible(False)
    c.setMargins(QMargins(2, 2, 2, 2))
    c.setTitle(title)
    c.setTitleBrush(QBrush(QColor(theme.MUTED)))
    c.setTitleFont(theme.mono(8))
    c.legend().hide()
    c.setAnimationOptions(QChart.AnimationOption.NoAnimation)
    return c


def _axis(axis, grid: bool = True):
    axis.setLabelsFont(theme.mono(7.5))
    axis.setLabelsBrush(QBrush(QColor(theme.MUTED)))
    axis.setLinePen(QPen(QColor(theme.LINE2)))
    axis.setGridLineVisible(grid)
    axis.setGridLinePen(QPen(QColor(theme.LINE), 1, Qt.PenStyle.DotLine))
    return axis


def _view(chart: QChart) -> QChartView:
    v = QChartView(chart)
    v.setRenderHint(QPainter.RenderHint.Antialiasing)
    v.setStyleSheet("background: transparent")
    v.setMinimumHeight(90)
    return v


class BarList(QWidget):
    """Labelled horizontal bars, painted directly (labels never elide away)."""

    def __init__(self, title: str, color: str = theme.CYAN):
        super().__init__()
        self.title, self.color = title, color
        self.rows: list[tuple[str, float, str]] = []      # label, value, colour
        self.setMinimumSize(110, 70)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_rows(self, rows):
        self.rows = [(str(r[0]), float(r[1]), r[2] if len(r) > 2 else self.color) for r in rows]
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setFont(theme.mono(8))
        fm = p.fontMetrics()
        p.setPen(QColor(theme.MUTED))
        p.drawText(QRectF(0, 0, self.width(), 16), Qt.AlignmentFlag.AlignHCenter, self.title)
        if not self.rows:
            p.drawText(QRectF(0, 16, self.width(), self.height() - 16),
                       Qt.AlignmentFlag.AlignCenter, "no data")
            return
        top = 18
        n = len(self.rows)
        rh = min(18.0, (self.height() - top) / max(n, 1))
        lw = min(self.width() * 0.48, max(fm.horizontalAdvance(r[0]) for r in self.rows) + 8)
        vw = max(fm.horizontalAdvance(f"{r[1]:,.0f}") for r in self.rows) + 6
        bw = max(10.0, self.width() - lw - vw - 4)
        mx = max(r[1] for r in self.rows) or 1
        for i, (label, v, col) in enumerate(self.rows):
            y = top + i * rh
            p.setPen(QColor(theme.TEXT))
            p.drawText(QRectF(0, y, lw - 6, rh), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                       fm.elidedText(label, Qt.TextElideMode.ElideMiddle, int(lw - 6)))
            track = QRectF(lw, y + rh * 0.25, bw, rh * 0.5)
            p.fillRect(track, theme.alpha(theme.LINE2, .35))
            c = QColor(col)
            p.fillRect(QRectF(track.x(), track.y(), max(2.0, bw * v / mx), track.height()), c)
            p.setPen(QColor(theme.MUTED))
            p.drawText(QRectF(lw + bw + 4, y, vw, rh), Qt.AlignmentFlag.AlignVCenter, f"{v:,.0f}")


class ChartsPanel(Panel):
    def __init__(self):
        super().__init__("charts", "Charts", "chart")
        grid = QGridLayout()
        grid.setSpacing(2)
        box = QWidget()
        box.setLayout(grid)
        self.body_lay.addWidget(box, 1)

        # events per minute (last hour)
        self.epm_chart = _chart("events / min")
        self.epm_line = QLineSeries()
        self.epm_base = QLineSeries()
        self.epm = QAreaSeries(self.epm_line, self.epm_base)
        self.epm.setPen(QPen(QColor(theme.GREEN), 1.4))
        grad = QLinearGradient(0, 0, 0, 1)
        grad.setCoordinateMode(QLinearGradient.CoordinateMode.ObjectBoundingMode)
        grad.setColorAt(0, theme.alpha(theme.GREEN, .35))
        grad.setColorAt(1, theme.alpha(theme.GREEN, .02))
        self.epm.setBrush(QBrush(grad))
        self.epm_chart.addSeries(self.epm)
        self.epm_x = _axis(QValueAxis())
        self.epm_x.setLabelFormat("%d")
        self.epm_x.setTickCount(7)
        self.epm_x.setLabelsVisible(False)
        self.epm_y = _axis(QValueAxis())
        self.epm_y.setLabelFormat("%d")
        self.epm_y.setTickCount(3)
        self.epm_chart.addAxis(self.epm_x, Qt.AlignmentFlag.AlignBottom)
        self.epm_chart.addAxis(self.epm_y, Qt.AlignmentFlag.AlignLeft)
        self.epm.attachAxis(self.epm_x)
        self.epm.attachAxis(self.epm_y)
        self.epm_view = _view(self.epm_chart)
        grid.addWidget(self.epm_view, 0, 0, 1, 2)

        # open alerts by severity
        self.sev = BarList("open alerts")
        grid.addWidget(self.sev, 1, 0)

        # protocols (donut)
        self.proto_chart = _chart("protocols · 15 min")
        self.proto = QPieSeries()
        self.proto.setHoleSize(0.5)
        self.proto_chart.addSeries(self.proto)
        self.proto_chart.legend().setVisible(True)
        self.proto_chart.legend().setAlignment(Qt.AlignmentFlag.AlignRight)
        self.proto_chart.legend().setLabelColor(QColor(theme.TEXT))
        self.proto_chart.legend().setFont(theme.mono(7.5))
        grid.addWidget(_view(self.proto_chart), 1, 1)

        # top sources, top ports
        self.src = BarList("top sources · 15 min", theme.CYAN)
        grid.addWidget(self.src, 2, 0)
        self.ports = BarList("top ports · 15 min", theme.GREEN)
        grid.addWidget(self.ports, 2, 1)
        grid.setRowStretch(0, 5)
        grid.setRowStretch(1, 5)
        grid.setRowStretch(2, 5)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.range_lbl = QLabel("", objectName="muted")
        self.add_tool_widget(self.range_lbl)

    def set_charts(self, d: dict):
        pts = d["epm"]
        if pts:
            t0 = pts[0][0]
            self.epm_line.replace([QPointF((t - t0) / 60, n) for t, n in pts])
            self.epm_base.replace([QPointF((t - t0) / 60, 0) for t, _ in pts])
            self.epm_x.setRange(0, max(1, (pts[-1][0] - t0) / 60))
            self.epm_y.setRange(0, max(n for _, n in pts) * 1.15 or 1)
            self.range_lbl.setText(f"{hms(pts[0][0])[:5]}–{hms(pts[-1][0])[:5]}")
        sev = d["severity"]
        self.sev.set_rows([(name, sev.get(name, 0), theme.SEV_COLOR[i + 1])
                           for i, name in enumerate(("info", "warning", "high", "critical", "protected"))
                           if sev.get(name, 0) or name in ("warning", "high", "critical")])
        self.proto.clear()
        for i, (p, n) in enumerate(d["proto"][:6]):
            sl = self.proto.append(str(p), n)
            sl.setColor(QColor(PROTO_COLORS[i % len(PROTO_COLORS)]))
            sl.setBorderColor(QColor(theme.PANEL))
        self.src.set_rows([(NAMES.show(ip), n) for ip, n in d["top_src"][:5]])
        self.ports.set_rows([(str(p), n) for p, n in d["top_ports"][:5]])
