"""Aerie desktop app: the main window.

A native Qt program. It reads the same service layer the collector writes
to and opens no network port.
"""
from __future__ import annotations

import sys
import threading
import time
from collections import deque

from PyQt6.QtCore import QSettings, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QKeySequence, QShortcut
from PyQt6.QtWidgets import (QApplication, QHBoxLayout, QInputDialog, QLabel, QMainWindow, QMenu,
                             QMessageBox,
                             QSplitter, QSystemTrayIcon, QToolButton, QVBoxLayout, QWidget)

from .. import config
from ..service import Service
from . import theme
from .charts import ChartsPanel
from .data import start_poller
from .dialogs import AlertDialog, CasesDialog, EventDialog, PivotDialog, RouterDialog, StatusDialog
from .konsole import load_profile
from .panels import AlertsPanel, FeedPanel, HostPanel, NetworkPanel
from .widgets import NAMES, Led, Pill
from .worldmap import MapPanel

ACTOR = "local:app"
PROT_COLOR = {"up": theme.GREEN, "down": theme.CRIT}


class MainWindow(QMainWindow):
    wantAlerts = pyqtSignal()
    wantNames = pyqtSignal()
    stopPoller = pyqtSignal()
    ingestDone = pyqtSignal(str, dict)

    def __init__(self, cfg: config.Config):
        super().__init__()
        self.cfg = cfg
        self.svc = Service(cfg)           # main-thread connection for actions and pivots
        self.settings = QSettings("Aerie", "aerie")
        self.setWindowTitle("Aerie")
        self.setWindowIcon(theme.app_icon())
        self.resize(1440, 860)
        self.ev_times: deque = deque()
        self.seen_alerts: set[int] = set()
        self.prot_state = None
        self.status_dlg: StatusDialog | None = None
        self.terminal = None
        self._build()
        self._tray()
        self._restore()
        self.poller, self.thread = start_poller(cfg, self)
        p = self.poller
        p.snapshot.connect(self.on_snapshot)
        p.events.connect(self.on_events)
        p.alerts.connect(self.on_alerts)
        p.host.connect(self.host.set_host)
        p.status.connect(self.on_status)
        p.charts.connect(self.charts.set_charts)
        p.network.connect(self.network.set_network)
        p.geo.connect(self.map.canvas.add_points)
        p.names.connect(self.on_names)
        self.wantNames.connect(p.refresh_names)
        p.failed.connect(lambda m: self.ingest_pill.setText(f"store error: {m[:60]}"))
        self.wantAlerts.connect(p.refresh_alerts)
        self.stopPoller.connect(p.stop)
        self.ingestDone.connect(self._ingest_done)
        self.clock = QTimer(self, interval=1000)
        self.clock.timeout.connect(self._clock)
        self.clock.start()
        self._clock()

    # -- layout -----------------------------------------------------------
    def _build(self):
        central = QWidget(objectName="central")
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.feed = FeedPanel()
        self.network = NetworkPanel()
        self.map = MapPanel(self.cfg)
        self.charts = ChartsPanel()
        self.alerts = AlertsPanel()
        self.host = HostPanel()
        self.panels = {p.key: p for p in (self.feed, self.network, self.map, self.charts,
                                          self.alerts, self.host)}
        for p in (self.feed, self.network, self.alerts, self.map):
            p.pivot.connect(self.open_pivot)
        self.feed.detail.connect(lambda e: EventDialog(e, self).show())
        for p in (self.feed, self.alerts, self.network):
            p.rename.connect(self.rename)
        self.alerts.open_alert.connect(self.open_alert)
        self.alerts.act.connect(self.set_alert)

        # rail
        rail = QWidget(objectName="rail")
        rail.setFixedWidth(46)
        rl = QVBoxLayout(rail)
        rl.setContentsMargins(7, 8, 7, 8)
        rl.setSpacing(6)
        logo = QLabel()
        logo.setPixmap(theme.app_icon().pixmap(QSize(26, 26)))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        rl.addWidget(logo)
        rl.addSpacing(8)
        self.rail_btns = {}
        for key, icon, tip in (("feed", "feed", "Feed"), ("map", "map", "Map"),
                               ("charts", "chart", "Charts"), ("alerts", "alert", "Alerts"),
                               ("network", "net", "Network"), ("host", "host", "Host")):
            b = self._rail_btn(icon, f"Show / hide {tip}", True)
            b.setChecked(True)
            b.toggled.connect(lambda on, k=key: self.show_panel(k, on))
            rl.addWidget(b)
            self.rail_btns[key] = b
        rl.addStretch(1)
        self.term_btn = self._rail_btn("term", "Terminal  (F12)", True)
        self.term_btn.toggled.connect(self.toggle_terminal)
        rl.addWidget(self.term_btn)
        rb = self._rail_btn("router", "Router (read-only)", False)
        rb.clicked.connect(lambda: RouterDialog(self.svc, ACTOR, self).show())
        rl.addWidget(rb)
        cb = self._rail_btn("case", "Forensic cases", False)
        cb.clicked.connect(lambda: CasesDialog(self.svc, ACTOR, self).show())
        rl.addWidget(cb)
        st = self._rail_btn("pulse", "Status", False)
        st.clicked.connect(self.open_status)
        rl.addWidget(st)
        q = self._rail_btn("quit", "Quit Aerie  (Ctrl+Q)", False)
        q.clicked.connect(self.close)
        rl.addWidget(q)
        root.addWidget(rail)

        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(0)
        rv.addWidget(self._topbar())

        self.cols = []
        self.hsplit = QSplitter(Qt.Orientation.Horizontal)
        self.hsplit.setHandleWidth(5)
        self.hsplit.setChildrenCollapsible(False)
        for a, b in ((self.feed, self.network), (self.map, self.charts), (self.alerts, self.host)):
            col = QSplitter(Qt.Orientation.Vertical)
            col.setHandleWidth(5)
            col.setChildrenCollapsible(False)
            col.addWidget(a)
            col.addWidget(b)
            col.setSizes([500, 500])
            self.hsplit.addWidget(col)
            self.cols.append(col)
        self.hsplit.setSizes([520, 440, 420])
        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(5, 5, 5, 5)
        bl.addWidget(self.hsplit)

        self.vsplit = QSplitter(Qt.Orientation.Vertical)
        self.vsplit.setHandleWidth(5)
        self.vsplit.addWidget(body)
        self.term_box = QWidget()
        tl = QVBoxLayout(self.term_box)
        tl.setContentsMargins(5, 0, 5, 5)
        self.term_layout = tl
        self.term_box.hide()
        self.vsplit.addWidget(self.term_box)
        self.vsplit.setCollapsible(0, False)
        self.vsplit.setCollapsible(1, False)
        rv.addWidget(self.vsplit, 1)
        root.addWidget(right, 1)

        QShortcut(QKeySequence("Ctrl+Q"), self, self.close)
        QShortcut(QKeySequence("F12"), self, self.term_btn.toggle)
        QShortcut(QKeySequence("F11"), self,
                  lambda: self.showNormal() if self.isFullScreen() else self.showFullScreen())

    def _rail_btn(self, icon: str, tip: str, checkable: bool) -> QToolButton:
        b = QToolButton()
        b.setIcon(theme.icon(icon, on=theme.GREEN if checkable else None, px=16))
        b.setIconSize(QSize(16, 16))
        b.setFixedSize(32, 32)
        b.setCheckable(checkable)
        b.setToolTip(tip)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        return b

    def _topbar(self) -> QWidget:
        bar = QWidget(objectName="topbar")
        bar.setFixedHeight(34)
        h = QHBoxLayout(bar)
        h.setContentsMargins(10, 0, 12, 0)
        h.setSpacing(10)
        self.prot_pill = Pill("PROTECTED", led=theme.MUTED, clickable=True)
        self.prot_pill.setToolTip("PROTECTED device: not set up")
        self.prot_pill.clicked.connect(self.open_status)
        self.ingest_pill = Pill("collector", led=theme.MUTED, icon="pulse", clickable=True)
        self.ingest_pill.clicked.connect(self.open_status)
        self.rate = QLabel("— /min")
        self.rate.setToolTip("events per minute")
        self.alert_pill = Pill("0", led=theme.PURPLE, clickable=True)
        self.alert_pill.setToolTip("open alerts")
        self.alert_pill.clicked.connect(lambda: self.show_panel("alerts", True))
        for w in (self.prot_pill, self.ingest_pill, self.rate, self.alert_pill):
            h.addWidget(w)
        h.addStretch(1)
        self.names_pill = Pill("names", led=theme.GREEN, clickable=True)
        self.names_pill.setToolTip("Showing device names — click to show raw IP addresses")
        self.names_pill.clicked.connect(self.toggle_names)
        h.addWidget(self.names_pill)
        self.host_lbl = QLabel("", objectName="muted")
        self.clock_led = Led(theme.GREEN)
        self.clock_lbl = QLabel("")
        for w in (self.host_lbl, self.clock_led, self.clock_lbl):
            h.addWidget(w)
        return bar

    # -- panels / layout state ------------------------------------------------
    def show_panel(self, key: str, on: bool):
        p = self.panels[key]
        p.setVisible(on)
        b = self.rail_btns[key]
        if b.isChecked() != on:
            b.blockSignals(True)
            b.setChecked(on)
            b.blockSignals(False)
        for col in self.cols:
            col.setVisible(any(not col.widget(i).isHidden() for i in range(col.count())))

    def _restore(self):
        s = self.settings
        if s.value("geometry"):
            self.restoreGeometry(s.value("geometry"))
        if s.value("hsplit"):
            self.hsplit.restoreState(s.value("hsplit"))
        for i, col in enumerate(self.cols):
            if s.value(f"col{i}"):
                col.restoreState(s.value(f"col{i}"))
        hidden = s.value("hidden", []) or []
        for k in hidden if isinstance(hidden, list) else [hidden]:
            if k in self.panels:
                self.show_panel(k, False)
        collapsed = s.value("collapsed", []) or []
        for k in collapsed if isinstance(collapsed, list) else [collapsed]:
            if k in self.panels:
                self.panels[k].set_collapsed(True)
        self._term_sizes = s.value("vsplit")

    def _save(self):
        s = self.settings
        s.setValue("geometry", self.saveGeometry())
        s.setValue("hsplit", self.hsplit.saveState())
        for i, col in enumerate(self.cols):
            s.setValue(f"col{i}", col.saveState())
        s.setValue("hidden", [k for k, p in self.panels.items() if p.isHidden()])
        s.setValue("collapsed", [k for k, p in self.panels.items() if p.collapsed])
        if self.term_box.isVisible():
            s.setValue("vsplit", self.vsplit.saveState())

    # -- terminal -------------------------------------------------------------
    def toggle_terminal(self, on: bool):
        if on and not self.cfg["app"].get("terminal"):
            self.term_btn.blockSignals(True)
            self.term_btn.setChecked(False)
            self.term_btn.blockSignals(False)
            box = QMessageBox(QMessageBox.Icon.Information, "Terminal is off",
                              "The terminal panel gives full shell access to this computer, so "
                              "it is off by default.\n\nTo turn it on, add this to "
                              "~/.config/aerie/config.toml and reopen Aerie:\n\n"
                              "[app]\nterminal = true", parent=self)
            box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            box.open()
            return
        if on:
            if self.terminal is None:
                from .terminal import TerminalTabs
                prof = load_profile(self.cfg["app"].get("konsole_profile") or None)
                self.terminal = TerminalTabs(prof, self._audit, int(self.cfg["app"]["terminal_max_tabs"]))
                self.terminal.empty.connect(lambda: self.term_btn.setChecked(False))
                self.term_layout.addWidget(self.terminal)
            self.term_box.show()
            if self._term_sizes:
                self.vsplit.restoreState(self._term_sizes)
            else:
                total = self.vsplit.height()
                self.vsplit.setSizes([int(total * .62), int(total * .38)])
            if not self.terminal.views():
                self.terminal.new_tab()
            v = self.terminal.current()
            if v:
                v.setFocus()
        else:
            if self.term_box.isVisible():
                self._term_sizes = self.vsplit.saveState()
                self.settings.setValue("vsplit", self._term_sizes)
            self.term_box.hide()

    def _audit(self, action: str, args: dict, result: str):
        try:
            self.svc.audit(ACTOR, action, args, result)
        except Exception:   # noqa: BLE001 - auditing must not break the terminal
            pass

    # -- data handlers -----------------------------------------------------
    def on_names(self, m: dict):
        NAMES.map = m
        self.feed.model.names_changed()
        self.alerts.names_changed()
        self.network.names_changed()

    def toggle_names(self):
        NAMES.enabled = not NAMES.enabled
        self.names_pill.led.set_color(theme.GREEN if NAMES.enabled else theme.MUTED)
        self.names_pill.setText("names" if NAMES.enabled else "IPs")
        self.names_pill.setToolTip("Showing device names — click to show raw IP addresses"
                                   if NAMES.enabled else "Showing raw IP addresses — click for names")
        self.on_names(NAMES.map)

    def rename(self, ip: str):
        cur = NAMES.map.get(ip, {})
        hint = cur.get("hostname") or (cur.get("name") if cur.get("src") != "label" else "")
        prompt = (f"Name for {ip}" + (f"\n(it calls itself “{cur['hostname']}”)" if cur.get("hostname") else "")
                  + ("\n" + f"MAC {cur['mac']} · {cur.get('vendor') or ''}" if cur.get("mac") else "")
                  + "\n\nLeave empty to remove your name.")
        text, ok = QInputDialog.getText(self, "Name this device", prompt,
                                        text=cur.get("label") or hint or "")
        if not ok:
            return
        r = self.svc.set_name(ip, text.strip(), actor=ACTOR)
        if not r["ok"]:
            QMessageBox.warning(self, "Not named", f"Aerie did not name this address: {r['error']}.")
            return
        self.wantNames.emit()

    def on_snapshot(self, s: dict):
        self.on_names(s.get("names") or {})
        self.feed.add(s["events"])
        self.alerts.set_all(s["alerts"])
        self.seen_alerts = {a["id"] for a in s["alerts"]}
        self.host.set_host(s["host"])
        self.on_status(s["status"])
        self.charts.set_charts(s["charts"])
        self.network.set_network(s["network"])
        self.map.set_geoip(s["geoip"])
        self.map.canvas.add_points(s["geo"])
        now = time.time()
        for e in s["events"]:
            if now - e["ts"] < 60:
                self.ev_times.append(e["ts"])
        self._update_counts()

    def on_events(self, evs: list, skipped: int):
        self.feed.add(evs, skipped)
        now = time.time()
        self.ev_times.extend(now for _ in range(len(evs) + skipped))
        self._update_counts()

    def on_alerts(self, changed: list, gone: list):
        self.alerts.update_alerts(changed, gone)
        lvl = int(self.cfg["app"].get("notify_severity") or 0)
        for a in changed:
            if a["id"] in self.seen_alerts:
                continue
            self.seen_alerts.add(a["id"])
            if lvl and a["severity"] >= lvl and a["status"] == "open":
                self.notify(f"{theme.SEV_NAME.get(a['severity'], '').upper()} · "
                            f"{a.get('src_ip') or ''}", a["summary"], a["severity"])
        self._update_counts()

    def on_status(self, st: dict):
        ing = st["ingest"]
        self.ingest_pill.led.set_color(theme.GREEN if ing["alive"] else theme.CRIT)
        self.ingest_pill.setText("collector" if ing["alive"] else "collector stopped")
        self.ingest_pill.setToolTip("aerie-ingest running" if ing["alive"]
                                    else "aerie-ingest is not running — click for status")
        state = st["protected"]["state"]
        self.prot_pill.led.set_color(PROT_COLOR.get(state, theme.MUTED))
        self.prot_pill.setToolTip({"up": "PROTECTED device: online",
                                   "down": "PROTECTED device: OFFLINE",
                                   "unset": "PROTECTED device: not set up"}.get(state, f"PROTECTED: {state}"))
        if state == "down" and self.prot_state not in (None, "down"):
            self.notify("PROTECTED device offline", "The protected device has not been seen.", 5)
        self.prot_state = state
        if self.status_dlg:
            self.status_dlg.set_status(st)

    def _update_counts(self):
        now = time.time()
        while self.ev_times and now - self.ev_times[0] > 60:
            self.ev_times.popleft()
        self.rate.setText(f"{len(self.ev_times)} /min")
        n_open = sum(1 for a in self.alerts.by_id.values() if a["status"] == "open")
        self.alert_pill.setText(str(n_open))

    def _clock(self):
        self.clock_lbl.setText(time.strftime("%H:%M:%S"))
        self._update_counts()
        h = self.host.host_lbl.text()
        if h and self.host_lbl.text() != h:
            self.host_lbl.setText(h)

    # -- actions ----------------------------------------------------------
    def set_alert(self, alert_id: int, status: str):
        self.svc.set_alert_status(alert_id, status, actor=ACTOR)
        self.wantAlerts.emit()

    def open_alert(self, alert_id: int):
        d = AlertDialog(self.svc, alert_id, self)
        d.act.connect(self.set_alert)
        d.pivot.connect(self.open_pivot)
        d.show()

    def open_pivot(self, ip: str):
        d = PivotDialog(self.svc, ip, self)
        d.pivot.connect(self.open_pivot)
        d.rename.connect(self.rename)
        d.open_alert.connect(self.open_alert)
        d.show()

    def open_status(self):
        if self.status_dlg is None:
            self.status_dlg = StatusDialog(self)
            self.status_dlg.ingest.connect(self._ingest)
        self.status_dlg.set_status(self.svc.status())
        self.status_dlg.show()
        self.status_dlg.raise_()

    def _ingest(self, action: str):
        def run():
            res = self.svc.ingest_control(action, actor=ACTOR)
            self.ingestDone.emit(action, res)
        threading.Thread(target=run, daemon=True).start()

    def _ingest_done(self, action: str, res: dict):
        if self.status_dlg:
            self.status_dlg.set_result(action, res)
            QTimer.singleShot(1500, lambda: self.status_dlg.set_status(self.svc.status()))

    # -- tray and notifications ------------------------------------------
    def _tray(self):
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(theme.app_icon(), self)
        self.tray.setToolTip("Aerie")
        m = QMenu()
        m.addAction("Show Aerie", self._raise)
        m.addAction("Status", self.open_status)
        m.addSeparator()
        m.addAction("Quit", self.close)
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self._raise()
                                    if r == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.messageClicked.connect(self._raise)
        self.tray.show()

    def _raise(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def notify(self, title: str, text: str, sev: int):
        if self.tray:
            icon = (QSystemTrayIcon.MessageIcon.Critical if sev >= 4
                    else QSystemTrayIcon.MessageIcon.Warning)
            self.tray.showMessage(f"Aerie · {title}", text, icon, 10000)

    def closeEvent(self, e):
        self._save()
        if self.terminal:
            self.terminal.close_all()
        self.stopPoller.emit()
        if not self.thread.wait(3000):
            self.thread.quit()
            self.thread.wait(1000)
        if self.tray:
            self.tray.hide()
        self.svc.store.close()
        super().closeEvent(e)


def run(cfg: config.Config, argv: list[str] | None = None) -> int:
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(argv or sys.argv[:1])
    app.setApplicationName("Aerie")
    app.setOrganizationName("Aerie")
    app.setDesktopFileName("aerie")
    app.setWindowIcon(theme.app_icon())
    theme.load_fonts()
    app.setStyle("Fusion")
    app.setStyleSheet(theme.STYLESHEET)
    w = MainWindow(cfg)
    w.show()
    return app.exec()
