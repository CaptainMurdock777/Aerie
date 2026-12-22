"""Background poller: reads the store once a second on its own thread and
hands changes to the window as Qt signals, so the UI never waits on SQLite."""
from __future__ import annotations

import logging

from PyQt6.QtCore import QObject, QThread, QTimer, pyqtSignal, pyqtSlot

from .. import config
from ..service import Service

log = logging.getLogger(__name__)


class Poller(QObject):
    snapshot = pyqtSignal(dict)          # first full load
    events = pyqtSignal(list, int)       # new events (oldest first), skipped count
    alerts = pyqtSignal(list, list)      # changed alerts, ids gone (resolved)
    host = pyqtSignal(dict)
    status = pyqtSignal(dict)
    charts = pyqtSignal(dict)
    network = pyqtSignal(list)
    geo = pyqtSignal(list)
    names = pyqtSignal(dict)             # ip -> {name, src, mac, vendor, label}
    failed = pyqtSignal(str)

    def __init__(self, cfg: config.Config):
        super().__init__()
        self.cfg = cfg
        self.svc: Service | None = None
        self.last_id = 0
        self.alert_sig: dict[int, tuple] = {}
        self.host_ts = 0.0
        self.tick = 0
        self.timer: QTimer | None = None

    @pyqtSlot()
    def start(self):
        try:
            self.svc = Service(self.cfg)
            snap = self._snapshot()
        except Exception as ex:          # noqa: BLE001 - shown in the status bar
            log.exception("poller start failed")
            self.failed.emit(str(ex))
            return
        self.snapshot.emit(snap)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._tick)
        self.timer.start()

    @pyqtSlot()
    def stop(self):
        """Runs on the poller thread (queued), then ends that thread."""
        if self.timer:
            self.timer.stop()
        if self.svc:
            self.svc.store.db.close()
        QThread.currentThread().quit()

    @pyqtSlot()
    def refresh_names(self):
        if self.svc:
            self.names.emit(self.svc.names())

    @pyqtSlot()
    def refresh_alerts(self):
        """After an ack/resolve from the UI: push the change now."""
        if self.svc:
            self._alerts()

    def _snapshot(self) -> dict:
        s = self.svc
        evs = list(reversed(s.events(limit=300)))
        self.last_id = evs[-1]["id"] if evs else s.last_event_id()
        alerts = s.alerts(status="active", limit=300)
        self.alert_sig = {a["id"]: self._sig(a) for a in alerts}
        h = s.host()
        self.host_ts = h["ts"] if h else 0.0
        return {"events": evs, "alerts": alerts, "host": h, "status": s.status(),
                "charts": s.charts(), "network": s.network(), "geo": s.recent_geo(),
                "geoip": s.geo.available, "names": s.names()}

    @staticmethod
    def _sig(a: dict) -> tuple:
        return a["count"], a["status"], a["last_ts"], a["severity"], a["summary"]

    def _alerts(self):
        rows = self.svc.alerts(status="active", limit=300)
        sig = {a["id"]: self._sig(a) for a in rows}
        changed = [a for a in rows if self.alert_sig.get(a["id"]) != sig[a["id"]]]
        gone = [i for i in self.alert_sig if i not in sig]
        self.alert_sig = sig
        if changed or gone:
            self.alerts.emit(changed, gone)

    def _tick(self):
        s = self.svc
        try:
            evs = s.events(after_id=self.last_id, limit=500)
            if evs:
                self.last_id = evs[-1]["id"]
                newest = s.last_event_id()
                skipped = max(0, newest - self.last_id)
                if skipped:              # backlog: jump ahead, say how many were skipped
                    self.last_id = newest
                self.events.emit(evs, skipped)
                pts = s.geo_points(evs)
                if pts:
                    self.geo.emit(pts)
            if self.tick % 2 == 0:
                self._alerts()
                h = s.host()
                if h and h["ts"] != self.host_ts:
                    self.host_ts = h["ts"]
                    self.host.emit(h)
            if self.tick % 5 == 0:
                self.status.emit(s.status())
            if self.tick % 10 == 0:
                self.charts.emit(s.charts())
                self.network.emit(s.network())
                self.names.emit(s.names())
        except Exception:                # noqa: BLE001 - keep polling on a bad tick
            log.exception("poll tick failed")
        self.tick += 1


def start_poller(cfg: config.Config, parent: QObject) -> tuple[Poller, QThread]:
    th = QThread(parent)
    th.setObjectName("aerie-poller")
    p = Poller(cfg)
    p.moveToThread(th)
    th.started.connect(p.start)
    th.finished.connect(p.deleteLater)
    th.start(QThread.Priority.LowPriority)
    return p, th
