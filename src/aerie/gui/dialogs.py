"""Pivot (everything about one IP), alert detail, event detail, status."""
from __future__ import annotations

import json
import threading

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QGuiApplication
from PyQt6.QtWidgets import (QDialog, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
                             QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem,
                             QTabWidget, QVBoxLayout, QWidget)

from . import theme
from .widgets import NAME_SRC, NAMES, Led, ago, hms, source_tag, when


def _tw(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(19)
    t.setShowGrid(False)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    t.setWordWrap(False)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setHighlightSections(False)
    return t


def _item(text, color: str | None = None, data=None) -> QTableWidgetItem:
    it = QTableWidgetItem("" if text is None else str(text))
    if color:
        it.setForeground(QColor(color))
    if data is not None:
        it.setData(Qt.ItemDataRole.UserRole, data)
    return it


def _json_view(obj) -> QPlainTextEdit:
    v = QPlainTextEdit(json.dumps(obj, indent=2, default=str))
    v.setReadOnly(True)
    v.setFont(theme.mono(8.5))
    v.setStyleSheet(f"QPlainTextEdit{{background:{theme.PANEL2};border:1px solid {theme.LINE};}}")
    return v


class PivotDialog(QDialog):
    """Everything Aerie knows about one address: alerts and events from
    every source in the last 24 hours."""
    pivot = pyqtSignal(str)
    open_alert = pyqtSignal(int)
    rename = pyqtSignal(str)

    def __init__(self, svc, ip: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Aerie · {ip}")
        self.resize(900, 560)
        d = svc.pivot(ip, hours=24)
        lay = QVBoxLayout(self)
        nm = d.get("name") or {}
        head = QHBoxLayout()
        t = QLabel(nm.get("name") or ip)
        t.setFont(theme.mono(15, True))
        t.setStyleSheet(f"color:{theme.GREEN}")
        t.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        head.addWidget(t)
        if nm.get("name"):
            ipl = QLabel(ip)
            ipl.setFont(theme.mono(11))
            ipl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            head.addWidget(ipl)
        head.addStretch(1)
        rn = QPushButton("Name this device…" if d["local"] else "Name this address…")
        rn.clicked.connect(lambda: (self.rename.emit(ip), self.close()))
        head.addWidget(rn)
        cp = QPushButton("Copy address")
        cp.clicked.connect(lambda: QGuiApplication.clipboard().setText(ip))
        head.addWidget(cp)
        lay.addLayout(head)
        kind = "local network" if d["local"] else "internet"
        g = d.get("geo") or {}
        loc = ", ".join(x for x in (g.get("city"), g.get("country") or g.get("cc")) if x)
        asn = g.get("asn_org") or g.get("org")
        hw = f"MAC {nm['mac']}" + (f" ({nm['vendor']})" if nm.get("vendor") else "") if nm.get("mac") else None
        calls = f"calls itself {nm['hostname']}" if nm.get("label") and nm.get("hostname") else None
        src = "label" if nm.get("label") else nm.get("src")
        why = f"name: {NAME_SRC[src]}" if nm.get("name") and src in NAME_SRC else \
            ("no name known yet" if not nm.get("name") else None)
        meta = QLabel("  ·  ".join(x for x in (kind, hw, calls, loc, asn, why) if x), objectName="muted")
        meta.setWordWrap(True)
        lay.addWidget(meta)
        counts = d["counts"]
        total = sum(counts.values())
        summary = "  ".join(f"{source_tag(k)} {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
        lay.addWidget(QLabel(f"24 h: {total} events  ·  {len(d['alerts'])} alerts    {summary}",
                             objectName="muted"))
        tabs = QTabWidget()
        al = _tw(["", "alert", "rule", "status", "×", "last"])
        for a in d["alerts"]:
            r = al.rowCount()
            al.insertRow(r)
            al.setItem(r, 0, _item("■", theme.SEV_COLOR.get(a["severity"]), a["id"]))
            al.setItem(r, 1, _item(a["summary"], theme.SEV_COLOR.get(a["severity"]) if a["severity"] > 1 else None))
            al.setItem(r, 2, _item(a["rule"], theme.MUTED))
            al.setItem(r, 3, _item(a["status"], theme.MUTED))
            al.setItem(r, 4, _item(a["count"], theme.MUTED))
            al.setItem(r, 5, _item(when(a["last_ts"]), theme.MUTED))
        al.horizontalHeader().setStretchLastSection(False)
        al.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for c in (0, 2, 3, 4, 5):
            al.resizeColumnToContents(c)
            al.setColumnWidth(c, al.columnWidth(c) + 12)
        al.cellDoubleClicked.connect(lambda r, _c: self.open_alert.emit(al.item(r, 0).data(Qt.ItemDataRole.UserRole)))
        tabs.addTab(al, f"Alerts ({len(d['alerts'])})")
        ev = _tw(["time", "src", "kind", "from", "to", "summary"])
        for e in d["events"]:
            r = ev.rowCount()
            ev.insertRow(r)
            ev.setItem(r, 0, _item(when(e["ts"]), theme.MUTED, e))
            ev.setItem(r, 1, _item(source_tag(e["source"]), theme.MUTED))
            ev.setItem(r, 2, _item(e["kind"], theme.MUTED))
            ev.setItem(r, 3, _item(NAMES.show(e.get("src_ip"), e.get("src_port")) if e.get("src_ip") != ip
                                   else f"{e.get('src_ip') or ''}:{e.get('src_port') or ''}".strip(":"),
                                   theme.GREEN if e.get("src_ip") == ip else theme.CYAN, e.get("src_ip") or ""))
            ev.setItem(r, 4, _item(NAMES.show(e.get("dst_ip"), e.get("dst_port")) if e.get("dst_ip") != ip
                                   else f"{e.get('dst_ip') or ''}:{e.get('dst_port') or ''}".strip(":"),
                                   theme.GREEN if e.get("dst_ip") == ip else theme.CYAN, e.get("dst_ip") or ""))
            ev.setItem(r, 5, _item(e.get("summary"), theme.SEV_COLOR.get(e["severity"]) if e["severity"] > 1 else None))
        for c, w in ((0, 120), (1, 36), (2, 70), (3, 170), (4, 170)):
            ev.setColumnWidth(c, w)
        ev.cellDoubleClicked.connect(self._event_click)
        self.ev = ev
        tabs.addTab(ev, f"Events ({len(d['events'])})")
        if d["events"] and not d["alerts"]:
            tabs.setCurrentIndex(1)
        lay.addWidget(tabs, 1)
        lay.addWidget(QLabel("Double-click an alert for details, or an address to pivot to it.",
                             objectName="muted"))

    def _event_click(self, r, c):
        if c in (3, 4):
            ip = self.ev.item(r, c).data(Qt.ItemDataRole.UserRole)
            if ip:
                self.pivot.emit(ip)
        else:
            EventDialog(self.ev.item(r, 0).data(Qt.ItemDataRole.UserRole), self).show()


class EventDialog(QDialog):
    def __init__(self, e: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Aerie · event #{e.get('id')}")
        self.resize(560, 480)
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(f"{when(e['ts'])}  ·  {e['source']}  ·  {e['kind']}  ·  "
                             f"{theme.SEV_NAME.get(e['severity'])}", objectName="muted"))
        s = QLabel(e.get("summary") or "")
        s.setWordWrap(True)
        s.setFont(theme.mono(10))
        lay.addWidget(s)
        lay.addWidget(_json_view(e), 1)


class AlertDialog(QDialog):
    act = pyqtSignal(int, str)
    pivot = pyqtSignal(str)

    def __init__(self, svc, alert_id: int, parent=None):
        super().__init__(parent)
        self.svc, self.alert_id = svc, alert_id
        self.resize(620, 520)
        self.lay = QVBoxLayout(self)
        self.reload()

    def reload(self):
        while self.lay.count():
            it = self.lay.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
            elif it.layout():
                _clear(it.layout())
        a = self.svc.alert(self.alert_id)
        if not a:
            self.lay.addWidget(QLabel("Alert not found."))
            return
        self.setWindowTitle(f"Aerie · alert #{a['id']}")
        sev = theme.SEV_COLOR.get(a["severity"], theme.MUTED)
        t = QLabel(a["summary"])
        t.setWordWrap(True)
        t.setFont(theme.mono(12, True))
        t.setStyleSheet(f"color:{sev}")
        self.lay.addWidget(t)
        grid = QGridLayout()
        rows = [("severity", theme.SEV_NAME.get(a["severity"])), ("rule", a["rule"]),
                ("MITRE", a.get("mitre") or "—"), ("status", a["status"]),
                ("source", _named(a.get("src_ip"))), ("destination", _named(a.get("dst_ip"))),
                ("count", a["count"]), ("first seen", when(a["first_ts"])),
                ("last seen", f"{when(a['last_ts'])}  ({ago(a['last_ts'])})")]
        for i, (k, v) in enumerate(rows):
            grid.addWidget(QLabel(k, objectName="muted"), i, 0)
            lv = QLabel(str(v))
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(lv, i, 1)
        grid.setColumnStretch(1, 1)
        self.lay.addLayout(grid)
        self.lay.addWidget(QLabel("evidence", objectName="muted"))
        self.lay.addWidget(_json_view(a.get("evidence") or {}), 1)
        btns = QHBoxLayout()
        ip = a.get("src_ip") or a.get("dst_ip")
        if ip:
            b = QPushButton(theme.icon("target"), f"Pivot on {NAMES.show(ip)}")
            b.clicked.connect(lambda: self.pivot.emit(ip))
            btns.addWidget(b)
        btns.addStretch(1)
        for status, label, name, icon in (("ack", "Acknowledge", "", "check"),
                                          ("resolved", "Resolve", "good", "check2"),
                                          ("open", "Reopen", "", "undo")):
            if status == a["status"] or (status == "open" and a["status"] == "open"):
                continue
            if status == "ack" and a["status"] == "resolved":
                continue
            b = QPushButton(theme.icon(icon), label)
            if name:
                b.setObjectName(name)
            b.clicked.connect(lambda _=False, s=status: self._do(s))
            btns.addWidget(b)
        self.lay.addLayout(btns)

    def _do(self, status: str):
        self.act.emit(self.alert_id, status)
        self.reload()


def _named(ip):
    if not ip:
        return "—"
    n = NAMES.get(ip)
    return f"{n}  ({ip})" if n else ip


def _clear(layout):
    while layout.count():
        it = layout.takeAt(0)
        if it.widget():
            it.widget().deleteLater()
        elif it.layout():
            _clear(it.layout())


class CasesDialog(QDialog):
    """Forensic cases: what happened, in order, with the evidence kept."""

    def __init__(self, svc, actor: str, parent=None):
        super().__init__(parent)
        self.svc, self.actor = svc, actor
        self.setWindowTitle("Aerie · forensic cases")
        self.resize(980, 620)
        lay = QVBoxLayout(self)
        self.head = QLabel(wordWrap=True, objectName="muted")
        lay.addWidget(self.head)
        self.cases = _tw(["#", "state", "suspect", "what", "entries", "last seen"])
        for c, w in ((0, 40), (1, 70), (2, 200), (3, 400), (4, 70)):
            self.cases.setColumnWidth(c, w)
        self.cases.itemSelectionChanged.connect(self._show)
        lay.addWidget(self.cases, 1)
        self.line = _tw(["time", "type", "from", "to", "detail"])
        for c, w in ((0, 120), (1, 60), (2, 190), (3, 190)):
            self.line.setColumnWidth(c, w)
        lay.addWidget(self.line, 2)
        b = QHBoxLayout()
        self.msg = QLabel("", objectName="muted")
        self.msg.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        b.addWidget(self.msg, 1)
        self.exp = QPushButton("Export evidence")
        self.exp.clicked.connect(self._export)
        self.cls = QPushButton("Close case")
        self.cls.clicked.connect(self._close_case)
        for w in (self.exp, self.cls):
            w.setEnabled(False)
            b.addWidget(w)
        lay.addLayout(b)
        self.load()

    def load(self):
        rows = self.svc.cases.list()
        self.head.setText("Aerie only watches and records here. It does not contact or block anything."
                          if rows else "No cases. Aerie opens one by itself if it sees something that "
                          "could endanger a device at home. It only watches and records.")
        self.cases.setRowCount(0)
        for r, c in enumerate(rows):
            self.cases.insertRow(r)
            vals = (c["id"], c["status"], NAMES.show(c["suspect"]), c["title"], c["items"], when(c["last_ts"]))
            for i, v in enumerate(vals):
                self.cases.setItem(r, i, _item(v, theme.SEV_COLOR[c["severity"]] if i == 3 else None, c["id"]))
        if rows:
            self.cases.selectRow(0)

    def _id(self) -> int | None:
        it = self.cases.item(self.cases.currentRow(), 0) if self.cases.selectedItems() else None
        return it.data(Qt.ItemDataRole.UserRole) if it else None

    def _show(self):
        cid = self._id()
        c = self.svc.cases.get(cid) if cid else None
        self.line.setRowCount(0)
        self.exp.setEnabled(bool(c))
        self.cls.setEnabled(bool(c) and c["status"] == "open")
        if not c:
            return
        self.msg.setText("evidence intact" if c["intact"] else "WARNING: evidence was altered")
        items = sorted(c["timeline"], key=lambda i: i["ts"])[-2000:]
        self.line.setRowCount(len(items))
        for r, i in enumerate(items):
            b = i["body"]
            detail = b.get("summary") or b.get("text") or f"{b.get('name') or '-'} · {b.get('mac') or ''}"
            src, dst = (NAMES.show(b[k]) if b.get(k) else "" for k in ("src_ip", "dst_ip"))
            color = theme.CRIT if i["kind"] == "alert" else None
            for col, v in enumerate((when(i["ts"]), i["kind"], src, dst, detail)):
                self.line.setItem(r, col, _item(v, color))

    def _export(self):
        self.msg.setText(f"saved to {self.svc.export_case(self._id(), self.actor)}")

    def _close_case(self):
        self.svc.cases.close(self._id(), self.actor)
        self.load()


def _gb(n) -> str:
    return f"{n / 1024**3:.1f} GB" if n >= 1024**3 else f"{n / 1024**2:.0f} MB"


def _storage_row(r: dict | None):
    if not r:
        return ("storage", theme.MUTED, "unknown")
    low = r["disk_free"] < r["disk_warn"]
    crit = r["disk_free"] < r["disk_critical"]
    near = r["cap_bytes"] and r["used_bytes"] > r["cap_bytes"] * 0.9
    color = theme.CRIT if crit else theme.WARN if (low or near) else theme.GREEN
    text = (f"{_gb(r['used_bytes'])} of {_gb(r['cap_bytes'])} cap · "
            f"{_gb(r['disk_free'])} disk free · full events {r['retention_days']} d, "
            f"totals and alerts 1 yr, cases kept")
    return ("storage", color, text)


class RouterDialog(QDialog):
    """The router's own device list. Read-only."""
    connected = pyqtSignal(dict)

    def __init__(self, svc, actor: str, parent=None):
        super().__init__(parent)
        self.svc, self.actor = svc, actor
        self.setWindowTitle("Aerie · router (read-only)")
        self.resize(860, 560)
        lay = QVBoxLayout(self)
        self.head = QLabel(wordWrap=True, objectName="muted")
        lay.addWidget(self.head)
        self.tbl = _tw(["device", "address", "hardware address", "connection", "signal", "access"])
        for c, w in ((0, 230), (1, 120), (2, 150), (3, 100), (4, 60)):
            self.tbl.setColumnWidth(c, w)
        lay.addWidget(self.tbl, 1)
        b = QHBoxLayout()
        self.pw = QLineEdit(placeholderText="router admin password")
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.returnPressed.connect(self._connect)
        self.go = QPushButton("Connect", autoDefault=False)
        self.go.clicked.connect(self._connect)
        self.forget = QPushButton("Delete saved password", autoDefault=False)
        self.forget.clicked.connect(self._forget)
        b.addWidget(self.pw, 1)
        for w in (self.go, self.forget):
            b.addWidget(w)
        b.addStretch(0)
        lay.addLayout(b)
        self.connected.connect(self._done)
        self.timer = QTimer(self, interval=15000)
        self.timer.timeout.connect(self.load)
        self.timer.start()
        self.load()

    def load(self):
        r = self.svc.router()
        on = bool(r and r["connected"])
        self.pw.setVisible(not on)
        self.go.setVisible(not on)
        self.forget.setVisible(on)
        if not r:
            self.head.setText("Not connected. Type your router's admin password below. Aerie only reads the "
                              "device list; it cannot change anything on the router. The password is saved "
                              "on this computer, readable only by your account.")
            return
        ac = {True: "on", False: "off"}.get(r.get("access_control"), "unknown")
        self.head.setText(f"{r.get('model') or 'router'} · {len(r['devices'])} devices · updated "
                          f"{ago(r.get('ts'))} · access control {ac}"
                          + (f"\nLast try failed: {r['error']}" if r.get("error") else ""))
        self.tbl.setRowCount(len(r["devices"]))
        for i, d in enumerate(r["devices"]):
            known = NAMES.map.get(d["ip"], {}).get("name")
            for c, v in enumerate((known or d["name"] or "unknown", d["ip"], d["mac"], d["link"],
                                   d["signal"], d["access"])):
                self.tbl.setItem(i, c, _item(v))

    def _connect(self):
        pw = self.pw.text()
        if not pw or not self.go.isEnabled():
            return
        self.pw.clear()
        self.go.setEnabled(False)
        self.head.setText("Asking the router…")
        def run():
            res = self.svc.router_connect(pw, self.actor)
            try:
                self.connected.emit(res)
            except RuntimeError:         # window closed meanwhile
                pass
        threading.Thread(target=run, daemon=True).start()

    def _done(self, res: dict):
        self.go.setEnabled(True)
        self.load()
        if not res["ok"]:
            self.head.setText(f"Not connected: {res['error']}")

    def _forget(self):
        self.svc.router_forget(self.actor)
        self.load()


class StatusDialog(QDialog):
    """Every part of Aerie with a light, plus ingest start/stop/restart."""
    ingest = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aerie · status")
        self.resize(640, 560)
        self.lay = QVBoxLayout(self)
        self.top = QGridLayout()
        self.lay.addLayout(self.top)
        self.src = _tw(["source", "lines", "last", "state"])
        for c, w in ((0, 130), (1, 80), (2, 110)):
            self.src.setColumnWidth(c, w)
        self.src.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.src.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.lay.addWidget(QLabel("log sources", objectName="muted"))
        self.lay.addWidget(self.src, 1)
        b = QHBoxLayout()
        b.addWidget(QLabel("collector (aerie-ingest)", objectName="muted"))
        b.addStretch(1)
        for action, icon, name in (("start", "play", "good"), ("restart", "redo", ""),
                                   ("stop", "stop", "danger")):
            btn = QPushButton(theme.icon(icon), action.capitalize())
            if name:
                btn.setObjectName(name)
            btn.clicked.connect(lambda _=False, a=action: self._ingest(a))
            b.addWidget(btn)
        self.lay.addLayout(b)
        self.msg = QLabel("", objectName="muted")
        self.lay.addWidget(self.msg)

    def _ingest(self, action: str):
        if action == "stop":
            r = QMessageBox.question(self, "Stop the collector?",
                                     "Aerie stops watching the network and logs until it is "
                                     "started again. Stop it?")
            if r != QMessageBox.StandardButton.Yes:
                return
        self.msg.setText(f"{action}…")
        self.ingest.emit(action)

    def set_result(self, action: str, res: dict):
        self.msg.setText(f"{action}: ok" if res.get("ok") else f"{action} failed: {res.get('error')}")

    def set_status(self, st: dict):
        _clear(self.top)
        ing = st["ingest"]
        prot = st["protected"]["state"]
        items = [
            ("collector", theme.GREEN if ing["alive"] else theme.CRIT,
             f"running · pid {ing['pid']} · up since {when(ing['started'])}" if ing["alive"]
             else "not running"),
            ("rules", theme.GREEN if not st["rule_errors"] else theme.WARN,
             f"{st['rules']} loaded" + (f" · {st['rule_errors']} errors" if st["rule_errors"] else "")),
            ("event store", theme.GREEN, f"{st['events']:,} events · " + " · ".join(
                f"{n:,} {k}" for k, n in sorted((st.get('alerts') or {}).items())) + " alerts"),
            ("GeoIP", theme.GREEN if st["geoip"] else theme.MUTED,
             "GeoLite2 loaded" if st["geoip"] else "off · no GeoLite2 database"),
            ("IOC lists", theme.GREEN if st["ioc"] else theme.MUTED,
             f"{st['ioc']} indicators" if st["ioc"] else "off · no local lists"),
            ("PROTECTED", {"up": theme.GREEN, "down": theme.CRIT}.get(prot, theme.MUTED), prot),
            ("hands-off rule", theme.GREEN,
             "Aerie may touch nothing" if not st["cleared"]
             else f"{st['cleared']} device(s) cleared by you, all others hands-off"),
            ("forensic cases", theme.CRIT if st["cases"] else theme.GREEN,
             f"{st['cases']} open" if st["cases"] else "none open"),
            _storage_row(st.get("storage")),
            ("MCP (AI access)", theme.MUTED, "off"),
            ("AI", theme.MUTED, "off"),
        ]
        for r, (name, color, text) in enumerate(items):
            self.top.addWidget(Led(color), r, 0)
            self.top.addWidget(QLabel(name), r, 1)
            self.top.addWidget(QLabel(text, objectName="muted"), r, 2)
        self.top.setColumnStretch(2, 1)
        self.src.setRowCount(0)
        for name, s in sorted(st["sources"].items()):
            r = self.src.rowCount()
            self.src.insertRow(r)
            err = s.get("error")
            self.src.setItem(r, 0, _item(name))
            self.src.setItem(r, 1, _item(f"{s['lines']:,}", theme.MUTED))
            self.src.setItem(r, 2, _item(ago(s.get("last")), theme.MUTED))
            self.src.setItem(r, 3, _item(err or "ok", theme.WARN if err else theme.GREEN))
