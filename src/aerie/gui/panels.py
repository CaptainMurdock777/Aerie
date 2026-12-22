"""Feed, Alerts, Network and Host panels."""
from __future__ import annotations

from collections import deque

from PyQt6.QtCore import (QAbstractTableModel, QModelIndex, QRectF, QSortFilterProxyModel, Qt,
                          pyqtSignal)
from PyQt6.QtGui import QColor, QFont, QGuiApplication, QPainter
from PyQt6.QtWidgets import (QAbstractItemView, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
                             QLineEdit, QMenu, QStyledItemDelegate, QTableView, QTreeWidget,
                             QTreeWidgetItem, QVBoxLayout, QWidget)

from . import theme
from .widgets import NAMES, Chip, FlowLayout, Panel, SegBar, human_bytes, source_tag, when, hms

FEED_MAX = 3000


def _table(view: QTableView):
    view.setShowGrid(False)
    view.setWordWrap(False)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(19)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    view.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    view.setMouseTracking(True)
    h = view.horizontalHeader()
    h.setHighlightSections(False)
    h.setMinimumSectionSize(14)


def _ip_port(ip, port) -> str:
    if not ip:
        return "—"
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# -- feed -------------------------------------------------------------------

class FeedModel(QAbstractTableModel):
    COLS = ("time", "src", "", "address", "event")

    def __init__(self):
        super().__init__()
        self.rows: deque = deque(maxlen=FEED_MAX)     # newest first

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLS)

    def headerData(self, s, o, role=Qt.ItemDataRole.DisplayRole):
        if o == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.COLS[s]

    def data(self, idx, role=Qt.ItemDataRole.DisplayRole):
        e = self.rows[idx.row()]
        c = idx.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if c == 0:
                return hms(e["ts"])
            if c == 1:
                return source_tag(e["source"])
            if c == 3:
                return NAMES.show(e.get("src_ip"), e.get("src_port"))
            if c == 4:
                text = e.get("summary") or e.get("kind")
                if e["kind"] in ("conn", "flow") and e.get("dst_ip"):
                    text += f"  → {NAMES.show(e['dst_ip'], e.get('dst_port'))}"
                return text
        elif role == Qt.ItemDataRole.ForegroundRole:
            if c in (0, 1):
                return QColor(theme.MUTED)
            if c == 2:
                return QColor(theme.SEV_COLOR.get(e["severity"], theme.MUTED))
            if c == 3:
                if not e.get("src_ip"):
                    return QColor(theme.MUTED)
                return QColor(theme.GREEN if NAMES.get(e["src_ip"]) else theme.CYAN)
            if c == 4 and e["severity"] >= 2:
                return QColor(theme.SEV_COLOR[e["severity"]])
        elif role == Qt.ItemDataRole.ToolTipRole and c == 3:
            return NAMES.tip(e.get("src_ip"))
        elif role == Qt.ItemDataRole.ToolTipRole and c == 4:
            src = _ip_port(e.get("src_ip"), e.get("src_port"))
            dst = _ip_port(e.get("dst_ip"), e.get("dst_port"))
            sn, dn = NAMES.get(e.get("src_ip")), NAMES.get(e.get("dst_ip"))
            return (f"{e['source']} · {e['kind']} · {e.get('proto') or ''}\n"
                    f"{src}{f' ({sn})' if sn else ''} → {dst}{f' ({dn})' if dn else ''}\n"
                    f"{e.get('summary') or ''}")
        elif role == Qt.ItemDataRole.UserRole:
            return e

    def names_changed(self):
        if self.rows:
            self.dataChanged.emit(self.index(0, 3), self.index(len(self.rows) - 1, 4))

    def add(self, evs: list[dict]):
        if not evs:
            return
        evs = list(reversed(evs))[:FEED_MAX]
        overflow = max(0, len(self.rows) + len(evs) - FEED_MAX)
        if overflow:
            first = len(self.rows) - overflow
            self.beginRemoveRows(QModelIndex(), first, len(self.rows) - 1)
            for _ in range(overflow):
                self.rows.pop()
            self.endRemoveRows()
        self.beginInsertRows(QModelIndex(), 0, len(evs) - 1)
        self.rows.extendleft(reversed(evs))
        self.endInsertRows()


class FeedFilter(QSortFilterProxyModel):
    """Words match anywhere; ``src:zeek`` ``sev:high`` ``ip:1.2.3.4`` narrow."""

    def __init__(self):
        super().__init__()
        self.terms: list[tuple[str, str]] = []

    def set_query(self, q: str):
        terms = []
        for w in q.lower().split():
            k, sep, v = w.partition(":")
            if sep and k in ("src", "sev", "ip") and v:
                terms.append((k, v))
            else:
                terms.append(("", w))
        self.terms = terms
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent):
        if not self.terms:
            return True
        e = self.sourceModel().rows[row]
        hay = None
        for k, v in self.terms:
            if k == "src":
                if not e["source"].lower().startswith(v):
                    return False
            elif k == "sev":
                want = {"info": 1, "warn": 2, "warning": 2, "high": 3, "crit": 4, "critical": 4}.get(v)
                if want and e["severity"] < want:
                    return False
            elif k == "ip":
                if v not in (e.get("src_ip") or "").lower() and v not in (e.get("dst_ip") or "").lower():
                    return False
            else:
                if hay is None:
                    hay = " ".join(str(x) for x in (e["source"], e["kind"], e.get("src_ip"),
                                                    e.get("dst_ip"), e.get("dst_port"),
                                                    e.get("proto"), e.get("summary"),
                                                    NAMES.get(e.get("src_ip")),
                                                    NAMES.get(e.get("dst_ip")))).lower()
                if v not in hay:
                    return False
        return True


class DotDelegate(QStyledItemDelegate):
    def paint(self, p: QPainter, opt, idx):
        c = idx.data(Qt.ItemDataRole.ForegroundRole)
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(c)
        r = opt.rect
        p.drawEllipse(QRectF(r.center().x() - 3, r.center().y() - 3, 6, 6))
        p.restore()


class FeedPanel(Panel):
    pivot = pyqtSignal(str)
    detail = pyqtSignal(dict)
    rename = pyqtSignal(str)

    def __init__(self):
        super().__init__("feed", "Feed", "feed")
        self.model = FeedModel()
        self.proxy = FeedFilter()
        self.proxy.setSourceModel(self.model)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("filter:  words or device names  src:zeek  sev:high  ip:192.168.0.5")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self.proxy.set_query)
        self.filter.hide()
        self.body_lay.addWidget(self.filter)
        self.view = QTableView()
        _table(self.view)
        self.view.setModel(self.proxy)
        self.view.setItemDelegateForColumn(2, DotDelegate(self.view))
        self.view.horizontalHeader().hide()
        h = self.view.horizontalHeader()
        for c, w in ((0, 68), (1, 34), (2, 16), (3, 150)):
            h.resizeSection(c, w)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        h.setStretchLastSection(True)
        self.view.doubleClicked.connect(self._double)
        self.view.clicked.connect(self._click)
        self.view.customContextMenuRequested.connect(self._menu)
        self.body_lay.addWidget(self.view, 1)
        self.paused_lbl = QLabel("", objectName="muted")
        self.paused_lbl.hide()
        self.body_lay.addWidget(self.paused_lbl)
        self.btn_filter = self.tool("filter", "Filter feed", checkable=True)
        self.btn_filter.toggled.connect(self._toggle_filter)
        self.btn_pause = self.tool("pause", "Pause feed", checkable=True)
        self.btn_pause.toggled.connect(self._pause)
        self.pending: list = []
        self.rate_lbl = QLabel("", objectName="muted")
        self.add_tool_widget(self.rate_lbl)

    def _toggle_filter(self, on):
        self.filter.setVisible(on)
        if on:
            self.filter.setFocus()
        else:
            self.filter.clear()

    def _pause(self, on):
        self.btn_pause.setToolTip("Resume feed" if on else "Pause feed")
        if not on and self.pending:
            self.model.add(self.pending)
            self.pending = []
        self.paused_lbl.setVisible(on)
        self.paused_lbl.setText("paused")

    def add(self, evs: list[dict], skipped: int = 0):
        if self.btn_pause.isChecked():
            self.pending.extend(evs)
            self.pending = self.pending[-FEED_MAX:]
            self.paused_lbl.setText(f"paused · {len(self.pending)} new waiting")
            return
        sb = self.view.verticalScrollBar()
        at_top = sb.value() == 0
        self.model.add(evs)
        if not at_top:              # keep the rows the user is reading in place
            sb.setValue(sb.value() + len(evs) * self.view.verticalHeader().defaultSectionSize())
        if skipped:
            self.rate_lbl.setText(f"+{skipped} skipped")

    def _event(self, idx):
        return self.proxy.data(idx, Qt.ItemDataRole.UserRole)

    def _click(self, idx):
        if idx.column() == 3:
            e = self._event(idx)
            if e and e.get("src_ip"):
                self.pivot.emit(e["src_ip"])

    def _double(self, idx):
        e = self._event(idx)
        if e:
            self.detail.emit(e)

    def _menu(self, pos):
        idx = self.view.indexAt(pos)
        if not idx.isValid():
            return
        e = self._event(idx)
        m = QMenu(self)
        ips = list(dict.fromkeys(x for x in (e.get("src_ip"), e.get("dst_ip")) if x))
        for ip in ips:
            label = f"{NAMES.get(ip)} ({ip})" if NAMES.get(ip) else ip
            m.addAction(theme.icon("target"), f"Pivot on {label}", lambda ip=ip: self.pivot.emit(ip))
        m.addAction("Event details", lambda: self.detail.emit(e))
        m.addSeparator()
        for ip in ips:
            m.addAction(f"Name {ip}…", lambda ip=ip: self.rename.emit(ip))
        m.addSeparator()
        m.addAction("Copy summary", lambda: QGuiApplication.clipboard().setText(e.get("summary") or ""))
        m.exec(self.view.viewport().mapToGlobal(pos))


# -- alerts -------------------------------------------------------------------

class AlertModel(QAbstractTableModel):
    COLS = ("", "address", "alert", "n", "last")

    def __init__(self):
        super().__init__()
        self.rows: list[dict] = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLS)

    def data(self, idx, role=Qt.ItemDataRole.DisplayRole):
        a = self.rows[idx.row()]
        c = idx.column()
        dim = a["status"] == "ack"
        if role == Qt.ItemDataRole.DisplayRole:
            if c == 1:
                return NAMES.show(a.get("src_ip") or a.get("dst_ip"))
            if c == 2:
                return (a["summary"] + (f"  ·  {a['mitre']}" if a.get("mitre") else "")
                        + ("  ·  ack" if dim else ""))
            if c == 3:
                return f"×{a['count']}" if a["count"] > 1 else ""
            if c == 4:
                return when(a["last_ts"])
        elif role == Qt.ItemDataRole.ForegroundRole:
            if c == 0:
                return QColor(theme.SEV_COLOR.get(a["severity"], theme.MUTED))
            if dim or c in (3, 4):
                return QColor(theme.MUTED)
            if c == 1:
                return QColor(theme.CYAN)
            if c == 2 and a["severity"] >= 2:
                return QColor(theme.SEV_COLOR[a["severity"]])
        elif role == Qt.ItemDataRole.ToolTipRole and c == 1:
            return NAMES.tip(a.get("src_ip") or a.get("dst_ip"))
        elif role == Qt.ItemDataRole.ToolTipRole:
            return (f"#{a['id']} · {theme.SEV_NAME.get(a['severity'])} · {a['rule']} · "
                    f"{a['status']}\n{a['summary']}\nfirst {when(a['first_ts'])} · last "
                    f"{when(a['last_ts'])} · ×{a['count']}\nDouble-click for details")
        elif role == Qt.ItemDataRole.UserRole:
            return a

    def set_rows(self, rows: list[dict]):
        self.beginResetModel()
        self.rows = sorted(rows, key=lambda a: (-a["severity"], -a["last_ts"]))
        self.endResetModel()


class BarDelegate(QStyledItemDelegate):
    def paint(self, p, opt, idx):
        c = idx.data(Qt.ItemDataRole.ForegroundRole)
        r = opt.rect
        p.fillRect(r.x() + 2, r.y() + 2, 3, r.height() - 4, c)


class AlertsPanel(Panel):
    pivot = pyqtSignal(str)
    rename = pyqtSignal(str)
    open_alert = pyqtSignal(int)
    act = pyqtSignal(int, str)

    def __init__(self):
        super().__init__("alerts", "Alerts", "alert")
        self.by_id: dict[int, dict] = {}
        self.model = AlertModel()
        self.view = QTableView()
        _table(self.view)
        self.view.setModel(self.model)
        self.view.horizontalHeader().hide()
        self.view.setItemDelegateForColumn(0, BarDelegate(self.view))
        h = self.view.horizontalHeader()
        h.resizeSection(0, 8)
        h.resizeSection(1, 120)
        h.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        h.resizeSection(3, 38)
        h.resizeSection(4, 82)
        self.view.doubleClicked.connect(self._double)
        self.view.clicked.connect(self._click)
        self.view.customContextMenuRequested.connect(self._menu)
        self.body_lay.addWidget(self.view, 1)
        self.count_lbl = QLabel("", objectName="muted")
        self.add_tool_widget(self.count_lbl)
        self.btn_acked = self.tool("check", "Show acknowledged alerts", checkable=True)
        self.btn_acked.setChecked(True)
        self.btn_acked.toggled.connect(lambda _: self._refresh())

    def names_changed(self):
        self._refresh()

    def set_all(self, alerts: list[dict]):
        self.by_id = {a["id"]: a for a in alerts}
        self._refresh()

    def update_alerts(self, changed: list[dict], gone: list[int]):
        for i in gone:
            self.by_id.pop(i, None)
        for a in changed:
            if a["status"] == "resolved":
                self.by_id.pop(a["id"], None)
            else:
                self.by_id[a["id"]] = a
        self._refresh()

    def _refresh(self):
        sel = self._current()
        rows = list(self.by_id.values())
        if not self.btn_acked.isChecked():
            rows = [a for a in rows if a["status"] != "ack"]
        self.model.set_rows(rows)
        n_open = sum(1 for a in self.by_id.values() if a["status"] == "open")
        self.count_lbl.setText(f"{n_open} open")
        if sel:
            for r, a in enumerate(self.model.rows):
                if a["id"] == sel["id"]:
                    self.view.selectRow(r)
                    break

    def _current(self):
        idx = self.view.currentIndex()
        return self.model.data(idx, Qt.ItemDataRole.UserRole) if idx.isValid() else None

    def _click(self, idx):
        if idx.column() == 1:
            a = self.model.data(idx, Qt.ItemDataRole.UserRole)
            ip = a.get("src_ip") or a.get("dst_ip")
            if ip:
                self.pivot.emit(ip)

    def _double(self, idx):
        a = self.model.data(idx, Qt.ItemDataRole.UserRole)
        self.open_alert.emit(a["id"])

    def _menu(self, pos):
        idx = self.view.indexAt(pos)
        if not idx.isValid():
            return
        a = self.model.data(idx, Qt.ItemDataRole.UserRole)
        m = QMenu(self)
        m.addAction("Details…", lambda: self.open_alert.emit(a["id"]))
        ip = a.get("src_ip") or a.get("dst_ip")
        if ip:
            m.addAction(theme.icon("target"), f"Pivot on {NAMES.show(ip)}", lambda: self.pivot.emit(ip))
            m.addAction(f"Name {ip}…", lambda: self.rename.emit(ip))
        m.addSeparator()
        if a["status"] == "open":
            m.addAction(theme.icon("check"), "Acknowledge", lambda: self.act.emit(a["id"], "ack"))
        if a["status"] in ("open", "ack"):
            m.addAction(theme.icon("check2"), "Resolve", lambda: self.act.emit(a["id"], "resolved"))
        if a["status"] == "ack":
            m.addAction(theme.icon("undo"), "Reopen", lambda: self.act.emit(a["id"], "open"))
        m.exec(self.view.viewport().mapToGlobal(pos))


# -- network ------------------------------------------------------------------

class NetworkPanel(Panel):
    pivot = pyqtSignal(str)
    rename = pyqtSignal(str)

    def __init__(self):
        super().__init__("network", "Network", "net")
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["device / peer", "address", "port", "conns"])
        self.tree.setRootIsDecorated(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIndentation(14)
        h = self.tree.header()
        h.setStretchLastSection(False)
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for c, w in ((1, 118), (2, 46), (3, 46)):
            h.resizeSection(c, w)
        self.tree.itemDoubleClicked.connect(self._pivot)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.body_lay.addWidget(self.tree, 1)
        self.sum_lbl = QLabel("", objectName="muted")
        self.add_tool_widget(self.sum_lbl)
        self.collapsed_hosts: set[str] = set()
        self.hosts: list[dict] = []
        self.tree.itemCollapsed.connect(
            lambda it: self.collapsed_hosts.add(it.data(0, Qt.ItemDataRole.UserRole)))
        self.tree.itemExpanded.connect(
            lambda it: self.collapsed_hosts.discard(it.data(0, Qt.ItemDataRole.UserRole)))

    def names_changed(self):
        self.set_network(self.hosts)

    def set_network(self, hosts: list[dict]):
        self.hosts = hosts
        sb = self.tree.verticalScrollBar().value()
        self.tree.clear()
        bold = QFont(theme.mono(9, True))
        for h in hosts:
            name = NAMES.get(h["ip"])
            it = QTreeWidgetItem([name or h["ip"], h["ip"] if name else "", "", str(h["n"])])
            it.setFont(0, bold)
            it.setForeground(0, QColor(theme.GREEN))
            it.setForeground(1, QColor(theme.MUTED))
            it.setForeground(3, QColor(theme.TEXT))
            tip = NAMES.tip(h["ip"]) + f"\n{h['npeers']} peers in the last 5 min · last {hms(h['last'])}"
            it.setToolTip(0, tip)
            it.setData(0, Qt.ItemDataRole.UserRole, h["ip"])
            for p in h["peers"]:
                pn = NAMES.get(p["ip"])
                c = QTreeWidgetItem([pn or p["ip"], p["ip"] if pn else "",
                                     str(p["port"] if p["port"] is not None else ""), str(p["n"])])
                c.setForeground(0, QColor(theme.CYAN if p["ext"] else theme.TEXT))
                for col in (1, 2, 3):
                    c.setForeground(col, QColor(theme.MUTED))
                c.setToolTip(0, NAMES.tip(p["ip"]) + (f"\ncountry {p['cc']}" if p.get("cc") else ""))
                c.setData(0, Qt.ItemDataRole.UserRole, p["ip"])
                it.addChild(c)
            self.tree.addTopLevelItem(it)
            it.setExpanded(h["ip"] not in self.collapsed_hosts)
        self.tree.verticalScrollBar().setValue(sb)
        self.sum_lbl.setText(f"{len(hosts)} hosts · 5 min")

    def _pivot(self, it, _col=0):
        ip = it.data(0, Qt.ItemDataRole.UserRole)
        if ip:
            self.pivot.emit(ip)

    def _menu(self, pos):
        it = self.tree.itemAt(pos)
        if not it:
            return
        ip = it.data(0, Qt.ItemDataRole.UserRole)
        m = QMenu(self)
        m.addAction(theme.icon("target"), f"Pivot on {NAMES.show(ip)}", lambda: self.pivot.emit(ip))
        m.addAction(f"Name {ip}…", lambda: self.rename.emit(ip))
        m.addSeparator()
        m.addAction("Copy address", lambda: QGuiApplication.clipboard().setText(ip))
        m.exec(self.tree.viewport().mapToGlobal(pos))


# -- host ---------------------------------------------------------------------

class HostPanel(Panel):
    def __init__(self):
        super().__init__("host", "Host", "host")
        g = QGridLayout()
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(2)
        self.load = QLabel("—")
        self.load.setFont(theme.mono(13))
        self.cpus = QLabel("", objectName="muted")
        lab = lambda t: QLabel(t, objectName="muted")
        g.addWidget(lab("load"), 0, 0)
        g.addWidget(self.load, 1, 0)
        g.addWidget(self.cpus, 2, 0)
        self.mem_lbl, self.disk_lbl = lab("mem"), lab("disk")
        self.mem, self.disk = SegBar(), SegBar()
        g.addWidget(self.mem_lbl, 0, 1)
        g.addWidget(self.mem, 1, 1)
        g.addWidget(self.disk_lbl, 2, 1)
        g.addWidget(self.disk, 3, 1)
        g.setColumnStretch(1, 1)
        self.body_lay.addLayout(g)
        self.conn_lbl = QLabel("", objectName="muted")
        self.body_lay.addWidget(self.conn_lbl)
        chips = QWidget()
        self.flow = FlowLayout(chips)
        self.body_lay.addWidget(chips)
        procs = QHBoxLayout()
        self.cpu_list, self.mem_list = QLabel(), QLabel()
        for title, w in (("cpu %", self.cpu_list), ("memory", self.mem_list)):
            col = QVBoxLayout()
            col.setSpacing(1)
            col.addWidget(lab(title))
            w.setTextFormat(Qt.TextFormat.RichText)
            w.setAlignment(Qt.AlignmentFlag.AlignTop)
            col.addWidget(w, 1)
            procs.addLayout(col, 1)
        self.body_lay.addLayout(procs, 1)
        self.host_lbl = QLabel("", objectName="muted")
        self.add_tool_widget(self.host_lbl)
        self._listen_sig = None

    def set_host(self, h: dict | None):
        if not h:
            self.load.setText("no data")
            return
        self.load.setText("  ".join(f"{x:.2f}" for x in h["load"]))
        self.cpus.setText(f"{h['cpus']} cpu · {h.get('procs', '?')} procs")
        m = h["mem"]
        used = 1 - m["available"] / m["total"] if m["total"] else 0
        self.mem.set_value(used)
        self.mem_lbl.setText(f"mem {used:.0%} of {human_bytes(m['total'])}")
        d = h["disk"]
        du = d["used"] / d["total"] if d["total"] else 0
        self.disk.set_value(du)
        self.disk_lbl.setText(f"disk {du:.0%} of {human_bytes(d['total'])}")
        seen = {}
        for l in h["listen"]:
            seen.setdefault((l["proto"], l["port"]), l)
        listen = sorted(seen.values(), key=lambda l: (l["port"] or 0, l["proto"]))
        self.conn_lbl.setText(f"listening {len(listen)} · established {h.get('estab_n', 0)}")
        sig = tuple((l["proto"], l["port"], l["proc"]) for l in listen)
        if sig != self._listen_sig:
            self._listen_sig = sig
            self.flow.clear()
            for l in listen:
                addrs = sorted({x["addr"] for x in h["listen"]
                                if (x["proto"], x["port"]) == (l["proto"], l["port"])})
                t = f"{l['proto']} {l['port']}" + (f"  {l['proc']}" if l["proc"] else "")
                self.flow.addWidget(Chip(t, "bound to " + ", ".join(addrs)))
        row = lambda name, v: (f"<tr><td style='padding-right:10px'>{name}</td>"
                               f"<td align='right' style='color:{theme.MUTED}'>{v}</td></tr>")
        self.cpu_list.setText("<table width='100%'>" + "".join(
            row(p["name"], f"{p['cpu']:.1f}") for p in h.get("top_cpu", [])[:6]) + "</table>")
        self.mem_list.setText("<table width='100%'>" + "".join(
            row(p["name"], human_bytes(p["rss"])) for p in h.get("top_mem", [])[:6]) + "</table>")
        self.host_lbl.setText(h.get("host", ""))
