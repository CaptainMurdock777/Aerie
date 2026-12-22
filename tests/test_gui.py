"""Desktop app tests (headless: QT_QPA_PLATFORM=offscreen)."""
import os
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PyQt6.QtCore import QEventLoop, QSettings, Qt
    from PyQt6.QtGui import QKeyEvent
    from PyQt6.QtWidgets import QApplication
    import pyte  # noqa: F401
    HAVE_QT = True
except ImportError:          # pragma: no cover - CI without Qt
    HAVE_QT = False

from aerie import config
from aerie.store import Store

if HAVE_QT:
    APP = QApplication.instance() or QApplication([])
    from aerie.gui import theme
    from aerie.gui.konsole import load_profile
    from aerie.gui.panels import FeedFilter, FeedModel
    from aerie.gui.terminal import TermScreen, TerminalTabs


def pump(sec: float):
    end = time.time() + sec
    while time.time() < end:
        APP.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 30)


@unittest.skipUnless(HAVE_QT, "PyQt6/pyte not installed")
class TestTermScreen(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.s = TermScreen(20, 5, 100, self.out.append)

    def feed(self, text: str):
        import pyte
        pyte.ByteStream(self.s).feed(text.encode())

    def row(self, y):
        return "".join(self.s.buffer[y][x].data for x in range(self.s.columns)).rstrip()

    def test_scrollback(self):
        self.feed("\r\n".join(str(i) for i in range(12)))
        self.assertEqual(len(self.s.history), 7)
        self.assertEqual(self.s.history[0][0].data, "0")
        self.assertEqual(self.row(4), "11")

    def test_alt_screen_restores_main(self):
        self.feed("main text")
        self.feed("\x1b[?1049h\x1b[2JALT")
        self.assertIsNotNone(self.s.alt)
        self.feed("\r\n" * 10)
        self.assertEqual(len(self.s.history), 0)      # alt screen never fills scrollback
        self.feed("\x1b[?1049l")
        self.assertIsNone(self.s.alt)
        self.assertEqual(self.row(0), "main text")

    def test_shrink_keeps_cursor_line(self):
        self.feed("a\r\nb\r\nc\r\nd\r\ne")
        self.s.resize(2, 20)
        self.assertEqual((self.row(0), self.row(1)), ("d", "e"))
        self.assertEqual([h[0].data for h in self.s.history], ["a", "b", "c"])

    def test_status_reply_goes_to_pty(self):
        self.feed("\x1b[6n")
        self.assertEqual(self.out, [b"\x1b[1;1R"])


@unittest.skipUnless(HAVE_QT, "PyQt6/pyte not installed")
class TestTerminalView(unittest.TestCase):
    def test_shell_keys_and_audit(self):
        log = []
        tabs = TerminalTabs(load_profile(), lambda a, args, r: log.append(a))
        tabs.resize(700, 300)
        tabs.show()
        v = tabs.new_tab()
        pump(0.6)
        K, M = Qt.Key, Qt.KeyboardModifier
        enc = lambda k, m=M.NoModifier, t="": v._encode_key(QKeyEvent(QKeyEvent.Type.KeyPress, k, m, t))
        self.assertEqual(enc(K.Key_Up), b"\x1b[A")
        self.assertEqual(enc(K.Key_Left, M.ControlModifier), b"\x1b[1;5D")
        self.assertEqual(enc(K.Key_C, M.ControlModifier, "\x03"), b"\x03")
        self.assertEqual(enc(K.Key_Delete), b"\x1b[3~")
        self.assertEqual(enc(K.Key_X, M.AltModifier, "x"), b"\x1bx")
        v.send("echo aerie-$((6*7))\r")
        pump(0.8)
        text = "\n".join(v._line_text(v.screen.pushed + y) for y in range(v.screen.lines))
        self.assertIn("aerie-42", text)
        tabs.close_all()
        self.assertEqual(log, ["term.open", "term.close"])


@unittest.skipUnless(HAVE_QT, "PyQt6/pyte not installed")
class TestFeedFilter(unittest.TestCase):
    def test_terms(self):
        m = FeedModel()
        m.add([{"id": 1, "ts": 1, "source": "zeek.dns", "kind": "dns", "severity": 1,
                "src_ip": "192.168.0.5", "dst_ip": "9.9.9.9", "summary": "A example.com"},
               {"id": 2, "ts": 2, "source": "suricata", "kind": "alert", "severity": 3,
                "src_ip": "10.0.0.9", "dst_ip": "192.168.0.5", "summary": "ET SCAN thing"}])
        f = FeedFilter()
        f.setSourceModel(m)
        for q, n in (("", 2), ("src:zeek", 1), ("sev:high", 1), ("ip:192.168.0.5", 2),
                     ("example", 1), ("src:suricata scan", 1), ("nothing-here", 0)):
            f.set_query(q)
            self.assertEqual(f.rowCount(), n, q)


@unittest.skipUnless(HAVE_QT, "PyQt6/pyte not installed")
class TestMainWindow(unittest.TestCase):
    def test_builds_and_loads_snapshot(self):
        d = Path(tempfile.mkdtemp())
        QSettings.setPath(QSettings.Format.NativeFormat, QSettings.Scope.UserScope, str(d))
        cfg = config.load(d / "none.toml")
        cfg["store"]["path"] = str(d / "events.db")
        cfg["app"]["world_geojson"] = str(d / "missing.geojson")
        Store(cfg.db_path).close()
        from aerie.gui.main import MainWindow
        w = MainWindow(cfg)
        w.show()
        pump(1.5)
        self.assertEqual(w.alerts.model.rowCount(), 0)
        w.show_panel("map", False)
        self.assertTrue(w.map.isHidden())
        from aerie.events import HIGH, Alert
        from aerie.gui.dialogs import CasesDialog
        a = Alert(1000.0, "lan_probe", HIGH, "Home network being probed", key="k", src_ip="192.168.0.9")
        w.svc.cases.on_alerts([(1, True, a)])
        dlg = CasesDialog(w.svc, "test", w)
        self.assertEqual((dlg.cases.rowCount(), dlg.line.rowCount()), (1, 1))
        dlg._close_case()
        self.assertEqual(w.svc.cases.list()[0]["status"], "closed")
        dlg.close()
        from aerie.gui.dialogs import RouterDialog
        dlg = RouterDialog(w.svc, "test", w)
        self.assertFalse(dlg.pw.isHidden())
        w.svc.store.kv_set("router", '{"ts":1,"ok":true,"model":"TestRouter","access_control":false,"devices":'
                           '[{"name":"TV","ip":"192.168.0.9","mac":"aa:00:00:00:00:01","link":"wired",'
                           '"signal":100,"access":"Allow"}]}')
        dlg.load()
        self.assertEqual(dlg.tbl.item(0, 0).text(), "TV")
        dlg.close()
        w.term_btn.setChecked(True)            # terminal off in config: refused
        self.assertFalse(w.term_btn.isChecked())
        w.close()
        pump(0.3)


if __name__ == "__main__":
    unittest.main()
