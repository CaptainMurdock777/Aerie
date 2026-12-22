import tempfile
import unittest
from pathlib import Path

from aerie.events import Event
from aerie.guard import Guard, NotClearedError, ProtectedTargetError
from aerie.store import Store


class TestGuard(unittest.TestCase):
    def setUp(self):
        self.p = Path(tempfile.mkdtemp()) / "protected.json"
        self.g = Guard(self.p)
        self.g.add_device(ip="192.168.50.10", mac="AA-BB-CC-00-11-22")
        self.g.add_segment("192.168.50.0/24")

    def test_file_mode(self):
        self.assertEqual(self.p.stat().st_mode & 0o777, 0o600)

    def test_scan_refused(self):
        for t in ("192.168.50.10", "192.168.50.0/24", "192.168.0.0/16", "192.168.50.99"):
            with self.assertRaises(ProtectedTargetError, msg=t):
                self.g.check_scan(t)
        with self.assertRaises(NotClearedError):    # unrelated but not cleared
            self.g.check_scan("192.168.0.20", "de:ad:be:ef:00:01")

    def test_hands_off_by_default(self):
        g, mac = self.g, "de:ad:be:ef:00:01"
        g.add_gear("192.168.0.1", "94:a6:7e:00:00:01")
        for actor in ("mcp:claude", "rule:x", "auto", "user-ui"):
            with self.assertRaises(NotClearedError):
                g.check_action("192.168.0.20", actor, mac=mac)
        g.allow("192.168.0.20", mac)
        g.check_scan("192.168.0.20", mac)
        g.check_action("192.168.0.20", "user-ui", mac=mac)
        for bad in (None, "de:ad:be:ef:00:02", "02:0f:b5:ef:00:01"):   # unknown / other / alias
            with self.assertRaises(NotClearedError):
                g.check_scan("192.168.0.20", bad)
        for t in ("192.168.0.0/24", "8.8.8.8", "192.168.0.21"):
            with self.assertRaises(NotClearedError):
                g.check_scan(t, mac)
        for ip, m in (("192.168.0.1", mac), ("192.168.0.9", "02:0f:b5:00:00:01"),
                      ("192.168.0.9", None)):
            with self.assertRaises(NotClearedError):
                g.allow(ip, m)
        self.assertTrue(g.revoke("192.168.0.20"))
        with self.assertRaises(NotClearedError):
            g.check_scan("192.168.0.20", mac)
        g.clear_path.write_text("not json")          # damaged file clears nothing
        with self.assertRaises(NotClearedError):
            g.check_scan("192.168.0.20", mac)

    def test_protected_extender_alias(self):
        alias = "02:0f:b5:00:11:22"                  # same last three octets
        self.assertTrue(self.g.involves_protected(alias))
        with self.assertRaises(ProtectedTargetError):
            self.g.allow("192.168.0.30", alias)

    def test_hostname_refused(self):
        with self.assertRaises(ProtectedTargetError):
            self.g.check_scan("monitor.local")

    def test_action_refused_for_rules_and_ai(self):
        for actor in ("rule:ssh_bruteforce", "auto", "mcp:claude", "user-ui"):
            with self.assertRaises(ProtectedTargetError):
                self.g.check_action("192.168.50.10", actor)
        with self.assertRaises(ProtectedTargetError):
            self.g.check_action("aa:bb:cc:00:11:22", "mcp:claude")

    def test_override_only_user_ui(self):
        self.g.set_override_phrase("correct horse battery")
        self.g.check_action("192.168.50.10", "user-ui", override="correct horse battery")
        for actor in ("mcp:claude", "rule:x", "auto"):
            with self.assertRaises(ProtectedTargetError):
                self.g.check_action("192.168.50.10", actor, override="correct horse battery")
        with self.assertRaises(ProtectedTargetError):
            self.g.check_action("192.168.50.10", "user-ui", override="wrong phrase here")

    def test_short_phrase(self):
        with self.assertRaises(ValueError):
            self.g.set_override_phrase("short")

    def test_store_drops_protected(self):
        s = Store(":memory:", guard=self.g)
        kept = s.insert_events([
            Event(100.0, "zeek", "conn", "x", src_ip="192.168.50.10", dst_ip="8.8.8.8"),
            Event(101.0, "zeek", "conn", "x", src_ip="192.168.0.5", dst_ip="192.168.50.77"),
            Event(102.0, "zeek", "conn", "x", src_ip="192.168.0.5", dst_ip="8.8.8.8",
                  data={"src_mac": "aa:bb:cc:00:11:22"}),
            Event(103.0, "zeek", "conn", "x", src_ip="192.168.0.5", dst_ip="8.8.8.8"),
        ])
        self.assertEqual(len(kept), 1)
        self.assertEqual(s.stats()["events"], 1)
        self.assertEqual(s.protected_last_seen, 102.0)
        rows = s.db.execute("SELECT * FROM events").fetchall()
        self.assertNotIn("192.168.50", str([tuple(r) for r in rows]))


if __name__ == "__main__":
    unittest.main()
