import unittest
from datetime import datetime
from unittest import mock

from aerie import storage
from aerie.cases import Cases
from aerie.enrich import Nets
from aerie.events import HIGH, WARNING, Alert, Event
from aerie.store import Store

from .util import make

DAY1 = datetime(2026, 12, 1, 12).timestamp()      # noon, local time
NOW = datetime(2026, 12, 3, 12).timestamp()


def zconn(ts, src, dst, port=443, up=100, down=1000):
    return Event(ts, "zeek", "conn", "tcp SF", src_ip=src, dst_ip=dst, dst_port=port,
                 proto="tcp", data={"orig_bytes": up, "resp_bytes": down})


def sflow(ts, src, dst, port=443, up=100, down=1000):
    return Event(ts, "suricata", "flow", "flow tcp", src_ip=src, dst_ip=dst, dst_port=port,
                 proto="tcp", data={"bytes_toserver": up, "bytes_toclient": down})


def dns(ts, src, q, source="zeek"):
    return Event(ts, source, "dns", q, src_ip=src, dst_ip="192.168.0.1", dst_port=53,
                 proto="udp", data={"query": q})


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class TestDedupe(unittest.TestCase):
    def setUp(self):
        self.eng, self.st, self.guard, self.tmp = make()
        self.clock = Clock()
        self.d = storage.Dedupe(True, self.clock)

    def ingest(self, evs):
        self.d.note(evs)
        return self.st.ingest(evs, self.d.skip)

    def test_suricata_stored_until_zeek_seen(self):
        stored, skipped = self.ingest([sflow(1, "192.168.0.70", "8.8.8.8")])
        self.assertEqual((len(stored), len(skipped)), (1, 0))

    def test_suricata_copy_skipped_while_zeek_works(self):
        stored, skipped = self.ingest([zconn(1, "192.168.0.70", "8.8.8.8"),
                                       sflow(1, "192.168.0.70", "8.8.8.8"),
                                       dns(1, "192.168.0.70", "a.com", "suricata")])
        # Suricata DNS is kept: Zeek DNS has not been seen yet.
        self.assertEqual([(e.source, e.kind) for e in stored], [("zeek", "conn"), ("suricata", "dns")])
        self.assertEqual([e.kind for e in skipped], ["flow"])
        self.assertIsNone(skipped[0].id)
        self.assertEqual(self.d.skipped, 1)

    def test_suricata_kept_when_zeek_stops(self):
        self.ingest([zconn(1, "192.168.0.70", "8.8.8.8")])
        self.clock.t += storage.ZEEK_FRESH + 1
        stored, skipped = self.ingest([sflow(2, "192.168.0.70", "8.8.8.8")])
        self.assertEqual((len(stored), len(skipped)), (1, 0))

    def test_alerts_never_skipped(self):
        self.ingest([zconn(1, "192.168.0.70", "8.8.8.8")])
        a = Event(2, "suricata", "alert", "ET SCAN", src_ip="1.2.3.4", dst_ip="192.168.0.70")
        stored, _ = self.ingest([a])
        self.assertEqual(len(stored), 1)

    def test_off(self):
        d = storage.Dedupe(False, self.clock)
        d.note([zconn(1, "192.168.0.70", "8.8.8.8")])
        self.assertFalse(d.skip(sflow(1, "192.168.0.70", "8.8.8.8")))

    def test_protected_dropped_before_dedupe(self):
        self.guard.add_device(ip="192.168.0.50", mac="aa:bb:cc:00:11:22")
        self.ingest([zconn(1, "192.168.0.70", "8.8.8.8")])
        stored, skipped = self.ingest([sflow(2, "192.168.0.50", "8.8.8.8"),
                                       zconn(2, "192.168.0.50", "8.8.8.8")])
        # Neither stored nor handed on to the rules.
        self.assertEqual((stored, skipped), ([], []))


class TestRollup(unittest.TestCase):
    def setUp(self):
        self.eng, self.st, self.guard, self.tmp = make()
        self.nets = Nets(["192.168.0.0/16"])

    def test_daily_totals(self):
        self.st.insert_events([
            zconn(DAY1, "192.168.0.70", "8.8.8.8", 443, 100, 1000),
            zconn(DAY1 + 60, "192.168.0.70", "8.8.8.8", 443, 50, 500),
            zconn(DAY1 + 90, "203.0.113.9", "192.168.0.70", 22, 10, 20),     # inbound
            zconn(DAY1 + 99, "8.8.8.8", "1.1.1.1", 53),                     # not ours
            sflow(DAY1, "192.168.0.70", "8.8.8.8", 443, 999, 999),          # duplicate: ignored
            dns(DAY1, "192.168.0.70", "Example.COM"),
            dns(DAY1 + 5, "192.168.0.70", "example.com"),
        ])
        self.assertEqual(storage.rollup(self.st, self.nets, NOW), ["2026-12-01"])
        rows = {(r["device"], r["peer"], r["port"], r["dir"]): dict(r) for r in
                self.st.db.execute("SELECT * FROM traffic_daily")}
        out = rows[("192.168.0.70", "8.8.8.8", 443, "out")]
        self.assertEqual((out["conns"], out["bytes_out"], out["bytes_in"]), (2, 150, 1500))
        inn = rows[("192.168.0.70", "203.0.113.9", 22, "in")]
        self.assertEqual((inn["bytes_out"], inn["bytes_in"]), (20, 10))
        self.assertEqual(len(rows), 2)
        d = self.st.db.execute("SELECT query, n FROM dns_daily").fetchall()
        self.assertEqual([tuple(x) for x in d], [("example.com", 2)])

    def test_suricata_when_no_zeek(self):
        self.st.insert_events([sflow(DAY1, "192.168.0.70", "8.8.8.8", 443, 7, 9)])
        storage.rollup(self.st, self.nets, NOW)
        r = self.st.db.execute("SELECT bytes_out, bytes_in FROM traffic_daily").fetchone()
        self.assertEqual(tuple(r), (7, 9))
        self.assertEqual(self.st.db.execute("SELECT source FROM rollup_days").fetchone()[0],
                         "suricata")

    def test_today_waits_and_runs_once(self):
        self.st.insert_events([zconn(NOW - 60, "192.168.0.70", "8.8.8.8")])
        self.assertEqual(storage.rollup(self.st, self.nets, NOW), [])
        self.st.insert_events([zconn(DAY1, "192.168.0.70", "8.8.8.8")])
        # 12-02 had no events (collector off): no totals for it
        self.assertEqual(storage.rollup(self.st, self.nets, NOW), ["2026-12-01"])
        self.assertEqual(storage.rollup(self.st, self.nets, NOW), [])


class TestEnforce(unittest.TestCase):
    def setUp(self):
        self.eng, self.st, self.guard, self.tmp = make()
        self.cfg = self.eng.ctx.cfg
        self.nets = Nets(["192.168.0.0/16"])

    def alert(self, ts, key):
        return self.st.upsert_alert(Alert(ts, "lan_probe", HIGH, "x", key=key,
                                          src_ip="192.168.0.9"), 3600)[0]

    def test_retention_tiers(self):
        old = NOW - 400 * 86400
        self.st.insert_events([zconn(old, "192.168.0.70", "8.8.8.8"),
                               zconn(NOW - 20 * 86400, "192.168.0.70", "8.8.8.8"),
                               zconn(NOW - 3600, "192.168.0.70", "8.8.8.8")])
        storage.rollup(self.st, self.nets, NOW)
        self.alert(old, "a"); self.alert(NOW - 30 * 86400, "b")
        r = storage.enforce(self.st, self.cfg, NOW)
        self.assertEqual(r["events"], 2)               # 400 and 20 days old
        self.assertEqual(r["alerts"], 1)
        self.assertEqual(r["traffic_daily"], 1)        # the 400-day-old day
        left = self.st.db.execute("SELECT COUNT(*) FROM traffic_daily").fetchone()[0]
        self.assertEqual(left, 1)                      # the 20-day-old day stays
        self.assertFalse(r["cap"])

    def test_cap_drops_oldest_events_keeps_last_day_and_cases(self):
        db = self.st.db
        evs = [zconn(NOW - 10 * 86400 + i * 60, "192.168.0.70", "8.8.8.8") for i in range(3000)]
        evs += [zconn(NOW - 600 + i, "192.168.0.70", "8.8.8.8") for i in range(50)]
        for e in evs:
            e.summary = "x" * 400
        self.st.insert_events(evs)
        cases = Cases(self.st, self.guard)
        cid = cases.on_alerts([(1, True, Alert(NOW - 100, "lan_probe", HIGH, "probe",
                                              key="k", src_ip="192.168.0.200"))])
        items_before = db.execute("SELECT COUNT(*) FROM case_items").fetchone()[0]
        used = storage.used_bytes(db)
        self.cfg["store"]["max_gb"] = used * 0.5 / storage.GB
        r = storage.enforce(self.st, self.cfg, NOW)
        self.assertTrue(r["cap"])
        self.assertLessEqual(storage.used_bytes(db), used * 0.5)
        self.assertGreater(r["events"], 0)
        # the last day's events are never removed for the cap
        recent = db.execute("SELECT COUNT(*) FROM events WHERE ts > ?", (NOW - 86400,)).fetchone()[0]
        self.assertEqual(recent, 50)
        # cases untouched
        self.assertEqual(len(cid), 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM case_items").fetchone()[0], items_before)
        # oldest went first
        first = db.execute("SELECT MIN(ts) FROM events").fetchone()[0]
        self.assertGreater(first, NOW - 10 * 86400 + 3600)


class TestDisk(unittest.TestCase):
    def setUp(self):
        _, _, self.guard, self.tmp = make()
        self.st = Store(self.tmp / "e.db", guard=self.guard)
        from aerie import config
        self.cfg = config.load(self.tmp / "none.toml")
        self.cfg["sources"]["suricata_eve"] = str(self.tmp / "nothing" / "eve.json")

    def free(self, gb):
        return mock.patch.object(storage, "disk_free", return_value=(int(gb * storage.GB), 500 * storage.GB))

    def test_plenty(self):
        with self.free(200):
            self.assertEqual(storage.check_disk(self.st, self.cfg), (None, 0))

    def test_warn(self):
        with self.free(6):
            a, n = storage.check_disk(self.st, self.cfg)
        self.assertEqual((a.severity, n), (WARNING, 0))

    def test_critical_cuts_events(self):
        import time
        now = time.time()
        self.st.insert_events([zconn(now - 5 * 86400, "192.168.0.70", "8.8.8.8"),
                               zconn(now - 60, "192.168.0.70", "8.8.8.8")])
        with self.free(1):
            a, n = storage.check_disk(self.st, self.cfg, now)
        self.assertEqual((a.severity, n), (HIGH, 1))
        self.assertIn("cases kept", a.summary)

    def test_report(self):
        self.st.insert_events([zconn(1000, "192.168.0.70", "8.8.8.8")])
        r = storage.report(self.st, self.cfg, 5)
        self.assertEqual(r["counts"]["events"], 1)
        self.assertEqual(r["skipped"], 5)
        self.assertGreater(r["used_bytes"], 0)
        self.assertEqual(r["cap_bytes"], 5 * storage.GB)


if __name__ == "__main__":
    unittest.main()
