import json
import tempfile
import unittest
from pathlib import Path

from aerie.cases import Cases
from aerie.events import CRITICAL, HIGH, INFO, WARNING, Alert, Event
from aerie.rules.safety import GatewayWatch, lan_host

from .util import make, run

RT = "94:a6:7e:00:00:01"


def conn(ts, src, dst, port=80):
    return Event(ts, "zeek", "conn", "tcp S0", src_ip=src, dst_ip=dst, dst_port=port, proto="tcp")


class TestSafetyRules(unittest.TestCase):
    def setUp(self):
        self.eng, self.st, self.guard, self.tmp = make({"rogue_dhcp": {"server": "192.168.0.1"}})

    def rules(self, evs):
        return {a.rule: a for a in run(self.eng, self.st, evs)}

    def test_lan_host(self):
        for ip, want in (("192.168.0.5", True), ("192.168.0.255", False), ("224.0.0.251", False),
                         ("8.8.8.8", False), ("255.255.255.255", False), (None, False)):
            self.assertEqual(lan_host(ip), want, ip)

    def test_probe_lan_only(self):
        a = self.rules([conn(1000 + i, "192.168.0.50", f"192.168.0.{100 + i}") for i in range(8)])
        self.assertEqual(a["lan_probe"].severity, HIGH)
        # ordinary browsing to many internet hosts is not a LAN probe
        self.assertNotIn("lan_probe", self.rules(
            [conn(2000 + i, "192.168.0.70", f"8.8.4.{i + 1}", 443) for i in range(40)]))

    def test_rogue_dhcp(self):
        e = lambda srv: Event(1.0, "zeek", "dhcp", "DHCP", src_ip="192.168.0.9", dst_ip=srv,
                              data={"mac": "aa:00:00:00:00:01"})
        self.assertNotIn("rogue_dhcp", self.rules([e("192.168.0.1"), e(None)]))
        self.assertIn("rogue_dhcp", self.rules([e("192.168.0.66")]))

    def test_medical(self):
        a = self.rules([Event(1.0, "suricata", "alert", "ET EXPLOIT Medtronic Conexus thing",
                              src_ip="192.168.0.9", severity=WARNING, data={"alert": {}})])
        self.assertEqual(a["medical_threat"].severity, CRITICAL)
        a = self.rules([Event(2.0, "zeek", "dns", "q", src_ip="192.168.0.47",
                              data={"query": "x.medtronic.com"})])
        self.assertEqual(a["medical_seen"].severity, INFO)
        self.assertNotIn("medical_seen", self.rules(
            [Event(3.0, "zeek", "dns", "q", src_ip="192.168.0.47", data={"query": "notmedtronic.com"})]))

    def test_gateway_change(self):
        arp, route = self.tmp / "arp", self.tmp / "route"
        route.write_text("Iface Destination Gateway Flags\nw 00000000 0100A8C0 0003 0 0 0 0\n")
        put = lambda m: arp.write_text(f"hdr\n192.168.0.1 0x1 0x2 {m} * w\n")
        w = GatewayWatch(self.st, str(arp), str(route))
        put(RT)
        self.assertIsNone(w.check(1.0))                       # learned
        put("de:ad:be:ef:00:02")
        a = self.rules([w.check(2.0)])
        self.assertEqual(a["gateway_change"].severity, CRITICAL)
        self.assertIsNone(w.check(3.0))                       # reported once, not trusted
        put(RT)
        self.assertEqual(self.rules([w.check(4.0)]), {})
        put("02:0f:b5:00:00:01")                              # extender alias
        self.assertEqual(self.rules([w.check(5.0)])["gateway_change"].severity, WARNING)
        # still untrusted after a restart of the collector
        self.assertIsNotNone(GatewayWatch(self.st, str(arp), str(route)).check(6.0))


class TestCases(unittest.TestCase):
    def test_case_lifecycle(self):
        eng, st, guard, tmp = make()
        cases = Cases(st, guard)
        bad = "192.168.0.50"
        def feed(evs):
            stored = st.insert_events(evs)
            opened = cases.on_alerts(eng.process(stored))
            cases.collect(stored)
            return opened
        self.assertEqual(feed([conn(900, bad, "8.8.8.8", 443)]), [])
        opened = feed([conn(1000 + i, bad, f"192.168.0.{100 + i}") for i in range(10)])
        self.assertEqual(len(opened), 1)
        self.assertEqual(feed([conn(1100, bad, "1.2.3.4"), conn(1100, "192.168.0.8", "1.2.3.4")]), [])
        c = cases.get(opened[0])
        evs = [i for i in c["timeline"] if i["kind"] == "event"]
        self.assertEqual(len(evs), 12)            # hour before + probe + follow-up, no bystander
        self.assertTrue(c["intact"])
        st.prune(0)                               # normal events go, evidence stays
        self.assertEqual(st.stats()["events"], 0)
        self.assertEqual(len(cases.get(1)["timeline"]), len(c["timeline"]))
        p = cases.export(1, tmp / "out", "test")
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertTrue(json.loads(p.read_text())["intact"])
        st.db.execute("UPDATE case_items SET body='{}' WHERE seq=3")
        self.assertFalse(cases.get(1)["intact"])
        self.assertTrue(cases.close(1, "test"))

    def test_own_routine_traffic_is_not_a_case(self):
        _, st, guard, _ = make()
        cases = Cases(st, guard, own={"192.168.0.70"})
        mk = lambda rule, sev, ip: [(1, True, Alert(1.0, rule, sev, "x", key="k", src_ip=ip))]
        self.assertEqual(cases.on_alerts(mk("suricata", HIGH, "192.168.0.70")), [])
        self.assertTrue(cases.on_alerts(mk("ioc", HIGH, "192.168.0.70")))
        self.assertTrue(cases.on_alerts(mk("suricata", HIGH, "192.168.0.9")))

    def test_internet_noise_opens_nothing(self):
        eng, st, guard, _ = make()
        evs = [Event(1000 + i, "auth", "ssh_fail", "f", src_ip="203.0.113.9", data={"user": "r"})
               for i in range(30)]
        self.assertEqual(Cases(st, guard).on_alerts(eng.process(st.insert_events(evs))), [])


if __name__ == "__main__":
    unittest.main()
