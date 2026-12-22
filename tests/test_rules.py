import unittest

from aerie.events import CRITICAL, HIGH, INFO, Event

from .util import FakeGeo, make, run


def fail(ts, ip, user="root"):
    return Event(ts, "auth", "ssh_fail", "f", src_ip=ip, data={"user": user})


def conn(ts, src, dst, port):
    return Event(ts, "zeek", "conn", "c", src_ip=src, dst_ip=dst, dst_port=port, proto="tcp")


def dns(ts, src, q):
    return Event(ts, "zeek", "dns", q, src_ip=src, data={"query": q})


class TestRules(unittest.TestCase):
    def test_bruteforce_threshold_and_dedupe(self):
        eng, st, *_ = make()
        alerts = run(eng, st, [fail(1000 + i, "203.0.113.9") for i in range(30)])
        self.assertTrue(alerts)
        self.assertEqual(alerts[0].rule, "ssh_bruteforce")
        rows = st.query_alerts(status="active")
        bf = [r for r in rows if r["rule"] == "ssh_bruteforce"]
        self.assertEqual(len(bf), 1)
        self.assertEqual(bf[0]["count"], 30)
        self.assertEqual(bf[0]["summary"], "SSH brute force — 30 attempts")
        self.assertEqual(bf[0]["mitre"], "T1110.001")

    def test_below_threshold(self):
        eng, st, *_ = make()
        self.assertEqual(run(eng, st, [fail(1000 + i * 100, "1.2.3.4") for i in range(9)]), [])

    def test_spray(self):
        eng, st, *_ = make()
        a = run(eng, st, [fail(1000 + i, "1.2.3.4", f"u{i}") for i in range(5)])
        self.assertIn("password_spray", {x.rule for x in a})

    def test_login_after_fail(self):
        eng, st, *_ = make()
        evs = [fail(1000 + i * 60, "1.2.3.4") for i in range(5)]
        evs.append(Event(1400, "auth", "ssh_ok", "ok", src_ip="1.2.3.4", data={"user": "bob"}))
        a = [x for x in run(eng, st, evs) if x.rule == "login_after_fail"]
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0].severity, CRITICAL)

    def test_port_scan_and_sweep(self):
        eng, st, *_ = make()
        a = run(eng, st, [conn(1000 + p * 0.1, "192.168.0.50", "192.168.0.70", p)
                          for p in range(1, 30)])
        self.assertIn("port_scan", {x.rule for x in a})
        a = run(eng, st, [conn(2000 + i * 0.1, "192.168.0.50", f"192.168.0.{i}", 22)
                          for i in range(100, 120)])
        self.assertIn("host_sweep", {x.rule for x in a})

    def test_suricata_passthrough(self):
        eng, st, *_ = make()
        e = Event(1, "suricata", "alert", "ET SCAN x", src_ip="1.1.1.1", dst_ip="192.168.0.2",
                  severity=HIGH, data={"alert": {"signature_id": 5}, "mitre": "T1046"})
        a = run(eng, st, [e])
        self.assertEqual((a[0].rule, a[0].severity, a[0].mitre), ("suricata", HIGH, "T1046"))

    def test_suricata_tuning(self):
        eng, st, *_ = make(rules={"suricata": {"ignore_sids": [7]}})

        def sur(ts, sig, sid, dst):
            return Event(ts, "suricata", "alert", sig, src_ip="192.168.0.70", dst_ip=dst,
                         severity=HIGH, data={"alert": {"signature_id": sid}})
        # decoder noise and ignored sids raise nothing
        self.assertEqual(run(eng, st, [sur(1, "SURICATA STREAM excessive retransmissions",
                                           2210054, "1.1.1.1"),
                                       sur(2, "ET SCAN y", 7, "1.1.1.1")]), [])
        # ET INFO: info severity, one alert per signature+source across many peers
        a = run(eng, st, [sur(10 + i, "ET INFO STUN Binding Request", 9, f"203.0.113.{i}")
                          for i in range(20)])
        self.assertTrue(a and all(x.severity == INFO for x in a))
        rows = [r for r in st.query_alerts(status="active") if r["rule"] == "suricata"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["count"], 20)

    def test_dns_long_and_volume(self):
        eng, st, *_ = make(rules={"dns_volume": {"queries": 50}})
        a = run(eng, st, [dns(1, "192.168.0.5", "a" * 60 + ".evil.example")])
        self.assertEqual(a[0].summary, "Long DNS name — evil.example")
        a = run(eng, st, [dns(10 + i * 0.5, "192.168.0.5", f"x{i}.busy.example") for i in range(60)])
        self.assertIn("dns_volume", {x.rule for x in a})

    def test_ioc(self):
        eng, st, *_ = make(ioc_domains=["bad.example"], ioc_ips=["198.51.100.66"])
        a = run(eng, st, [dns(1, "192.168.0.5", "cdn.bad.example")])
        self.assertEqual(a[0].summary, "IOC domain — bad.example")
        a = run(eng, st, [conn(2, "192.168.0.5", "198.51.100.66", 443)])
        self.assertEqual(a[0].summary, "IOC IP — 198.51.100.66")
        self.assertEqual(a[0].src_ip, "192.168.0.5")

    def test_fail2ban_correlation(self):
        eng, st, *_ = make()
        run(eng, st, [fail(1000 + i, "1.2.3.4") for i in range(3)])
        a = run(eng, st, [Event(1010, "fail2ban", "ban", "Ban", src_ip="1.2.3.4",
                                data={"jail": "sshd"})])
        self.assertEqual(a[0].summary, "Banned [sshd] — 3 events")
        self.assertEqual(a[0].severity, HIGH)

    def test_new_listen_port_seeding(self):
        eng, st, *_ = make()
        init = Event(1, "host", "listen_open", "l", dst_ip="*", dst_port=22, proto="tcp",
                     data={"proc": "sshd", "initial": True})
        self.assertEqual(run(eng, st, [init]), [])                       # seeds baseline
        new = Event(2, "host", "listen_open", "l", dst_ip="*", dst_port=4444, proto="tcp",
                    data={"proc": "nc", "initial": False})
        a = run(eng, st, [new])
        self.assertEqual(a[0].summary, "New port :4444 nc")
        again = Event(3, "host", "listen_open", "l", dst_ip="*", dst_port=4444, proto="tcp",
                      data={"proc": "nc"})
        self.assertEqual(run(eng, st, [again]), [])

    def test_new_listen_port_loopback_ephemeral(self):
        eng, st, *_ = make()
        run(eng, st, [Event(1, "host", "listen_open", "l", dst_ip="*", dst_port=22,
                            proto="tcp", data={"proc": "sshd", "initial": True})])

        def lo(ts, port, addr="127.0.0.1", proto="tcp", proc="claude"):
            return Event(ts, "host", "listen_open", "l", dst_ip=addr, dst_port=port,
                         proto=proto, data={"proc": proc})
        self.assertEqual(len(run(eng, st, [lo(2, 37031)])), 1)   # first sighting
        self.assertEqual(run(eng, st, [lo(3, 38853)]), [])        # new random port, same proc
        # a high TCP port on a non-loopback address still alerts
        self.assertEqual(len(run(eng, st, [lo(4, 40000, "0.0.0.0")])), 1)
        # UDP client sockets on ephemeral ports: once per process, not per port
        a = run(eng, st, [lo(5 + i, 46000 + i, "0.0.0.0", "udp", None) for i in range(20)])
        self.assertEqual(len(a), 1)
        # a low UDP port is a real service and alerts on its own
        self.assertEqual(len(run(eng, st, [lo(30, 5353, "0.0.0.0", "udp", None)])), 1)

    def test_suricata_ipv6_normalised(self):
        from aerie.parsers import suricata
        e = suricata.parse_line('{"timestamp":"2026-12-09T02:00:00.000000+0000","event_type":"flow",'
                                '"src_ip":"fe80:0000:0000:0000:0216:6cff:feff:298e",'
                                '"dest_ip":"ff02:0000:0000:0000:0000:0000:0000:0016","proto":"IPv6-ICMP",'
                                '"flow":{}}')
        self.assertEqual((e.src_ip, e.dst_ip), ("fe80::216:6cff:feff:298e", "ff02::16"))

    def test_new_country_after_learning(self):
        geo = FakeGeo({"8.8.8.8": "US", "5.5.5.5": "RU"})
        eng, st, *_ = make(rules={"new_country": {"learn_hours": 1}}, geo=geo)
        self.assertEqual(run(eng, st, [conn(1000, "192.168.0.5", "8.8.8.8", 443)]), [])
        a = run(eng, st, [conn(1000 + 7200, "192.168.0.5", "5.5.5.5", 443)])
        self.assertEqual(a[0].summary, "New country RU")
        self.assertEqual(run(eng, st, [conn(1000 + 7300, "192.168.0.6", "5.5.5.5", 443)]), [])

    def test_bad_rule_does_not_stop_ingest(self):
        eng, st, *_ = make()
        boom = type("Boom", (), {"name": "boom", "on_event": lambda self, e: 1 / 0,
                                 "gc": lambda self, now: None})()
        eng.rules.insert(0, boom)
        a = run(eng, st, [fail(1000 + i, "9.9.9.9") for i in range(10)])
        self.assertTrue(a)
        self.assertIn("boom", eng.errors)


if __name__ == "__main__":
    unittest.main()
