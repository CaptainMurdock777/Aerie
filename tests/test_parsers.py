import unittest

from aerie.events import CRITICAL, HIGH, WARNING
from aerie.parsers import fail2ban, suricata
from aerie.parsers.syslog import auth_event, split_journal, split_line, syslog_event
from aerie.parsers.zeek import ZeekParser

from .util import FIX


class TestSuricata(unittest.TestCase):
    def setUp(self):
        self.ev = [suricata.parse_line(l) for l in (FIX / "eve.json").read_text().splitlines()]

    def test_kinds(self):
        kinds = [e.kind if e else None for e in self.ev]
        self.assertEqual(kinds, ["alert", "dns", None, "tls", "http", "flow", None, None])

    def test_alert(self):
        a = self.ev[0]
        self.assertEqual(a.severity, HIGH)
        self.assertEqual(a.data["mitre"], "T1046")
        self.assertEqual((a.src_ip, a.dst_port), ("203.0.113.9", 22))
        self.assertNotIn("payload", a.data)
        self.assertAlmostEqual(a.ts, 1796637600.123456, places=3)

    def test_tls_ja3_flattened(self):
        self.assertEqual(self.ev[3].data["ja3"], "abc")

    def test_dns_query(self):
        self.assertEqual(self.ev[1].data["query"], "example.com")


class TestZeek(unittest.TestCase):
    def test_conn_tsv(self):
        p = ZeekParser("conn")
        ev = [p.feed(l) for l in (FIX / "zeek" / "conn.log").read_text().splitlines()]
        ev = [e for e in ev if e]
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].data["state"], "SF")
        self.assertEqual(ev[0].dst_port, 22)
        self.assertNotIn("orig_bytes", ev[1].data)   # "-" dropped

    def test_conn_tsv_resumed_mid_file(self):
        # After a restart the tail starts past the #fields line.
        path = FIX / "zeek" / "conn.log"
        data = [l for l in path.read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual([e for e in map(ZeekParser("conn").feed, data) if e], [])
        ev = [e for e in map(ZeekParser("conn", str(path)).feed, data) if e]
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0].dst_port, 22)

    def test_dns_json(self):
        p = ZeekParser("dns")
        e = p.feed((FIX / "zeek" / "dns.json").read_text())
        self.assertEqual(e.kind, "dns")
        self.assertEqual(e.data["qtype"], "TXT")

    def test_notice(self):
        p = ZeekParser("notice")
        ev = [p.feed(l) for l in (FIX / "zeek" / "notice.log").read_text().splitlines()]
        ev = [e for e in ev if e]
        self.assertEqual(ev[0].src_ip, "198.51.100.7")
        self.assertEqual(ev[0].severity, HIGH)

    def test_garbage(self):
        p = ZeekParser("conn")
        self.assertIsNone(p.feed("1\t2\t3"))      # no header yet


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.ev = []
        for l in (FIX / "auth.log").read_text().splitlines():
            p = split_line(l, now=1796637600 + 86400)
            self.ev.append(auth_event(p[0], p[2], p[3]) if p else None)

    def test_kinds(self):
        self.assertEqual([e.kind if e else None for e in self.ev],
                         ["ssh_fail", "ssh_fail", "ssh_invalid", "ssh_ok", "ssh_fail",
                          "sudo", "sudo_fail", None])

    def test_fields(self):
        self.assertEqual(self.ev[1].data["user"], "admin")
        self.assertTrue(self.ev[1].data["invalid_user"])
        self.assertEqual(self.ev[3].src_ip, "100.64.0.10")
        self.assertEqual(self.ev[5].data["runas"], "root")
        self.assertEqual(self.ev[6].severity, WARNING)

    def test_journal(self):
        line = ('{"__REALTIME_TIMESTAMP":"1796637600000000","SYSLOG_IDENTIFIER":"sshd",'
                '"MESSAGE":"Failed password for root from 1.2.3.4 port 5 ssh2","PRIORITY":"6"}')
        ts, host, prog, msg, pri = split_journal(line)
        e = auth_event(ts, prog, msg)
        self.assertEqual((e.kind, e.src_ip), ("ssh_fail", "1.2.3.4"))

    def test_syslog_filter(self):
        self.assertIsNone(syslog_event(0, "h", "x", "all good", 6))
        self.assertEqual(syslog_event(0, "h", "kernel", "oops", 2).severity, HIGH)
        self.assertIsNotNone(syslog_event(0, "h", "x", "disk error on sda"))
        self.assertIsNone(syslog_event(0, "h", "x", "started thing"))


class TestFail2ban(unittest.TestCase):
    def test_parse(self):
        ev = [fail2ban.parse_line(l) for l in (FIX / "fail2ban.log").read_text().splitlines()]
        self.assertIsNone(ev[0])
        self.assertEqual((ev[1].kind, ev[1].src_ip, ev[1].data["jail"]),
                         ("ban", "203.0.113.9", "sshd"))
        self.assertEqual(ev[2].kind, "unban")


if __name__ == "__main__":
    unittest.main()
