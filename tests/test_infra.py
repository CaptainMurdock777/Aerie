import os
import tempfile
import unittest
from pathlib import Path

from aerie.events import PROTECTED
from aerie.guard import Guard
from aerie.hoststate import parse_ss_estab, parse_ss_listen
from aerie.protected import ProtectedWatch
from aerie.store import Store
from aerie.tailer import FileTail


class TestTail(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.f = self.d / "x.log"
        self.st = Store(":memory:")

    def test_resume_partial_rotate_truncate(self):
        self.f.write_text("old\n")
        t = FileTail("x", str(self.f), self.st, start_at_end=True)
        self.assertEqual(t.poll(), [])                       # starts at end
        with open(self.f, "a") as fh:
            fh.write("a\nb")
        self.assertEqual(t.poll(), ["a\n"])                  # partial 'b' held
        with open(self.f, "a") as fh:
            fh.write("c\n")
        self.assertEqual(t.poll(), ["bc\n"])
        # restart resumes from cursor
        with open(self.f, "a") as fh:
            fh.write("d\n")
        t2 = FileTail("x", str(self.f), self.st)
        self.assertEqual(t2.poll(), ["d\n"])
        # rotation: rename + new file
        with open(self.f, "a") as fh:
            fh.write("e\n")
        os.rename(self.f, self.d / "x.log.1")
        self.f.write_text("f\n")
        self.assertEqual(t2.poll(), ["e\n"])
        self.assertEqual(t2.poll(), ["f\n"])
        # truncation
        self.f.write_text("")
        t2.poll()
        self.f.write_text("g\n")
        self.assertEqual(t2.poll(), ["g\n"])

    def test_missing(self):
        t = FileTail("m", str(self.d / "nope"), self.st)
        self.assertEqual(t.poll(), [])
        self.assertEqual(t.error, "missing")


class TestProtectedWatch(unittest.TestCase):
    def test_up_down_and_one_word(self):
        d = Path(tempfile.mkdtemp())
        g = Guard(d / "p.json")
        st = Store(":memory:", guard=g)
        arp = d / "arp"
        hdr = "IP address       HW type     Flags       HW address            Mask     Device\n"
        arp.write_text(hdr)
        w = ProtectedWatch(g, st, offline_after=60, arp_path=str(arp))
        self.assertIsNone(w.check(1000))                     # not configured
        g.add_device(ip="192.168.50.10")
        self.assertIsNone(w.check(1000))                     # never seen: no claim
        arp.write_text(hdr + "192.168.50.10    0x1         0x2         aa:bb:cc:00:11:22     *        eth1\n")
        self.assertIsNone(w.check(1010))
        self.assertEqual(w.state(), "up")
        arp.write_text(hdr)
        self.assertIsNone(w.check(1050))
        a = w.check(1100)
        self.assertEqual((a.severity, a.summary), (PROTECTED, "PROTECTED offline"))
        self.assertIsNone(a.src_ip)
        self.assertEqual(w.state(), "down")
        self.assertIsNone(w.check(1200))                     # no repeat
        # incomplete ARP entry (flags 0x0) is not presence
        arp.write_text(hdr + "192.168.50.10    0x1         0x0         00:00:00:00:00:00     *        eth1\n")
        w.check(1300)
        self.assertEqual(w.state(), "down")


class TestHostParse(unittest.TestCase):
    def test_ss(self):
        listen = parse_ss_listen([
            'tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))',
            'tcp   LISTEN 0      4096            [::]:8080          [::]:*',
            'udp   UNCONN 0      0     127.0.0.53%lo:53         0.0.0.0:*',
            'udp   UNCONN 0      0     [fe80::1:2:3:4]%eth0:123  [::]:*',
        ])
        self.assertEqual(listen[0], {"proto": "tcp", "addr": "0.0.0.0", "port": 22,
                                     "proc": "sshd", "pid": 812})
        self.assertEqual((listen[1]["addr"], listen[1]["port"]), ("::", 8080))
        self.assertEqual(listen[2]["addr"], "127.0.0.53")
        self.assertEqual(listen[3]["addr"], "fe80::1:2:3:4")
        est = parse_ss_estab([
            '0      0      192.168.0.70:22    100.64.0.20:50123 users:(("sshd",pid=9,fd=4))'])
        self.assertEqual((est[0]["raddr"], est[0]["rport"], est[0]["proc"]),
                         ("100.64.0.20", 50123, "sshd"))


if __name__ == "__main__":
    unittest.main()
