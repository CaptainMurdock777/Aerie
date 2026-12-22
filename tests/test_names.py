import tempfile
import unittest
from pathlib import Path

from aerie.enrich import Nets
from aerie.guard import Guard
from aerie.names import NameBook, is_random_mac, mdns_hostname, name_map, set_label, short_vendor
from aerie.parsers.zeek import ZeekParser
from aerie.store import Store

DHCP_TSV = [
    "#separator \\x09",
    "#fields\tts\tuids\tclient_addr\tserver_addr\tmac\thost_name\tclient_fqdn\tdomain\t"
    "requested_addr\tassigned_addr\tlease_time\tclient_message\tserver_message\tmsg_types\tduration",
    "1796868006.8\tC1\t-\t192.168.0.1\t10:3d:0a:00:00:31\tLivingRoomTV\t-\t-\t-\t192.168.0.31\t"
    "86400.0\t-\t-\tREQUEST,ACK\t0.01",
]


class TestNames(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        arp = d / "arp"
        arp.write_text("IP address HW type Flags HW address Mask Device\n"
                       "192.168.0.1 0x1 0x2 94:a6:7e:00:00:01 * wlan0\n"
                       "192.168.0.50 0x1 0x2 aa:bb:cc:00:11:22 * wlan0\n"
                       "192.168.0.60 0x1 0x2 70:66:2a:00:00:60 * wlan0\n")
        route = d / "route"
        route.write_text("Iface\tDestination\tGateway\tFlags\n"
                         "wlan0\t00000000\t0100A8C0\t0003\n")
        self.guard = Guard(d / "protected.json")
        self.guard.add_device(ip="192.168.0.50", mac="aa:bb:cc:00:11:22")
        self.st = Store(":memory:", guard=self.guard)
        oui = {"94a67e": "NETGEAR", "103d0a": "Hui Zhou Gaoshengda Technology Co.,LTD",
               "70662a": "Sony Interactive Entertainment Inc."}
        self.nb = NameBook(self.st, self.guard, Nets(["192.168.0.0/16"]), oui=oui,
                           arp_path=str(arp), route_path=str(route))

    def test_dhcp_parser_and_names(self):
        p = ZeekParser("dhcp")
        evs = [e for e in (p.feed(l) for l in DHCP_TSV) if e]
        self.assertEqual(len(evs), 1)
        self.assertEqual((evs[0].kind, evs[0].src_ip, evs[0].data["host_name"]),
                         ("dhcp", "192.168.0.31", "LivingRoomTV"))
        self.nb.observe(evs)
        self.nb.poll_arp()
        nm = name_map(self.st, self.guard)
        self.assertEqual(nm["192.168.0.31"]["name"], "LivingRoomTV")
        self.assertEqual(nm["192.168.0.31"]["vendor"], "Hui Zhou Gaoshengda")
        self.assertEqual(nm["192.168.0.1"]["name"], "router (gateway)")
        self.assertEqual(nm["192.168.0.60"]["name"], "PlayStation")
        self.assertEqual(nm["224.0.0.251"]["name"], "mDNS (multicast)")

    def test_protected_never_named(self):
        self.nb.poll_arp()
        self.nb.observe([{"kind": "dhcp", "ts": 1.0, "src_ip": "192.168.0.50",
                          "data": {"mac": "aa:bb:cc:00:11:22", "host_name": "monitor"}}])
        nm = name_map(self.st, self.guard)
        self.assertNotIn("192.168.0.50", nm)
        rows = self.st.db.execute("SELECT * FROM devices WHERE mac = 'aa:bb:cc:00:11:22'").fetchall()
        self.assertEqual(rows, [])
        with self.assertRaises(PermissionError):
            set_label(self.st, self.guard, "192.168.0.50", "laptop")

    def test_web_names_and_precedence(self):
        self.nb.observe([
            {"kind": "dns", "ts": 1.0, "data": {"query": "example.com", "rcode": "NOERROR",
                                                "answers": "cdn.example.net,93.184.216.34"}},
            {"kind": "tls", "ts": 2.0, "dst_ip": "93.184.216.34", "data": {"sni": "www.example.com"}},
            {"kind": "dns", "ts": 3.0, "data": {"query": "other.com", "answers": ["93.184.216.34"]}},
            {"kind": "conn", "ts": 4.0, "dst_ip": "93.184.216.53", "dst_port": 53, "data": {}},
        ])
        nm = name_map(self.st, self.guard)
        self.assertEqual(nm["93.184.216.34"]["name"], "www.example.com")   # TLS beats later DNS
        self.assertEqual(nm["93.184.216.53"]["name"], "DNS server")

    def test_label_wins_and_follows_mac(self):
        self.nb.observe([{"kind": "dhcp", "ts": 1.0, "src_ip": "192.168.0.31",
                          "data": {"mac": "10:3d:0a:00:00:31", "host_name": "LivingRoomTV"}}])
        key = set_label(self.st, self.guard, "192.168.0.31", "Living room TV")
        self.assertEqual(key, "mac:10:3d:0a:00:00:31")
        # the TV gets a new address from DHCP: the name follows it
        self.nb.observe([{"kind": "dhcp", "ts": 2.0, "src_ip": "192.168.0.44",
                          "data": {"mac": "10:3d:0a:00:00:31", "host_name": "LivingRoomTV"}}])
        nm = name_map(self.st, self.guard)
        self.assertEqual(nm["192.168.0.44"]["name"], "Living room TV")
        self.assertNotIn("192.168.0.31", nm)

    def test_helpers(self):
        self.assertTrue(is_random_mac("c6:00:00:00:00:43"))
        self.assertFalse(is_random_mac("10:3d:0a:00:00:31"))
        self.assertEqual(short_vendor("FUNAI ELECTRIC CO., LTD"), "Funai")
        self.assertEqual(mdns_hostname("Kitchen-Speaker.local"), "Kitchen-Speaker")
        self.assertIsNone(mdns_hostname("x._airplay._tcp.local"))
        self.assertIsNone(mdns_hostname("ef23ed29dcb6.local"))
        self.assertIsNone(mdns_hostname("none-2.local"))


if __name__ == "__main__":
    unittest.main()
