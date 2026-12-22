import json
import os
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from aerie import router
from aerie.names import NameBook

from .util import make

Dev = namedtuple("Dev", "name ip mac type signal allow_or_block")
GW = ("192.168.0.1", "94:a6:7e:00:00:01")
LOGIN = {"host": GW[0], "mac": GW[1], "password": "s3cret&<x>"}


class Gateway:
    def __init__(self, cur=GW, trusted=True):
        self.cur, self.trusted = cur, trusted

    def current(self):
        return self.cur

    def is_trusted(self, cur):
        return self.trusted


class Fake:
    ok = True
    made = 0

    def __init__(self, host, password):
        Fake.made += 1

    def login(self): return self.ok
    def get_info(self): return {"ModelName": "TestRouter", "SerialNumber": "SECRET-SERIAL"}
    def get_block_device_enable_status(self): return False
    def get_attached_devices(self):
        return [Dev("KITCHEN", "192.168.0.50", "AA:00:00:00:00:01", "wireless", 70, "Allow"),
                Dev(None, "192.168.0.51", "AC:00:00:11:22:33", "wired", 100, "Allow")]


class TestRouter(unittest.TestCase):
    def test_password_only_to_trusted_router(self):
        for gw in (Gateway(None), Gateway(("192.168.0.1", "de:ad:be:ef:00:01")),
                   Gateway(("10.0.0.1", GW[1])), Gateway(trusted=False)):
            Fake.made = 0
            with self.assertRaises(router.RouterError):
                router.fetch(gw, LOGIN, client=Fake)
            self.assertEqual(Fake.made, 0)

    def test_fetch_remember_names(self):
        _, st, guard, _ = make()
        guard.add_device(mac="ac:00:00:11:22:33")
        r = router.fetch(Gateway(), LOGIN, client=Fake)
        self.assertNotIn("SECRET-SERIAL", json.dumps(r))
        r = router.remember(st, guard, r)
        self.assertEqual([d["ip"] for d in r["devices"]], ["192.168.0.50"])     # PROTECTED left out
        from aerie.enrich import Nets
        nb = NameBook(st, guard, Nets(["192.168.0.0/16"]), oui={})
        nb.observe_router(r["devices"], 1.0)
        self.assertEqual(nb.devices["aa:00:00:00:00:01"]["hostname"], "KITCHEN")
        nb._device("aa:00:00:00:00:01", 2.0, None, "echo", "dhcp")
        nb.observe_router(r["devices"], 3.0)
        self.assertEqual(nb.devices["aa:00:00:00:00:01"]["hostname"], "echo")
        bad = router.remember(st, guard, {"ok": False, "error": "busy"})
        self.assertEqual((bad["ok"], len(bad["devices"])), (False, 1))          # last list kept

    def test_login_file(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tempfile.mkdtemp()}):
            self.assertIsNone(router.load_login())
            router.save_login(LOGIN["host"], LOGIN["mac"], LOGIN["password"])
            self.assertEqual(router._path().stat().st_mode & 0o777, 0o600)
            self.assertEqual(router.load_login(), LOGIN)
            self.assertTrue(router.forget_login())
            self.assertIsNone(router.load_login())

    def test_changes_are_impossible(self):
        try:
            c = router._client("192.0.2.1", LOGIN["password"])
        except router.RouterError:
            self.skipTest("pynetgear not installed")
        sent = []
        c._post_request = lambda headers, message: sent.append(headers)
        for call in (lambda: c.allow_block_device("aa:bb:cc:dd:ee:ff"), c.reboot, c.update_new_firmware,
                     lambda: c.set_block_device_enable(True), lambda: c.enable_parental_control(True),
                     lambda: c.enable_traffic_meter(True), c.set_speed_test_start,
                     lambda: c.set_2g_guest_access_enabled(True)):
            with self.assertRaises(PermissionError):
                call()
        self.assertEqual(sent, [])


if __name__ == "__main__":
    unittest.main()
