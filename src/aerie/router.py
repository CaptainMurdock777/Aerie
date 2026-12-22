"""Read-only view of the home router. Netgear routers only for now (their SOAP
API, via Debian's python3-pynetgear); with another brand the login fails and says so.

Nothing is routed through this computer: Aerie asks the router for its device
list every few minutes, the way Netgear's own app does.

READ-ONLY IS ENFORCED HERE. The library can also block devices, change settings,
reboot the router and flash firmware. ``READS`` is the complete list of requests
Aerie can send; anything else raises before a packet leaves this machine.

The password goes only to the router the user trusted: same IP and same hardware
address as before. On another network, or if something impersonates the router,
it is not sent. It is kept in ~/.config/aerie/router.json, readable only by this
user account.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from xml.sax.saxutils import escape

from . import config

log = logging.getLogger("aerie.router")
KV = "router"
EVERY, MAX_BACKOFF = 300, 3600
READS = frozenset({
    ("DeviceConfig:1", "SOAPLogin"), ("ParentalControl:1", "Authenticate"),   # log in
    ("DeviceInfo:1", "GetInfo"), ("DeviceInfo:1", "GetAttachDevice"),
    ("DeviceConfig:1", "GetBlockDeviceEnableStatus"),
})


class RouterError(Exception):
    """Message is safe to show to the user; never contains the password."""


def _client(host: str, password: str):
    try:
        import requests
        from pynetgear import Netgear
    except ImportError:
        raise RouterError("python3-pynetgear is not installed") from None
    # The library logs raw router replies on errors; keep those out of the journal.
    logging.getLogger("pynetgear").setLevel(logging.CRITICAL + 1)

    class ReadOnly(Netgear):
        def _make_request(self, service, method, *a, **kw):
            if (service, method) not in READS:
                raise PermissionError(f"refused: {method} is not a read-only request")
            return super()._make_request(service, method, *a, **kw)

        def _post_request(self, headers, message):
            with requests.Session() as s:
                s.trust_env = False                   # no proxies
                return s.post(self.soap_url, headers=headers, data=message, timeout=15,
                              allow_redirects=False)  # the password stays with this host

    return ReadOnly(password=escape(password), host=host, port=80)


def _path():
    return config.config_dir() / "router.json"


def load_login() -> dict | None:
    try:
        d = json.loads(_path().read_text())
        return d if d.get("host") and d.get("mac") and d.get("password") else None
    except (OSError, ValueError, AttributeError):
        return None


def save_login(host: str, mac: str, password: str) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"host": host, "mac": mac, "password": password}, f)
    os.replace(tmp, p)


def forget_login() -> bool:
    try:
        _path().unlink()
        return True
    except FileNotFoundError:
        return False


def fetch(gateway, login: dict, client=_client) -> dict:
    """One read. ``gateway`` is a rules.safety.GatewayWatch."""
    cur = gateway.current()
    if not cur:
        raise RouterError("router not found on this network")
    if cur != (login["host"], login["mac"]) or not gateway.is_trusted(cur):
        raise RouterError("this is not the router you connected before; password not sent")
    c = client(login["host"], login["password"])
    if not c.login():
        raise RouterError("the router did not accept the login (wrong password, busy, "
                          "or not a Netgear router: only Netgear is supported for now)")
    info = c.get_info() or {}
    devs = c.get_attached_devices()
    if devs is None:
        raise RouterError("logged in, but the router did not give its device list")
    return {"ts": time.time(), "ok": True, "error": None, "host": login["host"],
            "model": info.get("ModelName"), "firmware": info.get("Firmwareversion"),
            "access_control": c.get_block_device_enable_status(),
            "devices": [{"name": d.name, "ip": d.ip, "mac": (d.mac or "").lower() or None,
                         "link": d.type, "signal": d.signal, "access": d.allow_or_block}
                        for d in devs]}


def remember(store, guard, result: dict) -> dict:
    """Save the latest view. PROTECTED devices are left out."""
    r = dict(result)
    if r.get("ok"):
        r["devices"] = [d for d in r["devices"] if not guard.involves_protected(d["ip"], d["mac"])]
    else:                                     # keep the last good list, marked with the error
        old = json.loads(store.kv_get(KV) or "{}")
        r = {**old, "ok": False, "error": r["error"], "tried": time.time()}
    store.kv_set(KV, json.dumps(r))
    return r


class RouterWatch(threading.Thread):
    """Background reader for the collector, so a slow router never delays ingest.
    After a failure it waits longer each time rather than hammering the router."""

    def __init__(self, gateway, every: float = EVERY):
        super().__init__(daemon=True, name="aerie-router")
        self.gateway, self.every = gateway, every
        self._stop_ev, self._lock, self._result = threading.Event(), threading.Lock(), None

    def take(self) -> dict | None:
        with self._lock:
            r, self._result = self._result, None
        return r

    def stop(self):
        self._stop_ev.set()

    def run(self):
        wait, due, seen = self.every, 0.0, None
        while not self._stop_ev.wait(5):
            login = load_login()
            if login != seen:                 # connected, changed or forgotten
                seen, wait, due = login, self.every, 0.0
            if not login or time.monotonic() < due:
                continue
            try:
                r, wait = fetch(self.gateway, login), self.every
            except RouterError as ex:
                r, wait = {"ok": False, "error": str(ex)}, min(wait * 2, MAX_BACKOFF)
            except Exception as ex:           # noqa: BLE001 - odd router replies
                r, wait = {"ok": False, "error": f"unexpected reply ({type(ex).__name__})"}, \
                    min(wait * 2, MAX_BACKOFF)
            due = time.monotonic() + wait
            with self._lock:
                self._result = r
