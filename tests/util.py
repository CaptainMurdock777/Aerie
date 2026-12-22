import tempfile
from pathlib import Path

from aerie import config
from aerie.enrich import IOC, Nets
from aerie.guard import Guard
from aerie.rules.engine import Ctx, Engine
from aerie.store import Store

FIX = Path(__file__).parent / "fixtures"


class NoGeo:
    available = False

    def lookup(self, ip):
        return None


class FakeGeo:
    available = True

    def __init__(self, table):
        self.table = table

    def lookup(self, ip):
        cc = self.table.get(ip)
        return {"cc": cc} if cc else None


def make(rules=None, geo=None, ioc_domains=(), ioc_ips=()):
    tmp = Path(tempfile.mkdtemp(prefix="aerie-test-"))
    cfg = config.load(tmp / "none.toml")
    if rules:
        for k, v in rules.items():
            cfg["rules"][k].update(v)
    guard = Guard(tmp / "protected.json")
    store = Store(":memory:", guard=guard)
    (tmp / "ioc").mkdir()
    (tmp / "ioc" / "domains.txt").write_text("\n".join(ioc_domains) + "\n")
    (tmp / "ioc" / "ips.txt").write_text("\n".join(ioc_ips) + "\n")
    ctx = Ctx(cfg, store, Nets(cfg["network"]["local_nets"]), geo or NoGeo(), IOC(tmp / "ioc"))
    return Engine(ctx), store, guard, tmp


def run(engine, store, events):
    stored = store.insert_events(events)
    return [a for _, _, a in engine.process(stored)]
