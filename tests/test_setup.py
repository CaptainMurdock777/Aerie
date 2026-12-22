import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aerie import config, setup


class SetupTest(unittest.TestCase):
    def test_unit_points_at_this_checkout(self):
        text = setup.unit_text()
        self.assertIn(f"ExecStart={setup.ROOT / 'scripts' / 'soc'} run", text)
        self.assertNotIn("/path/to/aerie", text)

    def test_install_and_remove_service(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": d}), \
                mock.patch("aerie.setup.subprocess.run") as run:
            p = setup.install_service(start=False)
            self.assertEqual(p, Path(d) / "systemd/user/aerie-ingest.service")
            self.assertIn("scripts/soc run", p.read_text())
            self.assertTrue(setup.remove_service())
            self.assertFalse(p.exists())
            self.assertFalse(any("sudo" in c.args[0] for c in run.call_args_list))

    def test_check_reports_without_root(self):
        rows = setup.check(config.Config(config._merge(config.DEFAULTS, {})))
        self.assertTrue(all(len(r) == 3 for r in rows))
        self.assertTrue(rows[0][1].startswith("Python"))


class ZeekDirTest(unittest.TestCase):
    def test_first_existing_dir_wins(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(config, "ZEEK_DIRS", ("/nonexistent/zeek", d)):
                self.assertEqual(config.find_zeek_dir(), d)
            with mock.patch.object(config, "ZEEK_DIRS", ("/nonexistent/a", "/nonexistent/b")):
                self.assertEqual(config.find_zeek_dir(), "/nonexistent/a")

    def test_set_path_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.toml"
            p.write_text('[sources]\nzeek_dir = "/srv/zeek/current"\n')
            self.assertEqual(config.load(p)["sources"]["zeek_dir"], "/srv/zeek/current")


if __name__ == "__main__":
    unittest.main()
