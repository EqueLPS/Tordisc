from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from torsite import config
from torsite.config import SettingsStore


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SettingsStore(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_defaults(self) -> None:
        settings = self.store.load()
        self.assertEqual(settings.proxy_port, 18080)
        self.assertEqual(settings.pac_port, 18081)
        self.assertEqual(settings.tor_port, 9050)
        self.assertEqual(settings.sites, [])

    def test_roundtrip_normalizes_sites(self) -> None:
        settings = self.store.load()
        settings.sites = ["https://YouTube.com/watch?v=1", "youtube.com", "*.Example.org"]
        settings.tor_port = 9150
        settings.apply_system_proxy = False
        self.store.save(settings)

        loaded = self.store.load()
        self.assertEqual(loaded.sites, ["youtube.com", "*.example.org"])
        self.assertEqual(loaded.tor_port, 9150)
        self.assertFalse(loaded.apply_system_proxy)

    def test_apps_and_drover_dir_roundtrip(self) -> None:
        app_one = Path(self.tmp.name) / "one" / "App.exe"
        app_two = Path(self.tmp.name) / "two" / "Other.exe"
        drover_dir = Path(self.tmp.name) / "discord-drover"
        settings = self.store.load()
        settings.apps = [str(app_one), str(app_one).lower(), str(app_two)]
        settings.drover_dir = str(drover_dir)
        self.store.save(settings)

        loaded = self.store.load()
        self.assertEqual(loaded.apps, [str(app_one.resolve()), str(app_two.resolve())])
        self.assertEqual(loaded.drover_dir, str(drover_dir))

    def test_invalid_ports_fall_back(self) -> None:
        self.store.path.write_text(
            json.dumps(
                {
                    "proxy_port": 99999,
                    "pac_port": "nope",
                    "tor_port": -5,
                    "sites": ["Example.com", "bad"],
                }
            ),
            encoding="utf-8",
        )
        loaded = self.store.load()
        self.assertEqual(loaded.proxy_port, 18080)
        self.assertEqual(loaded.pac_port, 18081)
        self.assertEqual(loaded.tor_port, 9050)
        self.assertEqual(loaded.sites, ["example.com"])

    def test_equal_ports_are_separated(self) -> None:
        self.store.path.write_text(
            json.dumps({"proxy_port": 18080, "pac_port": 18080}), encoding="utf-8"
        )
        loaded = self.store.load()
        self.assertNotEqual(loaded.proxy_port, loaded.pac_port)

    def test_frozen_exe_uses_parent_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            dist.mkdir()
            (root / "TorSite.json").write_text("{}", encoding="utf-8")
            with mock.patch("torsite.config.app_dir", return_value=dist), \
                    mock.patch.object(config.sys, "frozen", True, create=True):
                self.assertEqual(config.data_dir(), root)

    def test_frozen_exe_prefers_own_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            dist.mkdir()
            (root / "TorSite.json").write_text("{}", encoding="utf-8")
            (dist / "TorSite.json").write_text("{}", encoding="utf-8")
            with mock.patch("torsite.config.app_dir", return_value=dist), \
                    mock.patch.object(config.sys, "frozen", True, create=True):
                self.assertEqual(config.data_dir(), dist)

    def test_frozen_exe_without_config_stays_next_to_exe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            with mock.patch("torsite.config.app_dir", return_value=dist), \
                    mock.patch.object(config.sys, "frozen", True, create=True):
                self.assertEqual(config.data_dir(), dist)


if __name__ == "__main__":
    unittest.main()
