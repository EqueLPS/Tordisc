from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from torsite import winproxy


class FakeKey:
    def __init__(self, store: dict[str, tuple[object, int]]) -> None:
        self.store = store

    def __enter__(self) -> "FakeKey":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class FakeWinReg:
    HKEY_CURRENT_USER = object()
    KEY_READ = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1
    REG_EXPAND_SZ = 2
    REG_DWORD = 4

    def __init__(self) -> None:
        self.store: dict[str, tuple[object, int]] = {}

    def OpenKey(self, root: object, path: str, reserved: int, access: int) -> FakeKey:
        return FakeKey(self.store)

    def CreateKeyEx(self, root: object, path: str, reserved: int, access: int) -> FakeKey:
        return FakeKey(self.store)

    def QueryValueEx(self, key: FakeKey, name: str) -> tuple[object, int]:
        if name not in key.store:
            raise FileNotFoundError(name)
        return key.store[name]

    def SetValueEx(self, key: FakeKey, name: str, reserved: int, kind: int, value: object) -> None:
        key.store[name] = (value, kind)

    def DeleteValue(self, key: FakeKey, name: str) -> None:
        if name not in key.store:
            raise FileNotFoundError(name)
        del key.store[name]


class WindowsProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = FakeWinReg()
        self.original_winreg = winproxy._winreg
        self.original_notify = winproxy._notify_windows
        winproxy._winreg = lambda: self.reg  # type: ignore[assignment]
        winproxy._notify_windows = lambda: None  # type: ignore[assignment]
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.backup = base / "backup.json"
        self.applied = base / "applied.json"

    def tearDown(self) -> None:
        winproxy._winreg = self.original_winreg  # type: ignore[assignment]
        winproxy._notify_windows = self.original_notify  # type: ignore[assignment]
        self.tmp.cleanup()

    def _seed_original(self) -> None:
        self.reg.store = {
            "AutoConfigURL": ("http://old.example/pac", winproxy._winreg().REG_SZ),
            "ProxyEnable": (1, winproxy._winreg().REG_DWORD),
            "ProxyServer": ("old:3128", winproxy._winreg().REG_SZ),
            "ProxyOverride": ("<local>", winproxy._winreg().REG_SZ),
        }

    def test_apply_and_restore(self) -> None:
        self._seed_original()
        url = "http://127.0.0.1:18081/proxy.pac?v=1"
        winproxy.apply_pac(url, self.backup, self.applied)
        self.assertEqual(winproxy.read_autoconfig_url(), url)
        self.assertTrue(self.backup.exists())
        self.assertTrue(self.applied.exists())
        self.assertTrue(winproxy.is_applied(self.backup, self.applied))

        self.assertTrue(winproxy.restore(self.backup, self.applied))
        self.assertEqual(winproxy.read_autoconfig_url(), "http://old.example/pac")
        self.assertEqual(self.reg.store["ProxyEnable"], (1, self.reg.REG_DWORD))
        self.assertEqual(self.reg.store["ProxyServer"], ("old:3128", self.reg.REG_SZ))
        self.assertFalse(self.backup.exists())
        self.assertFalse(self.applied.exists())
        self.assertFalse(winproxy.is_applied(self.backup, self.applied))

    def test_restore_removes_value_that_did_not_exist(self) -> None:
        self.reg.store = {}
        winproxy.apply_pac("http://127.0.0.1:18081/proxy.pac", self.backup, self.applied)
        self.assertTrue(winproxy.restore(self.backup, self.applied))
        self.assertNotIn("AutoConfigURL", self.reg.store)

    def test_does_not_clobber_external_change(self) -> None:
        self._seed_original()
        winproxy.apply_pac("http://127.0.0.1:18081/proxy.pac", self.backup, self.applied)
        self.reg.store["AutoConfigURL"] = ("http://someone-else/pac", self.reg.REG_SZ)

        with self.assertRaises(winproxy.WindowsProxyError):
            winproxy.restore(self.backup, self.applied)

        self.assertEqual(winproxy.read_autoconfig_url(), "http://someone-else/pac")
        self.assertFalse(self.backup.exists())
        self.assertFalse(self.applied.exists())

    def test_restore_without_backup_deletes_our_pac(self) -> None:
        self.reg.store = {
            "AutoConfigURL": ("http://127.0.0.1:18081/proxy.pac", self.reg.REG_SZ)
        }
        self.assertTrue(
            winproxy.restore(
                self.backup,
                self.applied,
                expected_pac_url="http://127.0.0.1:18081/proxy.pac",
            )
        )
        self.assertNotIn("AutoConfigURL", self.reg.store)


if __name__ == "__main__":
    unittest.main()
