from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from torsite import drover
from torsite.config import Settings


def fake_pe(path: Path, machine: int = 0x8664) -> None:
    data = bytearray(512)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x84, machine)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class DroverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.payload = self.base / "discord-drover"
        fake_pe(self.payload / "version.dll")
        (self.payload / "drover-packet.bin").write_bytes(b"packet")
        self.app_dir = self.base / "apps" / "Discord Rust"
        self.app = self.app_dir / "DiscordDevelopment.exe"
        fake_pe(self.app)
        self.settings = Settings(
            antitor_path=str(self.base / "AntiTor.exe"),
            drover_dir=str(self.payload),
            tor_host="127.0.0.1",
            tor_port=9050,
            apps=[str(self.app)],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_find_payload_next_to_antitor(self) -> None:
        settings = Settings(antitor_path=str(self.base / "AntiTor.exe"))
        self.assertEqual(drover.find_drover_dir(settings), self.payload.resolve())

    def test_install_and_uninstall(self) -> None:
        result = drover.install_hook(str(self.app), self.settings)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(drover.hook_status(str(self.app)), "installed")
        self.assertTrue((self.app_dir / "version.dll").is_file())
        self.assertTrue((self.app_dir / "drover-packet.bin").is_file())
        ini = (self.app_dir / "drover.ini").read_text(encoding="utf-8")
        self.assertIn("socks5://127.0.0.1:9050", ini)
        marker = json.loads(
            (self.app_dir / drover.MARKER_NAME).read_text(encoding="utf-8")
        )
        self.assertEqual(marker["app"], str(self.app.resolve()))
        self.assertTrue(marker["version_sha256"])

        result = drover.uninstall_hook(str(self.app))
        self.assertTrue(result.ok, result.message)
        self.assertEqual(drover.hook_status(str(self.app)), "not_installed")
        self.assertFalse((self.app_dir / "version.dll").exists())
        self.assertFalse((self.app_dir / "drover.ini").exists())
        self.assertFalse((self.app_dir / "drover-packet.bin").exists())
        self.assertFalse((self.app_dir / drover.MARKER_NAME).exists())

    def test_existing_files_are_backed_up_and_restored(self) -> None:
        original_version = b"original version.dll"
        original_ini = b"original ini"
        (self.app_dir / "version.dll").write_bytes(original_version)
        (self.app_dir / "drover.ini").write_bytes(original_ini)

        result = drover.install_hook(str(self.app), self.settings)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(
            (self.app_dir / ("version.dll" + drover.BACKUP_SUFFIX)).read_bytes(),
            original_version,
        )
        self.assertTrue((self.app_dir / "version.dll").read_bytes() != original_version)

        result = drover.uninstall_hook(str(self.app))
        self.assertTrue(result.ok, result.message)
        self.assertEqual((self.app_dir / "version.dll").read_bytes(), original_version)
        self.assertEqual((self.app_dir / "drover.ini").read_bytes(), original_ini)
        self.assertFalse(
            (self.app_dir / ("version.dll" + drover.BACKUP_SUFFIX)).exists()
        )

    def test_rejects_32_bit_app(self) -> None:
        app32 = self.base / "x86" / "App32.exe"
        fake_pe(app32, machine=0x14C)
        result = drover.install_hook(str(app32), self.settings)
        self.assertFalse(result.ok)
        self.assertIn("32-бит", result.message)
        self.assertFalse((app32.parent / "version.dll").exists())

    def test_rejects_missing_payload(self) -> None:
        empty = self.base / "empty"
        settings = Settings(
            antitor_path=str(empty / "AntiTor.exe"),
            drover_dir=str(empty / "missing-drover"),
        )
        result = drover.install_hook(str(self.app), settings)
        self.assertFalse(result.ok)
        self.assertIn("discord-drover", result.message)

    def test_overwritten_version_is_not_deleted(self) -> None:
        self.assertTrue(drover.install_hook(str(self.app), self.settings).ok)
        (self.app_dir / "version.dll").write_bytes(b"updated by app")
        self.assertEqual(drover.hook_status(str(self.app)), "overwritten")

        result = drover.uninstall_hook(str(self.app))
        self.assertTrue(result.ok, result.message)
        self.assertEqual((self.app_dir / "version.dll").read_bytes(), b"updated by app")
        self.assertFalse((self.app_dir / "drover.ini").exists())
        self.assertFalse((self.app_dir / "drover-packet.bin").exists())
        self.assertFalse((self.app_dir / drover.MARKER_NAME).exists())

    def test_double_install_is_refused(self) -> None:
        self.assertTrue(drover.install_hook(str(self.app), self.settings).ok)
        second = drover.install_hook(str(self.app), self.settings)
        self.assertFalse(second.ok)
        self.assertIn("уже установлен", second.message)
        self.assertTrue(drover.uninstall_hook(str(self.app)).ok)


if __name__ == "__main__":
    unittest.main()
