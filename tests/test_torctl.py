from __future__ import annotations

import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from torsite import torctl


class TorCtlTests(unittest.TestCase):
    def test_configured_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "AntiTor.exe"
            exe.write_bytes(b"MZ")
            found = torctl.find_antitor(str(exe))
            self.assertIsNotNone(found)
            self.assertEqual(Path(found).resolve(), exe.resolve())

    def test_walk_finds_nested_exe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "Tor-Portable"
            nested.mkdir()
            exe = nested / "AntiTor.exe"
            exe.write_bytes(b"MZ")
            found = list(torctl._walk_limited(root))
            self.assertIn(exe.resolve(), [path.resolve() for path in found])

    def test_port_checks(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        port = server.getsockname()[1]
        try:
            self.assertTrue(torctl.is_port_open("127.0.0.1", port, timeout=1.0))
            self.assertTrue(torctl.wait_for_port("127.0.0.1", port, timeout=2.0))
        finally:
            server.close()
        self.assertFalse(torctl.is_port_open("127.0.0.1", port, timeout=0.2))

    def test_launch_uses_exe_directory_as_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "AntiTor.exe"
            exe.write_bytes(b"MZ")
            with mock.patch("torsite.torctl.subprocess.Popen") as popen:
                popen.return_value = object()
                torctl.launch_antitor(str(exe))
                popen.assert_called_once()
                args, kwargs = popen.call_args
                self.assertEqual(args[0], [str(exe)])
                self.assertEqual(kwargs["cwd"], str(exe.parent))

    def test_launch_missing_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            torctl.launch_antitor(str(Path(tempfile.gettempdir()) / "definitely-missing-AntiTor.exe"))


if __name__ == "__main__":
    unittest.main()
