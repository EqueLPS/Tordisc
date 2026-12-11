from __future__ import annotations

import asyncio
import json
import socket
import struct
import unittest

from torsite.pacserver import PacServer
from torsite.proxy import HttpProxy
from torsite.rules import (
    RuleBook,
    build_pac,
    host_matches,
    normalize_site,
    open_url_for,
    parse_site_list,
)


async def _relay(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    other_reader: asyncio.StreamReader,
    other_writer: asyncio.StreamWriter,
) -> None:
    async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                dst.close()
            except OSError:
                pass

    tasks = [
        asyncio.create_task(pump(reader, other_writer)),
        asyncio.create_task(pump(other_reader, writer)),
    ]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


class FakeSocksServer:
    def __init__(self, echo_port: int, http_port: int) -> None:
        self.echo_port = echo_port
        self.http_port = http_port
        self.requests: list[tuple[str, int]] = []
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return int(self.server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            greeting = await reader.readexactly(2)
            if greeting[0] != 5:
                return
            await reader.readexactly(greeting[1])
            writer.write(b"\x05\x00")
            await writer.drain()

            head = await reader.readexactly(4)
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode("ascii")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            self.requests.append((host, port))

            backend_port = self.echo_port if port == 443 else self.http_port
            other_reader, other_writer = await asyncio.open_connection("127.0.0.1", backend_port)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await _relay(reader, writer, other_reader, other_writer)
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass


class PlainRulesTests(unittest.TestCase):
    def test_normalize(self) -> None:
        cases = {
            "Example.COM": "example.com",
            "https://WWW.Example.com/path?q=1#x": "www.example.com",
            "user:pass@example.com:8443/x": "example.com",
            "*.Example.com": "*.example.com",
            "https://*.example.com/x": "*.example.com",
            "пример.рф": "xn--e1afmkfd.xn--p1ai",
            "127.0.0.1:8080": "127.0.0.1",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalize_site(raw), expected)

    def test_invalid(self) -> None:
        for raw in ("", "   ", "exa mple.com", "-bad.com", "bad-.com", "*.127.0.0.1"):
            with self.subTest(raw=raw):
                self.assertIsNone(normalize_site(raw))

    def test_matching(self) -> None:
        self.assertTrue(host_matches("example.com", "example.com"))
        self.assertTrue(host_matches("example.com", "www.example.com"))
        self.assertFalse(host_matches("example.com", "notexample.com"))
        self.assertTrue(host_matches("*.example.com", "a.example.com"))
        self.assertFalse(host_matches("*.example.com", "example.com"))
        self.assertTrue(host_matches("127.0.0.1", "127.0.0.1"))
        self.assertFalse(host_matches("127.0.0.1", "1.127.0.0.1"))

    def test_parse_list(self) -> None:
        sites, rejected = parse_site_list(
            "youtube.com\nhttps://discord.com/channels # comment\nbad host!\nпример.рф"
        )
        self.assertEqual(sites, ["youtube.com", "discord.com", "xn--e1afmkfd.xn--p1ai"])
        self.assertEqual(rejected, ["bad", "host!"])

    def test_open_url(self) -> None:
        self.assertEqual(open_url_for("example.com"), "https://example.com/")
        self.assertEqual(open_url_for("*.example.com"), "https://example.com/")
        self.assertEqual(open_url_for("xn--e1afmkfd.xn--p1ai"), "https://пример.рф/")
        self.assertEqual(open_url_for("::1"), "https://[::1]/")

    def test_pac(self) -> None:
        script = build_pac(["example.com", "*.example.org"], "127.0.0.1", 18080)
        self.assertIn("PROXY 127.0.0.1:18080", script)
        self.assertIn("isPlainHostName", script)
        self.assertIn('host === "127.0.0.1"', script)
        self.assertIn('return "DIRECT"', script)
        self.assertNotIn("var rules", script)

    def test_pac_can_still_be_limited_to_listed_hosts(self) -> None:
        script = build_pac(
            ["example.com", "*.example.org"], "127.0.0.1", 18080, capture_all=False
        )
        self.assertIn("PROXY 127.0.0.1:18080", script)
        self.assertIn("*.example.org", script)
        self.assertIn("var rules", script)
        self.assertNotIn("isPlainHostName", script)


class ProxyFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.echo_server = await asyncio.start_server(self._echo, "127.0.0.1", 0)
        self.echo_port = int(self.echo_server.sockets[0].getsockname()[1])

        self.http_server = await asyncio.start_server(self._http, "127.0.0.1", 0)
        self.http_port = int(self.http_server.sockets[0].getsockname()[1])

        self.socks = FakeSocksServer(self.echo_port, self.http_port)
        socks_port = await self.socks.start()

        self.rules = RuleBook(["tor.test"])
        self.logs: list[tuple[str, str]] = []
        self.connections: list[tuple[str, int, str, float]] = []
        self.failures: list[tuple[str, int, str, str, float]] = []
        self.proxy = HttpProxy(
            self.rules, tor_host="127.0.0.1", tor_port=socks_port,
            log=lambda kind, message: self.logs.append((kind, message)),
            on_connection=lambda host, port, route, latency: self.connections.append(
                (host, port, route, latency)
            ),
            on_failure=lambda host, port, route, reason, elapsed: self.failures.append(
                (host, port, route, reason, elapsed)
            ),
        )
        await self.proxy.start("127.0.0.1", 0)

    async def asyncTearDown(self) -> None:
        await self.proxy.stop()
        await self.socks.stop()
        self.http_server.close()
        await self.http_server.wait_closed()
        self.echo_server.close()
        await self.echo_server.wait_closed()

    async def _echo(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    async def _http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b"hello from direct backend"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    async def test_connect_goes_through_tor(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(b"CONNECT tor.test:443 HTTP/1.1\r\nHost: tor.test:443\r\n\r\n")
        await writer.drain()
        status = await reader.readline()
        self.assertIn(b"200", status)
        await reader.readuntil(b"\r\n\r\n")

        writer.write(b"ping")
        await writer.drain()
        self.assertEqual(await reader.readexactly(4), b"ping")
        self.assertEqual(self.socks.requests, [("tor.test", 443)])
        self.assertIn(("tor", "tor.test:443"), self.logs)
        self.assertEqual(
            [(host, port, route) for host, port, route, _ in self.connections],
            [("tor.test", 443, "tor")],
        )
        self.assertGreaterEqual(self.connections[0][3], 0.0)

        writer.close()
        await writer.wait_closed()

    async def test_direct_route_skips_tor(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(
            f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.echo_port}\r\n\r\n".encode()
        )
        await writer.drain()
        status = await reader.readline()
        self.assertIn(b"200", status)
        await reader.readuntil(b"\r\n\r\n")

        writer.write(b"pong")
        await writer.drain()
        self.assertEqual(await reader.readexactly(4), b"pong")
        self.assertEqual(self.socks.requests, [])
        self.assertIn(("direct", f"127.0.0.1:{self.echo_port}"), self.logs)
        self.assertEqual(
            [(host, port, route) for host, port, route, _ in self.connections],
            [("127.0.0.1", self.echo_port, "direct")],
        )

        writer.close()
        await writer.wait_closed()

    async def test_plain_http_goes_through_tor(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(b"GET http://tor.test/hello HTTP/1.1\r\nHost: tor.test\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), 5.0)
        self.assertIn(b"200 OK", response)
        self.assertIn(b"hello from direct backend", response)
        self.assertEqual(self.socks.requests, [("tor.test", 80)])
        self.assertEqual(
            [(host, port, route) for host, port, route, _ in self.connections],
            [("tor.test", 80, "tor")],
        )

        writer.close()
        await writer.wait_closed()

    async def test_failure_is_reported(self) -> None:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()

        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(
            f"CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{closed_port}\r\n\r\n".encode()
        )
        await writer.drain()
        status = await reader.readline()
        self.assertIn(b"502", status)
        writer.close()
        await writer.wait_closed()

        self.assertEqual(len(self.failures), 1)
        host, port, route, reason, elapsed = self.failures[0]
        self.assertEqual((host, port, route), ("127.0.0.1", closed_port, "direct"))
        self.assertIn("отклонено", reason)
        self.assertGreaterEqual(elapsed, 0.0)


class PacServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.rules = RuleBook(["example.com"])
        self.pac = PacServer(self.rules, "127.0.0.1", 18080)
        await self.pac.start("127.0.0.1", 0)

    async def asyncTearDown(self) -> None:
        await self.pac.stop()

    async def _get(self, path: str, port: int | None = None) -> tuple[bytes, bytes]:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port or self.pac.port
        )
        writer.write(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), 5.0)
        writer.close()
        await writer.wait_closed()
        head, _, body = response.partition(b"\r\n\r\n")
        return head, body

    async def test_pac(self) -> None:
        head, body = await self._get("/proxy.pac")
        self.assertIn(b"200", head)
        self.assertIn(b"no-store", head)
        text = body.decode()
        self.assertIn("PROXY 127.0.0.1:18080", text)
        self.assertIn("isPlainHostName", text)
        self.assertNotIn("var rules", text)

    async def test_status(self) -> None:
        _, body = await self._get("/status")
        data = json.loads(body)
        self.assertEqual(data["sites"], 1)
        self.assertEqual(data["proxy"], "127.0.0.1:18080")
        self.assertEqual(data["mode"], "all")

    async def test_listed_only_mode_is_live(self) -> None:
        pac = PacServer(self.rules, "127.0.0.1", 18080, capture_all=False)
        await pac.start("127.0.0.1", 0)
        try:
            _, body = await self._get("/proxy.pac", pac.port)
            text = body.decode()
            self.assertIn('"example.com"', text)
            self.assertIn("var rules", text)

            self.rules.set_sites(["example.org"])
            _, body = await self._get("/proxy.pac", pac.port)
            text = body.decode()
            self.assertIn('"example.org"', text)
            self.assertNotIn('"example.com"', text)

            _, status_body = await self._get("/status", pac.port)
            self.assertEqual(json.loads(status_body)["mode"], "listed")
        finally:
            await pac.stop()


if __name__ == "__main__":
    unittest.main()
