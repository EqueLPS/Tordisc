from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from urllib.parse import urlsplit

from .proxy import read_head
from .rules import RuleBook, build_pac

LogFn = Callable[[str, str], None]


def _noop(kind: str, message: str) -> None:
    pass


class PacServer:
    """Serves an up-to-date PAC file built from the live rule list."""

    def __init__(
        self,
        rules: RuleBook,
        proxy_host: str,
        proxy_port: int,
        log: LogFn | None = None,
        capture_all: bool = True,
    ) -> None:
        self.rules = rules
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.log = log or _noop
        self.capture_all = capture_all
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port = 0

    async def start(self, host: str = "127.0.0.1", port: int = 18081) -> int:
        self._server = await asyncio.start_server(self._client_connected, host, port)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            await server.wait_closed()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._handle(reader, writer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.log("error", f"PAC-сервер: {exc!r}")
        finally:
            if task is not None:
                self._tasks.discard(task)
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError, RuntimeError, asyncio.CancelledError):
                pass

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head_and_rest = await asyncio.wait_for(read_head(reader), 10.0)
        except (asyncio.TimeoutError, TimeoutError, ValueError, ConnectionError, OSError):
            return
        if head_and_rest is None:
            return
        head, _ = head_and_rest
        first_line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
        parts = first_line.split(" ")
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        path = urlsplit(target).path or "/"

        if path in ("/proxy.pac", "/pac", "/"):
            script = build_pac(
                self.rules.sites,
                self.proxy_host,
                self.proxy_port,
                capture_all=self.capture_all,
            )
            self._respond(
                writer,
                200,
                "OK",
                "application/x-ns-proxy-autoconfig; charset=utf-8",
                script.encode("utf-8"),
                method,
            )
        elif path == "/status":
            payload = json.dumps(
                {
                    "app": "TorSite",
                    "sites": len(self.rules.sites),
                    "proxy": f"{self.proxy_host}:{self.proxy_port}",
                    "mode": "all" if self.capture_all else "listed",
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._respond(writer, 200, "OK", "application/json; charset=utf-8", payload, method)
        else:
            body = b"TorSite PAC server\n\nUse /proxy.pac\n"
            self._respond(writer, 404, "Not Found", "text/plain; charset=utf-8", body, method)

    @staticmethod
    def _respond(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        content_type: str,
        body: bytes,
        method: str,
    ) -> None:
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store, no-cache, must-revalidate\r\n"
            "Pragma: no-cache\r\n"
            "Expires: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head)
        if method != "HEAD":
            writer.write(body)
