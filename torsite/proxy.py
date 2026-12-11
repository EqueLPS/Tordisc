from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Callable
from urllib.parse import urlsplit

from .rules import RuleBook
from .socks import open_via_socks

MAX_HEAD = 128 * 1024
CLIENT_HEAD_TIMEOUT = 30.0
CONNECT_TIMEOUT = 20.0

LogFn = Callable[[str, str], None]
ConnectionFn = Callable[[str, int, str, float], None]
FailureFn = Callable[[str, int, str, str, float], None]


def _noop(kind: str, message: str) -> None:
    pass


def split_authority(authority: str, default_port: int) -> tuple[str, int]:
    value = (authority or "").strip()
    if not value:
        raise ValueError("пустой адрес")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError("некорректный IPv6-адрес")
        host = value[1:end]
        rest = value[end + 1 :]
        port = default_port
        if rest.startswith(":"):
            if not rest[1:].isdigit():
                raise ValueError("некорректный порт")
            port = int(rest[1:])
    elif value.count(":") == 1:
        host, port_text = value.rsplit(":", 1)
        if port_text.isdigit():
            port = int(port_text)
        else:
            host, port = value, default_port
    else:
        host, port = value, default_port
    host = host.strip().strip("[]").rstrip(".").lower()
    if not host:
        raise ValueError("пустой хост")
    if not 1 <= port <= 65535:
        raise ValueError("порт вне диапазона")
    return host, port


async def read_head(reader: asyncio.StreamReader) -> tuple[bytes, bytes] | None:
    data = bytearray()
    while True:
        chunk = await reader.read(8192)
        if not chunk:
            return None
        data += chunk
        marker = data.find(b"\r\n\r\n")
        if marker >= 0:
            return bytes(data[:marker]), bytes(data[marker + 4 :])
        if len(data) > MAX_HEAD:
            raise ValueError("слишком большой HTTP-заголовок")


def parse_request(head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = head.split(b"\r\n")
    try:
        request_line = lines[0].decode("latin1")
        method, target, version = request_line.split(" ", 2)
    except (UnicodeDecodeError, ValueError):
        raise ValueError("некорректная строка запроса") from None
    if not method or not target or not version.upper().startswith("HTTP/"):
        raise ValueError("некорректная строка запроса")

    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if not raw_line:
            continue
        name, separator, value = raw_line.partition(b":")
        if not separator:
            continue
        try:
            name_text = name.decode("latin1").strip()
            value_text = value.decode("latin1").strip()
        except UnicodeDecodeError:
            continue
        if name_text:
            headers.append((name_text, value_text))
    return method, target, version, headers


def header_value(headers: list[tuple[str, str]], name: str) -> str:
    lowered = name.lower()
    for key, value in headers:
        if key.lower() == lowered:
            return value
    return ""


class HttpProxy:
    """A small HTTP proxy that routes each request by host name.

    Listed hosts are opened through AntiTor's SOCKS5 port with remote DNS.
    Everything else is opened directly.  CONNECT (HTTPS) and plain HTTP are
    supported.
    """

    def __init__(
        self,
        rules: RuleBook,
        tor_host: str = "127.0.0.1",
        tor_port: int = 9050,
        log: LogFn | None = None,
        on_connection: ConnectionFn | None = None,
        on_failure: FailureFn | None = None,
    ) -> None:
        self.rules = rules
        self.tor_host = tor_host
        self.tor_port = tor_port
        self.log = log or _noop
        self.on_connection = on_connection
        self.on_failure = on_failure
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port = 0

    async def start(self, host: str = "127.0.0.1", port: int = 18080) -> int:
        self._server = await asyncio.start_server(
            self._client_connected, host, port, limit=MAX_HEAD * 2
        )
        socket_info = self._server.sockets[0].getsockname()
        self.port = int(socket_info[1])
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
        except Exception as exc:  # never let one client kill the server
            self.log("error", f"внутренняя ошибка прокси: {exc!r}")
        finally:
            if task is not None:
                self._tasks.discard(task)
            await self._close(writer)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head_and_rest = await asyncio.wait_for(read_head(reader), CLIENT_HEAD_TIMEOUT)
        except (asyncio.TimeoutError, TimeoutError):
            return
        except ValueError as exc:
            await self._send_text(writer, 431, "Request Header Fields Too Large", str(exc))
            return
        except (ConnectionError, OSError):
            return
        if head_and_rest is None:
            return

        head, rest = head_and_rest
        try:
            method, target, version, headers = parse_request(head)
        except ValueError as exc:
            await self._send_text(writer, 400, "Bad Request", str(exc))
            return

        if method.upper() == "CONNECT":
            await self._handle_connect(reader, writer, target, rest)
        else:
            await self._handle_http(reader, writer, method, target, version, headers, rest)

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        rest: bytes,
    ) -> None:
        try:
            host, port = split_authority(target, 443)
        except ValueError as exc:
            await self._send_text(writer, 400, "Bad Request", f"CONNECT: {exc}")
            return
        if self._is_self(host, port):
            await self._send_text(writer, 508, "Loop Detected", "прокси не может подключаться сам к себе")
            return

        route = "tor" if self.rules.match(host) else "direct"
        started = time.monotonic()
        try:
            upstream_reader, upstream_writer, route, latency_ms = await self._open_upstream(
                host, port
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            reason = self._explain(exc)
            self._record_failure(host, port, route, reason, elapsed_ms)
            hint = " Проверьте, что AntiTor.exe запущен." if route == "tor" else ""
            self.log("error", f"{host}:{port} — {reason}.{hint}")
            await self._send_text(
                writer, 502, "Bad Gateway", f"Не удалось открыть {host}:{port}\n{reason}\n{hint}"
            )
            return

        self._record_connection(host, port, route, latency_ms)
        try:
            writer.write(
                b"HTTP/1.1 200 Connection Established\r\n"
                b"Proxy-Agent: TorSite\r\n\r\n"
            )
            await writer.drain()
            if rest:
                upstream_writer.write(rest)
                await upstream_writer.drain()
            await self._relay(reader, writer, upstream_reader, upstream_writer)
        except (ConnectionError, OSError):
            pass
        finally:
            await self._close(upstream_writer)

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        rest: bytes,
    ) -> None:
        try:
            host, port, path = self._parse_target(target, headers)
        except ValueError as exc:
            await self._send_text(writer, 400, "Bad Request", str(exc))
            return
        if self._is_self(host, port):
            await self._send_text(writer, 508, "Loop Detected", "прокси не может подключаться сам к себе")
            return

        route = "tor" if self.rules.match(host) else "direct"
        started = time.monotonic()
        try:
            upstream_reader, upstream_writer, route, latency_ms = await self._open_upstream(
                host, port
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            reason = self._explain(exc)
            self._record_failure(host, port, route, reason, elapsed_ms)
            hint = " Проверьте, что AntiTor.exe запущен." if route == "tor" else ""
            self.log("error", f"{host}:{port} — {reason}.{hint}")
            await self._send_text(
                writer, 502, "Bad Gateway", f"Не удалось открыть {host}:{port}\n{reason}\n{hint}"
            )
            return

        upgrade = bool(header_value(headers, "upgrade"))
        request_lines = [f"{method} {path} {version}"]
        host_seen = False
        for name, value in headers:
            lower = name.lower()
            if lower in ("proxy-connection", "proxy-authorization"):
                continue
            if not upgrade and lower in ("connection", "keep-alive"):
                continue
            if lower == "host":
                host_seen = True
            request_lines.append(f"{name}: {value}")
        if not host_seen:
            host_header = host if port == 80 else f"{host}:{port}"
            request_lines.append(f"Host: {host_header}")
        if not upgrade:
            request_lines.append("Connection: close")
        request_head = "\r\n".join(request_lines) + "\r\n\r\n"

        self._record_connection(host, port, route, latency_ms)
        try:
            upstream_writer.write(request_head.encode("latin1", "replace") + rest)
            await upstream_writer.drain()
            await self._relay(reader, writer, upstream_reader, upstream_writer)
        except (ConnectionError, OSError):
            pass
        finally:
            await self._close(upstream_writer)

    def _parse_target(
        self, target: str, headers: list[tuple[str, str]]
    ) -> tuple[str, int, str]:
        if target.startswith("//"):
            target = "http:" + target
        if target.startswith("http://"):
            parts = urlsplit(target)
            host = (parts.hostname or "").rstrip(".").lower()
            if not host:
                raise ValueError("в URL нет хоста")
            try:
                port = parts.port or 80
            except ValueError:
                raise ValueError("некорректный порт в URL") from None
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            return host, port, path
        if target.startswith("https://"):
            raise ValueError("HTTPS должен идти через CONNECT")
        if not target.startswith("/"):
            raise ValueError("ожидался абсолютный URL или путь")
        host_header = header_value(headers, "host")
        if not host_header:
            raise ValueError("нет заголовка Host")
        host, port = split_authority(host_header, 80)
        return host, port, target

    def _record_connection(
        self, host: str, port: int, route: str, latency_ms: float
    ) -> None:
        self.log(route, f"{host}:{port}")
        if self.on_connection is not None:
            try:
                self.on_connection(host, port, route, latency_ms)
            except Exception:
                pass

    def _record_failure(
        self,
        host: str,
        port: int,
        route: str,
        reason: str,
        elapsed_ms: float,
    ) -> None:
        if self.on_failure is not None:
            try:
                self.on_failure(host, port, route, reason, elapsed_ms)
            except Exception:
                pass

    async def _open_upstream(
        self, host: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, float]:
        started = time.monotonic()
        if self.rules.match(host):
            reader, writer = await open_via_socks(
                self.tor_host, self.tor_port, host, port, CONNECT_TIMEOUT
            )
            return reader, writer, "tor", (time.monotonic() - started) * 1000.0
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), CONNECT_TIMEOUT
        )
        return reader, writer, "direct", (time.monotonic() - started) * 1000.0

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        async def pump(source: asyncio.StreamReader, destination: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await source.read(65536)
                    if not data:
                        break
                    destination.write(data)
                    await destination.drain()
            except (asyncio.CancelledError, ConnectionError, OSError):
                pass
            finally:
                try:
                    destination.write_eof()
                except (ConnectionError, OSError, RuntimeError):
                    pass

        first = asyncio.create_task(pump(client_reader, upstream_writer))
        second = asyncio.create_task(pump(upstream_reader, client_writer))
        try:
            done, pending = await asyncio.wait(
                {first, second}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                try:
                    task.result()
                except asyncio.CancelledError:
                    pass
        except asyncio.CancelledError:
            first.cancel()
            second.cancel()
            await asyncio.gather(first, second, return_exceptions=True)
            raise

    def _is_self(self, host: str, port: int) -> bool:
        return port == self.port and host in {"127.0.0.1", "localhost", "::1"}

    @staticmethod
    def _explain(exc: BaseException) -> str:
        if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
            return "таймаут подключения"
        if isinstance(exc, ConnectionRefusedError):
            return "соединение отклонено"
        if isinstance(exc, socket.gaierror):
            return "DNS не смог разрешить имя"
        if isinstance(exc, OSError) and str(exc):
            return str(exc)
        return repr(exc)

    @staticmethod
    async def _send_text(
        writer: asyncio.StreamWriter, status: int, reason: str, text: str
    ) -> None:
        body = text.encode("utf-8", "replace")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            writer.write(head.encode("ascii") + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    @staticmethod
    async def _close(writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        try:
            writer.close()
            await writer.wait_closed()
        except (ConnectionError, OSError, RuntimeError):
            pass
        except asyncio.CancelledError:
            pass
