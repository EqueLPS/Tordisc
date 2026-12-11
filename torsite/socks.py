from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import time
from typing import NamedTuple

SOCKS_REPLIES = {
    1: "общая ошибка SOCKS",
    2: "соединение запрещено правилами",
    3: "сеть недоступна",
    4: "хост недоступен",
    5: "соединение отклонено",
    6: "истекло время TTL",
    7: "команда не поддерживается",
    8: "тип адреса не поддерживается",
}


class SocksError(OSError):
    pass


def _target_fields(host: str) -> tuple[int, bytes]:
    """Return (ATYP, address bytes). Domain names are resolved by Tor."""
    value = host.strip().strip("[]")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        domain = value.encode("idna") if any(ord(ch) > 127 for ch in value) else value.encode("ascii")
        if not domain or len(domain) > 255:
            raise SocksError("некорректное имя хоста")
        return 3, bytes([len(domain)]) + domain
    if address.version == 4:
        return 1, address.packed
    return 4, address.packed


async def open_via_socks(
    proxy_host: str,
    proxy_port: int,
    host: str,
    port: int,
    timeout: float = 20.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open host:port through a SOCKS5 proxy (remote DNS, i.e. socks5h)."""
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout
        )

        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout)
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout)
        if greeting[0] != 5:
            raise SocksError("сервер в порту Tor отвечает не по SOCKS5")
        if greeting[1] != 0:
            raise SocksError("Tor требует метод авторизации, который не поддерживается")

        atyp, address = _target_fields(host)
        request = b"\x05\x01\x00" + bytes([atyp]) + address + struct.pack("!H", int(port))
        writer.write(request)
        await asyncio.wait_for(writer.drain(), timeout)

        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        if head[0] != 5:
            raise SocksError("некорректный ответ SOCKS5")
        if head[1] != 0:
            reason = SOCKS_REPLIES.get(head[1], f"код ошибки {head[1]}")
            raise SocksError(f"Tor не смог подключиться: {reason}")

        if head[3] == 1:
            await asyncio.wait_for(reader.readexactly(4), timeout)
        elif head[3] == 4:
            await asyncio.wait_for(reader.readexactly(16), timeout)
        elif head[3] == 3:
            length = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            await asyncio.wait_for(reader.readexactly(length), timeout)
        else:
            raise SocksError("неизвестный тип адреса в ответе SOCKS5")
        await asyncio.wait_for(reader.readexactly(2), timeout)

        return reader, writer
    except BaseException:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        raise


class ProbeResult(NamedTuple):
    ok: bool
    message: str
    elapsed: float


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("соединение закрыто")
        data += chunk
    return bytes(data)


def probe_tor(
    proxy_host: str,
    proxy_port: int,
    target_host: str = "check.torproject.org",
    target_port: int = 443,
    timeout: float = 20.0,
) -> ProbeResult:
    """Blocking probe used by the GUI: does Tor's SOCKS port build a circuit?"""
    started = time.monotonic()
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=min(timeout, 5.0)) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            greeting = _recv_exact(sock, 2)
            if greeting != b"\x05\x00":
                return ProbeResult(False, "порт SOCKS ответил не по протоколу SOCKS5", time.monotonic() - started)

            atyp, address = _target_fields(target_host)
            sock.sendall(b"\x05\x01\x00" + bytes([atyp]) + address + struct.pack("!H", target_port))
            reply = _recv_exact(sock, 4)
            if reply[1] != 0:
                reason = SOCKS_REPLIES.get(reply[1], f"код {reply[1]}")
                hint = " (AntiTor ещё подключается к сети?)" if reply[1] in (1, 4) else ""
                return ProbeResult(False, f"Tor не пускает: {reason}{hint}", time.monotonic() - started)

            if reply[3] == 1:
                _recv_exact(sock, 4)
            elif reply[3] == 4:
                _recv_exact(sock, 16)
            elif reply[3] == 3:
                length = _recv_exact(sock, 1)[0]
                _recv_exact(sock, length)
            _recv_exact(sock, 2)
        elapsed = time.monotonic() - started
        return ProbeResult(True, f"Tor отвечает, цепочка до {target_host} построена", elapsed)
    except (OSError, ConnectionError) as exc:
        elapsed = time.monotonic() - started
        if isinstance(exc, (ConnectionRefusedError, socket.timeout)) or "timed out" in str(exc).lower():
            return ProbeResult(
                False,
                f"AntiTor/Tor не запущен или ещё не слушает {proxy_host}:{proxy_port}",
                elapsed,
            )
        return ProbeResult(False, str(exc), elapsed)
    except SocksError as exc:
        return ProbeResult(False, str(exc), time.monotonic() - started)
