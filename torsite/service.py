from __future__ import annotations

import asyncio
import errno
import threading
from collections.abc import Callable

from .config import Settings
from .pacserver import PacServer
from .proxy import ConnectionFn, FailureFn, HttpProxy
from .rules import RuleBook

LogFn = Callable[[str, str], None]


def _noop(kind: str, message: str) -> None:
    pass


class ProxyService:
    """Owns the asyncio event loop that runs the HTTP proxy and PAC server."""

    def __init__(
        self,
        rules: RuleBook,
        log: LogFn | None = None,
        on_connection: ConnectionFn | None = None,
        on_failure: FailureFn | None = None,
    ) -> None:
        self.rules = rules
        self.log = log or _noop
        self.on_connection = on_connection
        self.on_failure = on_failure
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._error: str | None = None
        self._proxy: HttpProxy | None = None
        self._pac: PacServer | None = None
        self._lock = threading.Lock()
        self.running = False
        self.proxy_port = 0
        self.pac_port = 0
        self.proxy_host = "127.0.0.1"

    def start(self, settings: Settings) -> None:
        with self._lock:
            if self.running or (self._thread and self._thread.is_alive()):
                raise RuntimeError("прокси уже запущен")
            self._ready.clear()
            self._error = None
            self.proxy_host = settings.proxy_host
            self._thread = threading.Thread(
                target=self._thread_main,
                args=(settings,),
                name="TorSite-network",
                daemon=True,
            )
            self._thread.start()

        if not self._ready.wait(15.0):
            raise RuntimeError("не удалось запустить локальный прокси за 15 секунд")
        if self._error:
            raise RuntimeError(self._error)

    def stop(self) -> None:
        thread = self._thread
        if thread is None:
            return
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                future = asyncio.run_coroutine_threadsafe(self._stop_servers(), loop)
                future.result(10.0)
            except Exception:
                pass
            try:
                loop.call_soon_threadsafe(loop.stop)
            except RuntimeError:
                pass
        thread.join(10.0)
        self._thread = None
        self._loop = None
        self.running = False

    def _thread_main(self, settings: Settings) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._start_servers(settings))
        except Exception as exc:
            self._error = str(exc)
            self._ready.set()
            self._proxy = None
            self._pac = None
            try:
                loop.run_until_complete(self._stop_servers())
            except Exception:
                pass
            loop.close()
            self._loop = None
            return

        self._ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(self._stop_servers())
            finally:
                loop.close()
                self._loop = None
                self.running = False

    async def _start_servers(self, settings: Settings) -> None:
        self._proxy = HttpProxy(
            self.rules,
            tor_host=settings.tor_host,
            tor_port=settings.tor_port,
            log=self.log,
            on_connection=self.on_connection,
            on_failure=self.on_failure,
        )
        try:
            self.proxy_port = await self._proxy.start(settings.proxy_host, settings.proxy_port)
        except OSError as exc:
            raise RuntimeError(self._port_error(settings.proxy_port, "HTTP-прокси", exc)) from exc

        self._pac = PacServer(
            self.rules,
            proxy_host=settings.proxy_host,
            proxy_port=self.proxy_port,
            log=self.log,
        )
        try:
            self.pac_port = await self._pac.start(settings.proxy_host, settings.pac_port)
        except OSError as exc:
            await self._proxy.stop()
            self._proxy = None
            raise RuntimeError(self._port_error(settings.pac_port, "PAC-сервер", exc)) from exc

        self.running = True
        self.log("info", f"HTTP-прокси слушает {settings.proxy_host}:{self.proxy_port}")
        self.log("info", f"PAC-сервер слушает {settings.proxy_host}:{self.pac_port}")

    async def _stop_servers(self) -> None:
        self.running = False
        pac, self._pac = self._pac, None
        if pac is not None:
            try:
                await pac.stop()
            except Exception:
                pass
        proxy, self._proxy = self._proxy, None
        if proxy is not None:
            try:
                await proxy.stop()
            except Exception:
                pass

    @staticmethod
    def _port_error(port: int, name: str, exc: OSError) -> str:
        in_use = getattr(exc, "errno", None) in (errno.EADDRINUSE, 10048) or "10048" in str(exc)
        if in_use:
            return f"{name}: порт {port} уже занят другой программой"
        return f"{name}: не удалось занять порт {port} ({exc})"
