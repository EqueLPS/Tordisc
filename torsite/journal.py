from __future__ import annotations

import time
from dataclasses import dataclass, field

PING_WARN_MS = 300.0
PING_BAD_MS = 1000.0


def ping_band(latency_ms: float) -> str:
    """Return 'ok', 'warn' or 'bad' for the UI highlight."""
    try:
        value = float(latency_ms)
    except (TypeError, ValueError):
        return "ok"
    if value >= PING_BAD_MS:
        return "bad"
    if value >= PING_WARN_MS:
        return "warn"
    return "ok"


@dataclass
class ConnectionRecord:
    host: str
    route: str
    first_seen: float
    last_seen: float
    count: int = 0
    ports: set[int] = field(default_factory=set)
    latency_ms: float = 0.0


@dataclass
class FailureRecord:
    host: str
    port: int
    route: str
    reason: str
    first_seen: float
    last_seen: float
    count: int = 0
    elapsed_ms: float = 0.0


class ConnectionJournal:
    """Aggregated outgoing connections seen by the local proxy.

    A row is a (host, route) pair.  Ports are collected so the event log can
    show details while the journal stays domain-oriented.
    """

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], ConnectionRecord] = {}

    def record(
        self,
        host: str,
        port: int,
        route: str,
        latency_ms: float = 0.0,
        when: float | None = None,
    ) -> ConnectionRecord | None:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        route = "tor" if route == "tor" else "direct"
        timestamp = time.time() if when is None else when
        key = (host, route)
        record = self._items.get(key)
        if record is None:
            record = ConnectionRecord(
                host=host,
                route=route,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            self._items[key] = record
        record.count += 1
        record.last_seen = timestamp
        try:
            record.latency_ms = float(latency_ms)
        except (TypeError, ValueError):
            record.latency_ms = 0.0
        try:
            record.ports.add(int(port))
        except (TypeError, ValueError):
            pass
        return record

    def clear(self) -> None:
        self._items.clear()

    def snapshot(self, filter_text: str = "") -> list[ConnectionRecord]:
        needle = (filter_text or "").strip().lower()
        items = [
            record
            for record in self._items.values()
            if not needle or needle in record.host
        ]
        items.sort(key=lambda record: (-record.last_seen, record.host))
        return items

    @property
    def total_connections(self) -> int:
        return sum(record.count for record in self._items.values())

    def __len__(self) -> int:
        return len(self._items)


class FailureJournal:
    """Outgoing connection attempts that failed (timeouts, DNS, refusals)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, int, str], FailureRecord] = {}

    def record(
        self,
        host: str,
        port: int,
        route: str,
        reason: str,
        elapsed_ms: float = 0.0,
        when: float | None = None,
    ) -> FailureRecord | None:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        route = "tor" if route == "tor" else "direct"
        try:
            port_number = int(port)
        except (TypeError, ValueError):
            port_number = 0
        reason = (reason or "неизвестная ошибка").strip()
        timestamp = time.time() if when is None else when
        key = (host, port_number, route)
        record = self._items.get(key)
        if record is None:
            record = FailureRecord(
                host=host,
                port=port_number,
                route=route,
                reason=reason,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            self._items[key] = record
        record.count += 1
        record.last_seen = timestamp
        record.reason = reason
        try:
            record.elapsed_ms = float(elapsed_ms)
        except (TypeError, ValueError):
            record.elapsed_ms = 0.0
        return record

    def clear(self) -> None:
        self._items.clear()

    def snapshot(self, filter_text: str = "") -> list[FailureRecord]:
        needle = (filter_text or "").strip().lower()
        items = [
            record
            for record in self._items.values()
            if not needle or needle in record.host or needle in record.reason.lower()
        ]
        items.sort(key=lambda record: (-record.last_seen, record.host))
        return items

    @property
    def total_attempts(self) -> int:
        return sum(record.count for record in self._items.values())

    def __len__(self) -> int:
        return len(self._items)
