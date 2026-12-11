from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .rules import normalize_sites

APP_NAME = "TorSite"
CONFIG_NAME = "TorSite.json"
BACKUP_NAME = "system_proxy_backup.json"
APPLIED_NAME = "system_proxy_applied.json"


def app_dir() -> Path:
    """Directory that contains the executable (or the source tree)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _is_writable(directory: Path) -> bool:
    try:
        probe = directory / ".write-test"
        probe.write_text("", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def data_dir() -> Path:
    """Find the portable data folder.

    Prefer a folder that already contains TorSite.json (so an exe inside
    ``dist`` keeps using the config next to the project), then the exe folder,
    then %APPDATA%.
    """
    base = app_dir()
    candidates = [base]
    if getattr(sys, "frozen", False):
        candidates.append(base.parent)
    for candidate in candidates:
        if (candidate / CONFIG_NAME).exists() and _is_writable(candidate):
            return candidate
    if _is_writable(base):
        return base
    fallback = Path(os.environ.get("APPDATA") or Path.home())
    result = fallback / APP_NAME
    result.mkdir(parents=True, exist_ok=True)
    return result


def _as_int(value: Any, default: int, low: int = 1, high: int = 65535) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if low <= number <= high else default


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "да"}
    return default


def _normalize_apps(values: Any) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    if not isinstance(values, (list, tuple)):
        return result
    for value in values:
        if not isinstance(value, str):
            continue
        text = value.strip().strip('"')
        if not text:
            continue
        expanded = os.path.expandvars(os.path.expanduser(text))
        path = Path(expanded)
        try:
            resolved = str(path.resolve())
        except OSError:
            try:
                resolved = str(path.absolute())
            except OSError:
                resolved = expanded
        key = resolved.lower()
        if key not in seen:
            seen.add(key)
            result.append(resolved)
    return result


@dataclass
class Settings:
    sites: list[str] = field(default_factory=list)

    proxy_host: str = "127.0.0.1"
    proxy_port: int = 18080
    pac_port: int = 18081

    tor_host: str = "127.0.0.1"
    tor_port: int = 9050

    antitor_path: str = ""
    auto_start_antitor: bool = False
    apply_system_proxy: bool = True

    apps: list[str] = field(default_factory=list)
    drover_dir: str = ""

    # Paths are filled in by SettingsStore.
    path: Path | None = field(default=None, repr=False, compare=False)

    def validate(self) -> None:
        self.proxy_host = self.proxy_host.strip() or "127.0.0.1"
        self.proxy_port = _as_int(self.proxy_port, 18080)
        self.pac_port = _as_int(self.pac_port, 18081)
        self.tor_host = self.tor_host.strip() or "127.0.0.1"
        self.tor_port = _as_int(self.tor_port, 9050)
        self.antitor_path = self.antitor_path.strip()
        self.drover_dir = self.drover_dir.strip().strip('"')
        self.sites = normalize_sites(self.sites)
        self.apps = _normalize_apps(self.apps)
        if self.proxy_port == self.pac_port:
            self.pac_port = 18081 if self.proxy_port != 18081 else 18082

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("path", None)
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Settings":
        return cls(
            sites=list(raw.get("sites") or []),
            proxy_host=str(raw.get("proxy_host", "127.0.0.1")),
            proxy_port=_as_int(raw.get("proxy_port"), 18080),
            pac_port=_as_int(raw.get("pac_port"), 18081),
            tor_host=str(raw.get("tor_host", "127.0.0.1")),
            tor_port=_as_int(raw.get("tor_port"), 9050),
            antitor_path=str(raw.get("antitor_path", "")),
            auto_start_antitor=_as_bool(raw.get("auto_start_antitor"), False),
            apply_system_proxy=_as_bool(raw.get("apply_system_proxy"), True),
            apps=list(raw.get("apps") or []),
            drover_dir=str(raw.get("drover_dir", "")),
        )


class SettingsStore:
    def __init__(self, directory: Path | None = None) -> None:
        self.dir = Path(directory) if directory else data_dir()
        self.path = self.dir / CONFIG_NAME
        self.backup_path = self.dir / BACKUP_NAME
        self.applied_path = self.dir / APPLIED_NAME

    def load(self) -> Settings:
        settings = Settings()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if isinstance(raw, dict):
            settings = Settings.from_dict(raw)
        settings.validate()
        settings.path = self.path
        return settings

    def save(self, settings: Settings) -> None:
        settings.validate()
        self.dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(settings.to_dict(), ensure_ascii=False, indent=2)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(payload + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
