from __future__ import annotations

import ctypes
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
VALUE_NAMES = ("AutoConfigURL", "ProxyEnable", "ProxyServer", "ProxyOverride")

INTERNET_OPTION_REFRESH = 37
INTERNET_OPTION_SETTINGS_CHANGED = 39


class WindowsProxyError(RuntimeError):
    pass


def _winreg():
    if sys.platform != "win32":
        raise WindowsProxyError("управление системным прокси доступно только в Windows")
    import winreg

    return winreg


def _read_values() -> dict[str, dict[str, object]]:
    winreg = _winreg()
    result: dict[str, dict[str, object]] = {name: {"exists": False} for name in VALUE_NAMES}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_READ) as key:
            for name in VALUE_NAMES:
                try:
                    value, kind = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    continue
                result[name] = {"exists": True, "value": value, "type": int(kind)}
    except FileNotFoundError:
        pass
    return result


def read_autoconfig_url() -> str | None:
    winreg = _winreg()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, "AutoConfigURL")
            return str(value)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise WindowsProxyError(str(exc)) from exc


def _notify_windows() -> None:
    if sys.platform != "win32":
        return
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


def _write_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, object] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def is_applied(backup_path: Path, applied_path: Path) -> bool:
    applied = _read_json(applied_path)
    if not applied:
        return False
    pac = applied.get("pac_url")
    if not isinstance(pac, str):
        return False
    try:
        current = read_autoconfig_url()
    except WindowsProxyError:
        return False
    return bool(current) and _same_pac(current, pac)


def applied_pac_url(applied_path: Path) -> str | None:
    applied = _read_json(applied_path)
    value = applied.get("pac_url") if applied else None
    return value if isinstance(value, str) else None


def apply_pac(pac_url: str, backup_path: Path, applied_path: Path) -> None:
    """Point WinINet/WinHTTP's AutoConfigURL at our PAC and remember the old values."""
    winreg = _winreg()
    had_backup = backup_path.exists()
    if not had_backup:
        _write_json(
            backup_path,
            {
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "values": _read_values(),
            },
        )
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
        _write_json(
            applied_path,
            {
                "pac_url": pac_url,
                "applied_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        _notify_windows()
    except OSError as exc:
        if not had_backup:
            try:
                backup_path.unlink()
            except OSError:
                pass
        raise WindowsProxyError(f"не удалось изменить настройки Windows: {exc}") from exc


def restore(backup_path: Path, applied_path: Path, expected_pac_url: str | None = None) -> bool:
    """Undo apply_pac(). Refuses to clobber settings changed by someone else."""
    winreg = _winreg()
    applied = _read_json(applied_path)
    applied_url = applied.get("pac_url") if applied else None
    current = None
    try:
        current = read_autoconfig_url()
    except WindowsProxyError:
        pass

    backup = _read_json(backup_path)
    values = backup.get("values") if backup else None

    if values is None:
        # No backup: at least remove our own PAC if it is still active.
        candidate = applied_url if isinstance(applied_url, str) else expected_pac_url
        if candidate and current and _same_pac(current, candidate):
            _delete_autoconfig()
            _cleanup(applied_path, backup_path)
            return True
        raise WindowsProxyError(
            "нет резервной копии настроек Windows; автоматически восстановить нечего"
        )

    if isinstance(applied_url, str) and current and not _same_pac(current, applied_url):
        # The user or another program changed the setting after us. Do not
        # overwrite that change; just forget our backup.
        _cleanup(applied_path, backup_path)
        raise WindowsProxyError(
            "настройки Windows уже изменены другой программой — восстановление отменено"
        )

    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
        ) as key:
            for name in VALUE_NAMES:
                entry = values.get(name) if isinstance(values, dict) else None
                if not isinstance(entry, dict):
                    continue
                if entry.get("exists"):
                    value = entry.get("value")
                    kind = int(entry.get("type") or winreg.REG_SZ)
                    if kind == winreg.REG_DWORD:
                        value = int(value)
                    elif kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                        value = str(value)
                    winreg.SetValueEx(key, name, 0, kind, value)
                else:
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
    except OSError as exc:
        raise WindowsProxyError(f"не удалось восстановить настройки Windows: {exc}") from exc

    _notify_windows()
    _cleanup(applied_path, backup_path)
    return True


def cleanup_files(backup_path: Path, applied_path: Path) -> None:
    _cleanup(applied_path, backup_path)


def _delete_autoconfig() -> None:
    winreg = _winreg()
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.DeleteValue(key, "AutoConfigURL")
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise WindowsProxyError(str(exc)) from exc
    _notify_windows()


def _cleanup(applied_path: Path, backup_path: Path) -> None:
    for path in (applied_path, backup_path):
        try:
            path.unlink()
        except OSError:
            pass


def _same_pac(first: str, second: str) -> bool:
    try:
        a = urlsplit(first)
        b = urlsplit(second)
    except ValueError:
        return False
    return (a.scheme.lower(), a.netloc.lower(), a.path) == (
        b.scheme.lower(),
        b.netloc.lower(),
        b.path,
    )
