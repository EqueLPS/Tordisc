from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
from pathlib import Path

from .config import app_dir


def is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_port(
    host: str,
    port: int,
    timeout: float = 30.0,
    stop_event: threading.Event | None = None,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            return False
        if is_port_open(host, port, timeout=0.4):
            return True
        time.sleep(0.4)
    return is_port_open(host, port, timeout=0.4)


def _walk_limited(root: Path, max_depth: int = 3, max_dirs: int = 400):
    if not root.is_dir():
        return
    seen = 0
    root = root.resolve()
    for current, dirs, files in os.walk(root):
        seen += 1
        if seen > max_dirs:
            return
        current_path = Path(current)
        try:
            depth = len(current_path.relative_to(root).parts)
        except ValueError:
            depth = max_depth
        if depth >= max_depth:
            dirs[:] = []
        dirs[:] = [
            directory
            for directory in dirs
            if not directory.startswith((".", "$", "__pycache__"))
            and directory.lower() not in {"node_modules", "windows", "winsxs"}
        ]
        if "AntiTor.exe" in files:
            yield current_path / "AntiTor.exe"


def find_antitor(configured: str = "", extra_roots: list[Path] | None = None) -> str | None:
    candidates: list[Path] = []
    if configured:
        candidates.append(Path(configured))

    roots = [app_dir(), app_dir().parent, Path.cwd()]
    if extra_roots:
        roots.extend(extra_roots)
    for root in roots:
        candidates.append(root / "AntiTor.exe")
        candidates.append(root / "AntiTor" / "AntiTor.exe")

    seen: set[str] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        key = str(resolved).lower()
        if key in seen:
            continue
        seen.add(key)
        if resolved.is_file():
            return str(resolved)

    for root in roots:
        try:
            found = next(_walk_limited(root), None)
        except OSError:
            found = None
        if found is not None:
            return str(found)
    return None


def launch_antitor(path: str) -> subprocess.Popen[bytes]:
    exe = Path(path)
    if not exe.is_file():
        raise FileNotFoundError(f"AntiTor.exe не найден: {path}")
    return subprocess.Popen(
        [str(exe)],
        cwd=str(exe.parent),
        close_fds=True,
    )


def describe_tor(host: str, port: int) -> str:
    if is_port_open(host, port):
        return f"Tor слушает {host}:{port}"
    return f"Tor не найден на {host}:{port}"
