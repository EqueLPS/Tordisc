#!/usr/bin/env python3
"""Bump, build and release TorSite without external dependencies."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = ROOT / "torsite" / "__init__.py"
VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE)


def read_version() -> str:
    text = VERSION_FILE.read_text(encoding="utf-8")
    match = VERSION_RE.search(text)
    if not match:
        raise SystemExit(f"Не найден __version__ в {VERSION_FILE}")
    return match.group(1)


def write_version(version: str) -> None:
    text = VERSION_FILE.read_text(encoding="utf-8")
    new_text, count = VERSION_RE.subn(f'__version__ = "{version}"', text, count=1)
    if count != 1:
        raise SystemExit("Не удалось обновить версию")
    VERSION_FILE.write_text(new_text, encoding="utf-8")


def bump(kind: str) -> str:
    current = read_version()
    parts = current.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise SystemExit(f"Ожидался формат x.y.z, получено: {current}")
    major, minor, patch = (int(part) for part in parts)
    if kind == "major":
        major, minor, patch = major + 1, 0, 0
    elif kind == "minor":
        minor, patch = minor + 1, 0
    else:
        patch += 1
    version = f"{major}.{minor}.{patch}"
    write_version(version)
    print(f"Версия: {current} -> {version}")
    return version


def run(command: list[object], **kwargs: object) -> None:
    printable = " ".join(str(part) for part in command)
    print(f"+ {printable}")
    subprocess.run([str(part) for part in command], cwd=ROOT, check=True, **kwargs)


def run_tests() -> None:
    run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])


def build() -> str:
    if sys.platform != "win32":
        raise SystemExit("Сборка exe поддерживается только в Windows.")
    version = read_version()
    try:
        run(
            [sys.executable, "-m", "PyInstaller", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError:
        raise SystemExit(
            "PyInstaller не установлен. Выполните: python -m pip install --upgrade pyinstaller"
        ) from None

    run_tests()
    icon = ROOT / "TorSite.ico"
    run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onefile",
            "--windowed",
            "--name",
            "TorSite",
            "--icon",
            icon,
            "--add-data",
            f"{icon};.",
            "--distpath",
            ROOT / "dist",
            "--workpath",
            ROOT / "build",
            "--specpath",
            ROOT / "build",
            ROOT / "TorSite.pyw",
        ]
    )

    exe = ROOT / "dist" / "TorSite.exe"
    if not exe.is_file():
        raise SystemExit(f"Не найден собранный exe: {exe}")

    zip_path = ROOT / "dist" / "TorSite-portable.zip"
    files = [
        exe,
        ROOT / "README.md",
        ROOT / "PRIVACY.md",
        ROOT / "CHANGELOG.md",
        ROOT / "LICENSE",
        ROOT / "docs" / "HOW-IT-WORKS.md",
    ]
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            if not path.is_file():
                continue
            if path.parent == ROOT / "docs":
                arcname = f"docs/{path.name}"
            else:
                arcname = path.name
            archive.write(path, arcname=arcname)

    print(f"Готово: {exe}")
    print(f"Архив: {zip_path}")
    print(f"Версия: {version}")
    return version


def git_release(version: str, push: bool) -> None:
    if not (ROOT / ".git").exists():
        print("Git-репозиторий не найден: zip собран, коммит/тег пропущены.")
        return
    run(["git", "add", "-A"])
    run(["git", "commit", "-m", f"Release v{version}"])
    tag = f"v{version}"
    existing = subprocess.run(
        ["git", "tag", "-l", tag],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    if existing.stdout.strip():
        print(f"Тег {tag} уже существует, пропускаю создание.")
    else:
        run(["git", "tag", "-a", tag, "-m", f"TorSite {version}"])
    if push:
        branch = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        run(["git", "push", "origin", branch, "--tags"])


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description="TorSite release helper")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("version", help="Показать текущую версию")

    bump_parser = subparsers.add_parser("bump", help="Увеличить версию")
    bump_parser.add_argument("kind", choices=["major", "minor", "patch"])

    subparsers.add_parser("build", help="Тесты, exe и portable zip")

    release_parser = subparsers.add_parser(
        "release", help="Bump, build, git-коммит и тег"
    )
    release_parser.add_argument(
        "kind", nargs="?", default="patch", choices=["major", "minor", "patch"]
    )
    release_parser.add_argument(
        "--push", action="store_true", help="Отправить ветку и теги в origin"
    )

    args = parser.parse_args()
    if args.command == "version":
        print(read_version())
    elif args.command == "bump":
        bump(args.kind)
    elif args.command == "build":
        build()
    elif args.command == "release":
        version = bump(args.kind)
        build()
        git_release(version, args.push)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
