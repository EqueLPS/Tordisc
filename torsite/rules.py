from __future__ import annotations

import ipaddress
import json
import re
import threading
from collections.abc import Iterable
from urllib.parse import urlsplit

_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def _clean_host(value: str) -> str | None:
    """Extract a bare hostname from a domain, URL or host:port string."""
    text = value.strip().strip("\"'").strip()
    if not text:
        return None
    if text.startswith("//"):
        text = "http:" + text
    if "://" in text:
        try:
            host = urlsplit(text).hostname
        except ValueError:
            return None
        if not host:
            return None
    else:
        if "@" in text:
            text = text.rsplit("@", 1)[1]
        text = re.split(r"[/\\?#]", text, 1)[0]
        if text.startswith("["):  # [IPv6]:port
            end = text.find("]")
            if end < 0:
                return None
            host = text[1:end]
        else:
            host = text
            if host.count(":") == 1:
                candidate, port = host.rsplit(":", 1)
                if port.isdigit():
                    host = candidate
    host = host.strip().strip("[]").strip().lower().rstrip(".")
    if not host:
        return None
    if any(ord(ch) > 127 for ch in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return host


def normalize_site(value: str) -> str | None:
    """Return a canonical rule or None if the input is not a usable host.

    Bare ``example.com`` matches the domain and all of its subdomains.
    ``*.example.com`` matches subdomains only.
    """
    text = value.strip().strip("\"'").strip()
    if not text:
        return None

    wildcard = False
    if text.startswith("*."):
        wildcard = True
        text = text[2:].strip()

    host = _clean_host(text)
    if not host:
        return None
    if host.startswith("*."):
        wildcard = True
        host = host[2:]

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253:
            return None
        labels = host.split(".")
        if len(labels) < 2:
            # A bare single label is almost always junk (or an intranet name
            # that a PAC-based public-site list cannot use meaningfully).
            return None
        if not all(_HOST_LABEL_RE.match(label) for label in labels):
            return None
        if wildcard and len(labels) < 2:
            return None
        return f"*.{host}" if wildcard else host
    else:
        if wildcard:
            return None
        return address.compressed


def normalize_sites(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            continue
        site = normalize_site(value)
        if site and site not in seen:
            seen.add(site)
            result.append(site)
    return result


def parse_site_list(text: str) -> tuple[list[str], list[str]]:
    """Parse lines / commas / semicolons. Returns (valid, rejected)."""
    valid: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()

    cleaned_lines: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            cleaned_lines.append(line)

    for token in re.split(r"[\s,;]+", "\n".join(cleaned_lines)):
        token = token.strip()
        if not token:
            continue
        site = normalize_site(token)
        if not site:
            rejected.append(token)
        elif site not in seen:
            seen.add(site)
            valid.append(site)
    return valid, rejected


def host_matches(pattern: str, host: str) -> bool:
    candidate = (host or "").strip().lower().rstrip(".")
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if any(ord(ch) > 127 for ch in candidate):
        try:
            candidate = candidate.encode("idna").decode("ascii")
        except UnicodeError:
            return False

    if pattern.startswith("*."):
        base = pattern[2:]
        return candidate.endswith("." + base) and candidate != base

    # IP addresses are matched exactly; a suffix rule would be misleading.
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        return candidate == pattern

    try:
        ipaddress.ip_address(pattern)
    except ValueError:
        pass
    else:
        return candidate == pattern

    return candidate == pattern or candidate.endswith("." + pattern)


def open_url_for(pattern: str) -> str:
    host = pattern[2:] if pattern.startswith("*.") else pattern
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            display = host.encode("ascii").decode("idna")
        except (UnicodeError, AttributeError):
            display = host
        return "https://" + display + "/"
    if address.version == 6:
        return f"https://[{address.compressed}]/"
    return f"https://{address.compressed}/"


def display_site(pattern: str) -> str:
    host = pattern[2:] if pattern.startswith("*.") else pattern
    try:
        display = host.encode("ascii").decode("idna")
    except (UnicodeError, AttributeError):
        display = host
    return f"*.{display}" if pattern.startswith("*.") else display


def build_pac(
    patterns: Iterable[str],
    proxy_host: str,
    proxy_port: int,
    capture_all: bool = True,
) -> str:
    rules = sorted(set(normalize_sites(patterns)))
    proxy = f"PROXY {proxy_host}:{int(proxy_port)}"
    if capture_all:
        # The proxy sees every domain, so the journal can show what the
        # computer connects to.  Loopback and plain intranet names stay
        # direct so local services never loop through TorSite.
        return (
            f"// TorSite PAC: all non-local traffic is split by {len(rules)} rule(s) inside TorSite.\n"
            "function FindProxyForURL(url, host) {\n"
            '    if (!host) return "DIRECT";\n'
            "    host = host.toLowerCase();\n"
            '    if (host === "localhost" || host === "127.0.0.1" || '
            'host === "::1" || host === "[::1]") return "DIRECT";\n'
            '    if (isPlainHostName(host) || shExpMatch(host, "127.*") || '
            'dnsDomainIs(host, ".local")) return "DIRECT";\n'
            f'    return "{proxy}";\n'
            "}\n"
        )

    rules_js = json.dumps(rules, ensure_ascii=True)
    return (
        "// TorSite PAC: only the listed domains use Tor.\n"
        "function FindProxyForURL(url, host) {\n"
        '    if (!host) return "DIRECT";\n'
        "    host = host.toLowerCase();\n"
        '    if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);\n'
        f"    var rules = {rules_js};\n"
        "    for (var i = 0; i < rules.length; i++) {\n"
        "        var rule = rules[i];\n"
        '        if (rule.indexOf("*.") === 0) {\n'
        "            var base = rule.substring(2);\n"
        f'            if (dnsDomainIs(host, "." + base)) return "{proxy}";\n'
        '        } else if (host === rule || dnsDomainIs(host, "." + rule)) {\n'
        f'            return "{proxy}";\n'
        "        }\n"
        "    }\n"
        '    return "DIRECT";\n'
        "}\n"
    )


def pac_url(host: str, port: int, cache_buster: int | None = None) -> str:
    url = f"http://{host}:{int(port)}/proxy.pac"
    if cache_buster is not None:
        url += f"?v={int(cache_buster)}"
    return url


class RuleBook:
    """Thread-safe snapshot of the active rules."""

    def __init__(self, sites: Iterable[str] = ()) -> None:
        self._lock = threading.Lock()
        self._sites: tuple[str, ...] = tuple(normalize_sites(sites))

    @property
    def sites(self) -> tuple[str, ...]:
        return self._sites

    def set_sites(self, sites: Iterable[str]) -> None:
        snapshot = tuple(normalize_sites(sites))
        with self._lock:
            self._sites = snapshot

    def match(self, host: str) -> bool:
        return any(host_matches(pattern, host) for pattern in self._sites)
