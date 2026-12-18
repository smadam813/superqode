"""Network destination allowlist for shell commands.

Pairs with the command-safety classifier: when a command reaches the network,
this decides whether its destinations are *trusted* (known package registries /
source hosts → safe to auto-run), *untrusted* (a host not on the allowlist →
flag/deny), or *unknown* (no host could be determined → ask).

This is the network policy layer. It does not itself enforce at the OS level —
the local sandbox does that — but it lets trusted installs (`pip install`,
`npm install`, `git clone github…`) run without prompts while still gating
arbitrary egress like `curl evil.com`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# One allow-list. The entries, their matching rules and the user's additions
# all come from the sandbox egress policy (``superqode.sandbox.egress_proxy``),
# which is what actually enforces them for sandboxed commands and the fetch
# tools. This module only classifies a command line before it runs.
from superqode.sandbox.egress_proxy import DEFAULT_ALLOWED_HOSTS, allowed_hosts, host_matches

#: Trusted by default. The same tuple the egress proxy starts from.
DEFAULT_ALLOWED_DOMAINS = frozenset(DEFAULT_ALLOWED_HOSTS)

# Commands whose implicit destination is a known registry even without a URL.
_IMPLICIT_REGISTRY = {
    "pip": "files.pythonhosted.org",
    "pip3": "files.pythonhosted.org",
    "uv": "files.pythonhosted.org",
    "poetry": "files.pythonhosted.org",
    "npm": "registry.npmjs.org",
    "pnpm": "registry.npmjs.org",
    "yarn": "registry.yarnpkg.com",
    "cargo": "crates.io",
    "gem": "rubygems.org",
    "bundle": "rubygems.org",
}

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://([^/\s'\"]+)", re.IGNORECASE)
_SCP_RE = re.compile(r"\b[\w.-]+@([\w.-]+):", re.IGNORECASE)  # git@github.com:owner/repo


@dataclass
class NetworkVerdict:
    """Result of evaluating a network command against the allowlist."""

    status: str  # "trusted" | "untrusted" | "unknown" | "none"
    hosts: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)


def load_allowlist() -> set[str]:
    """The entries a command's destinations are classified against.

    The sandbox egress allow-list (built-in defaults, ``SUPERQODE_NET_ALLOW``,
    ``sandbox.network.allow`` in ``~/.superqode.yaml`` and session approvals),
    plus the active governance bundle's ``allowed_hosts``. Governance hosts
    only affect this classification (whether a command is prompted for or
    denied up front); a bundle can come from the project, so it does not
    widen what the sandbox lets through.
    """
    try:
        from superqode.sandbox.policy import resolve_policy

        policy = resolve_policy()
    except Exception:
        policy = None
    domains = set(allowed_hosts(policy))
    try:
        from superqode.governance import active_governance

        bundle = active_governance()
        if bundle is not None:
            domains.update(item.lower() for item in bundle.allowed_hosts)
    except Exception:
        pass
    return domains


def _without_port(entry: str) -> str:
    head, sep, tail = entry.rpartition(":")
    return head if sep and tail.isdigit() and ":" not in head else entry


def _host_allowed(host: str, allowlist: set[str], port: int | None = None) -> bool:
    """Same matching as the egress proxy (``host_matches``).

    Without a known *port* a port-restricted entry still counts as naming a
    trusted host.
    """
    name = _without_port(host.lower())
    if port is not None:
        return host_matches(name, port, allowlist)
    return host_matches(name, 443, [_without_port(entry) for entry in allowlist])


_SCHEME_PORTS = {"http": 80, "https": 443}


def _destinations(command: str) -> list[tuple[str, int | None]]:
    """``(host, port)`` for each destination; the port is None when unstated."""
    hosts: list[tuple[str, int | None]] = []
    for match in _URL_RE.finditer(command):
        netloc = match.group(1)
        if "@" in netloc:  # strip creds: user:pass@host
            netloc = netloc.split("@", 1)[1]
        host, _, rest = netloc.partition(":")
        digits = re.match(r"\d+", rest)
        scheme = match.group(0).partition("://")[0].lower()
        hosts.append((host, int(digits.group()) if digits else _SCHEME_PORTS.get(scheme)))
    for match in _SCP_RE.finditer(command):
        hosts.append((match.group(1), None))

    if not hosts:
        # No explicit URL: infer the implicit registry for package managers.
        for token in command.split():
            base = token.split("/")[-1]
            if base in _IMPLICIT_REGISTRY:
                hosts.append((_IMPLICIT_REGISTRY[base], 443))
                break
    # De-dupe, preserve order.
    return [item for item in dict.fromkeys(hosts) if item[0]]


def extract_hosts(command: str) -> list[str]:
    """Pull destination hosts out of a network command (URLs, scp/git targets)."""
    return list(dict.fromkeys(host for host, _ in _destinations(command)))


def check_network(command: str, allowlist: set[str] | None = None) -> NetworkVerdict:
    """Classify a network command's destinations against the allowlist."""
    allowlist = allowlist if allowlist is not None else load_allowlist()
    destinations = _destinations(command)
    hosts = list(dict.fromkeys(host for host, _ in destinations))
    if not hosts:
        return NetworkVerdict(status="unknown", hosts=[])
    blocked = list(
        dict.fromkeys(h for h, port in destinations if not _host_allowed(h, allowlist, port))
    )
    if blocked:
        return NetworkVerdict(status="untrusted", hosts=hosts, blocked=blocked)
    return NetworkVerdict(status="trusted", hosts=hosts)


def check_destination(host: str, protocol: str) -> dict | None:
    """Check a structured Codex network destination without inventing a shell command."""
    if not isinstance(host, str) or not host or any(c in host for c in "/@?#\\\n\r\t "):
        return None
    try:
        parsed = urlparse("//" + host)
        hostname, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if not hostname:
        return None
    hostname = hostname.rstrip(".").lower()
    allowed = _host_allowed(
        hostname, load_allowlist(), port or {"http": 80, "https": 443}.get(protocol)
    )
    return {
        "host": hostname,
        "port": port or {"http": 80, "https": 443}.get(protocol),
        "protocol": protocol,
        "network_status": "trusted" if allowed else "untrusted",
    }


def strict_mode() -> bool:
    """When set, untrusted network destinations are denied rather than prompted."""
    try:
        from superqode.governance import active_governance

        bundle = active_governance()
        if bundle is not None and bundle.network_strict:
            return True
    except Exception:
        pass
    return os.environ.get("SUPERQODE_NET_STRICT", "").strip().lower() in ("1", "true", "yes")
