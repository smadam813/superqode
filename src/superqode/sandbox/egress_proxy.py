"""Egress allow-list: the only way out of the sandbox for network traffic.

In ``workspace-write`` a sandboxed process has no direct network. The OS
sandbox lets it reach exactly one address, a small HTTP proxy that runs in
this (host) process. The proxy tunnels HTTPS (``CONNECT``) and forwards plain
HTTP, and only to hosts on the allow-list.

One pure function, :func:`check_host`, makes the decision. The proxy uses it
for sandboxed processes and the in-process fetch tools use it for themselves
(:mod:`superqode.sandbox.guarded_http`).

Allow-list entries (``sandbox.network.allow`` in ``~/.superqode.yaml``, a
session approval via ``allow_host_for_session``, or the built-in defaults):

``example.com``         the host itself and every subdomain, on any port
``*.example.com``       subdomains only, not ``example.com`` itself
                        (``.example.com`` means the same)
``example.com:8443``    as above, restricted to that port
``203.0.113.7``         a literal IP address; raw-IP destinations are denied
                        unless listed exactly like this

Any other use of ``*`` is ignored. There is no "allow everything" entry; that
is what ``danger-full-access`` is for.

This is the one allow-list. The command classifier in
:mod:`superqode.agent.network_policy` reads the same entries and matches with
the same function, and ``SUPERQODE_NET_ALLOW`` adds to it.

Per-spawn allowances. A peer agent needs its vendor's API and sign-in hosts,
and nothing else should get them. Each distinct allowance is a *scope* with
its own loopback listener (and, for Linux, its own Unix socket). The OS
sandbox of a spawn permits that spawn's listener only, so which scope a
connection belongs to is decided by the kernel, not by anything the sandboxed
process sends. The default scope, with no extra hosts, serves everything else.

Outbound proxies. When this process is itself configured to use an HTTP proxy
(``HTTPS_PROXY`` and friends, or the macOS system setting), allowed requests
are passed on to that proxy, exactly as an unsandboxed command would do. The
allow-list still decides first.

Whatever the allow-list says, a destination is always refused when any address
it resolves to is loopback, private (RFC 1918, IPv6 unique-local), link-local
(which covers the cloud metadata address 169.254.169.254), carrier-grade NAT,
multicast, unspecified or otherwise not globally routable. The addresses that
were checked are the addresses that get dialled, so a second DNS answer cannot
swap in a private target. Behind an outbound proxy that proxy does the final
lookup; a name that resolves here is still checked here. The one exception to
the loopback rule is a port a trusted caller names for one spawn
(``loopback_ports``: a local model server, SuperQode's own tool bridge).

Nothing here logs credentials, request bodies, headers or URLs. Denials are
recorded as host, port, time and reason only.
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import ipaddress
import logging
import os
import re
import shutil
import socket
import stat
import tempfile
import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import unquote, urlsplit

from .policy import IsolationPolicy, resolve_policy

logger = logging.getLogger(__name__)

#: Package registries, source hosts and OS mirrors reachable without
#: configuration. The single default list: the command classifier's
#: ``DEFAULT_ALLOWED_DOMAINS`` is this tuple.
DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = (
    # Python
    "pypi.org",
    "pypi.python.org",
    "files.pythonhosted.org",
    # JavaScript
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    # Rust
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    # Go
    "proxy.golang.org",
    "sum.golang.org",
    "goproxy.io",
    # Ruby
    "rubygems.org",
    # Source hosts
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    # Containers and models
    "ghcr.io",
    "registry-1.docker.io",
    "auth.docker.io",
    "huggingface.co",
    # OS package mirrors
    "deb.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
)

#: Extra entries from the environment of the SuperQode process, comma-separated.
NET_ALLOW_ENV = "SUPERQODE_NET_ALLOW"

HOW_TO_ALLOW = (
    "To allow it, add the host to sandbox.network.allow in ~/.superqode.yaml, "
    "or approve it for this session with `:sandbox allow <host>`."
)

REASON_ALLOWED = "allowed"
REASON_NOT_LISTED = "not-allow-listed"
REASON_RAW_IP = "raw-ip-not-allow-listed"
REASON_BLOCKED_ADDRESS = "blocked-address"
REASON_UNRESOLVABLE = "unresolvable"
REASON_INVALID = "invalid-host"

_HOST_NAME = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")

Resolver = Callable[[str, int], Iterable[str]]


@dataclass(frozen=True)
class Decision:
    """Outcome of :func:`check_host`."""

    allowed: bool
    host: str
    port: int
    reason: str = REASON_ALLOWED
    detail: str = ""
    #: Checked addresses, in dial order. Empty when denied.
    addresses: tuple[str, ...] = ()

    @property
    def message(self) -> str:
        """What to tell the model or user. Names the host and the remedy."""
        if self.allowed:
            return f"Network access to {self.host} is allowed."
        if self.reason == REASON_BLOCKED_ADDRESS:
            return (
                f"Network access to {self.host} is blocked: it is or resolves to a "
                f"{self.detail} address. Loopback, private, link-local and cloud-metadata "
                "addresses are never reachable from SuperQode's sandbox or fetch tools, "
                "and cannot be allow-listed."
            )
        if self.reason == REASON_UNRESOLVABLE:
            return f"Network access to {self.host} failed: the host name could not be resolved."
        if self.reason == REASON_INVALID:
            return f"Network access was blocked: {self.host!r} is not a valid host name."
        what = (
            "raw IP addresses are denied unless listed explicitly"
            if self.reason == REASON_RAW_IP
            else "it is not on the sandbox egress allow-list"
        )
        return f"Network access to {self.host} is blocked: {what}. {HOW_TO_ALLOW}"


@dataclass(frozen=True)
class Denial:
    """One refused destination. Deliberately holds no URL, header or body."""

    host: str
    port: int
    time: float
    reason: str
    #: Label of the scope that refused it: "" for ordinary commands and the
    #: fetch tools, otherwise the peer agent's id.
    scope: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "time": self.time,
            "reason": self.reason,
            "scope": self.scope,
        }


# --------------------------------------------------------------------------
# The decision
# --------------------------------------------------------------------------


def blocked_address_kind(address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Why *address* may never be dialled, or "" when it is a public address."""
    try:
        ip = ipaddress.ip_address(address) if isinstance(address, str) else address
    except ValueError:
        return "unparseable"
    if ip.version == 6:
        # Addresses that carry an IPv4 address inside them are judged by it too.
        embedded = [ip.ipv4_mapped, ip.sixtofour]
        if ip.teredo:
            embedded.extend(ip.teredo)
        if ip in _NAT64:
            # The translated address decides alone: Python calls the whole
            # prefix "reserved", but it is how an IPv6-only network reaches
            # public IPv4 hosts.
            return blocked_address_kind(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        for inner in embedded:
            if inner is not None and (kind := blocked_address_kind(inner)):
                return kind
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.version == 4 and ip in _CGNAT:
        return "carrier-grade NAT"
    if ip.is_reserved:
        return "reserved"
    if ip.is_private:
        return "private"
    if not ip.is_global:
        return "reserved"
    return ""


def normalize_host(host: str) -> str:
    """Lower-case *host*, without brackets, zone or the trailing root dot."""
    host = str(host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _parse_entry(entry: str) -> tuple[str, int | None, bool] | None:
    """``(host, port or None, subdomains_only)`` for an allow-list entry."""
    text = str(entry or "").strip().lower()
    if not text:
        return None
    if "://" in text:  # forgive a pasted URL
        parts = urlsplit(text)
        try:
            text = (parts.hostname or "") + (f":{parts.port}" if parts.port else "")
        except ValueError:
            return None
    if _as_ip(normalize_host(text)) is not None:
        return normalize_host(text), None, False
    port: int | None = None
    if text.startswith("["):  # [v6]:port
        literal, _, rest = text[1:].partition("]")
        if not rest.startswith(":") or not rest[1:].isdigit():
            return None
        text, port = literal, int(rest[1:])
    elif text.count(":") == 1:
        text, _, raw_port = text.partition(":")
        if not raw_port.isdigit():
            return None
        port = int(raw_port)
    subdomains_only = False
    if text.startswith("*."):
        text, subdomains_only = text[2:], True
    elif text.startswith("."):
        text, subdomains_only = text[1:], True
    text = normalize_host(text)
    if _as_ip(text) is None and not _HOST_NAME.fullmatch(text):
        return None
    if _as_ip(text) is not None and subdomains_only:
        return None
    return text, port, subdomains_only


def entry_is_valid(entry: str) -> bool:
    """Whether *entry* is an allow-list entry this module understands."""
    return _parse_entry(entry) is not None


def host_matches(host: str, port: int, entries: Iterable[str]) -> bool:
    """True when ``host:port`` is covered by one of the allow-list *entries*."""
    host = normalize_host(host)
    literal = _as_ip(host)
    for entry in entries:
        parsed = _parse_entry(entry)
        if parsed is None:
            continue
        name, entry_port, subdomains_only = parsed
        if entry_port is not None and entry_port != port:
            continue
        entry_ip = _as_ip(name)
        if literal is not None or entry_ip is not None:
            # IP literals match exactly and never by suffix.
            if literal is not None and entry_ip is not None and literal == entry_ip:
                return True
            continue
        if host == name:
            if not subdomains_only:
                return True
        elif host.endswith("." + name):
            return True
    return False


def env_allowed_hosts() -> tuple[str, ...]:
    """Entries from ``SUPERQODE_NET_ALLOW`` in this process's environment."""
    raw = os.environ.get(NET_ALLOW_ENV, "")
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def allowed_hosts(
    policy: IsolationPolicy | None = None, extra_hosts: Iterable[str] = ()
) -> tuple[str, ...]:
    """The effective allow-list.

    Built-in defaults, ``SUPERQODE_NET_ALLOW``, the user's
    ``sandbox.network.allow`` and session approvals (both carried by
    *policy*), and *extra_hosts* for one spawn's scope.
    """
    user = tuple(policy.allowed_hosts) if policy is not None else ()
    extra = tuple(str(host).strip().lower() for host in extra_hosts if str(host).strip())
    return tuple(dict.fromkeys((*DEFAULT_ALLOWED_HOSTS, *env_allowed_hosts(), *user, *extra)))


def system_resolver(host: str, port: int) -> list[str]:
    """Resolve *host* with the system resolver. Returns address strings."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(info[4][0] for info in infos))


def check_host(
    host: str,
    port: int,
    policy: IsolationPolicy | None = None,
    *,
    resolver: Resolver | None = None,
    enforce_allow_list: bool = True,
    extra_hosts: Iterable[str] = (),
    via_proxy: bool = False,
) -> Decision:
    """Decide whether ``host:port`` may be contacted. Pure apart from *resolver*.

    *policy* supplies the user's allow-list entries; the built-in defaults
    always apply. *extra_hosts* are further entries for one spawn (a peer
    agent's vendor hosts). With ``enforce_allow_list=False`` (the fetch tools
    under ``danger-full-access``) only the address-range block applies.

    The name is matched against the allow-list first, so a host that is not
    listed is never even looked up. An allowed name is then resolved and every
    address it maps to must be public; the caller must connect to
    ``Decision.addresses`` rather than resolve again.

    *via_proxy* says an outbound proxy will carry the request. Some networks
    let only that proxy resolve public names, so a failed lookup here is then
    no refusal, and ``Decision.addresses`` may be empty.
    """
    name = normalize_host(host)
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = -1
    if (
        not name
        or not 0 < port < 65536
        or len(name) > 253
        or any(ch.isspace() or ch in "/\\@?#%" or ord(ch) < 0x20 for ch in name)
    ):
        return Decision(False, name or str(host), port, REASON_INVALID)

    entries = allowed_hosts(policy, extra_hosts)
    literal = _as_ip(name)
    if literal is not None:
        if kind := blocked_address_kind(literal):
            return Decision(False, name, port, REASON_BLOCKED_ADDRESS, kind)
        if enforce_allow_list and not host_matches(name, port, entries):
            return Decision(False, name, port, REASON_RAW_IP)
        return Decision(True, name, port, addresses=(str(literal),))

    if enforce_allow_list and not host_matches(name, port, entries):
        return Decision(False, name, port, REASON_NOT_LISTED)

    addresses = tuple(dict.fromkeys(str(a) for a in (resolver or system_resolver)(name, port)))
    if not addresses:
        if via_proxy and not _local_only_name(name):
            return Decision(True, name, port)
        return Decision(False, name, port, REASON_UNRESOLVABLE)
    for address in addresses:
        if kind := blocked_address_kind(address.split("%", 1)[0]):
            return Decision(False, name, port, REASON_BLOCKED_ADDRESS, kind)
    return Decision(True, name, port, addresses=addresses)


def _local_only_name(name: str) -> bool:
    """Names that never belong to a public host, such as a metadata service's."""
    return "." not in name or name.endswith((".local", ".localhost", ".internal"))


# --------------------------------------------------------------------------
# The host's own outbound proxy
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class OutboundProxy:
    """The HTTP proxy this machine is configured to reach the internet through."""

    host: str
    port: int
    tls: bool = False
    #: ``Proxy-Authorization`` value, or "". Never logged.
    authorization: str = ""


def _parse_proxy(url: str) -> OutboundProxy | None:
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        scheme, host = parts.scheme.lower(), parts.hostname
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None  # SOCKS is not supported; the connection is made directly.
    authorization = ""
    if parts.username is not None:
        pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
        authorization = "Basic " + base64.b64encode(pair.encode("utf-8")).decode("ascii")
    return OutboundProxy(host, port, scheme == "https", authorization)


def outbound_proxies() -> dict[str, str]:
    """This process's usable proxy settings: URL scheme to proxy URL."""
    configured = urllib.request.getproxies()
    found = {}
    for scheme in ("http", "https"):
        for url in (configured.get(scheme), configured.get("all")):
            if url and _parse_proxy(url) is not None:
                found[scheme] = url
                break
    return found


def outbound_proxy(scheme: str, host: str, port: int) -> OutboundProxy | None:
    """The proxy a request to ``host:port`` goes through, or None for direct.

    Honours ``NO_PROXY``. May block briefly on macOS; call it off the loop.
    """
    url = outbound_proxies().get(scheme)
    if url is None or urllib.request.proxy_bypass(f"{host}:{port}"):
        return None
    return _parse_proxy(url)


# --------------------------------------------------------------------------
# Recent denials (for "allow for this session" prompts)
# --------------------------------------------------------------------------

_denials: deque[Denial] = deque(maxlen=50)
_denials_lock = threading.Lock()


def record_denial(decision: Decision, scope: str = "") -> None:
    """Remember and log a refused destination. Host and port only."""
    if decision.allowed:
        return
    with _denials_lock:
        _denials.append(Denial(decision.host, decision.port, time.time(), decision.reason, scope))
    logger.info(
        "sandbox egress denied: host=%s port=%s reason=%s scope=%s",
        decision.host,
        decision.port,
        decision.reason,
        scope or "default",
    )


def recent_denials(*, since: float | None = None, scope: str | None = None) -> list[Denial]:
    """Recently refused destinations, oldest first.

    *since* keeps denials at or after that ``time.time()`` value; *scope*
    keeps one scope's ("" is ordinary commands and the fetch tools).
    """
    with _denials_lock:
        denials = list(_denials)
    return [
        denial
        for denial in denials
        if (since is None or denial.time >= since) and (scope is None or denial.scope == scope)
    ]


def denial_notice(denials: Iterable[Denial]) -> str:
    """One line for a failed command's output, or "" when nothing was refused.

    Only hosts the user could allow are named; a blocked private address is
    reported as such.
    """
    allowable, never = [], []
    for denial in denials:
        target = never if denial.reason == REASON_BLOCKED_ADDRESS else allowable
        if denial.reason in (REASON_NOT_LISTED, REASON_RAW_IP, REASON_BLOCKED_ADDRESS):
            if denial.host not in target:
                target.append(denial.host)
    parts = []
    if allowable:
        hosts = ", ".join(allowable[:5]) + (" ..." if len(allowable) > 5 else "")
        parts.append(
            f"Blocked by the sandbox: {hosts}. Allow it with `:sandbox allow {allowable[0]}` "
            "or sandbox.network.allow in ~/.superqode.yaml"
        )
    if never:
        hosts = ", ".join(never[:5]) + (" ..." if len(never) > 5 else "")
        parts.append(
            f"Blocked by the sandbox: {hosts} (loopback, private and metadata addresses "
            "cannot be allow-listed)"
        )
    return ". ".join(parts)


def clear_denials() -> None:
    with _denials_lock:
        _denials.clear()


# --------------------------------------------------------------------------
# The proxy
# --------------------------------------------------------------------------

_MAX_HEAD = 64 * 1024
_HEAD_TIMEOUT = 30.0
_CONNECT_TIMEOUT = 20.0
#: Head start each address gets before the next one is tried alongside it.
_ATTEMPT_DELAY = 0.25
_HALF_CLOSE_GRACE = 30.0
_HOP_HEADERS = {"proxy-connection", "proxy-authorization", "connection", "keep-alive"}

Dialer = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


@dataclass
class _Scope:
    """One allowance: its extra hosts and the listeners that serve it."""

    label: str
    hosts: tuple[str, ...]
    loopback_ports: tuple[int, ...] = ()
    port: int | None = None
    unix_path: str | None = None


@dataclass(frozen=True)
class Endpoint:
    """Where one spawn reaches the proxy."""

    port: int
    unix_path: str | None
    hosts: tuple[str, ...]
    label: str


class EgressProxy:
    """HTTP proxy (``CONNECT`` and plain HTTP) that enforces :func:`check_host`.

    Runs an asyncio loop on its own daemon thread, so it works the same from
    asyncio callers and plain threads, and outlives any ``asyncio.run`` of the
    caller. Every listener is on ``127.0.0.1`` with an ephemeral port, plus an
    optional Unix socket (for Linux network namespaces, where the host's
    loopback is unreachable). There is one listener per scope; see the module
    docstring.

    *resolver* and *dialer* exist for tests: a test resolver can map a made-up
    name to a public address so the real check runs unchanged, while a test
    dialer delivers that connection to a local server. They are constructor
    arguments only; no configuration file or environment variable reaches them.
    """

    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        dialer: Dialer | None = None,
        policy_provider: Callable[[], IsolationPolicy] | None = None,
    ) -> None:
        self._resolver = resolver
        self._dialer = dialer
        self._policy_provider = policy_provider or _current_policy
        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._servers: list[asyncio.AbstractServer] = []
        self._scopes: dict[tuple, _Scope] = {}
        self._default = _Scope("", ())
        self._socket_dir: str | None = None
        self.pid: int | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def port(self) -> int | None:
        """Loopback port of the default scope."""
        return self._default.port

    @property
    def unix_path(self) -> str | None:
        """Unix socket of the default scope, once one was asked for."""
        return self._default.unix_path

    @property
    def socket_dir(self) -> str | None:
        """Directory holding every scope's Unix socket, once one exists."""
        return self._socket_dir

    @property
    def running(self) -> bool:
        return (
            self._thread is not None
            and self._thread.is_alive()
            and self.pid == os.getpid()
            and self.port is not None
        )

    def start(self, *, unix_socket: bool = False) -> "EgressProxy":
        """Start listening. Safe to call repeatedly and from any thread."""
        self.endpoint(unix_socket=unix_socket)
        return self

    def endpoint(
        self,
        extra_hosts: Iterable[str] = (),
        *,
        label: str = "",
        unix_socket: bool = False,
        loopback_ports: Iterable[int] = (),
    ) -> Endpoint:
        """The listener for a spawn allowed *extra_hosts* beyond the allow-list.

        *loopback_ports* are ports on this machine's loopback that spawn may
        also reach. Starts the proxy if needed. Spawns with the same label and
        allowances share a listener; with none of them it is the default scope.
        """
        ports = tuple(sorted({int(port) for port in loopback_ports}))
        hosts = tuple(
            sorted({str(host).strip().lower() for host in extra_hosts if str(host).strip()})
        )
        with self._lock:
            if not self.running:
                self._start_thread()
            if not hosts and not label and not ports:
                scope = self._default
            else:
                key = (label, hosts, ports)
                scope = self._scopes.get(key)
                if scope is None:
                    scope = _Scope(label, hosts, ports)
                    scope.port = self._call(self._open_tcp(scope))
                    self._scopes[key] = scope
            if unix_socket and scope.unix_path is None:
                scope.unix_path = self._call(self._open_unix(scope))
            assert scope.port is not None
            return Endpoint(scope.port, scope.unix_path, scope.hosts, scope.label)

    def scopes(self) -> list[Endpoint]:
        """Every open scope, default first."""
        with self._lock:
            if not self.running:
                return []
            return [
                Endpoint(scope.port or 0, scope.unix_path, scope.hosts, scope.label)
                for scope in (self._default, *self._scopes.values())
            ]

    def _handler(self, scope: _Scope):
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await self._handle(scope, reader, writer)

        return handle

    def _start_thread(self) -> None:
        ready = threading.Event()
        failure: list[BaseException] = []
        self._servers = []
        self._scopes = {}
        self._default = default = _Scope("", ())
        self._socket_dir = None

        def run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                default.port = loop.run_until_complete(self._open_tcp(default))
            except BaseException as exc:  # noqa: BLE001 - reported to the starter
                failure.append(exc)
                ready.set()
                loop.close()
                return
            self._loop = loop
            self.pid = os.getpid()
            ready.set()
            try:
                loop.run_forever()
            finally:
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                finally:
                    loop.close()

        thread = threading.Thread(target=run, name="superqode-egress-proxy", daemon=True)
        self._thread = thread
        thread.start()
        ready.wait()
        if failure:
            self._thread = None
            raise OSError(f"could not start the sandbox egress proxy: {failure[0]}")

    def _call(self, coro: Awaitable[Any]) -> Any:
        assert self._loop is not None
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=10)

    async def _open_tcp(self, scope: _Scope) -> int:
        server = await asyncio.start_server(self._handler(scope), "127.0.0.1", 0, limit=_MAX_HEAD)
        self._servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def _open_unix(self, scope: _Scope) -> str:
        if self._socket_dir is None:
            root = prepare_socket_root()
            if root is None:
                raise OSError(f"cannot create {socket_root()}")
            self._socket_dir = tempfile.mkdtemp(prefix="s-", dir=root)
        path = os.path.join(self._socket_dir, f"proxy-{scope.port}.sock")
        server = await asyncio.start_unix_server(self._handler(scope), path, limit=_MAX_HEAD)
        os.chmod(path, 0o600)
        self._servers.append(server)
        return path

    def stop(self) -> None:
        """Stop listening and end the thread. The proxy can be started again."""
        with self._lock:
            loop, thread = self._loop, self._thread
            same_process = self.pid == os.getpid()
            self._loop = self._thread = None
            self._default = _Scope("", ())
            self._scopes = {}
            if same_process and loop is not None and thread is not None and thread.is_alive():

                async def close() -> None:
                    for server in self._servers:
                        server.close()
                    for task in asyncio.all_tasks():
                        if task is not asyncio.current_task():
                            task.cancel()

                try:
                    asyncio.run_coroutine_threadsafe(close(), loop).result(timeout=5)
                except Exception:  # noqa: BLE001 - best effort at exit
                    pass
                loop.call_soon_threadsafe(loop.stop)
                thread.join(timeout=5)
            self._servers = []
            if same_process and self._socket_dir:
                shutil.rmtree(self._socket_dir, ignore_errors=True)
            self._socket_dir = None

    # -- request handling ----------------------------------------------------

    async def _decide(
        self, scope: _Scope, host: str, port: int, scheme: str
    ) -> tuple[Decision, OutboundProxy | None]:
        if port in scope.loopback_ports and normalize_host(host) in _LOOPBACK_NAMES:
            # Named by the trusted caller that started this spawn.
            return Decision(True, host, port, addresses=("127.0.0.1", "::1")), None
        loop = asyncio.get_running_loop()

        # Resolve the policy for every request, so a host the user allows
        # mid-session works on the next attempt.
        def decide() -> tuple[Decision, OutboundProxy | None]:
            route = outbound_proxy(scheme, host, port)
            decision = check_host(
                host,
                port,
                self._policy_provider(),
                resolver=self._resolver,
                extra_hosts=scope.hosts,
                via_proxy=route is not None,
            )
            return decision, route

        decision, route = await loop.run_in_executor(None, decide)
        record_denial(decision, scope.label)
        return decision, route

    async def _dial(
        self, addresses: Iterable[str], port: int, *, tls: bool = False
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect to the first of *addresses* that answers.

        Each address gets a short head start, then the next is tried alongside
        it, alternating IPv6 and IPv4. The client cannot do this itself here,
        and one dead route must not use up its patience.
        """

        async def attempt(address: str):
            if self._dialer is not None:
                return await self._dialer(address, port)
            return await asyncio.open_connection(address, port, ssl=True if tls else None)

        waiting = _alternate_families(addresses)
        running: set[asyncio.Future] = set()
        error: BaseException | None = None
        winner = None
        try:
            while winner is None and (waiting or running):
                if waiting:
                    running.add(
                        asyncio.ensure_future(
                            asyncio.wait_for(attempt(waiting.pop(0)), _CONNECT_TIMEOUT)
                        )
                    )
                done, running = await asyncio.wait(
                    running,
                    timeout=_ATTEMPT_DELAY if waiting else None,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    if task.exception() is not None:
                        error = task.exception()
                    elif winner is None:
                        winner = task.result()
                    else:
                        task.result()[1].close()
        finally:
            for task in running:
                task.add_done_callback(_close_unused)
                task.cancel()
        if winner is None:
            raise OSError(str(error) if error else "no address to connect to")
        return winner

    async def _dial_through(
        self, route: OutboundProxy, host: str, port: int, *, tunnel: bool
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Connect to the outbound proxy, opening a tunnel through it if asked."""
        reader, writer = await self._dial((route.host,), route.port, tls=route.tls)
        if not tunnel:
            return reader, writer
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if route.authorization:
            head += f"Proxy-Authorization: {route.authorization}\r\n"
        try:
            writer.write((head + "\r\n").encode("latin-1"))
            await writer.drain()
            answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEAD_TIMEOUT)
            status = answer.split(b"\r\n", 1)[0].split(b" ", 2)
            if len(status) < 2 or not status[1].startswith(b"2"):
                raise OSError("the outbound proxy refused the connection")
        except BaseException as exc:
            writer.close()
            if isinstance(exc, (EOFError, asyncio.LimitOverrunError, asyncio.TimeoutError)):
                raise OSError("the outbound proxy did not answer the connection request") from exc
            raise
        return reader, writer

    async def _handle(
        self, scope: _Scope, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        upstream: asyncio.StreamWriter | None = None
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEAD_TIMEOUT)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                await _respond(writer, 400, "Bad Request", "Malformed or oversized proxy request.")
                return
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/"):
                await _respond(writer, 400, "Bad Request", "Malformed proxy request line.")
                return
            method, target, version = parts
            tunnel = method.upper() == "CONNECT"
            destination = _connect_target(target) if tunnel else _forward_target(target)
            if destination is None:
                await _respond(
                    writer,
                    400,
                    "Bad Request",
                    "This is SuperQode's sandbox egress proxy. It accepts CONNECT host:port "
                    "and absolute http:// requests only.",
                )
                return
            host, port, origin_form = destination

            decision, route = await self._decide(scope, host, port, "https" if tunnel else "http")
            if not decision.allowed:
                status = 502 if decision.reason == REASON_UNRESOLVABLE else 403
                await _respond(
                    writer,
                    status,
                    "Forbidden" if status == 403 else "Bad Gateway",
                    decision.message,
                    denied=decision,
                )
                return
            try:
                if route is None:
                    upstream_reader, upstream = await self._dial(decision.addresses, port)
                else:
                    upstream_reader, upstream = await self._dial_through(
                        route, host, port, tunnel=tunnel
                    )
            except OSError:
                via = " through this machine's outbound proxy" if route is not None else ""
                await _respond(
                    writer, 502, "Bad Gateway", f"Could not connect to {decision.host}:{port}{via}."
                )
                return

            if tunnel:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            else:
                upstream.write(
                    _rewrite_head(method, origin_form, version, lines[1:], host, port, route)
                )
                await upstream.drain()
            await _relay(reader, writer, upstream_reader, upstream)
        except (OSError, asyncio.CancelledError):
            pass
        except Exception:  # noqa: BLE001 - never let one connection kill the proxy
            logger.debug("sandbox egress proxy connection failed", exc_info=True)
        finally:
            for stream in (upstream, writer):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:  # noqa: BLE001
                        pass


def _current_policy() -> IsolationPolicy:
    try:
        return resolve_policy()
    except Exception:  # noqa: BLE001 - an unreadable config must not open the allow-list
        return IsolationPolicy()


_LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def _alternate_families(addresses: Iterable[str]) -> list[str]:
    """*addresses* with IPv6 and IPv4 alternating, the resolver's first choice first."""
    remaining = list(addresses)
    ordered: list[str] = []
    while remaining:
        last_v6 = ":" in ordered[-1] if ordered else None
        pick = next((a for a in remaining if (":" in a) is not last_v6), remaining[0])
        remaining.remove(pick)
        ordered.append(pick)
    return ordered


def _close_unused(task: asyncio.Future) -> None:
    """Close a connection that completed after another one had already won."""
    if not task.cancelled() and task.exception() is None:
        task.result()[1].close()


def _split_host_port(text: str, default_port: int | None) -> tuple[str, int] | None:
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        raw_port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, _, raw_port = text.partition(":")
    else:
        host, raw_port = text, ""
    if raw_port:
        if not raw_port.isdigit():
            return None
        port = int(raw_port)
    elif default_port is not None:
        port = default_port
    else:
        return None
    return (host, port) if host else None


def _connect_target(target: str) -> tuple[str, int, str] | None:
    parsed = _split_host_port(target, None)
    return (parsed[0], parsed[1], "") if parsed else None


def _forward_target(target: str) -> tuple[str, int, str] | None:
    try:
        parts = urlsplit(target)
        if parts.scheme.lower() != "http" or not parts.hostname:
            return None
        port = parts.port or 80
    except ValueError:
        return None
    origin_form = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return parts.hostname, port, origin_form


def _rewrite_head(
    method: str,
    origin_form: str,
    version: str,
    header_lines: list[str],
    host: str,
    port: int,
    route: OutboundProxy | None = None,
) -> bytes:
    """Turn a proxy request head into an origin request head.

    The ``Host`` header is always written from the checked destination. A
    client's own could name another site served by the same address, which a
    shared CDN would then route to. With *route* the request goes to an
    outbound proxy, which takes the whole URL on the request line.
    """
    authority = (f"[{host}]" if ":" in host else host) + ("" if port == 80 else f":{port}")
    target = origin_form if route is None else f"http://{authority}{origin_form}"
    out = [f"{method} {target} {version}", f"Host: {authority}"]
    if route is not None and route.authorization:
        out.append(f"Proxy-Authorization: {route.authorization}")
    for line in header_lines:
        if not line:
            continue
        name = line.partition(":")[0].strip().lower()
        if name in _HOP_HEADERS or name == "host":
            continue
        out.append(line)
    # One request per upstream connection keeps the relay a plain byte pipe.
    out.append("Connection: close")
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")


async def _respond(
    writer: asyncio.StreamWriter,
    status: int,
    phrase: str,
    message: str,
    *,
    denied: Decision | None = None,
) -> None:
    body = (message + "\n").encode("utf-8")
    head = [
        f"HTTP/1.1 {status} {phrase}",
        "Content-Type: text/plain; charset=utf-8",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if denied is not None:
        head.append(f"X-SuperQode-Sandbox: denied; host={denied.host}; reason={denied.reason}")
    try:
        writer.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body)
        await writer.drain()
    except OSError:
        pass


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass


async def _relay(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
) -> None:
    to_upstream = asyncio.ensure_future(_pipe(client_reader, upstream_writer))
    to_client = asyncio.ensure_future(_pipe(upstream_reader, client_writer))
    try:
        await asyncio.wait({to_upstream, to_client}, return_when=asyncio.FIRST_COMPLETED)
        if not to_client.done():
            # The client finished sending (half-close). Let the answer arrive,
            # but do not hold the connection open for a silent upstream.
            await asyncio.wait({to_client}, timeout=_HALF_CLOSE_GRACE)
    finally:
        to_upstream.cancel()
        to_client.cancel()


# --------------------------------------------------------------------------
# Process-wide instance
# --------------------------------------------------------------------------

_proxy: EgressProxy | None = None
_proxy_lock = threading.Lock()
_atexit_registered = False


def _instance() -> EgressProxy:
    global _proxy, _atexit_registered
    with _proxy_lock:
        if _proxy is None or (_proxy.pid is not None and _proxy.pid != os.getpid()):
            # First use, or a forked child that inherited a dead thread.
            _proxy = EgressProxy()
        if not _atexit_registered:
            atexit.register(shutdown)
            _atexit_registered = True
        return _proxy


def ensure_started(*, unix_socket: bool = False) -> EgressProxy:
    """The process-wide proxy, started on first use. Thread-safe, idempotent.

    Raises ``OSError`` when the proxy cannot listen. Callers must then run the
    spawn with no network at all, never with direct network.
    """
    return _instance().start(unix_socket=unix_socket)


def endpoint_for(
    extra_hosts: Iterable[str] = (),
    *,
    label: str = "",
    unix_socket: bool = False,
    loopback_ports: Iterable[int] = (),
) -> Endpoint:
    """The process-wide proxy's listener for one spawn's allowance."""
    return _instance().endpoint(
        extra_hosts, label=label, unix_socket=unix_socket, loopback_ports=loopback_ports
    )


def socket_root() -> Path:
    """Where every SuperQode process of this user keeps its sandbox sockets.

    One fixed place, not the shared temp directory: the Linux sandbox hides it
    whole, so a command sees neither this process's other scopes nor those of
    any other session, including ones started later. A Unix socket path may
    not exceed about 100 characters, so an unusually long home directory gets
    a fixed short one instead.
    """
    root = Path.home() / ".superqode" / "run" / "sandbox"
    if len(os.fsencode(root)) > 60:
        return Path(f"/tmp/.superqode-{os.getuid()}")
    return root


def prepare_socket_root() -> str | None:
    """Create :func:`socket_root`, private to the user. None when impossible."""
    root = socket_root()
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            return None  # someone else's, or a link planted in /tmp
        root.chmod(0o700)
        return str(root.resolve())
    except OSError:
        return None


def shutdown() -> None:
    """Stop the process-wide proxy, if it is running."""
    with _proxy_lock:
        if _proxy is not None:
            _proxy.stop()


def proxy_environment(port: int, *, loopback_direct: bool = False) -> dict[str, str]:
    """Environment variables that send a child's HTTP(S) traffic to the proxy.

    *loopback_direct* exempts loopback, for a spawn whose sandbox lets it
    connect there (its own private loopback on Linux, or ``allow_local``). The
    proxy would refuse those requests. Otherwise the refusal it returns is
    clearer than the operating system's, so nothing is exempt.
    """
    url = f"http://127.0.0.1:{port}"
    env = {}
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[name] = url
        env[name.lower()] = url
    # Node only honours the proxy variables for fetch()/http when asked to.
    env["NODE_USE_ENV_PROXY"] = "1"
    if loopback_direct:
        for name in PROXY_ENV_UNSET:
            env[name] = "localhost,127.0.0.1,::1"
    return env


#: The user's exemption list never reaches a proxied child: it would send the
#: named hosts direct, which the sandbox then refuses with a confusing error.
PROXY_ENV_UNSET = ("NO_PROXY", "no_proxy")


def proxy_status(policy: IsolationPolicy | None = None) -> dict[str, Any]:
    """Diagnostics: proxy state, port, effective allow-list, recent denials."""
    proxy = _proxy
    running = bool(proxy and proxy.running)
    scopes = proxy.scopes() if running and proxy else []
    return {
        "proxy": "running" if running else "not-started",
        "port": proxy.port if running and proxy else None,
        "listen": "127.0.0.1" if running else None,
        "unix_socket": proxy.unix_path if running and proxy else None,
        "allow": list(allowed_hosts(policy if policy is not None else _current_policy())),
        # Peer-agent scopes: the default allow-list plus these hosts.
        "scopes": [
            {"label": scope.label, "port": scope.port, "hosts": list(scope.hosts)}
            for scope in scopes
            if scope.label or scope.hosts
        ],
        "recent_denials": [denial.to_public_dict() for denial in recent_denials()],
    }


__all__ = [
    "DEFAULT_ALLOWED_HOSTS",
    "Decision",
    "Denial",
    "EgressProxy",
    "Endpoint",
    "NET_ALLOW_ENV",
    "HOW_TO_ALLOW",
    "PROXY_ENV_UNSET",
    "allowed_hosts",
    "blocked_address_kind",
    "check_host",
    "clear_denials",
    "denial_notice",
    "endpoint_for",
    "entry_is_valid",
    "env_allowed_hosts",
    "ensure_started",
    "host_matches",
    "normalize_host",
    "outbound_proxies",
    "outbound_proxy",
    "prepare_socket_root",
    "proxy_environment",
    "proxy_status",
    "recent_denials",
    "record_denial",
    "shutdown",
    "socket_root",
    "system_resolver",
]
