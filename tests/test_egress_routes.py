"""How allowed traffic travels: outbound proxies, dialling, and loopback.

The decision itself is covered by ``test_egress_proxy`` and
``test_egress_scopes``. As there, nothing weakens it: a test resolver maps
made-up names to public addresses and a test dialer delivers the approved
connection to a local server.
"""

import asyncio
import base64
import http.client
import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from superqode.gauge.runners import AppRuntime, TargetConfig
from superqode.gauge.runners.executors import _run_shell
from superqode.sandbox import egress_proxy, spawn
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.egress_proxy import EgressProxy, blocked_address_kind, check_host
from superqode.sandbox.policy import IsolationPolicy, allow_host_for_session
from superqode.sandbox.published_port import PublishedPort, loopback_port

PUBLIC, PUBLIC6 = "93.184.216.34", "2606:2800:220:1::1"
BACKEND = ls._backend_for_platform()
CURL = shutil.which("curl")
needs_enforcement = pytest.mark.skipif(
    BACKEND == "none" or not CURL, reason="needs an OS sandbox backend and curl"
)
needs_bwrap = pytest.mark.skipif(BACKEND != "bwrap", reason="the Bubblewrap path")


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(autouse=True)
def _no_host_proxy(monkeypatch):
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


class _Upstream(http.server.BaseHTTPRequestHandler):
    """An origin server that can also play an outbound proxy."""

    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        body = f"upstream-ok {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        self.send_response(self.server.tunnel_status)
        self.end_headers()
        if self.server.tunnel_status == 200:
            self.wfile.write(b"tunnelled:" + self.connection.recv(100))
        self.close_connection = True

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    server.seen, server.tunnel_status = [], 200
    threading.Thread(target=lambda: server.serve_forever(0.02), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def start(monkeypatch):
    """Start a proxy with a given resolver table and dialer, process-wide."""
    running = []

    def factory(table=None, dialer=None):
        resolve = lambda host, port: (table or {}).get(host, [])  # noqa: E731
        proxy = EgressProxy(resolver=resolve, dialer=dialer).start()
        monkeypatch.setattr(egress_proxy, "_proxy", proxy)
        running.append(proxy)
        return proxy

    yield factory
    for proxy in running:
        proxy.stop()


def _get(port, url, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("GET", url, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def _connect(port, target):
    """Open a tunnel and say hello. Returns everything the proxy sends back."""
    with socket.create_connection(("127.0.0.1", port), 20) as sock:
        sock.settimeout(20)
        sock.sendall(f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
        data = sock.recv(65536)
        if b" 200 " in data.split(b"\r\n", 1)[0]:
            sock.sendall(b"hello")
        while chunk := sock.recv(65536):
            data += chunk
        return data


# ------------------------------------------------------------- the Host header


def test_the_host_header_is_the_checked_host(start, upstream):
    async def dial(address, port):
        return await asyncio.open_connection("127.0.0.1", upstream.server_address[1])

    allow_host_for_session("allowed.test")
    proxy = start({"allowed.test": [PUBLIC]}, dial)
    assert _get(proxy.port, "http://allowed.test/a", {"Host": "attacker.example"})[0] == 200
    assert _get(proxy.port, "http://allowed.test:8080/b", {"hOsT": "attacker.example"})[0] == 200
    seen = [headers for _, _, headers in upstream.seen]
    assert [h["Host"] for h in seen] == ["allowed.test", "allowed.test:8080"]
    assert "attacker.example" not in str(seen)


# ------------------------------------------------------------------- addresses


def test_nat64_addresses_are_judged_by_the_address_they_translate_to():
    assert blocked_address_kind("64:ff9b::8c52:7903") == ""  # 140.82.121.3
    assert blocked_address_kind("64:ff9b::a9fe:a9fe") == "link-local"  # 169.254.169.254
    assert blocked_address_kind("64:ff9b::7f00:1") == "loopback"
    assert blocked_address_kind("64:ff9b::a00:1") == "private"
    decision = check_host(
        "github.com", 443, IsolationPolicy(), resolver=lambda h, p: ["64:ff9b::8c52:7903"]
    )
    assert decision.allowed


def test_a_dead_address_does_not_hold_up_a_live_one(start, upstream):
    dialled = []

    async def dial(address, port):
        dialled.append(address)
        if ":" in address:
            await asyncio.sleep(60)  # a route that silently drops packets
        return await asyncio.open_connection("127.0.0.1", upstream.server_address[1])

    allow_host_for_session("dual.test")
    dead = [PUBLIC6, "2606:2800:220:1::2", "2606:2800:220:1::3"]
    proxy = start({"dual.test": [*dead, PUBLIC]}, dial)
    began = time.monotonic()
    assert _get(proxy.port, "http://dual.test/")[0] == 200
    assert time.monotonic() - began < 5
    assert dialled == [PUBLIC6, PUBLIC]  # the families alternate


def test_every_address_is_tried_before_giving_up(start):
    dialled = []

    async def dial(address, port):
        dialled.append(address)
        raise OSError("refused")

    allow_host_for_session("down.test")
    proxy = start({"down.test": [PUBLIC, PUBLIC6]}, dial)
    status, body = _get(proxy.port, "http://down.test/")
    assert status == 502 and "Could not connect to down.test" in body
    assert dialled == [PUBLIC, PUBLIC6]


# --------------------------------------------------------- the outbound proxy


def _use_outbound(monkeypatch, upstream, auth=""):
    url = f"http://{auth}127.0.0.1:{upstream.server_address[1]}"
    monkeypatch.setenv("http_proxy", url)
    monkeypatch.setenv("https_proxy", url)


def test_allowed_requests_go_through_the_hosts_own_proxy(start, upstream, monkeypatch):
    _use_outbound(monkeypatch, upstream, "user:p%40ss@")
    allow_host_for_session("allowed.test")
    proxy = start({})  # nothing resolves here: only the outbound proxy can
    assert _get(proxy.port, "http://allowed.test/a?b=1")[0] == 200
    assert _connect(proxy.port, "allowed.test:443").endswith(b"tunnelled:hello")
    basic = "Basic " + base64.b64encode(b"user:p@ss").decode()
    assert [(method, path) for method, path, _ in upstream.seen] == [
        ("GET", "http://allowed.test/a?b=1"),
        ("CONNECT", "allowed.test:443"),
    ]
    assert all(headers["Proxy-Authorization"] == basic for _, _, headers in upstream.seen)


def test_the_outbound_proxy_never_sees_a_refused_request(start, upstream, monkeypatch):
    _use_outbound(monkeypatch, upstream)
    allow_host_for_session("inside.test")
    proxy = start({"inside.test": ["10.1.2.3"], "other.test": [PUBLIC]})
    for url in ("http://other.test/", "http://inside.test/", "http://169.254.169.254/"):
        assert _get(proxy.port, url)[0] == 403
    assert b" 403 " in _connect(proxy.port, "other.test:443").split(b"\r\n")[0]
    assert upstream.seen == []


def test_a_refusal_by_the_outbound_proxy_is_reported(start, upstream, monkeypatch):
    _use_outbound(monkeypatch, upstream)
    upstream.tunnel_status = 407
    allow_host_for_session("allowed.test")
    answer = _connect(start({}).port, "allowed.test:443")
    assert b" 502 " in answer.split(b"\r\n")[0] and b"outbound proxy" in answer


def test_no_proxy_and_unsupported_proxies_mean_a_direct_connection(monkeypatch):
    monkeypatch.setenv("https_proxy", "proxy.corp:8080")
    monkeypatch.setenv("no_proxy", "intranet.test")
    route = egress_proxy.outbound_proxy("https", "pypi.org", 443)
    assert (route.host, route.port, route.tls) == ("proxy.corp", 8080, False)
    assert egress_proxy.outbound_proxy("https", "intranet.test", 443) is None
    monkeypatch.setenv("https_proxy", "socks5://proxy.corp:1080")
    assert egress_proxy.outbound_proxy("https", "pypi.org", 443) is None


# ---------------------------------------------------------- named loopback ports


def test_loopback_ports_belong_to_one_scope(start, upstream):
    port = upstream.server_address[1]
    proxy = start({})
    scoped = proxy.endpoint(label="agent", loopback_ports=(port,))
    assert _get(scoped.port, f"http://127.0.0.1:{port}/m")[0] == 200
    assert _get(scoped.port, f"http://127.0.0.1:{port + 1}/")[0] == 403
    assert _get(proxy.port, f"http://127.0.0.1:{port}/m")[0] == 403


def test_seatbelt_opens_only_the_named_ports(monkeypatch, start):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    start({})
    plan = spawn.plan_spawn(["true"], "/work/proj", loopback_ports=(11434,))
    assert '(allow network-outbound (remote ip "localhost:11434"))' in plan.argv[2]
    assert '(remote ip "localhost:*")' not in plan.argv[2]
    assert "NO_PROXY=localhost,127.0.0.1,::1" in plan.argv
    offline = spawn.plan_spawn(["true"], "/work/proj", allow_network=False, loopback_ports=(11434,))
    assert "11434" not in " ".join(offline.argv)


def _curl(cwd, *args, **options):
    return spawn.sandboxed_run(
        [CURL, "-sS", "-m", "10", *args], cwd, capture_output=True, text=True, timeout=60, **options
    )


@needs_enforcement
def test_a_spawn_reaches_a_named_host_port_and_no_other(tmp_path, start, upstream):
    """A peer agent and the local model server the user picked for it."""
    start({})
    port = upstream.server_address[1]
    url = f"http://127.0.0.1:{port}/v1/models"
    agent = {"allow_network": True, "network_label": "agent", "loopback_ports": (port,)}
    assert _curl(tmp_path, url, **agent).stdout == "upstream-ok /v1/models"
    assert "upstream-ok" not in _curl(tmp_path, url).stdout
    other = {**agent, "loopback_ports": (_free_port(),)}
    assert "upstream-ok" not in _curl(tmp_path, url, **other).stdout


@needs_enforcement
def test_a_command_reaches_its_own_server_with_an_ordinary_client(
    tmp_path, start, upstream, monkeypatch
):
    """The client honours the proxy variables, as curl and urllib do."""
    if BACKEND == "seatbelt":
        config = tmp_path / "user.yaml"
        config.write_text("sandbox:\n  network:\n    allow_local: true\n")
        monkeypatch.setattr("superqode.sandbox.policy._user_config_path", lambda: config)
    start({})
    port = _free_port()
    (tmp_path / "hello.txt").write_text("own-server")
    serve = f"{sys.executable} -m http.server {port} --bind 127.0.0.1"
    command = (
        f"{serve} >/dev/null 2>&1 & pid=$!; for i in 1 2 3 4 5 6 7 8 9 10; do "
        f"sleep 0.5; curl -sf http://127.0.0.1:{port}/hello.txt && break; done; kill $pid"
    )
    result = spawn.sandboxed_run(command, tmp_path, capture_output=True, text=True, timeout=60)
    assert result.stdout == "own-server", result.stderr


# ------------------------------------------------------- the in-sandbox forwarder


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the forwarder needs fork")
def test_the_forwarded_command_gets_default_signal_handling(tmp_path):
    command = ls._forwarder_argv(str(tmp_path / "none"), _free_port())
    probe = subprocess.run(
        [*command, "/bin/sh", "-c", "yes | head -1"], capture_output=True, text=True, timeout=30
    )
    assert probe.stdout == "y\n" and "roken pipe" not in probe.stderr


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the forwarder needs fork")
def test_the_forwarder_brings_in_a_host_port(start, upstream):
    """The Linux path to a local model server, without needing a namespace."""
    port, seen_as = upstream.server_address[1], _free_port()
    proxy = start({})
    endpoint = proxy.endpoint(label="agent", loopback_ports=(port,), unix_socket=True)
    from superqode.sandbox import egress_forwarder

    with egress_forwarder.connect_host_port(endpoint.unix_path, port) as sock:
        sock.sendall(b"GET /through HTTP/1.0\r\n\r\n")
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    assert b"upstream-ok /through" in data
    with pytest.raises(OSError):
        egress_forwarder.connect_host_port(endpoint.unix_path, seen_as)


# --------------------------------------------------------------- published ports


@pytest.mark.parametrize(
    ("url", "port"),
    [
        ("http://127.0.0.1:3000/health", 3000),
        ("http://localhost:8080", 8080),
        ("http://[::1]:81/", 81),
        ("http://localhost/", 80),
        ("https://staging.example.com:3000/", None),
        ("http://127.0.0.1.example.com:3000", None),
        ("", None),
        ("http://127.0.0.1:notaport", None),
    ],
)
def test_loopback_port_reads_only_loopback_urls(url, port):
    assert loopback_port(url) == port


def test_a_published_port_relays_to_the_socket_and_is_gone_after_close():
    published = PublishedPort(_free_port())
    path = published.open()
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen()
    with socket.create_connection(("127.0.0.1", published.port), 5) as client:
        inner, _ = server.accept()
        client.sendall(b"ping")
        assert inner.recv(10) == b"ping"
        inner.sendall(b"pong")
        assert client.recv(10) == b"pong"
        inner.close()
    server.close()
    published.close()
    assert not os.path.exists(os.path.dirname(path))
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", published.port), 1)


def test_a_taken_port_is_not_published():
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        published = PublishedPort(taken.getsockname()[1])
        with pytest.raises(OSError):
            published.open()
        published.close()


_APP = "import http.server,sys;http.server.test(http.server.SimpleHTTPRequestHandler,port=int(sys.argv[1]),bind='127.0.0.1')"


@needs_enforcement
def test_gauge_reaches_the_app_it_starts_and_so_do_the_suite_commands(tmp_path, start):
    start({})
    (tmp_path / "page.txt").write_text("from-the-app")
    (tmp_path / "app.py").write_text(_APP)
    port = _free_port()
    target = TargetConfig(
        start_command=f"exec {sys.executable} app.py {port}",
        base_url=f"http://127.0.0.1:{port}",
        health_url=f"http://127.0.0.1:{port}/page.txt",
        startup_timeout_s=20,
    )
    command = f"curl -sSf -m 10 http://127.0.0.1:{port}/page.txt"
    with AppRuntime(tmp_path, target) as app:  # the host's health check passed
        assert app.loopback_ports == (port,)
        code, out, err = _run_shell(command, tmp_path, 30, loopback_ports=app.loopback_ports)
        assert (code, out) == (0, "from-the-app"), err
        # Without the grant the suite command cannot see the host's loopback.
        assert _run_shell(command, tmp_path, 30)[0] != 0
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 1)


def test_gauge_does_not_open_a_port_another_server_already_has(tmp_path, upstream, monkeypatch):
    """verify.yaml comes from the project, and it names the port."""
    monkeypatch.setattr(
        "superqode.gauge.runners.runtime.sandboxed_popen",
        lambda *a, **k: subprocess.Popen(["sleep", "30"], start_new_session=True),
    )
    url = f"http://127.0.0.1:{upstream.server_address[1]}"
    with AppRuntime(tmp_path, TargetConfig(start_command="sleep 30", base_url=url)) as app:
        assert app.loopback_ports == ()


# ------------------------------------------------- what a Linux command can open


_TRY_SOCKET = """
import socket, sys
for path in sys.argv[1:]:
    try:
        socket.socket(socket.AF_UNIX).connect(path)
        print("open")
    except OSError:
        print("closed")
"""


def _try_sockets(cwd, *paths, **options):
    return spawn.sandboxed_run(
        [sys.executable, "-c", _TRY_SOCKET, *map(str, paths)],
        cwd,
        capture_output=True,
        text=True,
        timeout=60,
        **options,
    ).stdout.split()


@needs_bwrap
def test_another_sessions_proxy_sockets_are_out_of_reach(tmp_path, start):
    """Including for an offline command, and before this session has a proxy."""
    theirs = EgressProxy().start()
    try:
        path = theirs.endpoint(["vendor.test"], label="agent", unix_socket=True).unix_path
        socket.socket(socket.AF_UNIX).connect(path)  # the host can
        assert _try_sockets(tmp_path, path, allow_network=False) == ["closed"]
        start({})
        assert _try_sockets(tmp_path, path) == ["closed"]
    finally:
        theirs.stop()


@needs_bwrap
def test_host_service_sockets_are_hidden(tmp_path, monkeypatch):
    runtime = Path(tmp_path.parent) / "runtime"
    runtime.mkdir()
    (runtime / "keep").mkdir()
    sockets = [runtime / "bus", tmp_path.parent / "docker.sock"]
    servers = []
    short = Path(f"/tmp/sq-test-{os.getpid()}")  # socket paths must be short
    short.symlink_to(tmp_path.parent)
    try:
        for path in sockets:
            server = socket.socket(socket.AF_UNIX)
            server.bind(str(short / path.relative_to(tmp_path.parent)))
            server.listen()
            servers.append(server)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        monkeypatch.setenv("DOCKER_HOST", f"unix://{sockets[1]}")
        names = [short / path.relative_to(tmp_path.parent) for path in sockets]
        assert _try_sockets(tmp_path, *names) == ["closed", "closed"]
        # A trusted caller can lift one, named exactly (the user's allow_read).
        assert _try_sockets(tmp_path, *names, allow_read=(runtime,)) == ["open", "closed"]
    finally:
        short.unlink()
        for server in servers:
            server.close()


def test_a_broad_allow_read_entry_does_not_unhide_service_sockets(tmp_path, monkeypatch):
    runtime = tmp_path / "top" / "runtime"
    runtime.mkdir(parents=True)
    server = socket.socket(socket.AF_UNIX)
    short = Path(tempfile.mkdtemp(prefix="sq", dir="/tmp")).resolve()
    try:
        (short / "rt").symlink_to(runtime)
        server.bind(str(short / "rt" / "bus"))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        bus = (runtime / "bus").resolve()
        assert bus in ls._host_service_sockets()
        # An ancestor that is not itself a listed service directory lifts nothing.
        assert bus in ls._host_service_sockets(allow_read=(tmp_path / "top",))
        assert bus in ls._host_service_sockets(allow_read=(tmp_path,))
        # The listed directory, named exactly, lifts what is inside it.
        assert bus not in ls._host_service_sockets(allow_read=(runtime,))
        assert bus not in ls._host_service_sockets(allow_read=(bus,))
    finally:
        server.close()
        shutil.rmtree(short, ignore_errors=True)


def test_host_service_masks_never_cover_the_project_or_a_writable_root(tmp_path, monkeypatch):
    project = tmp_path / "run" / "project"
    project.mkdir(parents=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    assert tmp_path / "run" not in ls._host_service_directories(project, [])
    other = tmp_path / "elsewhere"
    other.mkdir()
    assert (tmp_path / "run").resolve() in ls._host_service_directories(other, [])
    assert (tmp_path / "run").resolve() not in ls._host_service_directories(other, [project])


@pytest.mark.parametrize(
    ("value", "path"),
    [
        ("unix:///run/docker.sock", "/run/docker.sock"),
        ("unix:path=/run/user/1/bus,guid=ab", "/run/user/1/bus"),
        ("tcp:host=x;unix:path=/run/b", "/run/b"),
        ("tcp://127.0.0.1:2375", ""),
        ("unix:abstract=/x", ""),
        (None, ""),
    ],
)
def test_unix_addresses(value, path):
    assert ls._unix_address(value) == path
