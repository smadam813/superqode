"""The egress proxy: protocol behaviour, lifecycle, sandbox wiring, enforcement.

Tests never weaken the decision under test. A made-up host name is mapped by a
test resolver to a public address, so ``check_host`` runs for real; a test
dialer then delivers that connection to a local server standing in for the
upstream. Both are constructor arguments of ``EgressProxy`` only.
"""

import asyncio
import http.client
import http.server
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from superqode.sandbox import egress_proxy
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import spawn
from superqode.sandbox.egress_proxy import EgressProxy
from superqode.sandbox.policy import (
    MODE_READ_ONLY,
    MODE_WORKSPACE_WRITE,
    allow_host_for_session,
    set_session_mode,
)

PUBLIC = "93.184.216.34"
HAS_BACKEND = ls._backend_for_platform() != "none"
CURL = shutil.which("curl")
BACKEND = ls._backend_for_platform()
needs_enforcement = pytest.mark.skipif(
    not (HAS_BACKEND and CURL), reason="needs an OS sandbox backend and curl"
)
needs_internet = pytest.mark.skipif(
    not (HAS_BACKEND and CURL and os.environ.get("SUPERQODE_TEST_NETWORK") == "1"),
    reason="set SUPERQODE_TEST_NETWORK=1 to run tests against the real internet",
)


class _Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"upstream-ok {self.path} host={self.headers.get('Host')}".encode()
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = b"echo:" + self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    server.seen = []
    thread = threading.Thread(target=lambda: server.serve_forever(0.02), daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _make_proxy(upstream, names=("allowed.test", "later.test")):
    table = {name: [PUBLIC] for name in names}
    table["rebind.test"] = ["10.1.2.3"]
    dialled = []

    async def dial(address, port):
        # Only ever reached with an address check_host approved.
        dialled.append((address, port))
        return await asyncio.open_connection("127.0.0.1", upstream.server_address[1])

    proxy = EgressProxy(resolver=lambda host, port: table.get(host, []), dialer=dial)
    proxy.dialled = dialled
    return proxy


@pytest.fixture
def proxy(upstream):
    egress_proxy.clear_denials()
    allow_host_for_session("allowed.test")
    allow_host_for_session("rebind.test")
    instance = _make_proxy(upstream).start()
    yield instance
    instance.stop()


@pytest.fixture
def installed_proxy(proxy, monkeypatch):
    """The test proxy as the process-wide one that sandboxed spawns use."""
    monkeypatch.setattr(egress_proxy, "_proxy", proxy)
    return proxy


def _get(proxy, url):
    # A raw proxy request. (urllib's ProxyHandler would skip the proxy for
    # hosts in the macOS system bypass list, such as 169.254/16.)
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    try:
        connection.request("GET", url)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def _connect(proxy, target):
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
    sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    return sock, data


# ---------------------------------------------------------------- protocol


def test_plain_http_is_forwarded_to_an_allowed_host(proxy, upstream):
    status, body = _get(proxy, "http://allowed.test/hello?x=1")
    assert status == 200
    assert body == "upstream-ok /hello?x=1 host=allowed.test"
    assert proxy.dialled == [(PUBLIC, 80)]  # the checked address, not a new lookup
    headers = {key.lower(): value for key, value in upstream.seen[0][2].items()}
    assert "proxy-connection" not in headers and headers["connection"] == "close"


def test_request_body_is_relayed(proxy):
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    connection.request("POST", "http://allowed.test/submit", body=b"payload" * 1000)
    response = connection.getresponse()
    assert response.status == 200 and response.read() == b"echo:" + b"payload" * 1000


def test_connect_tunnels_to_an_allowed_host(proxy):
    sock, head = _connect(proxy, "allowed.test:443")
    assert head.startswith(b"HTTP/1.1 200")
    sock.sendall(b"GET /through-tunnel HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    sock.close()
    assert b"upstream-ok /through-tunnel" in data
    assert proxy.dialled == [(PUBLIC, 443)]


def test_unlisted_host_gets_403_naming_the_host_and_the_remedy(proxy):
    status, body = _get(proxy, "http://other.test/secret?token=abc")
    assert status == 403
    assert "other.test" in body
    assert "sandbox.network.allow" in body and "~/.superqode.yaml" in body and "session" in body
    assert proxy.dialled == []

    sock, head = _connect(proxy, "other.test:443")
    sock.close()
    assert head.startswith(b"HTTP/1.1 403")
    assert b"X-SuperQode-Sandbox: denied; host=other.test" in head


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8080/",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://100.64.0.1/",
        "http://rebind.test/",  # allow-listed name, private answer
    ],
)
def test_private_and_metadata_destinations_are_refused(proxy, url):
    status, body = _get(proxy, url)
    assert status == 403
    assert proxy.dialled == []


def test_host_allowed_mid_session_works_without_restart(proxy):
    assert _get(proxy, "http://later.test/")[0] == 403
    port = proxy.port
    allow_host_for_session("later.test")
    status, body = _get(proxy, "http://later.test/now")
    assert status == 200 and body.startswith("upstream-ok /now")
    assert proxy.port == port


def test_user_config_allow_list_is_read_per_request(proxy, tmp_path, monkeypatch):
    from superqode.sandbox import policy

    config = tmp_path / "user.yaml"
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    assert _get(proxy, "http://later.test/")[0] == 403
    config.write_text("sandbox:\n  network:\n    allow: ['later.test']\n")
    assert _get(proxy, "http://later.test/")[0] == 200


def test_non_proxy_and_malformed_requests_are_rejected(proxy):
    for raw in (b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n", b"garbage\r\n\r\n"):
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(raw)
        assert sock.recv(65536).startswith(b"HTTP/1.1 400")
        sock.close()
    assert _get(proxy, "http://allowed.test/still-works")[0] == 200


def test_denials_are_recorded_with_host_and_port_only(proxy, caplog):
    caplog.set_level("DEBUG")
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    connection.request(
        "POST",
        "http://other.test:8081/path/secret-path?token=secret-token",
        body=b"secret-body",
        headers={"Authorization": "Bearer secret-credential"},
    )
    assert connection.getresponse().status == 403
    denial = egress_proxy.recent_denials()[-1]
    assert (denial.host, denial.port, denial.reason) == ("other.test", 8081, "not-allow-listed")
    assert denial.time <= time.time()
    assert set(denial.to_public_dict()) == {"host", "port", "time", "reason", "scope"}
    assert "other.test" in caplog.text
    for secret in ("secret-path", "secret-token", "secret-body", "secret-credential"):
        assert secret not in caplog.text


def test_recent_denials_are_bounded(proxy):
    for index in range(80):
        egress_proxy.record_denial(egress_proxy.Decision(False, f"h{index}.test", 443, "x"))
    assert len(egress_proxy.recent_denials()) == 50


# ---------------------------------------------------------------- lifecycle


def test_proxy_listens_on_loopback_only_and_stops(upstream):
    proxy = _make_proxy(upstream).start()
    try:
        sockets = [sock for server in proxy._servers for sock in server.sockets]
        assert [sock.getsockname()[0] for sock in sockets] == ["127.0.0.1"]
        assert proxy.port and proxy.port == sockets[0].getsockname()[1]
        assert proxy.start() is proxy and proxy.running
    finally:
        port = proxy.port
        proxy.stop()
    assert not proxy.running
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=2).close()


def test_start_is_idempotent_and_thread_safe_from_plain_threads(monkeypatch):
    monkeypatch.setattr(egress_proxy, "_proxy", None)
    ports, errors = [], []

    def proxy_threads():
        return [t for t in threading.enumerate() if t.name == "superqode-egress-proxy"]

    before = len(proxy_threads())  # an earlier test's process-wide proxy may still run

    def start():
        try:
            ports.append(egress_proxy.ensure_started().port)
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=start) for _ in range(16)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors and len(set(ports)) == 1
        assert len(proxy_threads()) == before + 1
    finally:
        egress_proxy.shutdown()


async def test_proxy_does_not_depend_on_the_callers_event_loop(monkeypatch):
    monkeypatch.setattr(egress_proxy, "_proxy", None)
    try:
        proxy = egress_proxy.ensure_started()
        assert proxy._loop is not asyncio.get_running_loop()
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(b"CONNECT nowhere.test:443 HTTP/1.1\r\n\r\n")
        assert (await reader.readline()).startswith(b"HTTP/1.1 403")
        writer.close()
    finally:
        egress_proxy.shutdown()


def test_proxy_starts_lazily_and_is_gone_after_the_process_exits(tmp_path):
    code = """
import json, sys
from pathlib import Path
from superqode.sandbox import egress_proxy, local_sandbox as ls
ls._backend_for_platform = lambda: "seatbelt"
cwd = Path(sys.argv[1])
out = {"at_import": egress_proxy.proxy_status()["proxy"]}
ls.build_sandboxed_command("true", cwd, "read-only")
ls.build_sandboxed_argv(["true"], cwd, "workspace-write", allow_network=False)
ls.build_sandboxed_command("true", cwd, "danger-full-access")
out["after_offline_spawns"] = egress_proxy.proxy_status()["proxy"]
plan = ls.build_sandboxed_command("true", cwd, "workspace-write")
status = egress_proxy.proxy_status()
out.update(after_networked_spawn=status["proxy"], port=status["port"], plan_port=plan.proxy_port)
print(json.dumps(out))
"""
    env = {**os.environ, "SUPERQODE_SANDBOX": "workspace-write"}
    result = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path)],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    import json

    out = json.loads(result.stdout.strip().splitlines()[-1])
    assert out["at_import"] == "not-started"
    assert out["after_offline_spawns"] == "not-started"
    assert out["after_networked_spawn"] == "running"
    assert out["port"] == out["plan_port"] and out["port"] > 0
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", out["port"]), timeout=2).close()


def test_unix_socket_listener_serves_the_same_proxy(proxy):
    proxy.start(unix_socket=True)
    path = proxy.unix_path
    assert path and os.path.exists(path)
    assert os.stat(os.path.dirname(path)).st_mode & 0o077 == 0
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(10)
    sock.connect(path)
    sock.sendall(b"GET http://allowed.test/unix HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    sock.close()
    assert b"upstream-ok /unix" in data
    proxy.stop()
    assert not os.path.exists(path)


# ------------------------------------------------------------ sandbox wiring


def _profile(plan):
    return plan.argv[2]


def test_seatbelt_workspace_write_allows_only_the_proxy_port(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"), MODE_WORKSPACE_WRITE)
    port = installed_proxy.port
    assert (plan.network, plan.proxy_port) == ("proxy", port)
    lines = _profile(plan).splitlines()
    deny = lines.index("(deny network*)")
    assert lines[deny + 1 : deny + 4] == [
        '(allow network-bind (local ip "localhost:*"))',
        '(allow network-inbound (local ip "localhost:*"))',
        f'(allow network-outbound (remote ip "localhost:{port}"))',
    ]
    # Nothing else re-allows any network.
    assert _profile(plan).count("(allow network") == 3
    assert plan.argv[-3:] == ["/bin/sh", "-c", "echo hi"]
    wrapper = plan.argv[3:-3]
    assert wrapper[0] == "/usr/bin/env"
    assert wrapper[1:5] == ["-u", "NO_PROXY", "-u", "no_proxy"]
    url = f"http://127.0.0.1:{port}"
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        assert f"{name}={url}" in wrapper


def test_seatbelt_offline_modes_have_no_proxy_rule_or_env(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    cwd = Path("/work/proj")
    for plan in (
        ls.build_sandboxed_command("echo hi", cwd, MODE_READ_ONLY),
        ls.build_sandboxed_argv(["/bin/sh", "-c", "echo hi"], cwd, allow_network=False),
    ):
        assert (plan.network, plan.proxy_port) == ("offline", None)
        assert "(deny network*)" in _profile(plan)
        assert "(allow network" not in _profile(plan)
        assert plan.argv[3:] == ["/bin/sh", "-c", "echo hi"]


def test_explicit_allow_network_means_proxy_never_direct(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    for mode in (MODE_READ_ONLY, MODE_WORKSPACE_WRITE):
        plan = ls.build_sandboxed_argv(["true"], Path("/work/proj"), mode, allow_network=True)
        assert plan.network == "proxy"
        assert "(deny network*)" in _profile(plan)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = ls.build_sandboxed_argv(["true"], Path("/work/proj"), allow_network=True)
    assert "--unshare-net" in plan.argv


def test_danger_full_access_is_untouched(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    set_session_mode("danger-full-access")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"))
    assert not plan.applied and plan.argv == ["/bin/sh", "-c", "echo hi"]
    assert plan.network == "direct" and plan.proxy_port is None


def test_proxy_failure_fails_closed_to_offline(monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("no sockets today")

    monkeypatch.setattr(egress_proxy, "endpoint_for", broken)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"), MODE_WORKSPACE_WRITE)
    assert plan.network == "offline" and "no sockets today" in plan.reason
    assert "(deny network*)" in _profile(plan) and "(allow network" not in _profile(plan)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"), MODE_WORKSPACE_WRITE)
    assert "--unshare-net" in plan.argv and "--setenv" not in plan.argv


def test_env_wrapper_survives_a_program_path_containing_equals(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = ls.build_sandboxed_argv(["/opt/a=b/tool", "x"], Path("/work/proj"))
    assert plan.argv[-6:] == ["/bin/sh", "-c", 'exec "$@"', "sh", "/opt/a=b/tool", "x"]


def test_bwrap_workspace_write_unshares_net_and_wires_the_forwarder(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"), MODE_WORKSPACE_WRITE)
    argv, port, path = plan.argv, installed_proxy.port, installed_proxy.unix_path
    assert (plan.network, plan.proxy_port) == ("proxy", port)
    assert path and os.path.exists(path)
    assert argv.count("--unshare-net") == 1
    bind = argv.index(path)
    assert argv[bind - 1 : bind + 2] == ["--ro-bind", path, path]
    assert bind > argv.index("--tmpfs")  # mounted after the private /tmp
    url = f"http://127.0.0.1:{port}"
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        at = argv.index(name)
        assert argv[at - 1 : at + 2] == ["--setenv", name, url]
    for name in ("NO_PROXY", "no_proxy"):
        # The loopback inside is the command's own: no proxy for it.
        at = argv.index(name)
        assert argv[at - 1 : at + 2] == ["--setenv", name, "localhost,127.0.0.1,::1"]
    chdir = argv.index("--chdir")
    source = (Path(ls.__file__).parent / "egress_forwarder.py").read_text()
    assert argv[chdir + 2 :] == [
        sys.executable,
        "-I",
        "-S",
        "-c",
        source,
        path,
        str(port),
        "--",
        "/bin/sh",
        "-c",
        "echo hi",
    ]


def test_bwrap_offline_modes_unshare_net_without_the_forwarder(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = ls.build_sandboxed_command("echo hi", Path("/work/proj"), MODE_READ_ONLY)
    assert "--unshare-net" in plan.argv and "--setenv" not in plan.argv
    assert plan.argv[plan.argv.index("--chdir") + 2 :] == ["/bin/sh", "-c", "echo hi"]
    assert installed_proxy.unix_path is None  # not even opened


def test_status_reports_network(monkeypatch, installed_proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    allow_host_for_session("mirror.example")
    _get(installed_proxy, "http://denied.test/")
    network = ls.sandbox_status()["network"]
    assert network["access"] == "proxy"
    assert network["proxy"] == "running" and network["port"] == installed_proxy.port
    assert network["listen"] == "127.0.0.1"
    assert "pypi.org" in network["allow"] and "mirror.example" in network["allow"]
    assert network["recent_denials"][-1]["host"] == "denied.test"
    set_session_mode(MODE_READ_ONLY)
    assert ls.sandbox_status()["network"]["access"] == "offline"
    set_session_mode("danger-full-access")
    assert ls.sandbox_status()["network"]["access"] == "direct"


def test_status_before_any_spawn(monkeypatch):
    monkeypatch.setattr(egress_proxy, "_proxy", None)
    network = ls.sandbox_status()["network"]
    assert network["proxy"] == "not-started" and network["port"] is None


# ------------------------------------------------------- forwarder (isolated)


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


_CLIENT = """
import sys, urllib.request, urllib.error
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://127.0.0.1:" + sys.argv[1]}))
for url in sys.argv[2:]:
    try:
        print(opener.open(url, timeout=10).read().decode())
    except urllib.error.HTTPError as error:
        print(error.code, error.read().decode().split(":")[0])
sys.exit(7)
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the forwarder needs fork")
def test_forwarder_relays_loopback_to_the_unix_socket_and_execs_the_command(proxy):
    proxy.start(unix_socket=True)
    port = _free_port()
    result = subprocess.run(
        [
            *ls._forwarder_argv(proxy.unix_path, port),
            sys.executable,
            "-c",
            _CLIENT,
            str(port),
            "http://allowed.test/via-forwarder",
            "http://other.test/",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 7, result.stderr  # the command's own exit status
    lines = result.stdout.splitlines()
    assert lines[0].startswith("upstream-ok /via-forwarder")
    assert lines[1] == "403 Network access to other.test is blocked"
    # The relay child goes away with the command, releasing the port.
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            break
        time.sleep(0.2)
    else:
        pytest.fail("forwarder relay still listening after its command exited")


def test_forwarder_reports_usage_and_missing_commands(tmp_path):
    prefix = ls._forwarder_argv(str(tmp_path / "none.sock"), _free_port())
    missing = subprocess.run(
        [*prefix, "/nonexistent/program"], capture_output=True, text=True, timeout=60
    )
    assert missing.returncode == 127 and "cannot run" in missing.stderr
    usage = subprocess.run(prefix[:5], capture_output=True, text=True, timeout=60)
    assert usage.returncode == 2 and "usage" in usage.stderr


# -------------------------------------------- real enforcement in the sandbox


def _curl(cwd, *args, **options):
    return spawn.sandboxed_run(
        [CURL, "-sS", "-m", "15", *args], cwd, capture_output=True, text=True, timeout=60, **options
    )


@needs_enforcement
def test_sandboxed_command_cannot_reach_a_local_server_directly(
    tmp_path, upstream, installed_proxy
):
    port = upstream.server_address[1]
    direct = _curl(tmp_path, "--noproxy", "*", f"http://127.0.0.1:{port}/direct")
    assert direct.returncode != 0 and "upstream-ok" not in direct.stdout
    assert upstream.seen == []
    # The same request outside the sandbox works, so the sandbox is what blocked it.
    set_session_mode("danger-full-access")
    assert "upstream-ok /direct" in _curl(tmp_path, f"http://127.0.0.1:{port}/direct").stdout


@needs_enforcement
def test_sandboxed_command_reaches_an_allowed_host_through_the_proxy(tmp_path, installed_proxy):
    result = _curl(tmp_path, "http://allowed.test/from-sandbox")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "upstream-ok /from-sandbox host=allowed.test"
    tunnel = _curl(tmp_path, "--proxytunnel", "http://allowed.test/tunnelled")
    assert tunnel.stdout.startswith("upstream-ok /tunnelled"), tunnel.stderr
    assert installed_proxy.dialled == [(PUBLIC, 80), (PUBLIC, 80)]


@needs_enforcement
def test_sandboxed_command_gets_403_for_an_unlisted_host(tmp_path, installed_proxy):
    result = _curl(tmp_path, "-w", "\n%{http_code}", "http://other.test/")
    body, _, code = result.stdout.rpartition("\n")
    assert code == "403"
    assert "other.test" in body and "sandbox.network.allow" in body
    tunnel = _curl(tmp_path, "--proxytunnel", "http://other.test/")
    assert tunnel.returncode != 0 and "403" in tunnel.stderr


@needs_enforcement
def test_sandboxed_command_cannot_reach_metadata_or_loopback(tmp_path, upstream, installed_proxy):
    port = upstream.server_address[1]
    for url in (
        "http://169.254.169.254/latest/meta-data/",
        f"http://127.0.0.1:{port}/",
        f"http://localhost:{port}/",
        "http://10.0.0.1/",
    ):
        if BACKEND == "bwrap" and ("127.0.0.1" in url or "localhost" in url):
            # Goes to the command's own loopback, where nothing listens.
            assert _curl(tmp_path, "-m", "5", url).returncode != 0, url
            continue
        via_proxy = _curl(tmp_path, "-w", "\n%{http_code}", url)
        assert via_proxy.stdout.rpartition("\n")[2] == "403", (url, via_proxy.stderr)
        direct = _curl(tmp_path, "-m", "5", "--noproxy", "*", url)
        assert direct.returncode != 0, url
    assert upstream.seen == [] and installed_proxy.dialled == []


@needs_enforcement
def test_sandboxed_command_cannot_resolve_names_itself(tmp_path, installed_proxy):
    result = _curl(tmp_path, "-m", "5", "--noproxy", "*", "http://pypi.org/")
    assert result.returncode != 0


@needs_enforcement
def test_host_approved_for_the_session_is_reachable_from_the_next_command(
    tmp_path, installed_proxy
):
    assert _curl(tmp_path, "-o", os.devnull, "-w", "%{http_code}", "http://later.test/").stdout == (
        "403"
    )
    allow_host_for_session("later.test")
    assert _curl(tmp_path, "http://later.test/ok").stdout.startswith("upstream-ok /ok")


@needs_enforcement
def test_read_only_and_explicit_offline_have_no_network_at_all(tmp_path, installed_proxy):
    for options in ({"mode": MODE_READ_ONLY}, {"allow_network": False}):
        result = _curl(
            tmp_path,
            "-m",
            "5",
            "-x",
            f"http://127.0.0.1:{installed_proxy.port}",
            "http://allowed.test/",
            **options,
        )
        assert result.returncode != 0 and "upstream-ok" not in result.stdout
    assert installed_proxy.dialled == []


@needs_enforcement
async def test_async_spawn_helpers_use_the_proxy_too(tmp_path, installed_proxy):
    process = await spawn.sandboxed_shell(
        f"{CURL} -sS -m 15 http://allowed.test/async; echo; env | grep -ci _proxy=",
        tmp_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    lines = stdout.decode().splitlines()
    assert lines[0].startswith("upstream-ok /async"), stderr
    assert int(lines[1]) >= 6


@needs_enforcement
def test_wrap_command_callers_get_the_proxy_without_passing_env(tmp_path, installed_proxy):
    command, args = spawn.wrap_command(CURL, ["-sS", "-m", "15", "http://allowed.test/w"], tmp_path)
    env = {"PATH": os.environ.get("PATH", ""), "NO_PROXY": "allowed.test"}
    result = subprocess.run(
        [command, *args], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    assert result.stdout.startswith("upstream-ok /w"), result.stderr


# ------------------------------------------------------ real internet, opt-in


@needs_internet
def test_real_registry_is_reachable_and_other_sites_are_not(tmp_path, monkeypatch):
    monkeypatch.setattr(egress_proxy, "_proxy", None)
    try:
        ok = _curl(tmp_path, "-o", os.devnull, "-w", "%{http_code}", "https://pypi.org/simple/")
        assert ok.stdout == "200", ok.stderr
        denied = _curl(tmp_path, "-o", os.devnull, "-w", "%{http_code}", "https://example.com")
        assert denied.returncode != 0 and "403" in denied.stderr
    finally:
        egress_proxy.shutdown()
