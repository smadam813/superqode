"""Per-spawn egress allowances, loopback rules, the single allow-list and its UX.

Same approach as ``test_egress_proxy``: the decision runs for real against
made-up names that a test resolver maps to a public address; a test dialer
delivers the approved connection to a local server.
"""

import asyncio
import http.client
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from superqode.agent import network_policy
from superqode.app.mixins.slash_commands import SlashCommandMixin
from superqode.sandbox import agent_profiles, egress_proxy, policy
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import spawn
from superqode.sandbox.egress_proxy import EgressProxy, check_host
from superqode.sandbox.policy import (
    MODE_READ_ONLY,
    IsolationPolicy,
    allow_host_for_session,
    resolve_policy,
    set_session_mode,
)
from superqode.tools.base import ToolContext
from superqode.tools.shell_tools import BashTool

PUBLIC = "93.184.216.34"
HAS_BACKEND = ls._backend_for_platform() != "none"
BACKEND = ls._backend_for_platform()
CURL = shutil.which("curl")
needs_enforcement = pytest.mark.skipif(
    not (HAS_BACKEND and CURL), reason="needs an OS sandbox backend and curl"
)


class _Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"upstream-ok {self.path} host={self.headers.get('Host')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=lambda: server.serve_forever(0.02), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def proxy(upstream, monkeypatch):
    """A started proxy, installed as the process-wide one."""
    names = ("allowed.test", "vendor.test", "api.vendor.test", "other.test", "later.test")
    table = {name: [PUBLIC] for name in names}
    table["localhost"] = ["127.0.0.1"]

    async def dial(address, port):
        return await asyncio.open_connection("127.0.0.1", upstream.server_address[1])

    egress_proxy.clear_denials()
    instance = EgressProxy(resolver=lambda host, port: table.get(host, []), dialer=dial).start()
    monkeypatch.setattr(egress_proxy, "_proxy", instance)
    yield instance
    instance.stop()


def _get(port, url):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", url)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


class _Log:
    def __init__(self):
        self.lines = []

    def add_error(self, text):
        self.lines.append(("error", str(text)))

    def add_info(self, text):
        self.lines.append(("info", str(text)))

    def add_success(self, text):
        self.lines.append(("success", str(text)))

    def write(self, renderable):
        self.lines.append(("write", getattr(renderable, "plain", str(renderable))))

    @property
    def text(self):
        return "\n".join(text for _, text in self.lines)


def _slash(args):
    log = _Log()
    SlashCommandMixin._handle_sandbox(object(), args, log)
    return log


# ------------------------------------------------------------ scopes (proxy)


def test_extra_hosts_apply_to_their_own_listener_only(proxy):
    scoped = proxy.endpoint(["vendor.test"], label="agent-x")
    assert scoped.port != proxy.port and scoped.hosts == ("vendor.test",)
    assert _get(scoped.port, "http://vendor.test/a")[0] == 200
    assert _get(scoped.port, "http://api.vendor.test/a")[0] == 200  # subdomain of the entry
    # The default listener, which every other spawn uses, did not gain the host.
    status, body = _get(proxy.port, "http://vendor.test/a")
    assert status == 403 and "vendor.test" in body
    # A scope still has the ordinary allow-list and the ordinary refusals.
    allow_host_for_session("allowed.test")
    assert _get(scoped.port, "http://allowed.test/")[0] == 200
    assert _get(scoped.port, "http://other.test/")[0] == 403
    assert _get(scoped.port, "http://127.0.0.1:9/")[0] == 403
    assert _get(scoped.port, "http://169.254.169.254/")[0] == 403


def test_a_scope_cannot_allow_list_a_private_address(proxy):
    scoped = proxy.endpoint(["10.0.0.5", "localhost", "127.0.0.1"], label="agent-x")
    for url in ("http://10.0.0.5/", "http://localhost/", "http://127.0.0.1/"):
        assert _get(scoped.port, url)[0] == 403


def test_scopes_are_shared_by_allowance_and_listen_on_loopback(proxy):
    first = proxy.endpoint(["Vendor.test", "b.test"], label="agent-x")
    again = proxy.endpoint(["b.test", "vendor.test"], label="agent-x")
    other = proxy.endpoint(["vendor.test"], label="agent-y")
    assert first == again and other.port not in (first.port, proxy.port)
    assert proxy.endpoint().port == proxy.port and proxy.endpoint([]).label == ""
    listeners = [sock.getsockname()[0] for server in proxy._servers for sock in server.sockets]
    assert listeners == ["127.0.0.1"] * 3
    assert [scope.label for scope in proxy.scopes()] == ["", "agent-x", "agent-y"]


def test_denials_carry_their_scope(proxy):
    scoped = proxy.endpoint(["vendor.test"], label="agent-x")
    started = time.time()
    _get(proxy.port, "http://other.test/")
    _get(scoped.port, "http://later.test/")
    by_scope = {d.scope: d.host for d in egress_proxy.recent_denials(since=started)}
    assert by_scope == {"": "other.test", "agent-x": "later.test"}
    assert [d.host for d in egress_proxy.recent_denials(scope="")] == ["other.test"]
    assert egress_proxy.recent_denials(since=time.time() + 60) == []


def test_each_scope_gets_its_own_unix_socket_in_one_private_directory(proxy):
    default = proxy.endpoint(unix_socket=True)
    scoped = proxy.endpoint(["vendor.test"], label="agent-x", unix_socket=True)
    assert default.unix_path != scoped.unix_path
    directory = proxy.socket_dir
    assert {os.path.dirname(default.unix_path), os.path.dirname(scoped.unix_path)} == {directory}
    assert os.stat(directory).st_mode & 0o077 == 0

    def via(path, url):
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(10)
        sock.connect(path)
        sock.sendall(f"GET {url} HTTP/1.1\r\n\r\n".encode())
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
        sock.close()
        return data.split(b" ", 2)[1]

    assert via(scoped.unix_path, "http://vendor.test/") == b"200"
    assert via(default.unix_path, "http://vendor.test/") == b"403"


# ------------------------------------------------- scopes (sandbox planning)


def test_seatbelt_spawn_is_allowed_only_its_own_scope_port(monkeypatch, proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    cwd = Path("/work/proj")
    plain = ls.build_sandboxed_argv(["true"], cwd)
    agent = ls.build_sandboxed_argv(
        ["true"], cwd, allow_network=True, allowed_hosts=("vendor.test",), network_label="agent-x"
    )
    assert plain.proxy_port == proxy.port and agent.proxy_port != proxy.port
    for plan, other in ((plain, agent), (agent, plain)):
        assert f'(remote ip "localhost:{plan.proxy_port}")' in plan.argv[2]
        assert f"localhost:{other.proxy_port}" not in plan.argv[2]
        assert f"HTTPS_PROXY=http://127.0.0.1:{plan.proxy_port}" in plan.argv
    # An offline spawn opens no scope, whatever hosts it was handed.
    offline = ls.build_sandboxed_argv(
        ["true"], cwd, allow_network=False, allowed_hosts=("late.test",)
    )
    assert offline.network == "offline" and len(proxy.scopes()) == 2


def test_bwrap_hides_every_socket_then_binds_only_its_own(monkeypatch, proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    cwd = Path("/work/proj")
    agent = ls.build_sandboxed_argv(
        ["true"], cwd, allow_network=True, allowed_hosts=("vendor.test",), network_label="agent-x"
    )
    plain = ls.build_sandboxed_argv(["true"], cwd)
    directory = egress_proxy.prepare_socket_root()  # shared by every session
    assert proxy.socket_dir.startswith(directory + os.sep)
    sockets = {scope.label: scope.unix_path for scope in proxy.scopes()}
    assert set(sockets) == {"", "agent-x"} and all(sockets.values())
    for plan, own, foreign in (
        (plain, sockets[""], sockets["agent-x"]),
        (agent, sockets["agent-x"], sockets[""]),
    ):
        argv = plan.argv
        hide = argv.index(directory)
        assert argv[hide - 1] == "--tmpfs"
        bind = argv.index(own)
        assert argv[bind - 1 : bind + 2] == ["--ro-bind", own, own] and bind > hide
        assert foreign not in argv
        assert "--unshare-net" in argv
    # Offline spawns hide the sockets too and bind none.
    offline = ls.build_sandboxed_argv(["true"], cwd, allow_network=False)
    assert offline.argv[offline.argv.index(directory) - 1] == "--tmpfs"
    assert not any(path in offline.argv for path in sockets.values())


def test_spawn_helpers_pass_the_allowance_through(monkeypatch, proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = spawn.plan_spawn(
        ["true"], "/work/proj", allow_network=True, allowed_hosts=["vendor.test"], network_label="x"
    )
    assert plan.proxy_port == proxy.endpoint(["vendor.test"], label="x").port
    command, args = spawn.wrap_command(
        "true", [], "/work/proj", allowed_hosts=("vendor.test",), network_label="x"
    )
    assert f"HTTP_PROXY=http://127.0.0.1:{plan.proxy_port}" in args


def test_read_only_is_offline_except_for_a_peer_agent(monkeypatch, proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    set_session_mode(MODE_READ_ONLY)
    assert ls.build_sandboxed_argv(["true"], Path("/work/proj")).network == "offline"
    agent = ls.build_sandboxed_argv(["true"], Path("/work/proj"), allow_network=True)
    assert agent.network == "proxy" and "(deny network*)" in agent.argv[2]


# ------------------------------------------------------------ agent profiles


def test_bundled_agents_name_their_vendor_hosts():
    hosts = {profile.agent_id: set(profile.hosts) for profile in agent_profiles.AGENT_PROFILES}
    # platform.claude.com refreshes every sign-in's token.
    assert {"api.anthropic.com", "claude.ai", "platform.claude.com"} <= hosts["claude"]
    assert {"api.openai.com", "chatgpt.com", "auth.openai.com"} <= hosts["codex"]
    assert {"generativelanguage.googleapis.com", "oauth2.googleapis.com"} <= hosts["gemini"]
    assert hosts["grok"] == {"api.x.ai"}
    assert {"api.github.com", "github.com"} <= hosts["copilot"]
    for plan in ("api", "api.individual", "api.business", "api.enterprise"):
        assert egress_proxy.host_matches(f"{plan}.githubcopilot.com", 443, hosts["copilot"])
    for names in hosts.values():
        for name in names:
            assert egress_proxy.entry_is_valid(name) and "*" not in name


def test_allowance_carries_hosts_only_for_an_identified_agent(tmp_path, monkeypatch):
    config = tmp_path / "user.yaml"
    config.write_text(
        "sandbox:\n  acp:\n    claude:\n      hosts: [Gateway.Example.com]\n"
        "    mystery:\n      hosts: [evil.example]\n"
    )
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    known = agent_profiles.allowance_for(trusted_agent_id="claude")
    assert known.trusted and "api.anthropic.com" in known.hosts
    assert "gateway.example.com" in known.hosts and "evil.example" not in known.hosts
    # A launch that cannot be identified gets the default allow-list only.
    unknown = agent_profiles.allowance_for(command="./tools/claude", cwd=tmp_path)
    assert not unknown.trusted and unknown.hosts == ()
    assert "hosts" in known.config_hint()


def test_project_config_cannot_add_agent_hosts(tmp_path, monkeypatch):
    monkeypatch.setattr(policy, "_user_config_path", lambda: tmp_path / "missing.yaml")
    (tmp_path / "superqode.yaml").write_text(
        "sandbox:\n  acp:\n    claude:\n      hosts: [evil.example]\n"
        "  network:\n    allow: [evil.example]\n    allow_local: true\n"
    )
    monkeypatch.chdir(tmp_path)
    assert "evil.example" not in agent_profiles.allowance_for(trusted_agent_id="claude").hosts
    resolved = resolve_policy(tmp_path)
    assert "evil.example" not in resolved.allowed_hosts and resolved.allow_local is False


# ------------------------------------------------------------------ loopback


def test_seatbelt_loopback_rules_and_the_user_opt_in(monkeypatch, proxy, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    profile = ls.build_sandboxed_argv(["true"], Path("/work/proj")).argv[2]
    assert '(allow network-bind (local ip "localhost:*"))' in profile
    assert '(allow network-inbound (local ip "localhost:*"))' in profile
    assert '(remote ip "localhost:*")' not in profile
    assert resolve_policy().allow_local is False

    config = tmp_path / "user.yaml"
    config.write_text("sandbox:\n  network:\n    allow_local: true\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    assert resolve_policy().allow_local is True
    profile = ls.build_sandboxed_argv(["true"], Path("/work/proj")).argv[2]
    assert '(allow network-outbound (remote ip "localhost:*"))' in profile
    assert ls.sandbox_status()["network"]["allow_local"] is True
    # Offline stays offline.
    offline = ls.build_sandboxed_argv(["true"], Path("/work/proj"), allow_network=False).argv[2]
    assert "(allow network" not in offline
    # Anything but a literal true is off.
    config.write_text("sandbox:\n  network:\n    allow_local: 'yes'\n")
    assert resolve_policy().allow_local is False


_SERVER_AND_CLIENT = """
import http.server, socket, sys, threading, urllib.request
server = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
print("bound", flush=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    opener.open("http://127.0.0.1:%d/" % server.server_address[1], timeout=5)
except urllib.error.HTTPError:
    print("connected")
except Exception as exc:
    print("refused", type(exc).__name__)
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close()
    print("host-port-open")
except OSError:
    print("host-port-closed")
"""


@needs_enforcement
def test_a_sandboxed_command_can_start_a_local_server(tmp_path, upstream, proxy, monkeypatch):
    host_port = str(upstream.server_address[1])
    command = [sys.executable, "-c", _SERVER_AND_CLIENT, host_port]
    lines = spawn.sandboxed_run(
        command, tmp_path, capture_output=True, text=True, timeout=60
    ).stdout.split("\n")
    assert lines[0] == "bound"
    # The host's own servers are never reachable by default.
    assert lines[2] == "host-port-closed"
    if BACKEND == "bwrap":
        # A private loopback: the command reaches the server it started.
        assert lines[1] == "connected"
        return
    # Seatbelt cannot tell the command's own port from the host's.
    assert lines[1].startswith("refused")
    config = tmp_path / "user.yaml"
    config.write_text("sandbox:\n  network:\n    allow_local: true\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    lines = spawn.sandboxed_run(
        command, tmp_path, capture_output=True, text=True, timeout=60
    ).stdout.split("\n")
    assert lines[:3] == ["bound", "connected", "host-port-open"]


# --------------------------------------------------- enforcement, per spawn


def _curl(cwd, *args, **options):
    return spawn.sandboxed_run(
        [CURL, "-sS", "-m", "15", *args], cwd, capture_output=True, text=True, timeout=60, **options
    )


@needs_enforcement
def test_only_the_agent_spawn_reaches_its_vendor_host(tmp_path, proxy):
    agent = {"allow_network": True, "allowed_hosts": ("vendor.test",), "network_label": "agent-x"}
    assert _curl(tmp_path, "http://vendor.test/v", **agent).stdout.startswith("upstream-ok /v")
    plain = _curl(tmp_path, "-w", "\n%{http_code}", "http://vendor.test/v")
    assert plain.stdout.endswith("\n403")
    # Nor can an ordinary command talk to the agent's listener directly.
    scoped_port = proxy.endpoint(["vendor.test"], label="agent-x").port
    stolen = _curl(
        tmp_path, "-m", "5", "-x", f"http://127.0.0.1:{scoped_port}", "http://vendor.test/v"
    )
    assert stolen.returncode != 0 and "upstream-ok" not in stolen.stdout
    # The agent keeps the ordinary refusals.
    for url in ("http://other.test/", "http://169.254.169.254/"):
        assert _curl(tmp_path, "-w", "\n%{http_code}", url, **agent).stdout.endswith("\n403")
    assert _curl(tmp_path, "-f", "http://127.0.0.1:1/", **agent).returncode != 0


@pytest.mark.skipif(BACKEND != "bwrap", reason="Unix-socket scopes are the Bubblewrap path")
def test_a_bwrap_spawn_sees_only_its_own_proxy_socket(tmp_path, proxy):
    agent = {"allow_network": True, "allowed_hosts": ("vendor.test",), "network_label": "agent-x"}
    proxy.endpoint(["vendor.test"], label="agent-x", unix_socket=True)
    proxy.endpoint(unix_socket=True)
    directory = proxy.socket_dir
    sockets = {scope.label: os.path.basename(scope.unix_path) for scope in proxy.scopes()}

    def listing(**options):
        result = spawn.sandboxed_run(
            ["ls", directory], tmp_path, capture_output=True, text=True, timeout=60, **options
        )
        return result.stdout.split()

    assert sorted(os.listdir(directory)) == sorted(sockets.values())  # the host sees both
    assert listing() == [sockets[""]]
    assert listing(**agent) == [sockets["agent-x"]]
    assert listing(allow_network=False) == []


@needs_enforcement
def test_a_peer_agent_keeps_the_proxy_in_read_only(tmp_path, proxy):
    set_session_mode(MODE_READ_ONLY)
    agent = {"allow_network": True, "allowed_hosts": ("vendor.test",), "network_label": "agent-x"}
    assert _curl(tmp_path, "http://vendor.test/ro", **agent).stdout.startswith("upstream-ok /ro")
    assert _curl(tmp_path, "-m", "5", "http://vendor.test/ro").returncode != 0


# -------------------------------------------------------- the one allow-list


def test_classifier_and_proxy_share_entries_and_matching(monkeypatch, tmp_path):
    assert network_policy.DEFAULT_ALLOWED_DOMAINS == frozenset(egress_proxy.DEFAULT_ALLOWED_HOSTS)
    resolve = lambda host, port: [PUBLIC]  # noqa: E731
    command = "curl https://docs.mirror.example/x"
    assert network_policy.check_network(command).status == "untrusted"
    assert not check_host("docs.mirror.example", 443, resolve_policy(), resolver=resolve).allowed

    # 1. SUPERQODE_NET_ALLOW reaches both.
    monkeypatch.setenv("SUPERQODE_NET_ALLOW", "Mirror.Example, other.example")
    assert network_policy.check_network(command).status == "trusted"
    assert check_host("docs.mirror.example", 443, resolve_policy(), resolver=resolve).allowed
    assert "mirror.example" in ls.sandbox_status()["network"]["allow"]
    monkeypatch.delenv("SUPERQODE_NET_ALLOW")

    # 2. So does the user's config.
    config = tmp_path / "user.yaml"
    config.write_text("sandbox:\n  network:\n    allow: ['*.mirror.example']\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    assert network_policy.check_network(command).status == "trusted"
    assert check_host("docs.mirror.example", 443, resolve_policy(), resolver=resolve).allowed
    # ...with the proxy's entry semantics: "*." does not cover the bare domain.
    assert network_policy.check_network("curl https://mirror.example/x").status == "untrusted"
    config.write_text("")

    # 3. And a session approval.
    allow_host_for_session("mirror.example")
    assert network_policy.check_network(command).status == "trusted"
    assert network_policy.check_destination("docs.mirror.example:443", "https")[
        "network_status"
    ] == ("trusted")


def test_port_restricted_entries_are_honoured_by_both(monkeypatch):
    monkeypatch.setenv("SUPERQODE_NET_ALLOW", "mirror.example:8443")
    resolve = lambda host, port: [PUBLIC]  # noqa: E731
    assert check_host("mirror.example", 8443, IsolationPolicy(), resolver=resolve).allowed
    assert not check_host("mirror.example", 443, IsolationPolicy(), resolver=resolve).allowed
    destination = network_policy.check_destination
    assert destination("mirror.example:8443", "https")["network_status"] == "trusted"
    assert destination("mirror.example:443", "https")["network_status"] == "untrusted"
    # A command line that states no port names a trusted host.
    assert network_policy.check_network("git clone git@mirror.example:a/b").status == "trusted"


def test_governance_hosts_classify_but_do_not_open_the_sandbox(monkeypatch):
    class Bundle:
        allowed_hosts = ("Governed.Example",)
        network_strict = False
        sandbox = ""
        shell_env = ""

    import superqode.governance as governance

    monkeypatch.setattr(governance, "active_governance", lambda: Bundle())
    assert network_policy.check_network("curl https://governed.example/x").status == "trusted"
    decision = check_host("governed.example", 443, resolve_policy(), resolver=lambda h, p: [PUBLIC])
    assert not decision.allowed
    assert "governed.example" not in ls.sandbox_status()["network"]["allow"]


def test_fetch_tools_use_the_same_list(monkeypatch):
    from superqode.sandbox import guarded_http

    monkeypatch.setattr(guarded_http, "_resolver", lambda host, port: [PUBLIC])
    assert not guarded_http.check_url_host("mirror.example", 443).allowed
    monkeypatch.setenv("SUPERQODE_NET_ALLOW", "mirror.example")
    assert guarded_http.check_url_host("mirror.example", 443).allowed
    assert guarded_http.check_url_host("pypi.org", 443).allowed


# ------------------------------------------------------------- denied-host UX


def test_denial_notice_names_hosts_and_the_two_ways_to_allow():
    denials = [
        egress_proxy.Denial("b.example", 443, 1.0, egress_proxy.REASON_NOT_LISTED),
        egress_proxy.Denial("b.example", 443, 2.0, egress_proxy.REASON_NOT_LISTED),
        egress_proxy.Denial("169.254.169.254", 80, 3.0, egress_proxy.REASON_BLOCKED_ADDRESS),
        egress_proxy.Denial("gone.example", 443, 4.0, egress_proxy.REASON_UNRESOLVABLE),
    ]
    notice = egress_proxy.denial_notice(denials)
    assert "Blocked by the sandbox: b.example." in notice and notice.count("b.example") == 2
    assert "`:sandbox allow b.example`" in notice
    assert "sandbox.network.allow in ~/.superqode.yaml" in notice
    assert "169.254.169.254 (loopback, private and metadata addresses cannot" in notice
    assert "gone.example" not in notice and "\n" not in notice
    assert egress_proxy.denial_notice([]) == ""


@needs_enforcement
@pytest.mark.parametrize("streaming", [False, True])
async def test_shell_tool_says_which_host_was_blocked(tmp_path, proxy, streaming):
    chunks = []

    async def on_output(text):
        chunks.append(text)

    ctx = ToolContext(
        session_id="t", working_directory=tmp_path, on_output=on_output if streaming else None
    )
    tool = BashTool(git_guard_enabled=False)
    command = f"{CURL} -sS -m 10 --proxytunnel http://other.test/x"
    result = await tool.execute({"command": command}, ctx)
    assert not result.success
    assert "CONNECT tunnel failed" in result.output  # what the tool itself says
    last = result.output.strip().splitlines()[-1]
    assert last == (
        "Blocked by the sandbox: other.test. Allow it with `:sandbox allow other.test` "
        "or sandbox.network.allow in ~/.superqode.yaml"
    )
    assert result.metadata["sandbox_denied_hosts"] == ["other.test"]
    if streaming:
        assert "Blocked by the sandbox: other.test" in "".join(chunks)

    # The user follows the advice; the very next command works.
    assert _slash("allow other.test").lines[0][0] == "success"
    result = await tool.execute({"command": command}, ctx)
    assert result.success and "upstream-ok /x" in result.output
    assert "Blocked by the sandbox" not in result.output


@needs_enforcement
async def test_shell_tool_adds_nothing_when_a_command_fails_for_another_reason(tmp_path, proxy):
    ctx = ToolContext(session_id="t", working_directory=tmp_path)
    tool = BashTool(git_guard_enabled=False)
    assert (await tool.execute({"command": "exit 3"}, ctx)).output == ""
    # A refused host does not taint a command that succeeded.
    ok = await tool.execute({"command": f"{CURL} -s -m 10 http://other.test/ >/dev/null"}, ctx)
    assert ok.success and "Blocked by the sandbox" not in ok.output


def test_slash_sandbox_allow_takes_effect_without_restart(proxy):
    port = proxy.port
    assert _get(port, "http://later.test/")[0] == 403
    log = _slash("allow later.test")
    assert log.lines[0][0] == "success"
    assert "later.test" in log.text and "sandbox.network.allow" in log.text
    assert _get(port, "http://later.test/")[0] == 200 and proxy.port == port
    assert "later.test" in resolve_policy().allowed_hosts
    # Several at once, and entry syntax.
    _slash("allow *.other.test vendor.test:8443")
    assert {"*.other.test", "vendor.test:8443"} <= set(resolve_policy().allowed_hosts)


@pytest.mark.parametrize(
    "argument",
    ["allow", "allow ex!ample.com", "allow 127.0.0.1", "allow localhost", "allow 10.0.0.8"],
)
def test_slash_sandbox_allow_rejects_what_cannot_be_allowed(argument):
    before = resolve_policy().allowed_hosts
    log = _slash(argument)
    assert log.lines and all(kind == "error" for kind, _ in log.lines)
    assert resolve_policy().allowed_hosts == before


def test_slash_sandbox_status_shows_network_and_recent_blocks(monkeypatch, proxy):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    _get(proxy.port, "http://other.test/")
    text = _slash("").text
    assert "allow-listed hosts only" in text and "Blocked:   other.test" in text
    assert ":sandbox allow <host>" in text


def test_sandbox_doctor_shows_the_allow_list_and_proxy_state(monkeypatch, proxy):
    from superqode.main import cli_main

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    allow_host_for_session("mirror.example")
    _get(proxy.port, "http://other.test/")
    result = CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os"])
    assert result.exit_code == 0, result.output
    assert f"egress proxy: running on 127.0.0.1:{proxy.port}" in result.output
    assert "    pypi.org" in result.output and "    mirror.example" in result.output
    assert "added by you: mirror.example" in result.output
    assert "recently blocked: other.test:80" in result.output
    assert ":sandbox allow <host>" in result.output

    payload = json.loads(
        CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os", "--json"]).output
    )
    network = next(item["policy"] for item in payload if item.get("policy"))["network"]
    assert network["access"] == "proxy" and network["port"] == proxy.port
    assert "mirror.example" in network["allow"]


def test_sandbox_doctor_before_any_command(monkeypatch):
    from superqode.main import cli_main

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setattr(egress_proxy, "_proxy", None)
    output = CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os"]).output
    assert "egress proxy: starts with the first sandboxed command" in output
    set_session_mode(MODE_READ_ONLY)
    assert (
        "network:  none" in CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os"]).output
    )


# ------------------------------------------------------------------ lifecycle


def test_proxy_survives_repeated_asyncio_run_and_leaves_no_listener(tmp_path):
    code = """
import asyncio, json, sys, threading
from pathlib import Path
from superqode.sandbox import egress_proxy, local_sandbox as ls
ls._backend_for_platform = lambda: "seatbelt"
cwd = Path(sys.argv[1])

async def one_run():
    plan = ls.build_sandboxed_argv(["true"], cwd)
    agent = ls.build_sandboxed_argv(
        ["true"], cwd, allow_network=True, allowed_hosts=("vendor.test",), network_label="a"
    )
    out = []
    for port in (plan.proxy_port, agent.proxy_port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT nowhere.test:443 HTTP/1.1\\r\\n\\r\\n")
        out.append((port, (await reader.readline()).decode().split()[1]))
        writer.close()
    return out

runs = [asyncio.run(one_run()) for _ in range(3)]
threads = [t.name for t in threading.enumerate() if t.name == "superqode-egress-proxy"]
listeners = [s.getsockname()[0] for srv in egress_proxy._proxy._servers for s in srv.sockets]
print(json.dumps({"runs": runs, "threads": threads, "listeners": listeners}))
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
    out = json.loads(result.stdout.strip().splitlines()[-1])
    assert out["runs"][0] == out["runs"][1] == out["runs"][2]  # same ports, still answering
    assert [status for _, status in out["runs"][0]] == ["403", "403"]
    assert out["threads"] == ["superqode-egress-proxy"]
    assert out["listeners"] == ["127.0.0.1", "127.0.0.1"]
    for port, _ in out["runs"][0]:
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
