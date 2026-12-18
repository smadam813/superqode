"""Fetch and download tools: egress check on every hop, confined destination.

As in the proxy tests, the decision is never weakened: a test resolver maps
made-up names to a public address and a test connector delivers the checked
connection to a local server.
"""

import http.server
import socket
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from superqode.governance import governance_scope, load_governance
from superqode.sandbox import egress_proxy, guarded_http
from superqode.sandbox.policy import allow_host_for_session, set_session_mode
from superqode.tools.base import ToolContext
from superqode.tools.network_tools import DownloadTool, FetchTool
from superqode.tools.web_tools import WebFetchTool

PUBLIC = "93.184.216.34"


class _Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.headers.get("Host"), self.path))
        if self.path.startswith("/redirect?to="):
            self.send_response(302)
            self.send_header("Location", self.path.split("=", 1)[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = f"site-ok {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site(monkeypatch):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    server.seen = []
    threading.Thread(target=lambda: server.serve_forever(0.02), daemon=True).start()
    port = server.server_address[1]
    table = {"allowed.test": [PUBLIC], "other.test": [PUBLIC], "rebind.test": ["10.1.2.3"]}
    server.dialled = []

    def connect(address, timeout=None):
        # Reached only with an address the egress check approved.
        server.dialled.append(address)
        assert address[0] == PUBLIC
        return socket.create_connection(("127.0.0.1", port), 10)

    monkeypatch.setattr(guarded_http, "_resolver", lambda host, port: table.get(host, []))
    monkeypatch.setattr(guarded_http, "_connect", connect)
    egress_proxy.clear_denials()
    allow_host_for_session("allowed.test")
    allow_host_for_session("rebind.test")
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def ctx(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return ToolContext(session_id="egress-test", working_directory=workspace)


async def test_fetch_reaches_an_allow_listed_host(site, ctx):
    result = await FetchTool().execute({"url": "http://allowed.test/page"}, ctx)
    assert result.success, result.error
    assert result.output == "site-ok /page"
    assert site.seen == [("allowed.test", "/page")]
    assert site.dialled == [(PUBLIC, 80)]


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:{port}/secret",
        "http://localhost:{port}/secret",
        "http://[::1]:{port}/secret",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://0.0.0.0:{port}/",
        "http://rebind.test/",  # allow-listed name that resolves to a private address
    ],
)
@pytest.mark.parametrize("tool_class", [FetchTool, WebFetchTool])
async def test_fetch_tools_refuse_local_and_metadata_addresses(site, ctx, url, tool_class):
    url = url.format(port=site.server_address[1])
    result = await tool_class().execute({"url": url, "provider": "direct"}, ctx)
    assert not result.success
    assert "blocked" in result.error
    assert site.seen == [] and site.dialled == []


@pytest.mark.parametrize("tool_class", [FetchTool, WebFetchTool])
async def test_fetch_tools_refuse_unlisted_hosts_and_say_how_to_allow(site, ctx, tool_class):
    result = await tool_class().execute({"url": "http://other.test/x", "provider": "direct"}, ctx)
    assert not result.success
    assert "other.test" in result.error
    assert "sandbox.network.allow" in result.error and "session" in result.error
    assert site.seen == []
    denial = egress_proxy.recent_denials()[-1]
    assert (denial.host, denial.port) == ("other.test", 80)

    allow_host_for_session("other.test")
    result = await tool_class().execute({"url": "http://other.test/x", "provider": "direct"}, ctx)
    assert result.success, result.error
    assert "site-ok /x" in result.output


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:{port}/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://other.test/not-listed",
        "http://rebind.test/",
    ],
)
@pytest.mark.parametrize("tool_class", [FetchTool, WebFetchTool])
async def test_redirect_hops_are_checked(site, ctx, target, tool_class):
    target = target.format(port=site.server_address[1])
    url = f"http://allowed.test/redirect?to={target}"
    result = await tool_class().execute({"url": url, "provider": "direct"}, ctx)
    assert not result.success and "blocked" in result.error
    # Only the first, allowed hop was ever contacted.
    assert [path for _, path in site.seen] == [f"/redirect?to={target}"]


async def test_redirect_to_an_allowed_host_is_followed(site, ctx):
    url = "http://allowed.test/redirect?to=http://allowed.test/landed"
    result = await FetchTool().execute({"url": url}, ctx)
    assert result.success and result.output == "site-ok /landed"


@pytest.mark.parametrize("tool_class", [FetchTool, WebFetchTool])
async def test_danger_full_access_drops_the_allow_list_but_not_the_private_block(
    site, ctx, tool_class
):
    set_session_mode("danger-full-access")
    result = await tool_class().execute(
        {"url": "http://other.test/free", "provider": "direct"}, ctx
    )
    assert result.success, result.error
    port = site.server_address[1]
    for url in (
        f"http://127.0.0.1:{port}/secret",
        "http://169.254.169.254/latest/meta-data/",
        f"http://allowed.test/redirect?to=http://127.0.0.1:{port}/secret",
    ):
        result = await tool_class().execute({"url": url, "provider": "direct"}, ctx)
        assert not result.success and "blocked" in result.error
    assert all("secret" not in path or path.startswith("/redirect") for _, path in site.seen)


async def test_download_writes_inside_the_workspace(site, ctx):
    result = await DownloadTool().execute(
        {"url": "http://allowed.test/file.bin", "path": "downloads/file.bin"}, ctx
    )
    assert result.success, result.error
    assert (ctx.working_directory / "downloads" / "file.bin").read_bytes() == b"site-ok /file.bin"


@pytest.mark.parametrize(
    "path",
    [
        "/etc/superqode-egress-test",
        "/usr/local/superqode-egress-test",
        "../" * 40 + "etc/superqode-egress-test",
    ],
)
async def test_download_refuses_a_destination_outside_the_workspace(site, ctx, path):
    result = await DownloadTool().execute({"url": "http://allowed.test/f", "path": path}, ctx)
    assert not result.success
    assert "confines writes" in result.error
    assert site.seen == []  # refused before any request was made


async def test_download_refuses_credential_locations(site, ctx):
    for path in ("~/.ssh/authorized_keys", str(Path.home() / ".aws" / "credentials")):
        result = await DownloadTool().execute({"url": "http://allowed.test/f", "path": path}, ctx)
        assert not result.success and "protected credential location" in result.error
    assert not (Path.home() / ".ssh").exists()


async def test_download_refuses_a_symlink_that_leaves_the_workspace(site, ctx):
    (ctx.working_directory / "link").symlink_to("/etc")
    result = await DownloadTool().execute(
        {"url": "http://allowed.test/f", "path": "link/superqode-egress-test"}, ctx
    )
    assert not result.success and "confines writes" in result.error


async def test_download_applies_the_egress_check_and_leaves_no_file(site, ctx):
    port = site.server_address[1]
    for url in (
        f"http://127.0.0.1:{port}/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://other.test/f",
        f"http://allowed.test/redirect?to=http://127.0.0.1:{port}/secret",
    ):
        result = await DownloadTool().execute({"url": url, "path": "out/secret.txt"}, ctx)
        assert not result.success and "blocked" in result.error
    assert not (ctx.working_directory / "out").exists()


def test_tls_connections_keep_the_host_name_for_verification(site, monkeypatch):
    """Pinning the address must not change what the certificate is checked against."""
    seen = {}

    class Context:
        def wrap_socket(self, sock, server_hostname=None):
            seen["server_hostname"] = server_hostname
            sock.close()
            raise OSError("stop after the handshake arguments are known")

    connection = guarded_http._PinnedHTTPSConnection(
        "allowed.test", timeout=5, pinned=(PUBLIC,), context=Context()
    )
    with pytest.raises(OSError):
        connection.connect()
    assert seen == {"server_hostname": "allowed.test"}
    assert site.dialled == [(PUBLIC, 443)]


# ------------------------------------------------ which policy a fetch is under


FETCHERS = [FetchTool, WebFetchTool, DownloadTool]


async def _refused(tool_class, ctx):
    result = await tool_class().execute({"url": "http://other.test/f", "path": "f.txt"}, ctx)
    return not result.success and "other.test is blocked" in result.error


@pytest.mark.parametrize("tool_class", FETCHERS)
async def test_fetch_tools_honour_a_governance_bundle_that_confines(site, ctx, tool_class):
    set_session_mode("danger-full-access")
    bundle = replace(load_governance(ctx.working_directory), sandbox="workspace-write")
    with governance_scope(bundle):
        assert await _refused(tool_class, ctx)
    assert site.seen == []


@pytest.mark.parametrize("tool_class", FETCHERS)
async def test_fetch_tools_use_the_tools_own_project_config(site, ctx, tool_class):
    set_session_mode("danger-full-access")
    (ctx.working_directory / "superqode.yaml").write_text("sandbox:\n  mode: workspace-write\n")
    assert await _refused(tool_class, ctx)
    assert site.seen == []


# ------------------------------------------------------ behind an outbound proxy


@pytest.fixture
def behind_proxy(site, monkeypatch):
    """The local site plays the corporate proxy: it sees absolute URLs."""
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{site.server_address[1]}")
    return site


async def test_fetch_lets_the_outbound_proxy_resolve_the_name(behind_proxy, ctx):
    allow_host_for_session("only-proxy-resolves.test")
    result = await FetchTool().execute({"url": "http://only-proxy-resolves.test/p"}, ctx)
    assert result.success, result.error
    assert "site-ok http://only-proxy-resolves.test/p" in result.output
    assert behind_proxy.dialled == []  # never dialled directly


@pytest.mark.parametrize("host", ["other.test", "rebind.test", "127.0.0.1", "metadata.internal"])
async def test_an_outbound_proxy_does_not_loosen_the_check(behind_proxy, ctx, host):
    allow_host_for_session("metadata.internal")
    result = await FetchTool().execute({"url": f"http://{host}/p"}, ctx)
    assert not result.success and behind_proxy.seen == []


async def test_an_exempt_host_that_does_not_resolve_is_not_dialled(behind_proxy, ctx, monkeypatch):
    monkeypatch.setenv("no_proxy", "exempt.test")
    allow_host_for_session("exempt.test")
    result = await FetchTool().execute({"url": "http://exempt.test/p"}, ctx)
    assert not result.success and "could not be resolved" in result.error


# --------------------------------------------- a destination swapped mid-download


@pytest.mark.parametrize("swap", ["file", "directory"])
async def test_download_is_not_redirected_by_a_link_planted_during_the_request(
    site, ctx, tmp_path, monkeypatch, swap
):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "victim.txt").write_text("original")
    work = ctx.working_directory / "out"
    work.mkdir()
    real = guarded_http._connect

    def plant_then_connect(address, timeout=None):
        if swap == "file":
            (work / "victim.txt").symlink_to(outside / "victim.txt")
        else:
            work.rmdir()
            work.symlink_to(outside)
        return real(address, timeout)

    monkeypatch.setattr(guarded_http, "_connect", plant_then_connect)
    # A bare mode where temp is not writable, or the target would be allowed.
    monkeypatch.setattr("superqode.sandbox.policy.temp_roots", lambda: ())
    result = await DownloadTool().execute(
        {"url": "http://allowed.test/f", "path": "out/victim.txt"}, ctx
    )
    assert not result.success
    assert (outside / "victim.txt").read_text() == "original"
    assert [p.name for p in outside.iterdir()] == ["victim.txt"]


async def test_download_replaces_a_file_whole_and_keeps_its_mode(site, ctx):
    target = ctx.working_directory / "run.sh"
    target.write_text("old")
    target.chmod(0o755)
    result = await DownloadTool().execute({"url": "http://allowed.test/new", "path": "run.sh"}, ctx)
    assert result.success, result.error
    assert target.read_text() == "site-ok /new" and target.stat().st_mode & 0o777 == 0o755
    assert [p.name for p in ctx.working_directory.iterdir()] == ["run.sh"]


async def test_an_oversized_download_leaves_the_old_file(site, ctx, monkeypatch):
    (ctx.working_directory / "f").write_text("old")
    monkeypatch.setattr(DownloadTool, "MAX_SIZE", 3)
    result = await DownloadTool().execute({"url": "http://allowed.test/big", "path": "f"}, ctx)
    assert not result.success and "maximum size" in result.error
    assert (ctx.working_directory / "f").read_text() == "old"
    assert len(list(ctx.working_directory.iterdir())) == 1
