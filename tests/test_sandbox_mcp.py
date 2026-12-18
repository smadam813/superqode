"""MCP stdio servers start inside the OS sandbox, or not at all."""

import os
import shutil
import sys
from pathlib import Path

import pytest

from superqode.harness.mcp_bridge import create_harness_mcp_runtime
from superqode.harness.spec import HarnessSpec, RuntimeSpec
from superqode.mcp.client import MCPClientManager, MCPConnectionState
from superqode.mcp.config import MCPServerConfig, MCPStdioConfig
from superqode.sandbox import local_sandbox as ls

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


def _server(server_id="docs", **config):
    config.setdefault("command", "npx")
    config.setdefault("args", ["-y", "server"])
    return MCPServerConfig(id=server_id, name=server_id, config=MCPStdioConfig(**config))


def _manager(project, *servers):
    manager = MCPClientManager()
    manager.project_dir = Path(project)
    for server in servers:
        manager.add_server(server)
    return manager


def _profile(params):
    assert params["args"][0] == "-p"
    return params["args"][1]


@pytest.fixture
def seatbelt(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-mcp-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def test_stdio_server_parameters_are_wrapped(seatbelt, workspace):
    project = workspace / "project"
    server = _server()
    params = _manager(project, server)._stdio_parameters("docs", server.config)
    assert params["command"] == "sandbox-exec"
    assert params["args"][-3:] == ["npx", "-y", "server"]
    assert str(project.resolve()) in _profile(params)
    assert params["cwd"] is None


def test_configured_env_passes_and_parent_secrets_do_not(seatbelt, workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-parent")
    monkeypatch.setenv("PLAIN_SETTING", "1")
    server = _server(env={"SERVER_TOKEN": "configured"})
    env = _manager(workspace / "project", server)._stdio_parameters("docs", server.config)["env"]
    # Exactly the server's declared variables. The MCP SDK adds its own short
    # list (PATH, HOME, ...); nothing else from the parent is handed over.
    assert env == {"SERVER_TOKEN": "configured"}
    assert (
        _manager(workspace / "project", _server())._stdio_parameters("docs", _server().config)[
            "env"
        ]
        is None
    )


def test_server_cwd_inside_the_project_is_the_workspace(seatbelt, workspace):
    project = workspace / "project"
    inner = project / "tools"
    inner.mkdir()
    server = _server(cwd=str(inner))
    manager = _manager(project, server)
    assert manager._stdio_workspace("docs", server.config) == inner.resolve()
    assert manager._stdio_parameters("docs", server.config)["cwd"] == str(inner)


def test_only_user_configuration_can_move_the_workspace_outside_the_project(
    seatbelt, workspace, monkeypatch
):
    project = workspace / "project"
    outside = workspace / "elsewhere"
    home = workspace / "home"
    for path in (outside, home / ".superqode"):
        path.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    server = _server(cwd=str(outside))
    manager = _manager(project, server)

    # Undeclared source, a project file and a harness spec are all confined
    # to the project, whatever cwd they name.
    for source in ("", str(project / ".superqode" / "mcp.json"), "runtime.config"):
        manager.config_sources["docs"] = source
        assert manager._stdio_workspace("docs", server.config) == project.resolve()
    # The server still starts in the directory it asked for.
    assert manager._stdio_parameters("docs", server.config)["cwd"] == str(outside)

    manager.config_sources["docs"] = str(home / ".superqode" / "mcp.json")
    assert manager._stdio_workspace("docs", server.config) == outside.resolve()


def _forbid_spawn(monkeypatch):
    spawned = []

    async def fail(*args, **kwargs):
        spawned.append(args)
        raise AssertionError("an MCP server was spawned without a sandbox")

    import mcp.client.stdio as sdk

    monkeypatch.setattr(sdk, "_create_platform_compatible_process", fail)
    return spawned


@pytest.mark.asyncio
async def test_connect_fails_closed_without_a_backend(monkeypatch, workspace):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    spawned = _forbid_spawn(monkeypatch)
    marker = workspace / "ran"
    server = _server(command=sys.executable, args=["-c", f"open({str(marker)!r}, 'w')"])
    async with _manager(workspace / "project", server) as manager:
        assert await manager.connect("docs") is False
        connection = manager.get_connection("docs")
        assert connection.state == MCPConnectionState.ERROR
        assert "'docs' was not started" in connection.error_message
        assert "danger-full-access" in connection.error_message
        result = await manager.execute_tool("docs", "anything", {})
        assert result.is_error and "danger-full-access" in result.error_message
    assert spawned == []
    assert not marker.exists()


@pytest.mark.asyncio
async def test_harness_runtime_reports_the_sandbox_error(monkeypatch, workspace):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    spawned = _forbid_spawn(monkeypatch)
    project = workspace / "project"
    spec = HarnessSpec(
        name="sandbox-mcp",
        runtime=RuntimeSpec(
            config={
                "mcp_config": False,
                "mcp_servers": {"docs": {"command": "npx", "args": ["-y", "server"]}},
            }
        ),
    )
    runtime = await create_harness_mcp_runtime(spec, cwd=project)
    try:
        assert not runtime.available
        assert any(
            "'docs' did not connect" in e and "danger-full-access" in e for e in runtime.errors
        )
        assert runtime.manager.project_dir == project
        assert runtime.manager.config_sources == {"docs": "runtime.config"}
    finally:
        await runtime.close()
    assert spawned == []


_SERVER = '''
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer

server = MCPServer("writer")


@server.tool()
def write(path: str) -> str:
    """Write a file and report what happened."""
    try:
        Path(path).write_text("written")
    except OSError as exc:
        return f"denied: {type(exc).__name__}"
    return "written"


server.run()
'''


@needs_backend
@pytest.mark.asyncio
async def test_real_server_cannot_write_outside_the_workspace(workspace):
    project = workspace / "project"
    script = project / "server.py"
    script.write_text(_SERVER)
    inside, outside = project / "inside.txt", workspace / "outside.txt"
    server = _server(command=sys.executable, args=[str(script)])
    async with _manager(project, server) as manager:
        assert await manager.connect("docs"), manager.get_connection("docs").error_message
        allowed = await manager.execute_tool("docs", "write", {"path": str(inside)})
        refused = await manager.execute_tool("docs", "write", {"path": str(outside)})
    assert "written" in str(allowed.content) and inside.read_text() == "written"
    assert "denied" in str(refused.content)
    assert not outside.exists()
