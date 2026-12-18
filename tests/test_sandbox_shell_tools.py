"""The shell tool and PTY sessions start commands only through the sandbox."""

import os
import shutil
from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.tools import shell_session as ss
from superqode.tools.base import ToolContext
from superqode.tools.shell_session import ShellSessionTool
from superqode.tools.shell_tools import BashTool

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


@pytest.fixture(autouse=True)
def _clean_sessions():
    yield
    ss._cleanup_all_sessions()


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-shell-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _ctx(directory: Path, **kwargs) -> ToolContext:
    return ToolContext(session_id="t", working_directory=directory, **kwargs)


def _probe(workspace: Path) -> str:
    return (
        "touch inside && echo inside=ok; "
        f"touch {workspace}/outside 2>/dev/null && echo outside=ok; "
        "echo key=${EXAMPLE_API_KEY:-none}"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_shell_tool_refuses_to_run_without_a_backend(tmp_path, monkeypatch, streaming):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    ctx = _ctx(tmp_path, on_output=(lambda text: None) if streaming else None)
    result = await BashTool(git_guard_enabled=False).execute({"command": f"touch {marker}"}, ctx)
    assert not result.success
    assert "danger-full-access" in result.error
    assert result.metadata.get("blocked_by") == "sandbox"
    assert not marker.exists()


@pytest.mark.asyncio
async def test_pty_session_refuses_to_run_without_a_backend(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    opened, closed = [], []
    if os.name == "posix":
        import pty

        real_openpty, real_close = pty.openpty, os.close

        def openpty():
            fds = real_openpty()
            opened.extend(fds)
            return fds

        def close(fd):
            closed.append(fd)
            real_close(fd)

        monkeypatch.setattr(pty, "openpty", openpty)
        monkeypatch.setattr(os, "close", close)

    result = await ShellSessionTool().execute(
        {"action": "open", "command": f"touch {marker}", "yield_ms": 300}, _ctx(tmp_path)
    )
    assert not result.success
    assert "danger-full-access" in result.error
    assert not marker.exists()
    assert not ss._sessions
    if os.name == "posix":
        assert len(opened) == 2 and sorted(closed) == sorted(opened)


@pytest.mark.asyncio
async def test_background_bash_refuses_to_run_without_a_backend(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    result = await BashTool(git_guard_enabled=False).execute(
        {"command": f"touch {marker}", "run_in_background": True}, _ctx(tmp_path)
    )
    assert not result.success
    assert "danger-full-access" in result.error
    assert not marker.exists()


@needs_backend
@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_shell_tool_is_confined_to_the_workspace(workspace, monkeypatch, streaming):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    chunks = []
    ctx = _ctx(project, on_output=chunks.append if streaming else None)
    result = await BashTool(git_guard_enabled=False).execute({"command": _probe(workspace)}, ctx)
    assert result.success, result.error
    assert "inside=ok" in result.output and (project / "inside").exists()
    assert "outside=ok" not in result.output and not (workspace / "outside").exists()
    assert "key=none" in result.output and "sk-test" not in result.output


@needs_backend
@pytest.mark.asyncio
async def test_pty_session_is_confined_to_the_workspace(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    monkeypatch.delenv("TERM", raising=False)
    project = workspace / "project"
    result = await ShellSessionTool().execute(
        {
            "action": "open",
            "command": _probe(workspace) + "; echo term=$TERM",
            "yield_ms": 5000,
        },
        _ctx(project),
    )
    assert result.success, result.error
    assert "inside=ok" in result.output and (project / "inside").exists()
    assert "outside=ok" not in result.output and not (workspace / "outside").exists()
    assert "key=none" in result.output and "sk-test" not in result.output
    assert "term=dumb" in result.output


@needs_backend
@pytest.mark.asyncio
async def test_pty_session_stays_confined_across_writes(workspace):
    project = workspace / "project"
    tool = ShellSessionTool()
    opened = await tool.execute({"action": "open", "command": "sh", "yield_ms": 500}, _ctx(project))
    assert opened.success, opened.error
    written = await tool.execute(
        {
            "action": "write",
            "session_id": opened.metadata["session_id"],
            "input": f"touch {workspace}/outside 2>/dev/null; echo rc=$?",
            "yield_ms": 3000,
        },
        _ctx(project),
    )
    assert written.success, written.error
    assert "rc=0" not in written.output and "rc=" in written.output
    assert not (workspace / "outside").exists()
