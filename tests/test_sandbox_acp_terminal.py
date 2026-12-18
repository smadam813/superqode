"""ACP ``terminal/create`` (TUI and desktop hosts) starts commands only through the sandbox."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from superqode.app_main import SuperQodeApp
from superqode.desktop_service.acp_worker import DesktopTerminals
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.policy import SandboxUnavailable

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")

WRITE = "import sys; open(sys.argv[1], 'w').write('x')"


class Log:
    def __init__(self):
        self.items = []

    def add_info(self, text):
        self.items.append(text)

    def add_tool_call(self, *args, **kwargs):
        self.items.append((args, kwargs))

    def __getattr__(self, name):
        return lambda *args, **kwargs: self.items.append((name, args, kwargs))


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-acp-terminal-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def tui(monkeypatch):
    """Call the TUI handler with *project* as the session's project directory."""
    app = SuperQodeApp()
    app.set_timer = lambda *args, **kwargs: None
    app._call_ui = lambda func, *args: func(*args)
    app._show_thinking_line = lambda text, log: log.add_info(text)
    terminals, counter, log = {}, [0], Log()

    def call(project: Path, method: str, params: dict) -> dict:
        monkeypatch.chdir(project)
        result, handled = app._handle_terminal_method(method, params, terminals, counter, log)
        assert handled is True
        return result

    call.terminals, call.log = terminals, log
    yield call
    for terminal in list(terminals.values()):
        if terminal["process"].poll() is None:
            terminal["process"].kill()
        app._handle_terminal_method(
            "terminal/release", {"terminalId": terminal["terminal_id"]}, terminals, counter, log
        )


def _finish(call, project: Path, created: dict) -> tuple[int, str]:
    terminal_id = created["terminalId"]
    code = call(project, "terminal/wait_for_exit", {"terminalId": terminal_id})["exitCode"]
    return code, call(project, "terminal/output", {"terminalId": terminal_id})["output"]


@pytest.fixture
def popen_spy(monkeypatch):
    """Record what would be spawned, with a planned (not real) sandbox backend."""
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    seen = {}

    def fake(argv, **kwargs):
        seen["argv"], seen["kwargs"] = argv, kwargs
        raise OSError("not started by this test")

    monkeypatch.setattr(subprocess, "Popen", fake)
    return seen


# --- TUI -------------------------------------------------------------------


@pytest.mark.parametrize("pty", ["1", "0"])
def test_tui_terminal_refuses_to_run_without_a_backend(tui, tmp_path, monkeypatch, pty):
    monkeypatch.setenv("SUPERQODE_ACP_TERMINAL_PTY", pty)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    result = tui(tmp_path, "terminal/create", {"command": "touch", "args": [str(marker)]})
    assert "danger-full-access" in result["error"]
    assert "terminalId" not in result
    assert tui.terminals == {}
    assert not marker.exists()


@pytest.mark.parametrize("pty", ["1", "0"])
def test_tui_terminal_args_are_an_argv_not_a_shell_line(tui, tmp_path, monkeypatch, pty):
    monkeypatch.setenv("SUPERQODE_ACP_TERMINAL_PTY", pty)
    monkeypatch.setenv("SUPERQODE_SANDBOX", "danger-full-access")
    created = tui(
        tmp_path,
        "terminal/create",
        {"command": "echo", "args": ["hello", "; touch PWNED", "$(touch PWNED2)"]},
    )
    code, output = _finish(tui, tmp_path, created)
    assert code == 0
    assert "hello ; touch PWNED $(touch PWNED2)" in output
    assert not (tmp_path / "PWNED").exists() and not (tmp_path / "PWNED2").exists()


def test_tui_terminal_plans_argv_and_shell_lines_through_the_sandbox(tui, tmp_path, popen_spy):
    result = tui(tmp_path, "terminal/create", {"command": "echo", "args": ["a b", "; x"]})
    assert popen_spy["argv"][:2] == ["/usr/bin/sandbox-exec", "-p"]
    assert popen_spy["argv"][-3:] == ["echo", "a b", "; x"]
    assert "shell" not in popen_spy["kwargs"]
    # The spawn failed: the agent is told, and no phantom terminal id is handed out.
    assert "not started by this test" in result["error"] and tui.terminals == {}

    # A lone command that is not a program is the agent's shell line.
    tui(tmp_path, "terminal/create", {"command": "echo one && echo two"})
    assert popen_spy["argv"][-3:] == ["/bin/sh", "-c", "echo one && echo two"]

    # A lone program name is still an argv.
    tui(tmp_path, "terminal/create", {"command": "echo"})
    assert popen_spy["argv"][-1:] == ["echo"]


def test_tui_terminal_cwd_outside_the_project_is_refused(tui, tmp_path, popen_spy):
    project, outside = tmp_path / "project", tmp_path / "outside"
    (project / "sub").mkdir(parents=True)
    outside.mkdir()
    (project / "link").symlink_to(outside, target_is_directory=True)

    for cwd in (str(outside), "..", "link", str(project / "missing")):
        result = tui(project, "terminal/create", {"command": "echo", "args": ["x"], "cwd": cwd})
        assert "inside the project" in result["error"], cwd
        assert "terminalId" not in result
    assert popen_spy == {}

    tui(project, "terminal/create", {"command": "echo", "args": ["x"], "cwd": "sub"})
    assert popen_spy["kwargs"]["cwd"] == str((project / "sub").resolve())


def test_tui_terminal_env_is_filtered_and_secret_names_are_dropped(
    tui, tmp_path, popen_spy, monkeypatch
):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host")
    monkeypatch.setenv("PLAIN_SETTING", "1")
    tui(
        tmp_path,
        "terminal/create",
        {
            "command": "echo",
            "args": ["x"],
            "env": [
                {"name": "CI", "value": "true"},
                {"name": "GITHUB_TOKEN", "value": "ghp-agent"},
                {"name": "EXAMPLE_API_KEY", "value": "sk-agent"},
                {"name": "", "value": "ignored"},
                "not-a-mapping",
            ],
        },
    )
    env = popen_spy["kwargs"]["env"]
    assert env["CI"] == "true" and env["PLAIN_SETTING"] == "1"
    assert "GITHUB_TOKEN" not in env and "EXAMPLE_API_KEY" not in env and "" not in env
    assert any("GITHUB_TOKEN" in str(item) for item in tui.log.items)


@needs_backend
@pytest.mark.parametrize("pty", ["1", "0"])
def test_tui_terminal_cannot_write_outside_the_workspace(tui, workspace, monkeypatch, pty):
    monkeypatch.setenv("SUPERQODE_ACP_TERMINAL_PTY", pty)
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host")
    project = workspace / "project"
    inside, outside = project / "inside.txt", workspace / "outside.txt"

    ok = tui(
        project, "terminal/create", {"command": sys.executable, "args": ["-c", WRITE, str(inside)]}
    )
    assert _finish(tui, project, ok)[0] == 0 and inside.exists()

    bad = tui(
        project, "terminal/create", {"command": sys.executable, "args": ["-c", WRITE, str(outside)]}
    )
    assert _finish(tui, project, bad)[0] != 0 and not outside.exists()

    line = tui(
        project,
        "terminal/create",
        {"command": f"touch {workspace}/shell-outside; echo key=${{EXAMPLE_API_KEY:-none}}"},
    )
    assert "key=none" in _finish(tui, project, line)[1]
    assert not (workspace / "shell-outside").exists()


# --- Desktop ---------------------------------------------------------------


def _desktop(root: Path, choice: str = "allow") -> DesktopTerminals:
    return DesktopTerminals(root.resolve(), AsyncMock(return_value=choice), lambda *a, **k: None)


@pytest.mark.asyncio
async def test_desktop_terminal_refuses_to_run_without_a_backend(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    terminals = _desktop(tmp_path)
    marker = tmp_path / "ran"
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        await terminals.create({"command": "touch", "args": [str(marker)]})
    terminals.permission.assert_awaited_once()
    assert terminals.terminals == {} and not marker.exists()


@pytest.mark.asyncio
async def test_desktop_terminal_is_planned_through_the_sandbox_after_approval(
    tmp_path, monkeypatch
):
    import asyncio

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host")
    launch = AsyncMock(side_effect=OSError("not started by this test"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)

    denied = _desktop(tmp_path, "deny")
    with pytest.raises(PermissionError):
        await denied.create({"command": "echo", "args": ["x"]})
    launch.assert_not_awaited()

    terminals = _desktop(tmp_path)
    with pytest.raises(OSError, match="not started"):
        await terminals.create(
            {
                "command": "echo",
                "args": ["hi", "; touch PWNED"],
                "env": [
                    {"name": "CI", "value": "true"},
                    {"name": "GITHUB_TOKEN", "value": "ghp-agent"},
                ],
            }
        )
    argv, kwargs = launch.await_args.args, launch.await_args.kwargs
    assert list(argv[:2]) == ["/usr/bin/sandbox-exec", "-p"]
    assert list(argv[-3:]) == ["echo", "hi", "; touch PWNED"]
    assert kwargs["env"]["CI"] == "true"
    assert "GITHUB_TOKEN" not in kwargs["env"] and "EXAMPLE_API_KEY" not in kwargs["env"]
    # The approval shows the environment the command will actually get.
    shown = terminals.permission.await_args.args[1]
    assert shown["env"] == [{"name": "CI", "value": "true"}]

    with pytest.raises(PermissionError):
        await terminals.create({"command": "echo", "cwd": ".."})


@needs_backend
@pytest.mark.asyncio
async def test_desktop_terminal_cannot_write_outside_the_workspace(workspace):
    project = workspace / "project"
    terminals = _desktop(project)
    inside, outside = project / "inside.txt", workspace / "outside.txt"
    try:
        ok = await terminals.create({"command": sys.executable, "args": ["-c", WRITE, str(inside)]})
        assert (await terminals.wait_for_exit(ok))["exitCode"] == 0 and inside.exists()
        bad = await terminals.create(
            {"command": sys.executable, "args": ["-c", WRITE, str(outside)]}
        )
        assert (await terminals.wait_for_exit(bad))["exitCode"] != 0 and not outside.exists()
    finally:
        await terminals.close()
