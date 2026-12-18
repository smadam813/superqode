"""CodeGem's process tools and PiPy's tools run under the isolation policy."""

import asyncio
import os
import shutil
from pathlib import Path

import pytest

from superqode.codegem import create_tools
from superqode.pipy import (
    AgentContext,
    AgentLoopConfig,
    Model,
    ToolCall,
    UserMessage,
    event_type,
    run_agent_loop,
)
from superqode.pipy.ai import FakeStream, text_response, tool_response
from superqode.pipy.tools import host
from superqode.pipy.tools.files import create_edit_tool, create_read_tool, create_write_tool
from superqode.pipy.tools.paths import ACCESS_READ, read_filter, resolve_to_cwd
from superqode.pipy.tools.search import create_find_tool, create_grep_tool, create_ls_tool
from superqode.pipy.tools.shell import create_bash_tool
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import policy, spawn
from superqode.sandbox.policy import (
    MODE_ENV,
    SandboxUnavailable,
    SandboxViolation,
    set_session_mode,
)

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


@pytest.fixture(autouse=True)
def _default_policy(monkeypatch):
    monkeypatch.delenv(MODE_ENV, raising=False)
    set_session_mode(None)
    yield
    set_session_mode(None)


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-codegem-pipy-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    (root / ".ssh").mkdir(parents=True)
    (root / ".ssh" / "id_rsa").write_text("PRIVATE KEY MATERIAL\n")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    # pytest's tmp_path lives under the system temp directory, which is a
    # writable root. Narrow temp to one directory so the boundary is visible.
    monkeypatch.setattr(policy, "temp_roots", lambda: (tmp_path / "temp",))
    return root


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    return root


def _codegem(cwd: Path) -> dict:
    return {tool.name: tool for tool in create_tools(cwd)}


def _shell_probe(workspace: Path) -> str:
    return (
        "touch inside && echo inside=ok; "
        f"touch {workspace}/outside 2>/dev/null && echo outside=ok; "
        "echo key=${EXAMPLE_API_KEY:-none}"
    )


def _python_probe(workspace: Path) -> str:
    return (
        "import os\n"
        "open('inside', 'w').close(); print('inside=ok')\n"
        "try:\n"
        f"    open({str(workspace / 'outside')!r}, 'w').close(); print('outside=ok')\n"
        "except OSError:\n"
        "    print('outside=denied')\n"
        "print('key=' + os.environ.get('EXAMPLE_API_KEY', 'none'))\n"
    )


# ── Fail closed when the host has no OS sandbox ─────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("name, key", [("bash", "command"), ("python", "code")])
async def test_codegem_process_tools_refuse_to_run_without_a_backend(
    tmp_path, monkeypatch, name, key
):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    source = f"touch {marker}" if name == "bash" else f"open({str(marker)!r}, 'w').close()"
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        await _codegem(tmp_path)[name].execute("c", {key: source})
    assert not marker.exists()


@pytest.mark.asyncio
async def test_codegem_ripgrep_search_refuses_to_run_without_a_backend(tmp_path, monkeypatch):
    if not shutil.which("rg"):
        pytest.skip("ripgrep is not installed")
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    (tmp_path / "a.py").write_text("needle = 1\n")
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        await _codegem(tmp_path)["search"].execute("c", {"pattern": "needle"})


@pytest.mark.asyncio
async def test_pipy_bash_refuses_to_run_without_a_backend(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        await create_bash_tool(tmp_path).execute("c", {"command": f"touch {marker}"})
    assert not marker.exists()


@pytest.mark.asyncio
async def test_pipy_grep_refuses_to_spawn_without_a_backend(tmp_path, monkeypatch):
    if not shutil.which("rg"):
        pytest.skip("ripgrep is not installed")
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    (tmp_path / "a.py").write_text("needle = 1\n")
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        await create_grep_tool(tmp_path).execute("c", {"pattern": "needle"})


@pytest.mark.asyncio
async def test_the_loop_reports_a_refusal_as_a_failed_tool_result(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    events = []
    await run_agent_loop(
        [UserMessage(content="go")],
        AgentContext(system_prompt="test", messages=[], tools=[create_bash_tool(tmp_path)]),
        AgentLoopConfig(model=Model(id="fake-1", provider="fake", api="fake-api")),
        events.append,
        None,
        FakeStream(
            [
                tool_response(
                    ToolCall(id="call-1", name="bash", arguments={"command": f"touch {marker}"})
                ),
                text_response("done"),
            ]
        ),
    )
    end = next(event for event in events if event_type(event) == "tool_execution_end")
    assert end.is_error is True
    assert "danger-full-access" in end.result.text
    assert not marker.exists()


# ── Real confinement ────────────────────────────────────────────────────────


@needs_backend
@pytest.mark.asyncio
async def test_codegem_bash_is_confined_to_the_workspace(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    result = await _codegem(project)["bash"].execute("c", {"command": _shell_probe(workspace)})
    assert "inside=ok" in result.text and (project / "inside").exists()
    assert "outside=ok" not in result.text and not (workspace / "outside").exists()
    assert "key=none" in result.text and "sk-test" not in result.text


@needs_backend
@pytest.mark.asyncio
async def test_codegem_python_is_confined_to_the_workspace(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    result = await _codegem(project)["python"].execute("c", {"code": _python_probe(workspace)})
    assert "inside=ok" in result.text and (project / "inside").exists()
    assert "outside=denied" in result.text and not (workspace / "outside").exists()
    assert "key=none" in result.text and "sk-test" not in result.text


@needs_backend
@pytest.mark.asyncio
async def test_codegem_search_still_finds_matches_under_the_sandbox(workspace):
    project = workspace / "project"
    (project / "a.py").write_text("needle = 1\n")
    result = await _codegem(project)["search"].execute("c", {"pattern": "needle"})
    assert "a.py:1:needle = 1" in result.text


@needs_backend
@pytest.mark.asyncio
async def test_pipy_bash_is_confined_to_the_workspace(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    result = await create_bash_tool(project).execute("c", {"command": _shell_probe(workspace)})
    assert "inside=ok" in result.text and (project / "inside").exists()
    assert "outside=ok" not in result.text and not (workspace / "outside").exists()
    assert "key=none" in result.text and "sk-test" not in result.text


@needs_backend
@pytest.mark.asyncio
async def test_pipy_search_tools_still_work_under_the_sandbox(workspace):
    project = workspace / "project"
    # Its own repository root, so the search does not apply this repository's
    # .gitignore, which lists these scratch workspaces.
    import subprocess

    subprocess.run(["git", "init", "-q", "."], cwd=project, check=True)
    (project / "a.py").write_text("needle = 1\n")
    grep = await create_grep_tool(project).execute("c", {"pattern": "needle"})
    assert "a.py:1: needle = 1" in grep.text or "needle = 1" in grep.text
    found = await create_find_tool(project).execute("c", {"pattern": "*.py"})
    assert "a.py" in found.text


# ── A host that confines commands itself (a Factory worker scope) ───────────


@pytest.mark.asyncio
async def test_pipy_bash_uses_the_host_confinement_without_wrapping_twice(tmp_path, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    seen = []

    async def unexpected(*args, **kwargs):
        raise AssertionError("the default sandbox must not wrap a host-confined command")

    monkeypatch.setattr(spawn, "sandboxed_exec", unexpected)

    def prepare_command(argv, cwd):
        seen.append((list(argv), cwd))
        return argv

    with host.tool_operations_scope(
        prepare_command=prepare_command, prepare_env=lambda env: {**env, "HOST_MARK": "1"}
    ):
        result = await create_bash_tool(tmp_path).execute(
            "c", {"command": "echo key=${EXAMPLE_API_KEY:-none} mark=$HOST_MARK"}
        )
    assert seen and seen[0][1] == tmp_path
    assert "key=none" in result.text and "mark=1" in result.text


@pytest.mark.asyncio
async def test_pipy_bash_does_not_run_when_the_host_confinement_fails(tmp_path):
    marker = tmp_path / "ran"

    def prepare_command(argv, cwd):
        raise RuntimeError("Factory worker shell isolation was not applied")

    with host.tool_operations_scope(prepare_command=prepare_command):
        with pytest.raises(RuntimeError, match="isolation was not applied"):
            await create_bash_tool(tmp_path).execute("c", {"command": f"touch {marker}"})
    assert not marker.exists()


@pytest.mark.asyncio
async def test_a_host_without_command_confinement_gets_the_default_sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    with host.tool_operations_scope(prepare_env=lambda env: env):
        with pytest.raises(SandboxUnavailable, match="danger-full-access"):
            await create_bash_tool(tmp_path).execute("c", {"command": f"touch {marker}"})
    assert not marker.exists()


# ── In-process file access ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pipy_file_tools_work_inside_the_workspace(home, project):
    await create_write_tool(project).execute("w", {"path": "a.txt", "content": "one\n"})
    read = await create_read_tool(project).execute("r", {"path": "a.txt"})
    assert "one" in read.text
    await create_edit_tool(project).execute(
        "e", {"path": "a.txt", "edits": [{"oldText": "one", "newText": "two"}]}
    )
    assert (project / "a.txt").read_text() == "two\n"
    listing = await create_ls_tool(project).execute("l", {})
    assert "a.txt" in listing.text


@pytest.mark.asyncio
async def test_pipy_read_refuses_a_credential_location(home, project):
    secret = home / ".ssh" / "id_rsa"
    (project / "link").symlink_to(secret)
    (project / "keys").symlink_to(home / ".ssh", target_is_directory=True)
    read = create_read_tool(project)
    for path in (str(secret), "link", "keys/id_rsa", "../home/.ssh/id_rsa"):
        with pytest.raises(SandboxViolation, match="protected credential location"):
            await read.execute("r", {"path": path})
    with pytest.raises(SandboxViolation, match="protected credential location"):
        await create_ls_tool(project).execute("l", {"path": str(home / ".ssh")})
    with pytest.raises(SandboxViolation, match="protected credential location"):
        await create_find_tool(project).execute("f", {"pattern": "*", "path": "keys"})
    with pytest.raises(SandboxViolation, match="protected credential location"):
        await create_grep_tool(project).execute("g", {"pattern": "PRIVATE", "path": "keys"})


@pytest.mark.asyncio
async def test_pipy_reads_outside_the_workspace_are_allowed_when_not_denied(home, project):
    other = home / "notes.txt"
    other.write_text("plain\n")
    read = await create_read_tool(project).execute("r", {"path": str(other)})
    assert "plain" in read.text


@pytest.mark.asyncio
async def test_pipy_write_and_edit_refuse_paths_outside_the_workspace(home, project, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    target = outside / "x.txt"
    target.write_text("keep\n")
    (project / "out").symlink_to(outside, target_is_directory=True)
    write = create_write_tool(project)
    for path in (str(outside / "new.txt"), "out/new.txt", "../elsewhere/new.txt"):
        with pytest.raises(SandboxViolation, match="confines writes"):
            await write.execute("w", {"path": path, "content": "no"})
    with pytest.raises(SandboxViolation, match="confines writes"):
        await create_edit_tool(project).execute(
            "e", {"path": str(target), "edits": [{"oldText": "keep", "newText": "gone"}]}
        )
    with pytest.raises(SandboxViolation, match="protected credential location"):
        await write.execute("w", {"path": str(home / ".ssh" / "authorized_keys"), "content": "x"})
    assert not (outside / "new.txt").exists()
    assert target.read_text() == "keep\n"
    assert not (home / ".ssh" / "authorized_keys").exists()


def test_resolve_to_cwd_defaults_to_the_write_check(home, project, tmp_path):
    outside = tmp_path / "elsewhere.txt"
    with pytest.raises(SandboxViolation, match="confines writes"):
        resolve_to_cwd(str(outside), project)
    assert resolve_to_cwd(str(outside), project, ACCESS_READ) == outside
    # Anything that is not an explicit read is a write.
    with pytest.raises(SandboxViolation, match="confines writes"):
        resolve_to_cwd(str(outside), project, "anything")


def test_path_confinement_is_off_under_danger_full_access(home, project, tmp_path):
    set_session_mode("danger-full-access")
    outside = tmp_path / "elsewhere.txt"
    assert resolve_to_cwd(str(outside), project) == outside
    assert resolve_to_cwd(str(home / ".ssh" / "id_rsa"), project, ACCESS_READ)
    assert read_filter(project)(home / ".ssh" / "id_rsa")


def test_pipy_grep_fallback_skips_a_linked_credential_file(home, project, monkeypatch):
    # No ripgrep and no git: the in-process walk reads candidate files itself.
    monkeypatch.setattr(shutil, "which", lambda name: None)
    (project / "a.txt").write_text("PRIVATE note\n")
    (project / "link").symlink_to(home / ".ssh" / "id_rsa")
    result = asyncio.run(create_grep_tool(project).execute("g", {"pattern": "PRIVATE"}))
    assert "a.txt" in result.text
    assert "KEY MATERIAL" not in result.text and "link" not in result.text


def test_codegem_search_fallback_honours_the_deny_list(home, project, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    (project / "a.txt").write_text("PRIVATE note\n")
    (project / "link").symlink_to(home / ".ssh" / "id_rsa")
    search = _codegem(project)["search"]
    result = asyncio.run(search.execute("s", {"pattern": "PRIVATE"}))
    assert "a.txt" in result.text
    assert "KEY MATERIAL" not in result.text and "link" not in result.text
    with pytest.raises(SandboxViolation, match="protected credential location"):
        asyncio.run(search.execute("s", {"pattern": "PRIVATE", "path": str(home / ".ssh")}))


def test_converted_modules_have_no_unconfined_spawn_sites():
    import superqode.codegem.tools as codegem_tools
    import superqode.pipy.tools.search as pipy_search
    import superqode.pipy.tools.shell as pipy_shell

    for module in (codegem_tools, pipy_search):
        source = Path(module.__file__).read_text()
        assert "create_subprocess_exec" not in source, module.__name__
        assert "create_subprocess_shell" not in source, module.__name__
        assert "import subprocess" not in source, module.__name__
    # The bash tool has exactly one raw spawn: the host-confined branch.
    source = Path(pipy_shell.__file__).read_text()
    assert source.count("create_subprocess_exec(") == 1
    assert "create_subprocess_shell" not in source
    assert "confines_commands()" in source
