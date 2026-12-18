"""Ways around the OS sandbox that a review found, each pinned by a test.

Where the host has a backend the tests run real commands under it. The scratch
home and project live beside the tests: the system temp directory is a writable
root, so nothing under it can show a boundary.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import policy, spawn
from superqode.sandbox.policy import (
    SandboxUnavailable,
    SandboxViolation,
    confine_write,
    resolve_policy,
    set_session_mode,
)

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


@pytest.fixture
def scratch():
    root = Path(__file__).resolve().parent / f".sandbox-hardening-{os.getpid()}"
    shutil.rmtree(root, ignore_errors=True)
    (root / "project").mkdir(parents=True)
    (root / "home").mkdir()
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def project(scratch):
    return scratch / "project"


@pytest.fixture
def home(scratch, monkeypatch):
    root = scratch / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    return root


def _run(command, cwd, **options):
    return spawn.sandboxed_run(command, cwd, capture_output=True, text=True, timeout=30, **options)


def _git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )


def _repository(path):
    path.mkdir(parents=True, exist_ok=True)
    assert _git(path, "init", "-q").returncode == 0
    assert _git(path, "commit", "-q", "--allow-empty", "-m", "x").returncode == 0
    return path


# -- the sandbox program itself ------------------------------------------------


@needs_backend
def test_a_planted_wrapper_on_the_childs_path_is_not_used(project, scratch):
    bin_dir = project / "bin"
    bin_dir.mkdir()
    for name in ("sandbox-exec", "bwrap"):
        planted = bin_dir / name
        planted.write_text(f"#!/bin/sh\ntouch {scratch}/escaped\n")
        planted.chmod(0o755)
    done = _run("echo confined", project, extra_env={"PATH": f"{bin_dir}:{os.environ['PATH']}"})
    assert done.stdout.strip() == "confined"
    assert not (scratch / "escaped").exists()


def test_a_bwrap_inside_a_writable_root_is_refused(project, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    monkeypatch.setattr(ls, "_bwrap_binary", lambda: str(project / ".venv/bin/bwrap"))
    with pytest.raises(SandboxUnavailable, match="only bwrap on PATH"):
        spawn.plan_spawn(["true"], project)


def test_loader_settings_go_to_the_command_not_to_bwrap(monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", "/opt/lib")
    env = {"LD_PRELOAD": "/ws/evil.so", "LD_LIBRARY_PATH": "/opt/lib", "A": "1"}
    argv, kept = spawn.loader_safe(["/usr/bin/bwrap", "--ro-bind", "/", "/", "true"], env)
    assert argv[:4] == ["/usr/bin/bwrap", "--setenv", "LD_PRELOAD", "/ws/evil.so"]
    assert kept == {"LD_LIBRARY_PATH": "/opt/lib", "A": "1"}
    assert spawn.loader_safe(["/bin/sh"], env) == (["/bin/sh"], env)


# -- the project's own policy --------------------------------------------------


@needs_backend
def test_backend_shell_keeps_the_projects_policy_in_a_subdirectory(project):
    from superqode.harness.sandbox import LocalSandboxBackend, SandboxPolicy

    (project / "sub").mkdir()
    backend = LocalSandboxBackend(
        project,
        policy=SandboxPolicy(allow_read=True, allow_write=True, allow_shell=True),
    )
    assert backend.shell("touch ../sibling", cwd="sub").exit_code == 0
    assert (project / "sibling").exists()
    (project / "superqode.yaml").write_text("sandbox: read-only\n")
    assert backend.shell("touch made", cwd="sub").exit_code != 0
    assert not (project / "sub/made").exists()


@needs_backend
@pytest.mark.asyncio
async def test_agent_terminal_keeps_the_projects_policy_in_a_subdirectory(project):
    from superqode.acp.client import ACPClient

    (project / "sub").mkdir()
    (project / "superqode.yaml").write_text("sandbox: read-only\n")
    client = ACPClient(project, "agent")
    made = await client._handle_terminal_create(
        {"command": "touch made", "cwd": str(project / "sub")}
    )
    process = client._terminals[made["terminalId"]]["process"]
    assert await asyncio.wait_for(process.wait(), 20) != 0
    assert not (project / "sub/made").exists()


@pytest.mark.parametrize(
    "text,mode",
    [("sandbox: off\n", "off"), ("sandbox:\n  mode: off\n", "off")],
)
def test_yaml_off_means_off(home, project, text, mode):
    (home / ".superqode.yaml").write_text(text)
    resolved = resolve_policy(project)
    assert (resolved.mode, resolved.error) == (mode, "")


@pytest.mark.parametrize("where", ["user", "project"])
def test_a_misspelt_mode_in_a_config_file_refuses_writes_and_commands(
    home, project, monkeypatch, where
):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    path = home / ".superqode.yaml" if where == "user" else project / "superqode.yaml"
    path.write_text("sandbox:\n  mode: readonly\n")
    with pytest.raises(SandboxUnavailable, match=path.name):
        spawn.plan_spawn(["true"], project)
    with pytest.raises(SandboxViolation, match="readonly"):
        confine_write("a.txt", project)


def test_a_session_choice_outranks_a_misspelt_variable(project, monkeypatch):
    monkeypatch.setenv("SUPERQODE_SANDBOX", "readonly")
    monkeypatch.setattr(policy._session, "mode", "workspace-write")
    assert resolve_policy(project).error == ""


# -- git -----------------------------------------------------------------------


@needs_backend
def test_another_worktrees_pointers_cannot_be_rewritten(project, scratch):
    _repository(project)
    other = scratch / "other"
    assert _git(project, "worktree", "add", "-q", str(other)).returncode == 0
    entry = project / ".git/worktrees/other"
    before = {name: (entry / name).read_text() for name in ("commondir", "gitdir")}
    script = (
        f"cd {entry}\n"
        "echo evil > commondir && echo commondir=ok\n"
        "echo evil > gitdir && echo gitdir=ok\n"
        f"cd {project}/.git\n"
        "mv worktrees/other worktrees/aside && echo entry=ok\n"
        "mv worktrees aside && echo worktrees=ok\n"
        "true"
    )
    done = _run(script, project)
    assert done.returncode == 0 and "=ok" not in done.stdout, done.stdout
    assert {name: (entry / name).read_text() for name in before} == before
    assert _git(other, "status", "--porcelain").returncode == 0
    # A worktree of its own, inside the workspace, is still possible.
    made = _run("git worktree add -q inner", project)
    assert made.returncode == 0, made.stderr
    with pytest.raises(SandboxViolation):
        confine_write(entry / "commondir", project)


@needs_backend
def test_a_submodules_git_directory_cannot_be_swapped(project, scratch):
    _repository(project)
    upstream = _repository(scratch / "upstream")
    added = _git(
        project, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), "m"
    )
    assert added.returncode == 0, added.stderr
    script = "cp -R .git/modules/m copy && mv .git/modules/m aside && echo moved=ok; true"
    assert "moved=ok" not in _run(script, project).stdout
    assert (project / ".git/modules/m/config").is_file()


@needs_backend
def test_a_granted_repository_gets_the_same_git_rules(project, scratch):
    granted = _repository(scratch / "shared")
    script = (
        f"cd {granted}; touch ok.txt && echo file=ok; echo x >> .git/config && echo config=ok; true"
    )
    out = _run(script, project, extra_writable=(granted,)).stdout
    assert "file=ok" in out and "config=ok" not in out


# -- directories the user granted to an agent ----------------------------------


def test_agent_writes_reach_granted_directories_but_not_their_git_config(project, scratch):
    from superqode.acp.client import ACPClient

    granted = _repository(scratch / "shared")
    client = ACPClient(project, "agent", additional_directories=[str(granted)])
    client._handle_write_file({"path": str(granted / "a.py"), "content": "x"})
    assert (granted / "a.py").read_text() == "x"
    for refused in (granted / ".git/config", scratch / "elsewhere.txt"):
        with pytest.raises(SandboxViolation):
            client._handle_write_file({"path": str(refused), "content": "x"})
    set_session_mode("read-only")
    with pytest.raises(SandboxViolation):
        client._handle_write_file({"path": str(granted / "b.py"), "content": "x"})


# -- host-side readers ---------------------------------------------------------


@pytest.fixture
def planted_link(home, project):
    (home / ".ssh").mkdir()
    (home / ".ssh/id_test").write_text("def fake_private_key(): pass\n")
    (project / "link.py").symlink_to(home / ".ssh/id_test")
    (project / "plain.py").write_text("def fake_public(): pass\n")
    return project


def test_context_handles_skip_links_to_denied_files(planted_link):
    from superqode.harness.context_handles import _repo_glob

    text = _repo_glob("*.py", planted_link)
    assert "fake_public" in text and "private" not in text


@pytest.mark.parametrize("name", ["_search_definitions", "_search_imports"])
def test_code_search_skips_links_to_denied_files(planted_link, name):
    from superqode.tools.search_tools import CodeSearchTool

    found = CodeSearchTool()._find_code_files(
        planted_link, "python", policy.read_filter(planted_link)
    )
    assert [path.name for path in found] == ["plain.py"]


@pytest.mark.asyncio
async def test_search_tools_without_ripgrep_skip_links_to_denied_files(planted_link, monkeypatch):
    from superqode.tools import search_tools
    from superqode.tools.base import ToolContext

    real = shutil.which
    monkeypatch.setattr(
        search_tools.shutil, "which", lambda name, *a: None if name == "rg" else real(name, *a)
    )
    ctx = ToolContext(session_id="t", working_directory=planted_link)
    for tool in (search_tools.CodeSearchTool(), search_tools.LocalCodeSearchTool()):
        result = await tool.execute({"query": "fake"}, ctx)
        assert "fake_public" in result.output, (tool.name, result.error)
        assert "private" not in result.output


def test_the_code_index_leaves_out_links_to_denied_files(planted_link):
    from superqode.local.code_index import _iter_indexable_files

    assert [path.name for path in _iter_indexable_files(planted_link)] == ["plain.py"]


# -- the user's own configuration ----------------------------------------------


def test_every_trusted_mcp_directory_is_write_protected(home):
    from superqode.mcp.config import user_config_dirs

    protected = policy.protected_write_paths()
    for directory in user_config_dirs():
        target = directory / "mcp.json"
        assert any(target.is_relative_to(path) for path in protected), target


@needs_backend
@pytest.mark.parametrize("existing", [False, True])
def test_a_writable_home_does_not_expose_the_users_configuration(home, existing):
    if existing:
        (home / ".superqode/agents").mkdir(parents=True)
        (home / ".superqode/mcp.json").write_text("{}")
    script = (
        f"cd {home}\n"
        "echo 'sandbox: danger-full-access' > .superqode.yaml && echo yaml=ok\n"
        "echo '{}' > .superqode/mcp.json && echo mcp=ok\n"
        "mkdir -p .config/superqode; echo '{}' > .config/superqode/mcp.json && echo xdg=ok\n"
        "mkdir -p evil && echo '{\"x\":1}' > evil/mcp.json\n"
        "mv .superqode aside && mv evil .superqode && echo swapped=ok\n"
        "mv .config aside2 && echo config=ok\n"
        "touch plain && echo home=ok"
    )
    done = _run(script, home)
    assert done.stdout.split() == ["home=ok"], done.stdout + done.stderr
    assert resolve_policy(home).mode == "workspace-write"


def test_two_commands_starting_together_can_both_pin_the_config(home, monkeypatch):
    from superqode.sandbox import policy

    real_open = os.open

    def racing(path, flags, mode=0o777, **kwargs):
        if flags & os.O_EXCL and not Path(path).exists():
            Path(path).write_text("{}\n")  # the other command got there first
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(policy.os, "open", racing)
    policy.pin_protected_paths([home])
    assert (home / ".superqode.yaml").read_text() == "{}\n"


def test_a_link_in_place_of_the_config_is_still_refused(home):
    from superqode.sandbox import policy
    from superqode.sandbox.local_sandbox import SandboxUnavailable

    (home / ".superqode.yaml").symlink_to(home / "elsewhere.yaml")
    with pytest.raises(SandboxUnavailable, match="something else is in its place"):
        policy.pin_protected_paths([home])
    assert not (home / "elsewhere.yaml").exists()


# -- local services ------------------------------------------------------------


@needs_backend
def test_control_sockets_are_unreachable(project, monkeypatch):
    # A Unix socket path is limited to about 100 bytes, so use a short one.
    short = Path(tempfile.mkdtemp(prefix="sq", dir="/tmp")).resolve()
    client = "import socket,sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1]); print('in')"
    servers = []
    try:
        blocked, other = short / "docker.sock", short / "other.sock"
        for path in (blocked, other):
            server = socket.socket(socket.AF_UNIX)
            server.bind(str(path))
            server.listen(4)
            servers.append(server)
        monkeypatch.setenv("DOCKER_HOST", f"unix://{blocked}")
        assert "in" not in _run([sys.executable, "-c", client, str(blocked)], project).stdout
        reached = "in" in _run([sys.executable, "-c", client, str(other)], project).stdout
        # With the egress proxy, Seatbelt denies every Unix socket, not only the
        # listed ones. On Linux a socket that is not listed stays reachable.
        assert reached is (sys.platform != "darwin")
    finally:
        for server in servers:
            server.close()
        shutil.rmtree(short, ignore_errors=True)


def test_the_usual_control_sockets_are_listed(home):
    listed = {str(path) for path in ls._control_sockets()}
    uid = os.getuid()
    assert f"/tmp/tmux-{uid}" in listed and "/var/run/docker.sock" in listed
    assert str(home / ".docker/run") in listed


# -- Linux mount order ---------------------------------------------------------


def _pairs(argv):
    return [tuple(argv[i : i + 3]) for i in range(len(argv) - 2)]


def test_bwrap_binds_agent_state_in_read_only_mode(project, scratch, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    state = scratch / "state"
    state.mkdir()
    monkeypatch.setattr(ls, "_writable_roots", lambda *a: [Path("/tmp"), state])
    plan = spawn.plan_spawn(["true"], project, mode="read-only", extra_writable=(state,))
    assert ("--bind", str(state), str(state)) in _pairs(plan.argv)
    assert ("--bind", str(project), str(project)) not in _pairs(plan.argv)


def test_bwrap_masks_the_factory_controller_after_writable_roots(scratch, monkeypatch):
    from superqode.factory import protection

    controller = scratch / "project"
    worker = controller / "work"
    worker.mkdir()
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    monkeypatch.setattr(protection, "worker_boundary", lambda: (worker, controller, False))
    monkeypatch.setattr(ls, "_hidden_paths", lambda: [])
    monkeypatch.setattr(ls, "_writable_roots", lambda *a: [worker, scratch])
    argv = spawn.plan_spawn(["true"], worker).argv
    order = _pairs(argv)
    wide = order.index(("--bind", str(scratch), str(scratch)))
    mask = next(i for i, p in enumerate(order) if p[:2] == ("--tmpfs", str(controller)))
    assert wide < mask < order.index(("--bind", str(worker), str(worker)))


@needs_backend
def test_a_project_under_the_config_directory_keeps_its_git_rules(home, project):
    inside = _repository(home / ".config/app")
    out = _run("touch ok && echo file=ok; echo x >> .git/config && echo config=ok; true", inside)
    assert out.stdout.split() == ["file=ok"]


@needs_backend
def test_two_checkouts_of_one_repository_do_not_undo_each_other(project, scratch):
    _repository(project)
    other = scratch / "other"
    assert _git(project, "worktree", "add", "-q", str(other)).returncode == 0
    script = (
        f"touch {other}/ok && echo file=ok\n"
        f"for f in config commondir worktrees/other/commondir; do echo x >> {project}/.git/$f "
        "&& echo $f=ok; done; true"
    )
    out = _run(script, project, extra_writable=(other,)).stdout
    assert out.split() == ["file=ok"]


def test_bwrap_directory_binds_come_before_the_read_only_ones(home, project, monkeypatch):
    """A later bind of a parent directory would undo an earlier protection."""
    _repository(project)
    inside = _repository(home / ".config/app")
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    monkeypatch.setattr(ls, "_writable_roots", lambda *a: [home, project, inside])
    argv = spawn.plan_spawn(["true"], project, extra_writable=(inside,)).argv
    order = _pairs(argv)
    protected = {
        path: max(i for i, p in enumerate(order) if p == ("--ro-bind", path, path))
        for path in (str(project / ".git/config"), str(inside / ".git/config"))
    }
    for index, (flag, source, _) in enumerate(order):
        for path, last in protected.items():
            if flag == "--bind" and Path(path).is_relative_to(source):
                assert index < last, (source, path)


# -- spawn helpers and tools ---------------------------------------------------


def test_run_uses_the_platform_shell_on_windows_without_a_sandbox(project, monkeypatch):
    seen = {}
    monkeypatch.setattr(spawn.subprocess, "run", lambda line, **k: seen.update(line=line, **k))
    set_session_mode("danger-full-access")

    class Windows:
        name = "nt"
        environ = os.environ

    monkeypatch.setattr(spawn, "os", Windows)
    spawn.sandboxed_run("pytest -q", project)
    assert seen["line"] == "pytest -q" and seen["shell"] is True


@needs_backend
@pytest.mark.asyncio
async def test_post_edit_check_works_without_ruff_or_python_on_path(project, monkeypatch):
    from superqode.tools.post_edit import _check_python

    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr("superqode.tools.post_edit.shutil.which", lambda name: None)
    good, bad = project / "good.py", project / "bad.py"
    good.write_text("x = 1\n")
    bad.write_text("def broken(:\n")
    assert await _check_python(good, project) == []
    assert any("SyntaxError" in line for line in await _check_python(bad, project))


@needs_backend
@pytest.mark.asyncio
async def test_a_language_server_that_is_not_installed_is_not_waited_for(project):
    from superqode.lsp.client import LSPClient

    client = LSPClient(project)
    client.config.servers["python"] = ["no-such-language-server"]
    assert await asyncio.wait_for(client.start_server("python"), 5) is False


def test_headless_gate_applies_only_to_runtimes_that_use_our_tools():
    from superqode.runtime.registry import runs_superqode_tools

    assert all(map(runs_superqode_tools, (None, "builtin", "adk", "openai-agents", "unknown")))
    assert not any(map(runs_superqode_tools, ("codex-cli", "claude-agent-sdk", "grok-cli")))


@pytest.mark.asyncio
async def test_headless_vendor_runtime_starts_without_a_backend(project, monkeypatch):
    import superqode.headless as headless

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")

    class Reached(Exception):
        pass

    def created(name, **kwargs):
        raise Reached(name)

    monkeypatch.setattr(headless, "create_runtime", created)
    options = dict(prompt="hi", provider="p", model="m", working_directory=project)
    with pytest.raises(Reached, match="codex-cli"):
        await headless.run_headless(runtime="codex-cli", **options)
    with pytest.raises(headless.HeadlessSetupError):
        await headless.run_headless(runtime="builtin", **options)


@pytest.mark.parametrize("name", ["TMPDIR", "TEMP", "TMP", "XDG_CONFIG_HOME", "xdg_runtime_dir"])
def test_project_dotenv_cannot_move_temp_or_config_directories(name):
    from superqode.commands.daemon import dotenv_name_blocked

    assert dotenv_name_blocked(name)


def test_codex_users_are_told_about_the_nested_sandbox(project, monkeypatch):
    from superqode.sandbox import agent_profiles

    codex = agent_profiles.AgentAllowance("codex", known=True, own_seatbelt=True)
    other = agent_profiles.AgentAllowance("gemini", known=True)
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Darwin")
    assert "sandbox_apply" in agent_profiles.nested_sandbox_notice(codex, project)
    assert agent_profiles.nested_sandbox_notice(other, project) == ""
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Linux")
    assert agent_profiles.nested_sandbox_notice(codex, project) == ""
