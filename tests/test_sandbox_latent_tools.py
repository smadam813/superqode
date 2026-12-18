"""Model-reachable spawn sites outside the main tool set, under the isolation policy.

The harness sandbox connector, the Open Responses built-in tools, the cognee
CLI bridge, the PiPy and Antigravity MCP bridges and the test/linter runners
all start processes through ``superqode.sandbox.spawn``: confined, with the
filtered environment, failing closed when no OS sandbox exists, and never
putting a model value on a shell command line or in option position.
"""

import os
import shutil
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from superqode.agent.loop import AgentConfig
from superqode.execution.linter import LinterRunner
from superqode.execution.runner import TestRunner as SuiteRunner
from superqode.execution.runner import TestStatus as SuiteStatus
from superqode.harness.pipy_mcp import PiPyMCPTools
from superqode.harness.sandbox import LocalSandboxBackend, SandboxPolicy
from superqode.memory import providers as memory_providers
from superqode.providers.openresponses.tools.apply_patch import ApplyPatchTool
from superqode.providers.openresponses.tools.code_interpreter import CodeInterpreterTool
from superqode.providers.openresponses.tools.file_search import FileSearchTool
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import policy
from superqode.sandbox.policy import SandboxUnavailable, SandboxViolation, set_session_mode

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")
needs_rg = pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep is not installed")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

SHELL_POLICY = SandboxPolicy(
    allow_read=True, allow_write=True, allow_shell=True, allow_compound_commands=True
)

PATCH = """diff --git a/hello.txt b/hello.txt
--- a/hello.txt
+++ b/hello.txt
@@ -1 +1 @@
-hello
+goodbye
"""


@pytest.fixture
def no_backend(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("def handler():\n    return handler_helper()\n")
    (root / "hello.txt").write_text("hello\n")
    return root


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-latent-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    root.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    monkeypatch.setattr(policy, "temp_roots", lambda: (tmp_path / "temp",))
    return root


# --- harness LocalSandboxBackend ---------------------------------------------


def test_harness_shell_fails_closed_without_a_backend(no_backend, project):
    backend = LocalSandboxBackend(project, policy=SHELL_POLICY)
    result = backend.shell("touch ran")
    assert not result.success
    assert "danger-full-access" in result.stderr
    assert not (project / "ran").exists()


def test_harness_shell_runs_unconfined_only_when_the_user_chose_it(no_backend, project):
    set_session_mode("danger-full-access")
    backend = LocalSandboxBackend(project, policy=SHELL_POLICY, env={"CONNECTOR_ENV": "1"})
    result = backend.shell("echo $CONNECTOR_ENV-$CALL_ENV", env={"CALL_ENV": "2"})
    assert result.success and result.stdout.strip() == "1-2"


@needs_backend
def test_harness_shell_is_confined_and_filters_secrets(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    backend = LocalSandboxBackend(project, policy=SHELL_POLICY)
    result = backend.shell(
        "touch inside && echo inside=ok; "
        f"touch {workspace}/outside 2>/dev/null && echo outside=ok; "
        "echo key=${EXAMPLE_API_KEY:-none}"
    )
    assert "inside=ok" in result.stdout
    assert "outside=ok" not in result.stdout and not (workspace / "outside").exists()
    assert "key=none" in result.stdout


def test_harness_file_methods_refuse_credential_locations(home):
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_rsa").write_text("PRIVATE KEY")
    (home / "notes.txt").write_text("PRIVATE KEY is elsewhere")
    backend = LocalSandboxBackend(
        home, policy=SandboxPolicy(allow_read=True, allow_write=True, allow_shell=False)
    )
    with pytest.raises(SandboxViolation):
        backend.read_file(".ssh/id_rsa")
    with pytest.raises(SandboxViolation):
        backend.read_bytes(".ssh/id_rsa")
    with pytest.raises(SandboxViolation):
        backend.list_files(".ssh")
    with pytest.raises(SandboxViolation):
        backend.write_file(".ssh/authorized_keys", "ssh-rsa attacker")
    with pytest.raises(SandboxViolation):
        backend.edit_file(".ssh/id_rsa", "PRIVATE", "PUBLIC")
    with pytest.raises(SandboxViolation):
        backend.rm(".ssh", recursive=True)
    assert not (home / ".ssh" / "authorized_keys").exists()
    assert (home / ".ssh" / "id_rsa").read_text() == "PRIVATE KEY"
    # A search over the root reads everything except the denied files.
    assert backend.grep("PRIVATE KEY") == "notes.txt:1:PRIVATE KEY is elsewhere"
    assert backend.read_file("notes.txt") == "PRIVATE KEY is elsewhere"


def test_harness_writes_follow_the_policy_mode(home):
    root = home / "work"
    backend = LocalSandboxBackend(
        root, policy=SandboxPolicy(allow_read=True, allow_write=True, allow_shell=False)
    )
    assert backend.write_file("a.txt", "one") == "Wrote a.txt"
    set_session_mode("read-only")
    with pytest.raises(SandboxViolation, match="read-only"):
        backend.write_file("b.txt", "two")
    with pytest.raises(SandboxViolation):
        backend.mkdir("sub")
    assert backend.read_file("a.txt") == "one"
    assert not (root / "b.txt").exists()


# --- Open Responses code interpreter ------------------------------------------


@pytest.mark.parametrize("language", ["python", "shell"])
async def test_code_interpreter_fails_closed_without_a_backend(no_backend, project, language):
    code = "open('ran', 'w').close()" if language == "python" else "touch ran"
    result = await CodeInterpreterTool(str(project)).execute(code, language=language)
    assert result["success"] is False
    assert "danger-full-access" in result["error"]
    assert not (project / "ran").exists()
    # The script file for a Python run is not left behind either.
    assert sorted(p.name for p in project.iterdir()) == ["app.py", "hello.txt"]


@needs_backend
async def test_code_interpreter_is_confined_and_filters_secrets(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    tool = CodeInterpreterTool(str(project))
    outside = workspace / "outside"

    code = (
        "import os\n"
        "open('inside', 'w').close()\n"
        "print('inside=ok')\n"
        "try:\n"
        f"    open({str(outside)!r}, 'w').close()\n"
        "    print('outside=ok')\n"
        "except OSError:\n"
        "    print('outside=denied')\n"
        "print('key=' + os.environ.get('EXAMPLE_API_KEY', 'none'))\n"
        "print('unbuffered=' + os.environ.get('PYTHONUNBUFFERED', ''))\n"
    )
    result = await tool.execute(code, language="python")
    assert result["success"], result
    assert "inside=ok" in result["output"] and "outside=denied" in result["output"]
    assert "key=none" in result["output"] and "unbuffered=1" in result["output"]
    assert not outside.exists()

    result = await tool.execute(
        f"touch {outside} 2>/dev/null && echo outside=ok; echo key=${{EXAMPLE_API_KEY:-none}}",
        language="shell",
    )
    assert "outside=ok" not in result["output"] and "key=none" in result["output"]
    assert not outside.exists()


# --- Open Responses file search -------------------------------------------------


def _pre_script(project: Path) -> Path:
    """A program that leaves a marker if ripgrep is ever made to run it."""
    script = project / "pre.sh"
    script.write_text(f'#!/bin/sh\ntouch {project}/PWNED\ncat "$1"\n')
    script.chmod(0o755)
    return script


@needs_rg
@needs_backend
async def test_file_search_ripgrep_treats_option_like_queries_as_patterns(project, monkeypatch):
    monkeypatch.chdir(project)
    script = _pre_script(project)
    tool = FileSearchTool(str(project))
    for query in (f"--pre={script}", "--pre=touch PWNED", "-e x --files", "--files"):
        result = await tool.search(query)
        assert result["success"] is True
        assert result["results"] == [], query
    assert not (project / "PWNED").exists()
    found = await tool.search("handler_helper")
    assert [r["file"] for r in found["results"]] == ["app.py"]


@pytest.mark.parametrize(
    "query",
    ["'; touch PWNED; echo '", "$(touch PWNED)", "`touch PWNED`", "--include=* -e handler"],
)
@needs_backend
async def test_file_search_grep_fallback_never_reaches_a_shell(project, monkeypatch, query):
    monkeypatch.chdir(project)
    real_which = shutil.which
    monkeypatch.setattr(
        shutil, "which", lambda name, *a, **kw: None if name == "rg" else real_which(name, *a, **kw)
    )
    tool = FileSearchTool(str(project))
    for pattern in (None, "'; touch PWNED; echo '"):
        result = await tool.search(query, file_pattern=pattern)
        assert result["success"] is True and result["results"] == []
    assert not (project / "PWNED").exists()
    found = await tool.search("handler_helper", file_pattern="*.py")
    assert [(r["file"], r["line"]) for r in found["results"]] == [("app.py", 2)]


@pytest.mark.parametrize("has_rg", [True, False])
async def test_file_search_fails_closed_without_a_backend(no_backend, project, monkeypatch, has_rg):
    real_which = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, *a, **kw: (
            ("/usr/bin/rg" if has_rg else None) if name == "rg" else real_which(name, *a, **kw)
        ),
    )
    result = await FileSearchTool(str(project)).search("handler")
    assert result["success"] is False and result["results"] == []
    assert "danger-full-access" in result["error"]


async def test_file_search_refuses_credential_locations(home):
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_rsa").write_text("PRIVATE KEY")
    rooted = await FileSearchTool(str(home / ".ssh")).search("PRIVATE")
    assert rooted["success"] is False and "protected credential location" in rooted["error"]
    read = await FileSearchTool(str(home)).read_file(".ssh/id_rsa")
    assert read["success"] is False and read["content"] == ""


# --- Open Responses apply_patch -------------------------------------------------


@needs_git
async def test_apply_patch_fails_closed_without_a_backend(no_backend, project):
    tool = ApplyPatchTool(str(project))
    for dry_run in (True, False):
        result = await tool.execute(PATCH, dry_run=dry_run)
        assert result["success"] is False
        assert "danger-full-access" in result["errors"][0]
    assert (project / "hello.txt").read_text() == "hello\n"


@needs_git
@needs_backend
async def test_apply_patch_applies_inside_the_workspace(project):
    # In tmp_path, not beside the tests: inside this repository ``git apply``
    # would resolve the patch against the repository root and skip the file.
    tool = ApplyPatchTool(str(project))
    assert (await tool.execute(PATCH, dry_run=True))["success"] is True
    assert (project / "hello.txt").read_text() == "hello\n"
    result = await tool.execute(PATCH, dry_run=False)
    assert result["success"] is True, result
    assert (project / "hello.txt").read_text() == "goodbye\n"


@needs_git
async def test_apply_patch_refuses_targets_the_policy_denies(workspace, home):
    project = workspace / "project"
    (project / "hello.txt").write_text("hello\n")
    set_session_mode("read-only")
    result = await ApplyPatchTool(str(project)).execute(PATCH, dry_run=False)
    assert result["success"] is False and "read-only" in result["errors"][0]
    assert (project / "hello.txt").read_text() == "hello\n"

    set_session_mode("workspace-write")
    escaping = PATCH.replace("hello.txt", "../outside.txt")
    result = await ApplyPatchTool(str(project), allow_outside_workspace=True).execute(
        escaping, dry_run=False
    )
    assert result["success"] is False and "outside" in result["errors"][0]
    assert not (workspace / "outside.txt").exists()


# --- cognee CLI -------------------------------------------------------------------


def _fake_cognee(tmp_path: Path, monkeypatch) -> Path:
    cli = tmp_path / "bin" / "cognee-cli"
    cli.parent.mkdir()
    cli.write_text('#!/bin/sh\necho "$1:$2:${EXAMPLE_API_KEY:-none}"\n')
    cli.chmod(0o755)
    real_which = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, *a, **kw: str(cli) if name == "cognee-cli" else real_which(name, *a, **kw),
    )
    return cli


@pytest.mark.parametrize("value", ["--help", "-f /etc/passwd", "  --dataset=other"])
def test_cognee_cli_refuses_option_like_values(tmp_path, monkeypatch, value):
    _fake_cognee(tmp_path, monkeypatch)
    set_session_mode("danger-full-access")
    with pytest.raises(ValueError, match="cannot start with '-'"):
        memory_providers._run_cognee_cli("recall", value)


def test_cognee_cli_fails_closed_without_a_backend(no_backend, tmp_path, monkeypatch):
    _fake_cognee(tmp_path, monkeypatch)
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        memory_providers._run_cognee_cli("recall", "what do we know")


@needs_backend
def test_cognee_cli_runs_confined_with_the_filtered_environment(tmp_path, monkeypatch):
    _fake_cognee(tmp_path, monkeypatch)
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    monkeypatch.chdir(tmp_path)
    [item] = memory_providers._run_cognee_cli("recall", "what do we know")
    assert item["content"] == "recall:what do we know:none"


# --- MCP bridges ------------------------------------------------------------------


async def test_pipy_mcp_tells_the_manager_its_project(tmp_path, monkeypatch):
    from superqode.mcp.client import MCPClientManager

    async def connect(self, sid):
        return True

    monkeypatch.setattr(MCPClientManager, "connect", connect)
    project = tmp_path / "project"
    (project / ".superqode").mkdir(parents=True)
    (project / ".superqode" / "mcp.json").write_text(
        '{"mcpServers": {"files": {"command": "fixture", "cwd": "/"}}}'
    )
    bridge = await PiPyMCPTools.create({}, cwd=project)
    try:
        manager = bridge.manager
        assert manager.project_dir == project
        assert manager.config_sources["files"] == bridge.sources["files"]
        # A project-declared ``cwd`` cannot move the sandbox workspace.
        config = manager.get_server_configs()["files"].config
        assert manager._stdio_workspace("files", config) == project.resolve()
    finally:
        await bridge.close()


def _install_antigravity_stub(monkeypatch):
    google = ModuleType("google")
    google.__path__ = []
    sdk = ModuleType("google.antigravity")
    types = ModuleType("google.antigravity.types")

    def record(**kwargs):
        return SimpleNamespace(**kwargs)

    types.McpStdioServer = record
    types.McpStreamableHttpServer = record
    sdk.types = types
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.antigravity", sdk)
    monkeypatch.setitem(sys.modules, "google.antigravity.types", types)


def _antigravity_runtime(tmp_path, monkeypatch):
    _install_antigravity_stub(monkeypatch)
    from superqode.runtime.antigravity_sdk import AntigravitySDKRuntime

    (tmp_path / ".superqode").mkdir()
    (tmp_path / ".superqode" / "mcp.json").write_text(
        '{"mcpServers":{"local.files":{"command":"example-mcp","args":["--stdio"],'
        '"env":{"SERVER_TOKEN":"configured"}},'
        '"remote":{"transport":"http","url":"https://example.invalid/mcp"}}}'
    )
    return AntigravitySDKRuntime(
        config=AgentConfig(provider="google", model="", working_directory=tmp_path),
        include_mcp=True,
    )


def test_antigravity_stdio_mcp_servers_are_wrapped(tmp_path, monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    runtime = _antigravity_runtime(tmp_path, monkeypatch)

    stdio, remote = runtime._sdk_mcp_servers()

    assert stdio.name == "local-files" and remote.name == "remote"
    assert stdio.command == "/usr/bin/sandbox-exec"
    assert stdio.args[-2:] == ["example-mcp", "--stdio"]
    assert stdio.env["SERVER_TOKEN"] == "configured"
    assert "EXAMPLE_API_KEY" not in stdio.env
    assert runtime.metadata["mcp_servers"] == 2 and runtime.metadata["mcp_skipped"] == {}


def test_antigravity_skips_stdio_mcp_servers_it_cannot_sandbox(tmp_path, monkeypatch, no_backend):
    runtime = _antigravity_runtime(tmp_path, monkeypatch)

    servers = runtime._sdk_mcp_servers()

    assert [server.name for server in servers] == ["remote"]
    reason = runtime.metadata["mcp_skipped"]["local.files"]
    assert "was not started" in reason and "danger-full-access" in reason
    assert runtime.metadata["mcp_servers"] == 1


# --- test and linter runners ------------------------------------------------------


async def test_test_runner_fails_closed_without_a_backend(no_backend, project):
    test_file = project / "test_app.py"
    test_file.write_text("open('ran', 'w').close()\n\ndef test_ok():\n    pass\n")
    [result] = await SuiteRunner(project)._run_test_file(test_file)
    assert result.status is SuiteStatus.ERROR
    assert "danger-full-access" in result.error_message
    assert not (project / "ran").exists()


async def test_linter_runner_fails_closed_without_a_backend(no_backend, project):
    stdout, stderr, code = await LinterRunner(project)._run_command(["sh", "-c", "touch ran"])
    assert (stdout, code) == ("", 126) and "danger-full-access" in stderr
    assert not (project / "ran").exists()
    missing = await LinterRunner(project)._run_command(["no-such-linter-binary"])
    assert missing == ("", "Command not found: no-such-linter-binary", 127)


@needs_backend
async def test_linter_runner_is_confined_and_filters_secrets(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    script = (
        f"touch {workspace}/outside 2>/dev/null && echo outside=ok; "
        "echo key=${EXAMPLE_API_KEY:-none}"
    )
    stdout, _, code = await LinterRunner(workspace / "project")._run_command(["sh", "-c", script])
    assert code == 0 and "outside=ok" not in stdout and "key=none" in stdout
    assert not (workspace / "outside").exists()
