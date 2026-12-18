"""Search, diagnostics and post-edit hooks under the isolation policy.

Every process these tools start goes through ``superqode.sandbox.spawn``; a
model-supplied query is never part of a shell command line; a search rooted at
a credential location is refused; and with no OS sandbox the tools fail closed.
"""

import asyncio
import shutil
from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import policy
from superqode.sandbox.local_sandbox import UNAVAILABLE_HELP
from superqode.tools import diagnostics, post_edit, search_tools
from superqode.tools.base import ToolContext, ToolResult
from superqode.tools.diagnostics import DiagnosticsTool
from superqode.tools.search_tools import (
    CodeSearchTool,
    GlobTool,
    GrepTool,
    LocalCodeSearchTool,
    RepoSearchTool,
)

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")
needs_rg = pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep is not installed")

INJECTIONS = [
    "'; touch PWNED; echo '",
    "$(touch PWNED)",
    "`touch PWNED`",
    "x' PWNED_PATH; touch PWNED #",
]


def _ctx(root: Path, roots=None) -> ToolContext:
    return ToolContext(session_id="t", working_directory=root, search_roots=roots)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("def handler():\n    return handler_helper()\n")
    return root


@pytest.fixture
def fake_rg(monkeypatch):
    """Take the ripgrep code path on hosts without it; nothing is spawned."""
    real_which = shutil.which
    monkeypatch.setattr(
        search_tools.shutil,
        "which",
        lambda name, *a, **kw: "/opt/tools/rg" if name == "rg" else real_which(name, *a, **kw),
    )


@pytest.fixture
def no_backend(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    (root / ".ssh").mkdir(parents=True)
    (root / ".ssh" / "id_rsa.py").write_text("PRIVATE = 'findme'\n")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    return root


# ── Finding 12: code_search must not build a shell command from the query ──


@needs_rg
@needs_backend
@pytest.mark.parametrize("query", INJECTIONS)
def test_code_search_reference_query_is_not_executed(project, query):
    result = asyncio.run(
        CodeSearchTool().execute({"query": query, "kind": "reference"}, _ctx(project))
    )
    assert result.success, result.error
    assert result.metadata["count"] == 0
    assert not (project / "PWNED").exists()
    assert not list(project.rglob("PWNED"))


@needs_rg
@needs_backend
@pytest.mark.parametrize("query", INJECTIONS)
def test_code_search_reference_query_is_a_literal_pattern(project, query):
    (project / "notes.py").write_text(f"# before\nvalue = 1  # {query}\n")
    result = asyncio.run(
        CodeSearchTool().execute({"query": query, "kind": "reference"}, _ctx(project))
    )
    assert result.success, result.error
    assert result.metadata["count"] == 1
    assert "notes.py:2" in result.output
    assert not (project / "PWNED").exists()


@needs_rg
@needs_backend
def test_code_search_reference_still_matches_whole_words(project):
    result = asyncio.run(
        CodeSearchTool().execute(
            {"query": "handler", "kind": "reference", "language": "python"}, _ctx(project)
        )
    )
    assert result.success, result.error
    # "handler" on line 1; "handler_helper" on line 2 is a different word.
    assert result.metadata["count"] == 1
    assert "app.py:1" in result.output


def test_code_search_reference_spawns_an_argv_without_a_shell(project, monkeypatch, fake_rg):
    seen = {}

    async def fake_exec(argv, cwd, **kwargs):
        seen["argv"], seen["cwd"] = list(argv), cwd
        raise RuntimeError("stop before spawning")

    async def no_shell(*args, **kwargs):
        raise AssertionError("code_search must not start a shell")

    monkeypatch.setattr(search_tools, "sandboxed_exec", fake_exec)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", no_shell)
    query = "'; touch PWNED; echo '"
    asyncio.run(
        CodeSearchTool().execute(
            {"query": query, "kind": "reference", "language": "python"}, _ctx(project)
        )
    )
    argv = seen["argv"]
    assert argv[0] == "/opt/tools/rg"
    assert argv[1:] == ["-n", "--no-heading", "-F", "-w", "-t", "py", "--", query, str(project)]
    assert seen["cwd"] == project


def test_search_tools_have_no_unconfined_spawn_sites():
    for module in (search_tools, post_edit, diagnostics):
        source = Path(module.__file__).read_text()
        assert "create_subprocess_exec" not in source, module.__name__
        assert "create_subprocess_shell" not in source, module.__name__
        assert "import subprocess" not in source, module.__name__


# ── Fail closed when the host has no OS sandbox ─────────────────────────────


@pytest.mark.parametrize(
    "tool, args",
    [
        (GrepTool(), {"pattern": "handler"}),
        (GlobTool(), {"pattern": "*.py"}),
        (CodeSearchTool(), {"query": "handler", "kind": "reference"}),
        (RepoSearchTool(), {"query": "handler"}),
        (LocalCodeSearchTool(), {"query": "handler", "backend": "live"}),
    ],
    ids=lambda value: getattr(value, "name", ""),
)
def test_search_fails_closed_without_a_sandbox_backend(project, no_backend, fake_rg, tool, args):
    result = asyncio.run(tool.execute(args, _ctx(project)))
    assert not result.success
    assert result.error == UNAVAILABLE_HELP
    assert result.output == ""


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_diagnostics_fails_closed_without_a_sandbox_backend(project, no_backend, monkeypatch):
    async def no_lsp(self, path, ctx):
        return None

    monkeypatch.setattr(DiagnosticsTool, "_try_lsp_diagnostics", no_lsp)
    result = asyncio.run(DiagnosticsTool().execute({"path": "app.py"}, _ctx(project)))
    assert not result.success
    assert result.error == UNAVAILABLE_HELP


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_post_edit_hook_is_reported_as_not_run_without_a_backend(project, no_backend, monkeypatch):
    monkeypatch.delenv("SUPERQODE_VERIFY_EDITS", raising=False)
    monkeypatch.setenv("SUPERQODE_FORMAT_ON_EDIT", "1")
    target = project / "bad.py"
    original = "def f(:\n    pass\n"
    target.write_text(original)
    result = asyncio.run(
        post_edit.verify_edit(
            ToolResult(success=True, output="Wrote bad.py"), target, _ctx(project)
        )
    )
    # The edit already happened, so it stays a success; the hook did not run.
    assert result.success
    assert result.output.startswith("Wrote bad.py")
    assert "Post-edit checks were not run" in result.output
    assert "Auto-format was not run" in result.output
    assert UNAVAILABLE_HELP in result.output
    assert "issue(s) detected" not in result.output
    assert result.metadata["post_edit_skipped"] == "sandbox-unavailable"
    assert result.metadata["post_edit_formatted"] is False
    assert target.read_text() == original


# ── Searches rooted at a credential location are refused ────────────────────


@pytest.mark.parametrize(
    "tool, args",
    [
        (GrepTool(), {"pattern": "findme"}),
        (GlobTool(), {"pattern": "*"}),
        (CodeSearchTool(), {"query": "PRIVATE", "kind": "symbol"}),
        (CodeSearchTool(), {"query": "findme", "kind": "reference"}),
        (RepoSearchTool(), {"query": "findme"}),
        (LocalCodeSearchTool(), {"query": "findme", "backend": "live"}),
    ],
    ids=lambda value: getattr(value, "name", ""),
)
def test_search_rooted_at_a_denied_directory_is_refused(
    project, home, monkeypatch, fake_rg, tool, args
):
    ssh = home / ".ssh"
    spawned = []

    async def fake_exec(argv, cwd, **kwargs):
        spawned.append(list(argv))
        raise AssertionError("a denied search must not spawn anything")

    monkeypatch.setattr(search_tools, "sandboxed_exec", fake_exec)
    # Registered as a search root, so only the isolation policy stands in the way.
    result = asyncio.run(tool.execute({**args, "path": str(ssh)}, _ctx(project, roots=[ssh])))
    assert not result.success
    assert "Sandbox policy denies reading" in result.error
    assert str(ssh.resolve()) in result.error
    assert "findme" not in result.output
    assert spawned == []


def test_all_repos_search_is_refused_when_a_registered_root_is_denied(project, home):
    result = asyncio.run(
        GrepTool().execute(
            {"pattern": "findme", "all_repos": True}, _ctx(project, roots=[home / ".ssh"])
        )
    )
    assert not result.success
    assert "Sandbox policy denies reading" in result.error


def test_symlink_into_a_denied_directory_is_refused(project, home):
    (project / "keys").symlink_to(home / ".ssh", target_is_directory=True)
    result = asyncio.run(GrepTool().execute({"pattern": "findme", "path": "keys"}, _ctx(project)))
    assert not result.success
    assert "findme" not in result.output


def test_user_deny_read_entry_blocks_a_search(project, home):
    vault = home / "vault"
    vault.mkdir()
    (vault / "token.py").write_text("TOKEN = 'findme'\n")
    (home / ".superqode.yaml").write_text("sandbox:\n  deny_read:\n    - ~/vault\n")
    result = asyncio.run(
        LocalCodeSearchTool().execute(
            {"query": "findme", "path": str(vault), "backend": "live"},
            _ctx(project, roots=[vault]),
        )
    )
    assert not result.success
    assert "Sandbox policy denies reading" in result.error


def test_diagnostics_on_a_denied_path_is_refused(project, home):
    result = asyncio.run(
        DiagnosticsTool().execute({"path": str(home / ".ssh" / "id_rsa.py")}, _ctx(project))
    )
    assert not result.success
    assert "Sandbox policy denies reading" in result.error


def test_unconfined_mode_still_searches(project, no_backend):
    policy.set_session_mode("danger-full-access")
    result = asyncio.run(GrepTool().execute({"pattern": "handler_helper"}, _ctx(project)))
    assert result.success, result.error
    assert "app.py:2" in result.output


def test_grep_fallback_also_fails_closed_without_ripgrep(project, no_backend, monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        search_tools.shutil,
        "which",
        lambda name, *a, **kw: None if name == "rg" else real_which(name, *a, **kw),
    )
    result = asyncio.run(GrepTool().execute({"pattern": "handler"}, _ctx(project)))
    assert not result.success
    assert result.error == UNAVAILABLE_HELP
