"""The in-process file tools obey the isolation policy.

Shell commands are confined by the OS sandbox. These tools run inside the host
Python process, so the policy has to be applied to every path they touch.
"""

from pathlib import Path

import pytest

from superqode.factory import protection
from superqode.sandbox import policy, secret_paths
from superqode.sandbox.policy import SandboxViolation, set_session_mode
from superqode.tools.apply_patch import ApplyPatchTool
from superqode.tools.base import ToolContext
from superqode.tools.edit_tools import EditFileTool, InsertTextTool, MultiEditTool, PatchTool
from superqode.tools.file_tools import (
    CreateFileTool,
    ListDirectoryTool,
    ReadFileTool,
    WriteFileTool,
)
from superqode.tools.image_tools import ViewImageTool
from superqode.tools.validation import (
    SandboxPathError,
    validate_path_in_search_scope,
    validate_path_in_working_directory,
    validate_working_dir_parameter,
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    root.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    # pytest's tmp_path lives under the system temp directory, which is a
    # writable root. Narrow temp to one directory so the boundary is visible.
    monkeypatch.setattr(policy, "temp_roots", lambda: (tmp_path / "temp",))
    return root


@pytest.fixture
def project(tmp_path, home):
    root = tmp_path / "project"
    root.mkdir()
    return root


@pytest.fixture
def outside(tmp_path, home):
    root = tmp_path / "outside"
    root.mkdir()
    return root


@pytest.fixture
def secret(home):
    ssh = home / ".ssh"
    ssh.mkdir()
    key = ssh / "id_ed25519"
    key.write_text("PRIVATE KEY MATERIAL\n")
    return key


@pytest.fixture
def ctx(project):
    return ToolContext(session_id="sandbox-file-tools", working_directory=project)


def _unified(path: str, old: str, new: str) -> str:
    return f"--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,1 @@\n-{old}\n+{new}"


def _envelope_add(path: str, line: str = "hello") -> str:
    return f"*** Begin Patch\n*** Add File: {path}\n+{line}\n*** End Patch"


def _refused(result, *needles: str) -> None:
    assert result.success is False
    assert result.error
    for needle in needles:
        assert needle in result.error


# --- reads -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_inside_workspace_succeeds(ctx, project):
    (project / "notes.txt").write_text("hello\n")
    result = await ReadFileTool().execute({"path": "notes.txt"}, ctx)
    assert result.success is True
    assert "hello" in result.output


@pytest.mark.asyncio
async def test_read_of_deny_listed_file_in_a_search_root_is_refused(project, home, secret):
    # A search root legitimately widens reads beyond the workspace; the
    # credential deny-list still applies inside it.
    ctx = ToolContext(session_id="s", working_directory=project, search_roots=[home])
    (home / "readme.txt").write_text("fine\n")

    allowed = await ReadFileTool().execute({"path": str(home / "readme.txt")}, ctx)
    assert allowed.success is True

    result = await ReadFileTool().execute({"path": str(secret)}, ctx)
    _refused(result, "Sandbox policy denies reading", "protected credential location")
    assert "PRIVATE KEY" not in result.output


@pytest.mark.asyncio
async def test_read_through_workspace_symlink_to_secret_is_refused(ctx, project, secret):
    (project / "innocent.txt").symlink_to(secret)
    result = await ReadFileTool().execute({"path": "innocent.txt"}, ctx)
    _refused(result, "Sandbox policy denies reading")
    assert "PRIVATE KEY" not in result.output


@pytest.mark.asyncio
async def test_read_through_symlinked_directory_to_secret_is_refused(ctx, project, secret):
    (project / "keys").symlink_to(secret.parent, target_is_directory=True)
    result = await ReadFileTool().execute({"path": "keys/id_ed25519"}, ctx)
    _refused(result, "Sandbox policy denies reading")


@pytest.mark.asyncio
async def test_list_directory_refuses_and_does_not_descend_into_secrets(ctx, project, secret):
    (project / "keys").symlink_to(secret.parent, target_is_directory=True)
    (project / "src").mkdir()
    (project / "src" / "main.py").write_text("x = 1\n")

    direct = await ListDirectoryTool().execute({"path": "keys"}, ctx)
    _refused(direct, "Sandbox policy denies reading")

    walked = await ListDirectoryTool().execute({"path": ".", "recursive": True}, ctx)
    assert walked.success is True
    assert "src/main.py" in walked.output
    assert "id_ed25519" not in walked.output


@pytest.mark.asyncio
async def test_view_image_through_symlink_to_secret_is_refused(ctx, project, secret):
    (project / "shot.png").symlink_to(secret)
    result = await ViewImageTool().execute({"path": "shot.png"}, ctx)
    _refused(result, "Sandbox policy denies reading")
    assert not (result.metadata or {}).get("image_data_url")


# --- writes inside the workspace --------------------------------------------


@pytest.mark.asyncio
async def test_write_edit_and_patch_inside_workspace_succeed(ctx, project):
    created = await CreateFileTool().execute({"path": "pkg/new.txt", "content": "one\n"}, ctx)
    assert created.success is True, created.error

    written = await WriteFileTool().execute({"path": "fresh.txt", "content": "alpha\n"}, ctx)
    assert written.success is True, written.error

    assert (await ReadFileTool().execute({"path": "fresh.txt"}, ctx)).success
    edited = await EditFileTool().execute(
        {"path": "fresh.txt", "old_text": "alpha", "new_text": "beta"}, ctx
    )
    assert edited.success is True, edited.error
    assert (project / "fresh.txt").read_text() == "beta\n"

    assert (await ReadFileTool().execute({"path": "fresh.txt"}, ctx)).success
    multi = await MultiEditTool().execute(
        {"path": "fresh.txt", "edits": [{"old_text": "beta", "new_text": "gamma"}]}, ctx
    )
    assert multi.success is True, multi.error

    assert (await ReadFileTool().execute({"path": "fresh.txt"}, ctx)).success
    inserted = await InsertTextTool().execute({"path": "fresh.txt", "line": 1, "text": "top"}, ctx)
    assert inserted.success is True, inserted.error
    assert (project / "fresh.txt").read_text().startswith("top\ngamma")

    (project / "diffed.txt").write_text("old")
    patched = await PatchTool().execute({"patch": _unified("diffed.txt", "old", "new")}, ctx)
    assert patched.success is True, patched.error
    assert (project / "diffed.txt").read_text() == "new"

    applied = await ApplyPatchTool().execute({"input": _envelope_add("added.txt")}, ctx)
    assert applied.success is True, applied.error
    assert (project / "added.txt").read_text() == "hello\n"


# --- writes outside the workspace -------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("spelling", ["traversal", "absolute"])
async def test_write_outside_workspace_is_refused(ctx, project, outside, spelling):
    target = outside / "escape.txt"
    path = "../outside/escape.txt" if spelling == "traversal" else str(target)

    for tool, args in (
        (WriteFileTool(), {"path": path, "content": "x"}),
        (CreateFileTool(), {"path": path, "content": "x"}),
        (ApplyPatchTool(), {"input": _envelope_add(path)}),
    ):
        _refused(await tool.execute(args, ctx))
        assert not target.exists()

    target.write_text("old")
    for tool, args in (
        (EditFileTool(), {"path": path, "old_text": "old", "new_text": "new"}),
        (MultiEditTool(), {"path": path, "edits": [{"old_text": "old", "new_text": "new"}]}),
        (InsertTextTool(), {"path": path, "line": 1, "text": "top"}),
        (PatchTool(), {"patch": _unified("ignored.txt", "old", "new"), "path": path}),
    ):
        _refused(await tool.execute(args, ctx))
        assert target.read_text() == "old"


@pytest.mark.asyncio
async def test_writes_through_symlinked_directory_are_refused(ctx, project, outside):
    # The path is lexically inside the workspace; only resolving the link
    # shows that the write would land outside it.
    (project / "link").symlink_to(outside, target_is_directory=True)
    target = outside / "escape.txt"
    hint = "sandbox.allow_write"

    for tool, args in (
        (WriteFileTool(), {"path": "link/escape.txt", "content": "x"}),
        (CreateFileTool(), {"path": "link/escape.txt", "content": "x"}),
        (ApplyPatchTool(), {"input": _envelope_add("link/escape.txt")}),
    ):
        result = await tool.execute(args, ctx)
        _refused(result, "confines writes to the workspace", hint)
        assert not target.exists()

    target.write_text("old")
    for tool, args in (
        (EditFileTool(), {"path": "link/escape.txt", "old_text": "old", "new_text": "new"}),
        (
            MultiEditTool(),
            {"path": "link/escape.txt", "edits": [{"old_text": "old", "new_text": "new"}]},
        ),
        (InsertTextTool(), {"path": "link/escape.txt", "line": 1, "text": "top"}),
        (PatchTool(), {"patch": _unified("link/escape.txt", "old", "new")}),
    ):
        result = await tool.execute(args, ctx)
        _refused(result, "confines writes to the workspace", hint)
        assert target.read_text() == "old"


@pytest.mark.asyncio
async def test_write_through_symlinked_file_is_refused(ctx, project, outside):
    target = outside / "config.txt"
    target.write_text("old")
    (project / "config.txt").symlink_to(target)

    result = await EditFileTool().execute(
        {"path": "config.txt", "old_text": "old", "new_text": "new"}, ctx
    )
    _refused(result, "confines writes to the workspace")
    assert target.read_text() == "old"


@pytest.mark.asyncio
async def test_apply_patch_delete_and_move_outside_are_refused(ctx, project, outside):
    (project / "link").symlink_to(outside, target_is_directory=True)
    victim = outside / "victim.txt"
    victim.write_text("keep\n")
    (project / "inside.txt").write_text("body\n")

    deleted = await ApplyPatchTool().execute(
        {"input": "*** Begin Patch\n*** Delete File: link/victim.txt\n*** End Patch"}, ctx
    )
    _refused(deleted, "confines writes to the workspace")
    assert victim.read_text() == "keep\n"

    moved = await ApplyPatchTool().execute(
        {
            "input": (
                "*** Begin Patch\n*** Update File: inside.txt\n*** Move to: link/moved.txt\n"
                "@@\n-body\n+changed\n*** End Patch"
            )
        },
        ctx,
    )
    _refused(moved, "confines writes to the workspace")
    assert (project / "inside.txt").read_text() == "body\n"
    assert not (outside / "moved.txt").exists()


@pytest.mark.asyncio
async def test_write_to_credential_location_is_refused(project, home, secret):
    # Even when the user made the home directory writable, credentials stay out.
    (home / ".superqode.yaml").write_text("sandbox:\n  allow_write: ['~']\n")
    (project / "keys").symlink_to(secret.parent, target_is_directory=True)
    ctx = ToolContext(session_id="s", working_directory=project)

    result = await WriteFileTool().execute({"path": "keys/authorized_keys", "content": "x"}, ctx)
    _refused(result, "Sandbox policy denies writing")
    assert not (secret.parent / "authorized_keys").exists()


@pytest.mark.asyncio
async def test_user_allow_write_widens_the_boundary(project, home, outside):
    (home / ".superqode.yaml").write_text(f"sandbox:\n  allow_write: ['{outside}']\n")
    (project / "link").symlink_to(outside, target_is_directory=True)
    ctx = ToolContext(session_id="s", working_directory=project)

    result = await WriteFileTool().execute({"path": "link/ok.txt", "content": "x"}, ctx)
    assert result.success is True, result.error
    assert (outside / "ok.txt").read_text() == "x"


@pytest.mark.asyncio
async def test_untracked_write_outside_project_root_is_refused(ctx, project, outside, monkeypatch):
    """The "outside project root, write directly" branch cannot escape the policy.

    A tracking session rooted somewhere other than the path being written
    falls through to a direct write. That write is still confined.
    """
    from superqode.tools import file_tools

    class _Tracker:
        is_active = True
        project_root = project / "elsewhere"

        def write_file(self, rel_path, content):  # pragma: no cover - must not run
            raise AssertionError("an untracked path was routed through the tracker")

    monkeypatch.setattr(file_tools, "_get_workspace", lambda: _Tracker())
    (project / "link").symlink_to(outside, target_is_directory=True)

    for tool in (WriteFileTool(), CreateFileTool()):
        result = await tool.execute({"path": "link/escape.txt", "content": "x"}, ctx)
        _refused(result, "confines writes to the workspace")
    assert not (outside / "escape.txt").exists()

    inside = await WriteFileTool().execute({"path": "direct.txt", "content": "x"}, ctx)
    assert inside.success is True, inside.error


# --- modes -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_only_mode_refuses_workspace_writes(ctx, project):
    (project / "existing.txt").write_text("old")
    set_session_mode("read-only")

    read = await ReadFileTool().execute({"path": "existing.txt"}, ctx)
    assert read.success is True
    listed = await ListDirectoryTool().execute({"path": "."}, ctx)
    assert listed.success is True

    for tool, args in (
        (WriteFileTool(), {"path": "new.txt", "content": "x"}),
        (CreateFileTool(), {"path": "new.txt", "content": "x"}),
        (ApplyPatchTool(), {"input": _envelope_add("new.txt")}),
        (EditFileTool(), {"path": "existing.txt", "old_text": "old", "new_text": "new"}),
        (
            MultiEditTool(),
            {"path": "existing.txt", "edits": [{"old_text": "old", "new_text": "new"}]},
        ),
        (InsertTextTool(), {"path": "existing.txt", "line": 1, "text": "top"}),
        (PatchTool(), {"patch": _unified("existing.txt", "old", "new")}),
        (
            ApplyPatchTool(),
            {"input": "*** Begin Patch\n*** Delete File: existing.txt\n*** End Patch"},
        ),
    ):
        result = await tool.execute(args, ctx)
        _refused(result, "'read-only'", "temporary directories")

    assert not (project / "new.txt").exists()
    assert (project / "existing.txt").read_text() == "old"


@pytest.mark.asyncio
async def test_danger_full_access_behaves_as_before(ctx, project, outside, secret):
    set_session_mode("danger-full-access")
    (project / "link").symlink_to(outside, target_is_directory=True)
    (project / "key.txt").symlink_to(secret)

    # The policy is a no-op: links are followed as they always were.
    written = await WriteFileTool().execute({"path": "link/out.txt", "content": "x"}, ctx)
    assert written.success is True, written.error
    assert (outside / "out.txt").read_text() == "x"

    read = await ReadFileTool().execute({"path": "key.txt"}, ctx)
    assert read.success is True
    assert "PRIVATE KEY" in read.output

    # The working-directory check is independent of the policy and still holds.
    escaped = await WriteFileTool().execute({"path": "../outside/up.txt", "content": "x"}, ctx)
    _refused(escaped, "outside working directory")
    assert not (outside / "up.txt").exists()


# --- the shared validators ----------------------------------------------------


def test_validator_refusals_are_both_value_errors_and_sandbox_violations(project, outside, secret):
    (project / "link").symlink_to(outside, target_is_directory=True)
    (project / "key").symlink_to(secret)

    with pytest.raises(SandboxPathError) as write_error:
        validate_path_in_working_directory("link/x.txt", project)
    # Callers written against the old contract catch ValueError; policy-aware
    # callers catch SandboxViolation. Both must see the refusal.
    assert isinstance(write_error.value, ValueError)
    assert isinstance(write_error.value, SandboxViolation)
    assert "sandbox.allow_write" in str(write_error.value)

    with pytest.raises(SandboxPathError):
        validate_path_in_search_scope("key", project, [])
    with pytest.raises(SandboxPathError):
        validate_path_in_working_directory("key", project, "read")

    # Reading through a link to an ordinary location is not a write.
    assert validate_path_in_working_directory("link/x.txt", project, "read")
    assert validate_path_in_search_scope("link/x.txt", project, [])


def test_shell_working_directory_is_not_treated_as_a_write(project):
    (project / "sub").mkdir()
    set_session_mode("read-only")
    assert validate_working_dir_parameter("sub", project) == project / "sub"
    with pytest.raises(SandboxPathError):
        validate_path_in_working_directory("sub/file.txt", project)


def test_factory_worker_boundary_still_applies(project, outside):
    set_session_mode("danger-full-access")
    worker = project / "worker"
    worker.mkdir()
    with protection.worker_scope(worker, project):
        assert validate_path_in_working_directory("ok.txt", worker) == worker / "ok.txt"
        with pytest.raises(ValueError, match="isolated repository"):
            validate_path_in_working_directory(str(project / "peer.txt"), project)
        with pytest.raises(ValueError, match="Git metadata"):
            validate_path_in_working_directory(".git/config", worker)


def test_worker_credential_paths_share_the_sandbox_list(tmp_path):
    assert protection.WORKER_CREDENTIAL_PATHS is secret_paths.PUSH_CREDENTIAL_PATHS
    assert protection.worker_credential_paths(tmp_path) == tuple(
        tmp_path / name for name in secret_paths.PUSH_CREDENTIAL_PATHS
    )
    assert tmp_path / ".ssh" in protection.worker_credential_paths(tmp_path)
