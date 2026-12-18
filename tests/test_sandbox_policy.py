"""Isolation policy resolution and in-process path confinement."""

from pathlib import Path

import pytest

from superqode.sandbox import policy
from superqode.sandbox.policy import (
    MODE_DANGER,
    MODE_READ_ONLY,
    MODE_WORKSPACE_WRITE,
    SandboxViolation,
    confine_read,
    confine_write,
    resolve_policy,
    set_session_mode,
    writable_roots,
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    root.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setattr(policy, "_user_config_path", lambda: root / ".superqode.yaml")
    # pytest's tmp_path lives under the system temp directory (on Linux, /tmp
    # itself), which is a writable root. Narrow temp to one directory so the
    # boundary is visible.
    monkeypatch.setattr(policy, "temp_roots", lambda: (tmp_path / "temp",))
    return root


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    return root


def test_default_is_confined(home, project):
    resolved = resolve_policy(project)
    assert resolved.mode == MODE_WORKSPACE_WRITE
    assert resolved.source == "default"
    assert resolved.confined
    assert home / ".ssh" in resolved.deny_read
    assert home / ".superqode/auth.json" in resolved.deny_read


def test_precedence_session_then_environment_then_user_config(home, project, monkeypatch):
    (home / ".superqode.yaml").write_text("sandbox:\n  mode: read-only\n")
    assert resolve_policy(project).mode == MODE_READ_ONLY
    assert resolve_policy(project).source == "user-config"

    monkeypatch.setenv("SUPERQODE_SANDBOX", "danger-full-access")
    assert resolve_policy(project).mode == MODE_DANGER
    assert resolve_policy(project).source == "environment"

    set_session_mode("workspace-write")
    assert resolve_policy(project).mode == MODE_WORKSPACE_WRITE
    assert resolve_policy(project).source == "session"


def test_user_config_can_turn_the_sandbox_off(home, project):
    (home / ".superqode.yaml").write_text("sandbox: danger-full-access\n")
    assert not resolve_policy(project).confined


def test_project_config_cannot_loosen(home, project):
    (project / "superqode.yaml").write_text(
        "sandbox:\n  mode: danger-full-access\n  allow_write: ['/']\n  network:\n    allow: ['evil.example']\n"
    )
    resolved = resolve_policy(project)
    assert resolved.mode == MODE_WORKSPACE_WRITE
    assert resolved.allow_write == ()
    assert resolved.allowed_hosts == ()


def test_project_config_can_tighten_and_add_denies(home, project):
    (project / "superqode.yaml").write_text(
        "sandbox:\n  mode: read-only\n  deny_read: ['secrets']\n"
    )
    resolved = resolve_policy(project)
    assert resolved.mode == MODE_READ_ONLY
    assert resolved.source == "project-config"
    assert project / "secrets" in resolved.deny_read


def test_project_config_does_not_override_an_explicit_user_opt_out_downward(home, project):
    # The user chose no sandbox; a project asking for read-only still tightens.
    set_session_mode("danger-full-access")
    (project / "superqode.yaml").write_text("sandbox: read-only\n")
    assert resolve_policy(project).mode == MODE_READ_ONLY


def test_governance_can_only_tighten(home, project, monkeypatch):
    monkeypatch.setattr(policy, "_governance_mode", lambda: MODE_DANGER)
    assert resolve_policy(project).mode == MODE_WORKSPACE_WRITE
    monkeypatch.setattr(policy, "_governance_mode", lambda: MODE_READ_ONLY)
    assert resolve_policy(project).mode == MODE_READ_ONLY
    assert resolve_policy(project).source == "governance"


def test_user_config_extends_denies_writes_and_hosts(home, project):
    (home / ".superqode.yaml").write_text(
        "sandbox:\n  deny_read: ['~/vault']\n  allow_write: ['~/scratch']\n"
        "  network:\n    allow: ['Internal.Example']\n"
    )
    resolved = resolve_policy(project)
    assert home / "vault" in resolved.deny_read
    assert home / "scratch" in resolved.allow_write
    assert resolved.allowed_hosts == ("internal.example",)
    assert home / "scratch" in writable_roots(project, resolved)


def test_set_session_mode_rejects_unknown_modes():
    with pytest.raises(ValueError):
        set_session_mode("nonsense")


def test_read_only_writable_roots_exclude_workspace(home, project):
    set_session_mode("read-only")
    roots = writable_roots(project)
    assert project.resolve() not in roots
    assert roots == policy.temp_roots()


def test_confine_read_blocks_credentials_and_symlinks_to_them(home, project):
    (home / ".ssh").mkdir()
    (home / ".ssh/id_ed25519").write_text("key")
    (project / "link").symlink_to(home / ".ssh/id_ed25519")
    with pytest.raises(SandboxViolation):
        confine_read(home / ".ssh/id_ed25519", project)
    with pytest.raises(SandboxViolation):
        confine_read("link", project)
    assert confine_read("README.md", project) == (project / "README.md").resolve()
    # Reads outside the workspace are otherwise allowed.
    assert confine_read("/etc/hosts", project)


def test_confine_write_stays_in_writable_roots(home, project, tmp_path):
    assert confine_write("src/new.py", project) == (project / "src/new.py").resolve()
    with pytest.raises(SandboxViolation):
        confine_write(home / "outside.txt", project)
    with pytest.raises(SandboxViolation):
        confine_write("../escape.txt", project)
    (project / "out").symlink_to(home)
    with pytest.raises(SandboxViolation):
        confine_write("out/escape.txt", project)


def test_confine_write_read_only_mode(home, project):
    set_session_mode("read-only")
    with pytest.raises(SandboxViolation, match="read-only"):
        confine_write("file.txt", project)


def test_confinement_is_off_when_the_user_opts_out(home, project):
    set_session_mode("danger-full-access")
    assert confine_write(home / "outside.txt", project)
    assert confine_read(home / ".ssh/id_ed25519", project)


def test_a_workspace_inside_a_denied_directory_is_not_exempted(home):
    # Otherwise choosing ~/.ssh as the working directory would lift the deny.
    workspace = home / ".ssh" / "repo"
    workspace.mkdir(parents=True)
    assert home / ".ssh" in resolve_policy(workspace).deny_read
    with pytest.raises(SandboxViolation):
        confine_read("id_ed25519", home / ".ssh")


def _repo(root):
    (root / ".git/hooks").mkdir(parents=True)
    (root / ".git/config").write_text("[core]\n")
    return root


def test_git_config_and_hooks_are_write_protected(home, project):
    _repo(project)
    for name in (".git/config", ".git/hooks/pre-commit", ".git/modules/sub/config"):
        with pytest.raises(SandboxViolation, match="git config and hooks"):
            confine_write(name, project)
    # Ordinary repository writes (objects, refs, the index) stay allowed.
    assert confine_write(".git/index", project)
    assert confine_write(".git/refs/heads/main", project)


def test_git_protection_applies_from_a_subdirectory(home, project):
    _repo(project)
    sub = project / "pkg"
    sub.mkdir()
    with pytest.raises(SandboxViolation):
        confine_write(project / ".git/config", sub)
    # The repository's git directory is writable so commits work from below the root.
    assert project.resolve() / ".git" in writable_roots(sub)


def test_linked_worktree_git_directories_are_writable_but_protected(home, tmp_path):
    main = _repo(tmp_path / "main")
    gitdir = main / ".git/worktrees/wt"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {gitdir}\n")
    (gitdir / "gitdir").write_text(f"{worktree / '.git'}\n")

    meta = policy.git_metadata(worktree)
    assert meta.dirs == (gitdir.resolve(), (main / ".git").resolve())
    assert confine_write(main / ".git/objects/ab/cdef", worktree)
    with pytest.raises(SandboxViolation):
        confine_write(main / ".git/config", worktree)
    with pytest.raises(SandboxViolation):
        confine_write(main / ".git/hooks/post-checkout", worktree)


def test_a_new_repository_inside_the_workspace_is_not_blocked(home, project):
    # `git init newproj` must work: only the workspace's own repository is protected.
    assert confine_write("newproj/.git/config", project)


def test_a_forged_git_file_does_not_make_its_target_writable(home, project, tmp_path):
    # Sandboxed work can write a .git file. It must not turn that into write
    # access to wherever the file points.
    (project / ".git").write_text(f"gitdir: {home}\n")
    assert policy.git_metadata(project) == policy.GitMetadata()
    assert home not in writable_roots(project)
    with pytest.raises(SandboxViolation):
        confine_write(home / "owned.txt", project)

    # Pointing at another checkout's real worktree entry is refused too: that
    # entry points back at its own worktree, not at this workspace.
    main = _repo(tmp_path / "main")
    other = main / ".git/worktrees/other"
    other.mkdir(parents=True)
    (other / "commondir").write_text("../..\n")
    (other / "gitdir").write_text(f"{tmp_path / 'elsewhere' / '.git'}\n")
    (project / ".git").write_text(f"gitdir: {other}\n")
    assert policy.git_metadata(project) == policy.GitMetadata()


def test_worktree_pointer_files_are_write_protected(home, tmp_path):
    main = _repo(tmp_path / "main")
    gitdir = main / ".git/worktrees/wt"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {gitdir}\n")
    (gitdir / "gitdir").write_text(f"{worktree / '.git'}\n")
    for name in ("commondir", "gitdir"):
        with pytest.raises(SandboxViolation):
            confine_write(gitdir / name, worktree)


def test_commondir_pin_occupies_the_name_and_is_not_tampering(home, project):
    from superqode.sandbox.policy import git_metadata

    _repo(project)
    module = project / ".git/modules/sub"
    for name in ("objects", "refs"):
        (module / name).mkdir(parents=True)
    (module / "HEAD").write_text("ref: refs/heads/main\n")
    git = git_metadata(project)
    created = git.pin_commondir()
    assert {path.name for path in created} == {"commondir"} and len(created) == 2
    assert (project / ".git/commondir").read_text() == ".\n"
    assert (module / "commondir").read_text() == ".\n"
    assert git.pin_commondir() == ()  # idempotent
    git.check_untampered()
    with pytest.raises(SandboxViolation):
        confine_write(project / ".git/commondir", project)


@pytest.mark.parametrize("content", ["../evil\n", "/somewhere/else\n", "./../x\n", ""])
def test_any_other_commondir_is_still_refused(home, project, content):
    from superqode.sandbox.policy import git_metadata

    _repo(project)
    (project / ".git/commondir").write_text(content)
    git = git_metadata(project)
    assert git.pin_commondir() == ()  # never replaces what is there
    assert (project / ".git/commondir").read_text() == content
    with pytest.raises(SandboxViolation, match="commondir"):
        git.check_untampered()


def test_commondir_pin_never_follows_a_planted_link(home, project, tmp_path):
    from superqode.sandbox.policy import git_metadata

    _repo(project)
    target = tmp_path / "elsewhere"
    (project / ".git/commondir").symlink_to(target)
    git = git_metadata(project)
    assert git.pin_commondir() == () and not target.exists()
    with pytest.raises(SandboxViolation, match="commondir"):
        git.check_untampered()


def test_commondir_pin_stays_out_of_a_submodules_refs(home, project):
    """`HEAD` also names remote-tracking refs and reflogs; a file beside one is a bad ref."""
    from superqode.sandbox.policy import git_metadata, submodule_git_dirs

    _repo(project)
    module = project / ".git/modules/m"
    nested = module / "modules/deep/er"
    for gitdir in (module, nested):
        for name in ("objects", "refs/remotes/origin", "logs/refs/remotes/origin"):
            (gitdir / name).mkdir(parents=True)
        for head in ("HEAD", "logs/HEAD", "refs/remotes/origin/HEAD"):
            (gitdir / head).write_text("ref: refs/heads/main\n")
        (gitdir / "logs/refs/remotes/origin/HEAD").write_text("")
    assert submodule_git_dirs(project / ".git") == [module, nested]
    created = git_metadata(project).pin_commondir()
    assert sorted(created) == sorted(
        [project / ".git/commondir", module / "commondir", nested / "commondir"]
    )
    assert not list((project / ".git").rglob("refs/**/commondir"))
    assert not list((project / ".git").rglob("logs/**/commondir"))


def test_linked_worktree_pins_the_main_git_directory_only(home, tmp_path):
    from superqode.sandbox.policy import git_metadata

    main = _repo(tmp_path / "main")
    gitdir = main / ".git/worktrees/wt"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {gitdir}\n")
    (gitdir / "gitdir").write_text(f"{worktree / '.git'}\n")
    git = git_metadata(worktree)
    assert len(git.dirs) == 2
    assert [path.parent.name for path in git.pin_commondir()] == [".git"]
    assert (gitdir / "commondir").read_text() == "../..\n"  # the real pointer is untouched
    git.check_untampered()
    (main / ".git/commondir").write_text("../evil\n")
    with pytest.raises(SandboxViolation, match="commondir"):
        git.check_untampered()


def test_reads_are_denied_under_another_spelling_of_the_same_directory(home, project, tmp_path):
    secret = home / ".ssh"
    secret.mkdir()
    (secret / "id_rsa").write_text("k")
    shouted = home / ".SSH"
    if not shouted.exists():
        pytest.skip("case-sensitive filesystem")
    with pytest.raises(SandboxViolation):
        confine_read(shouted / "id_rsa", project)


def test_user_configuration_is_never_writable(home, tmp_path, monkeypatch):
    # Even when the workspace is the home directory itself.
    for name in (".superqode.yaml", ".superqode/mcp.json", ".superqode/agents/x.toml"):
        with pytest.raises(SandboxViolation):
            confine_write(home / name, home)


def test_a_git_symlink_is_not_followed(home, project, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (project / ".git").symlink_to(target)
    assert policy.git_metadata(project) == policy.GitMetadata()
    assert target not in writable_roots(project)


def test_the_git_directory_itself_cannot_be_replaced(home, project):
    _repo(project)
    with pytest.raises(SandboxViolation):
        confine_write(project / ".git", project)
    bare = project.parent / "bare"
    bare.mkdir()
    with pytest.raises(SandboxViolation):
        confine_write(bare / ".git" / "config", bare)


def test_a_submodule_checkout_can_write_its_own_git_directory(home, tmp_path):
    parent = _repo(tmp_path / "super")
    gitdir = parent / ".git/modules/sub"
    gitdir.mkdir(parents=True)
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    (gitdir / "config").write_text("[core]\n\tworktree = ../../../sub\n")
    sub = parent / "sub"
    sub.mkdir()
    (sub / ".git").write_text("gitdir: ../.git/modules/sub\n")
    found = policy.git_metadata(sub)
    assert found.dirs == (gitdir.resolve(),)
    assert gitdir.resolve() in writable_roots(sub)
    with pytest.raises(SandboxViolation):
        confine_write(gitdir / "config", sub)

    # A module directory that names some other checkout is not believed.
    other = parent / "elsewhere"
    other.mkdir()
    (other / ".git").write_text("gitdir: ../.git/modules/sub\n")
    assert policy.git_metadata(other) == policy.GitMetadata()
