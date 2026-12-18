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
    # pytest's tmp_path lives under the system temp directory, which is a
    # writable root. Narrow temp to one directory so the boundary is visible.
    monkeypatch.setattr(policy, "temp_roots", lambda: (Path("/tmp"), tmp_path / "temp"))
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
    assert Path("/tmp") in roots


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


def test_workspace_inside_a_denied_directory_stays_usable(home):
    workspace = home / ".ssh" / "repo"
    workspace.mkdir(parents=True)
    assert home / ".ssh" not in resolve_policy(workspace).deny_read
