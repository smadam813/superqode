"""Tests for the local OS sandbox command builder.

Enforcement is platform-specific (Seatbelt/bwrap), so these tests pin the
deterministic planning logic: which backend, which argv, write/network policy.
"""

from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.local_sandbox import (
    MODE_DANGER,
    MODE_OFF,
    MODE_READ_ONLY,
    MODE_WORKSPACE_WRITE,
    build_sandboxed_command,
    current_mode,
)
from superqode.sandbox.policy import SandboxUnavailable


def test_off_mode_does_not_wrap(monkeypatch):
    monkeypatch.setenv("SUPERQODE_SANDBOX", "off")
    plan = build_sandboxed_command("ls", Path("/tmp"))
    assert plan.applied is False
    assert plan.argv == ["/bin/sh", "-c", "ls"]


def test_danger_mode_does_not_wrap(monkeypatch):
    monkeypatch.setenv("SUPERQODE_SANDBOX", "danger-full-access")
    plan = build_sandboxed_command("ls", Path("/tmp"))
    assert plan.applied is False


def test_unset_mode_defaults_to_workspace_write():
    assert current_mode() == MODE_WORKSPACE_WRITE


def test_an_unknown_mode_refuses_to_run_and_names_the_value(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("SUPERQODE_SANDBOX", "readonly")
    assert current_mode() == MODE_READ_ONLY
    with pytest.raises(SandboxUnavailable, match="'readonly'.*SUPERQODE_SANDBOX.*read-only"):
        build_sandboxed_command("ls", Path("/tmp"))
    status = ls.sandbox_status()
    assert status["blocked"] and not status["active"] and "'readonly'" in status["help"]


def test_no_backend_fails_closed(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        build_sandboxed_command("ls", Path("/tmp"))
    with pytest.raises(SandboxUnavailable):
        build_sandboxed_command("ls", Path("/tmp"), mode=MODE_READ_ONLY)


def test_no_backend_is_fine_when_the_user_chose_no_sandbox(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    monkeypatch.setenv("SUPERQODE_SANDBOX", "danger-full-access")
    plan = build_sandboxed_command("ls", Path("/tmp"))
    assert plan.applied is False
    assert plan.argv == ["/bin/sh", "-c", "ls"]


def test_unknown_explicit_mode_is_rejected():
    with pytest.raises(ValueError):
        build_sandboxed_command("ls", Path("/tmp"), mode="nonsense")


def test_seatbelt_profile_denies_credential_reads(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    profile = build_sandboxed_command("ls", Path("/work/proj")).argv[2]
    for name in (".ssh", ".aws", ".superqode/auth.json", "Library/Keychains"):
        assert f'(deny file-read* file-write* (subpath "{Path.home() / name}"))' in profile
    # Denies come after the allow rules: in SBPL the last matching rule wins.
    assert profile.index("(allow file-write*") < profile.index("(deny file-read* file-write*")


def test_seatbelt_allow_read_exempts_one_path(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    own = Path.home() / ".codex/auth.json"
    profile = ls.build_sandboxed_argv(["agent"], Path("/work/proj"), allow_read=(own,)).argv[2]
    assert f'(subpath "{own}"))' not in profile
    assert f'(subpath "{Path.home() / ".ssh"}"))' in profile


def test_seatbelt_extra_writable_is_added(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    profile = ls.build_sandboxed_argv(
        ["agent"], Path("/work/proj"), extra_writable=(Path("/opt/agent-state"),)
    ).argv[2]
    assert '(subpath "/opt/agent-state")' in profile


def test_bwrap_masks_existing_credential_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".netrc").write_text("machine x")
    argv = build_sandboxed_command("ls", tmp_path / "proj").argv
    assert argv[argv.index(str(tmp_path / ".ssh")) - 1] == "--tmpfs"
    netrc = argv.index(str(tmp_path / ".netrc"))
    assert argv[netrc - 2 : netrc] == ["--ro-bind", "/dev/null"]
    # Paths that do not exist are not mounted over.
    assert str(tmp_path / ".aws") not in argv


def test_bwrap_always_isolates_pids_and_drops_capabilities(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    argv = build_sandboxed_command("ls", Path("/work/proj")).argv
    assert "--unshare-pid" in argv and "--new-session" in argv
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert argv.count("--unshare-pid") == 1


def test_status_reports_blocked_when_confinement_is_unavailable(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    status = ls.sandbox_status()
    assert status["mode"] == MODE_WORKSPACE_WRITE
    assert status["active"] is False and status["blocked"] is True
    assert any(path.endswith(".ssh") for path in status["deny_read"])


def test_seatbelt_workspace_write_profile(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = build_sandboxed_command("echo hi", Path("/work/proj"), mode=MODE_WORKSPACE_WRITE)
    assert plan.applied and plan.backend == "seatbelt"
    assert plan.argv[0] == "/usr/bin/sandbox-exec"
    profile = plan.argv[2]
    assert "(deny file-write*)" in profile
    assert "/work/proj" in profile  # workspace is writable
    # No direct network in workspace-write: only the egress proxy's port.
    assert "(deny network*)" in profile
    assert f'(allow network-outbound (remote ip "localhost:{plan.proxy_port}"))' in profile


def test_seatbelt_read_only_denies_network_and_workspace_write(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    plan = build_sandboxed_command("echo hi", Path("/work/proj"), mode=MODE_READ_ONLY)
    profile = plan.argv[2]
    assert "(deny network*)" in profile
    # read-only must NOT make the workspace writable (only temp dirs).
    assert "/work/proj" not in profile
    assert '(subpath "/tmp")' in profile


def test_bwrap_workspace_write(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = build_sandboxed_command("echo hi", Path("/work/proj"), mode=MODE_WORKSPACE_WRITE)
    assert plan.applied and plan.backend == "bwrap"
    assert Path(plan.argv[0]).name == "bwrap"
    assert "--ro-bind" in plan.argv
    assert "--bind" in plan.argv  # workspace bound rw
    # Private network namespace; egress goes through the proxy's Unix socket.
    assert "--unshare-net" in plan.argv and plan.network == "proxy"


def test_bwrap_read_only_unshares_network(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    plan = build_sandboxed_command("echo hi", Path("/work/proj"), mode=MODE_READ_ONLY)
    assert "--unshare-net" in plan.argv
    assert plan.argv[-3:] == ["/bin/sh", "-c", "echo hi"]


def test_profiles_protect_git_config_and_hooks(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git/hooks").mkdir(parents=True)
    (repo / ".git/config").write_text("[core]\n")
    root = repo.resolve()

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    profile = build_sandboxed_command("git status", repo).argv[2]
    assert f'(deny file-write* (subpath "{root}/.git/config"))' in profile
    assert f'(deny file-write* (subpath "{root}/.git/hooks"))' in profile
    assert "/modules/.*/(config|config\\.worktree|hooks)(/.*)?$" in profile

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    argv = build_sandboxed_command("git status", repo).argv
    config = argv.index(f"{root}/.git/config")
    assert argv[config - 1] == "--ro-bind"
    # The read-only binds come after the writable workspace bind they override.
    assert config > argv.index("--bind")

    # read-only mode cannot write the repository at all, so no extra rules.
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    assert "hooks" not in build_sandboxed_command("ls", repo, mode=MODE_READ_ONLY).argv[2]


def _seatbelt(monkeypatch, tmp_path, **kwargs):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    return ls.build_sandboxed_argv(["true"], tmp_path, **kwargs).argv[2]


def test_seatbelt_blocks_the_ssh_agent_socket_unless_the_user_shares_it(monkeypatch, tmp_path):
    socket = tmp_path / "agent.sock"
    socket.touch()
    monkeypatch.setenv("SSH_AUTH_SOCK", str(socket))
    rule = f'(deny network-outbound (literal "{socket.resolve()}"))'
    assert rule in _seatbelt(monkeypatch, tmp_path)
    monkeypatch.setenv("SUPERQODE_SHELL_ENV_ALLOW", "SSH_AUTH_SOCK")
    assert rule not in _seatbelt(monkeypatch, tmp_path)


def test_seatbelt_blocks_keychain_and_launch_services(monkeypatch, tmp_path):
    from pathlib import Path

    profile = _seatbelt(monkeypatch, tmp_path)
    assert '(global-name "com.apple.SecurityServer")' in profile
    assert '(global-name "com.apple.coreservices.launchservicesd")' in profile
    assert '(deny process-exec (literal "/bin/launchctl"))' in profile
    # An agent that keeps its login in the keychain is given the directory
    # back, and with it the service.
    keychains = Path.home() / "Library/Keychains"
    allowed = _seatbelt(monkeypatch, tmp_path, allow_read=(keychains,))
    assert "com.apple.SecurityServer" not in allowed


def test_seatbelt_keeps_user_configuration_read_only(monkeypatch, tmp_path):
    from pathlib import Path

    profile = _seatbelt(monkeypatch, tmp_path)
    for name in (".superqode.yaml", ".superqode/mcp.json", ".superqode/agents"):
        assert f'(deny file-write* (subpath "{Path.home() / name}"))' in profile


def test_seatbelt_paths_are_not_unicode_escaped(monkeypatch, tmp_path):
    from superqode.sandbox import policy

    secret = tmp_path / "secr\u00e9t"
    config = tmp_path / "user.yaml"
    config.write_text(f"sandbox:\n  deny_read: ['{secret}']\n", encoding="utf-8")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    profile = _seatbelt(monkeypatch, tmp_path)
    assert "secr\u00e9t" in profile and "\\u00e9" not in profile


def test_bwrap_shares_temp_and_skips_symlinked_deny_paths(monkeypatch, tmp_path):
    from superqode.sandbox import policy

    real = tmp_path / "real-aws"
    real.mkdir()
    link = tmp_path / "aws"
    link.symlink_to(real)
    config = tmp_path / "user.yaml"
    config.write_text(f"sandbox:\n  deny_read: ['{link}']\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    argv = ls.build_sandboxed_argv(["true"], tmp_path).argv
    pairs = list(zip(argv, argv[1:]))
    assert ("--tmpfs", "/tmp") not in pairs
    assert ("--tmpfs", str(link)) not in pairs
    assert ("--tmpfs", str(real.resolve())) in pairs
