"""The shared spawn helpers: planning, environment, and real enforcement."""

import asyncio
import os
import shutil
import sys
from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import spawn
from superqode.sandbox.policy import SandboxUnavailable, set_session_mode

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


def test_spawn_env_filters_secrets_by_default(monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    monkeypatch.setenv("PLAIN_SETTING", "1")
    env = spawn.spawn_env()
    assert "EXAMPLE_API_KEY" not in env
    assert env["PLAIN_SETTING"] == "1"


def test_spawn_env_extra_is_kept_and_inherit_is_explicit(monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    env = spawn.spawn_env(extra={"SERVER_TOKEN": "configured"})
    assert env["SERVER_TOKEN"] == "configured" and "EXAMPLE_API_KEY" not in env
    monkeypatch.setenv("SUPERQODE_SHELL_ENV_POLICY", "inherit")
    assert spawn.spawn_env() is None
    assert spawn.spawn_env(filter_env=False) is None


def test_wrap_command_splits_the_wrapped_argv(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    command, args = spawn.wrap_command("npx", ["-y", "server"], Path("/work/proj"))
    assert command == "/usr/bin/sandbox-exec"
    assert args[-3:] == ["npx", "-y", "server"]


def test_helpers_refuse_to_spawn_without_a_backend(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    with pytest.raises(SandboxUnavailable):
        spawn.sandboxed_run(f"touch {marker}", tmp_path)
    with pytest.raises(SandboxUnavailable):
        spawn.sandboxed_popen(["touch", str(marker)], tmp_path)
    with pytest.raises(SandboxUnavailable):
        asyncio.run(spawn.sandboxed_exec(["touch", str(marker)], tmp_path))
    with pytest.raises(SandboxUnavailable):
        asyncio.run(spawn.sandboxed_shell(f"touch {marker}", tmp_path))
    assert not marker.exists()


def test_unconfined_mode_runs_the_argv_unchanged(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    set_session_mode("danger-full-access")
    done = spawn.sandboxed_run(
        [sys.executable, "-c", "print('ok')"], tmp_path, capture_output=True, text=True
    )
    assert done.stdout.strip() == "ok"


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


@needs_backend
def test_enforced_write_boundary_and_credential_reads(workspace, monkeypatch):
    project = workspace / "project"
    secret = workspace / "vault"
    secret.mkdir()
    (secret / "token").write_text("s3cret")
    from superqode.sandbox import policy

    config = workspace / "user.yaml"
    config.write_text(f"sandbox:\n  deny_read: ['{secret}']\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")

    script = (
        "touch inside && echo inside=ok; "
        f"touch {workspace}/outside 2>/dev/null && echo outside=ok; "
        f"cat {secret}/token 2>/dev/null && echo secret=ok; "
        "echo key=${EXAMPLE_API_KEY:-none}"
    )
    done = spawn.sandboxed_run(script, project, capture_output=True, text=True)
    assert "inside=ok" in done.stdout
    assert "outside=ok" not in done.stdout and not (workspace / "outside").exists()
    assert "secret=ok" not in done.stdout and "s3cret" not in done.stdout
    assert "key=none" in done.stdout


@needs_backend
def test_enforced_read_only_mode(workspace):
    project = workspace / "project"
    done = spawn.sandboxed_run(
        "touch inside 2>/dev/null && echo inside=ok; echo done",
        project,
        mode="read-only",
        capture_output=True,
        text=True,
    )
    assert "inside=ok" not in done.stdout and "done" in done.stdout


@needs_backend
def test_enforced_async_exec_and_shell(workspace):
    project = workspace / "project"

    async def run():
        first = await spawn.sandboxed_exec(
            ["/usr/bin/touch", str(workspace / "outside")],
            project,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await first.wait()
        second = await spawn.sandboxed_shell("echo hello", project, stdout=asyncio.subprocess.PIPE)
        out, _ = await second.communicate()
        return first.returncode, out.decode().strip()

    code, out = asyncio.run(run())
    assert code != 0 and not (workspace / "outside").exists()
    assert out == "hello"


@needs_backend
@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_enforced_git_config_and_hooks_are_protected_but_commits_work(workspace):
    import subprocess

    project = workspace / "project"
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "."], cwd=project, check=True, env=env)
    script = (
        "export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null; "
        "git config core.fsmonitor 'touch PWNED' 2>/dev/null && echo config=ok; "
        "echo x > .git/hooks/pre-commit 2>/dev/null && echo hook=ok; "
        "mkdir -p .git/modules/sub && echo ok > .git/modules/sub/HEAD && echo module-data=ok; "
        "echo x > .git/modules/sub/config 2>/dev/null && echo module-config=ok; "
        "echo a > f && git add f && "
        "git -c user.name=t -c user.email=t@example.com commit -q -m sandboxed && echo commit=ok"
    )
    done = spawn.sandboxed_run(script, project, capture_output=True, text=True)
    assert "commit=ok" in done.stdout, done.stderr
    assert "\nconfig=ok" not in "\n" + done.stdout and "hook=ok" not in done.stdout
    assert "module-data=ok" in done.stdout
    if sys.platform == "darwin":
        # Path rules cover files that do not exist yet. Linux mounts cannot,
        # so a module created inside the sandbox is not protected there.
        assert "module-config=ok" not in done.stdout
    assert "fsmonitor" not in (project / ".git/config").read_text()
    assert not (project / ".git/hooks/pre-commit").exists()


@needs_backend
def test_enforced_workspace_is_writable_from_a_subdirectory(workspace):
    project = workspace / "project"
    (project / "pkg").mkdir()
    script = (
        "touch ../from-sub && echo sibling=ok; touch ../../outside 2>/dev/null && echo outside=ok"
    )
    narrow = spawn.sandboxed_run(script, project / "pkg", capture_output=True, text=True)
    assert "sibling=ok" not in narrow.stdout
    wide = spawn.sandboxed_run(
        script, project / "pkg", workspace=project, capture_output=True, text=True
    )
    assert "sibling=ok" in wide.stdout and "outside=ok" not in wide.stdout
    assert not (workspace / "outside").exists()


def test_session_mode_is_exported_for_child_processes():
    set_session_mode("read-only")
    assert os.environ["SUPERQODE_SANDBOX"] == "read-only"


def _git_repo(project):
    import subprocess

    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "."], cwd=project, check=True, env=env)
    return env


@needs_backend
@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_enforced_git_directory_cannot_be_moved_aside_or_replaced(workspace):
    import subprocess

    project = workspace / "project"
    env = _git_repo(project)
    marker = workspace / "HOST_EXEC"
    payload = f'[core]\n\tfsmonitor = "touch {marker}; false"\n'
    script = (
        f"mv .git .g2 2>/dev/null && printf '{payload}' >> .g2/config && mv .g2 .git "
        "&& echo moved=ok; "
        "cp -R .git .copy 2>/dev/null; rm -rf .git 2>/dev/null && mv .copy .git && echo replaced=ok; "
        "ln -s /tmp .git/link-probe 2>/dev/null; "
        "true"
    )
    done = spawn.sandboxed_run(script, project, capture_output=True, text=True)
    assert "moved=ok" not in done.stdout and "replaced=ok" not in done.stdout
    assert "fsmonitor" not in (project / ".git/config").read_text()
    # What SuperQode itself does next, on the host.
    subprocess.run(["git", "status", "--porcelain"], cwd=project, env=env, capture_output=True)
    assert not marker.exists()


@needs_backend
def test_enforced_commondir_cannot_redirect_host_git(workspace):
    """The redirect that ran attacker config on Linux: `.git/commondir` -> elsewhere."""
    import subprocess

    project = workspace / "project"
    env = _git_repo(project)
    marker = workspace / "HOST_EXEC_COMMONDIR"
    script = (
        "mkdir -p evil && cp -R .git/objects .git/refs .git/HEAD evil/ 2>/dev/null; "
        f"printf '[core]\\n\\tfsmonitor = \"touch {marker}; false\"\\n' > evil/config; "
        "printf '../evil\\n' > .git/commondir 2>/dev/null && echo wrote=ok; "
        "had=; [ -e .git/commondir ] && had=1; rm -f .git/commondir 2>/dev/null; "
        '[ -n "$had" ] && [ ! -e .git/commondir ] && echo removed=ok; '
        "printf '../evil\\n' > cd.new; mv cd.new .git/commondir 2>/dev/null && echo renamed=ok; "
        "ln -sf ../evil/pointer .git/commondir 2>/dev/null && echo linked=ok; "
        "mv .git/commondir .git/cd.bak 2>/dev/null && echo moved=ok; "
        "git status --porcelain >/dev/null 2>&1 && echo git=ok; "
        "true"
    )
    done = spawn.sandboxed_run(script, project, capture_output=True, text=True)
    for won in ("wrote=ok", "removed=ok", "renamed=ok", "linked=ok", "moved=ok"):
        assert won not in done.stdout, done.stdout
    assert "git=ok" in done.stdout
    pointer = project / ".git/commondir"
    if sys.platform.startswith("linux"):
        # The pin SuperQode wrote, untouched.
        assert pointer.read_text().strip() == "." and not pointer.is_symlink()
    else:
        assert not pointer.exists() and not pointer.is_symlink()
    # A user's own git, with no SuperQode environment pin in the way.
    pins = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")
    plain = {k: v for k, v in env.items() if not k.startswith(pins)}
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=project, env=plain, capture_output=True, text=True
    )
    assert status.returncode == 0 and not marker.exists()
    # The next command is not refused: the pin is not tampering.
    assert spawn.sandboxed_run("true", project, capture_output=True).returncode == 0


def test_commondir_pin_is_written_only_for_bwrap(workspace, monkeypatch):
    project = workspace / "project"
    (project / ".git").mkdir(parents=True)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    spawn.plan_spawn(["true"], project)
    assert not (project / ".git/commondir").exists()
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "bwrap")
    monkeypatch.setattr(ls, "_bwrap_works", lambda: True, raising=False)
    plan = spawn.plan_spawn(["true"], project)
    pointer = (project / ".git/commondir").resolve()
    assert pointer.read_text() == ".\n"
    argv = list(plan.argv)
    assert any(
        argv[i : i + 3] == ["--ro-bind", str(pointer), str(pointer)] for i in range(len(argv))
    )


@needs_backend
def test_enforced_a_git_symlink_does_not_widen_the_writable_area(workspace):
    project = workspace / "project"
    target = workspace / "elsewhere"
    target.mkdir()
    (project / ".git").symlink_to(target)
    done = spawn.sandboxed_run(
        f"touch {target}/owned 2>/dev/null && echo escaped", project, capture_output=True, text=True
    )
    assert "escaped" not in done.stdout and not (target / "owned").exists()


@needs_backend
@pytest.mark.skipif(sys.platform != "darwin", reason="path rules for missing files need Seatbelt")
def test_enforced_a_workspace_without_a_repository_cannot_grow_one(workspace):
    project = workspace / "project"
    script = "mkdir .git 2>/dev/null && echo root=ok; mkdir -p nested/.git && echo nested=ok"
    done = spawn.sandboxed_run(script, project, capture_output=True, text=True)
    assert "root=ok" not in done.stdout and not (project / ".git").exists()
    assert "nested=ok" in done.stdout


def test_a_plain_repository_with_pointer_files_is_refused(workspace, monkeypatch):
    from superqode.sandbox.policy import SandboxViolation

    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    project = workspace / "project"
    (project / ".git").mkdir()
    (project / ".git/commondir").write_text("/somewhere/else\n")
    with pytest.raises(SandboxViolation, match="commondir"):
        spawn.plan_spawn(["true"], project)


@needs_backend
def test_enforced_deny_list_holds_for_non_ascii_paths(workspace, monkeypatch):
    from superqode.sandbox import policy

    project = workspace / "project"
    secret = workspace / "secr\u00e9t"
    secret.mkdir()
    (secret / "key").write_text("s3cret")
    config = workspace / "user.yaml"
    config.write_text(f"sandbox:\n  deny_read: ['{secret}']\n", encoding="utf-8")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    done = spawn.sandboxed_run(f"cat '{secret}/key'", project, capture_output=True, text=True)
    assert "s3cret" not in done.stdout and done.returncode != 0


@needs_backend
@pytest.mark.skipif(sys.platform != "darwin", reason="keychain is macOS only")
def test_enforced_keychain_service_is_unreachable(workspace):
    done = spawn.sandboxed_run(
        "security list-keychains >/dev/null 2>&1; echo rc=$?; "
        "echo items=$(security dump-keychain 2>/dev/null | wc -l | tr -d ' ')",
        workspace / "project",
        capture_output=True,
        text=True,
    )
    assert "rc=0" not in done.stdout and "items=0" in done.stdout


@needs_backend
def test_enforced_pseudo_terminals_can_be_opened(workspace):
    done = spawn.sandboxed_run(
        [sys.executable, "-c", "import pty; pty.openpty(); print('pty=ok')"],
        workspace / "project",
        capture_output=True,
        text=True,
    )
    assert "pty=ok" in done.stdout, done.stderr
