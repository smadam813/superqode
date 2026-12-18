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
    assert command == "sandbox-exec"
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
