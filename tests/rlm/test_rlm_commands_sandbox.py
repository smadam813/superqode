"""RLM command jobs and completion gates start processes only through the sandbox."""

import asyncio
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from superqode.rlm import commands as host_commands
from superqode.rlm.commands import CommandBroker
from superqode.rlm.policy import run_completion_gates
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.policy import SandboxUnavailable

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")
needs_bash = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("bash"), reason="Bash is required"
)

WRITE = "import sys; open(sys.argv[1], 'w').write('x')"


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-rlm-commands-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _broker(cwd: Path, state: Path) -> CommandBroker:
    return CommandBroker(cwd, state / "jobs.sqlite3")


def test_command_jobs_refuse_to_run_without_a_backend(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    commands = _broker(tmp_path, tmp_path)
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        commands.start(["touch", str(marker)])
    with pytest.raises(SandboxUnavailable, match="danger-full-access"):
        commands.start(f"touch {marker}", bash=False)
    assert not marker.exists()
    # The refused jobs are recorded as failed and do not hold the workspace lease.
    jobs = commands.list()
    assert [job["state"] for job in jobs] == ["failed", "failed"]
    assert all("danger-full-access" in job["reason"] for job in jobs)


@needs_bash
def test_command_jobs_are_planned_through_the_sandbox(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    monkeypatch.setenv("HOST_COOKIE", "session")
    seen = []

    def fake(argv, **kwargs):
        if argv[0] != "ps":  # the broker's own fixed process-identity probe
            seen.append((argv, kwargs))
        raise OSError("not started by this test")

    monkeypatch.setattr(subprocess, "Popen", fake)
    commands = _broker(tmp_path, tmp_path)
    for command, options in (
        ("echo hi", {}),
        ("echo hi", {"bash": False}),
        (["echo", "hi; touch PWNED"], {"env": {"GIVEN": "1"}}),
    ):
        with pytest.raises(OSError, match="not started"):
            commands.start(command, **options)

    assert all(argv[:2] == ["/usr/bin/sandbox-exec", "-p"] for argv, _ in seen)
    assert seen[0][0][-5:] == [shutil.which("bash"), "--noprofile", "--norc", "-c", "echo hi"]
    assert seen[1][0][-3:] == ["/bin/sh", "-c", "echo hi"]
    assert seen[2][0][-2:] == ["echo", "hi; touch PWNED"]
    assert all("shell" not in kwargs for _, kwargs in seen)
    env = seen[2][1]["env"]
    # clean_env still applies (COOKIE is its rule), with the shared filter on top.
    assert env["GIVEN"] == "1"
    assert "EXAMPLE_API_KEY" not in env and "HOST_COOKIE" not in env
    with pytest.raises(ValueError, match="Credential"):
        commands.start(["echo"], env={"EXAMPLE_API_KEY": "x"})


def test_staged_container_copy_does_not_wrap(monkeypatch, tmp_path):
    """Inside Docker the file is imported as plain ``commands``: no host sandbox there."""
    spec = importlib.util.spec_from_file_location("commands", host_commands.__file__)
    staged = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(staged)
    assert host_commands._ON_HOST is True and staged._ON_HOST is False

    # Even with no backend, the staged copy spawns directly (the container is the boundary).
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    job = staged.CommandBroker(tmp_path, tmp_path / "jobs.sqlite3").start(
        [sys.executable, "-c", "print('in container')"]
    )
    receipt = job.wait(timeout=20)
    assert receipt["state"] == "complete"
    assert "in container" in job.read()["text"]


@needs_backend
def test_command_jobs_cannot_write_outside_the_workspace(workspace, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    project = workspace / "project"
    commands = _broker(project, workspace / "state")
    inside, outside = project / "inside.txt", workspace / "outside.txt"

    ok = commands.start([sys.executable, "-c", WRITE, str(inside)])
    assert ok.wait(timeout=30)["state"] == "complete" and inside.exists()

    bad = commands.start([sys.executable, "-c", WRITE, str(outside)])
    assert bad.wait(timeout=30)["state"] == "failed" and not outside.exists()

    if shutil.which("bash"):
        line = commands.start(
            f"touch {workspace}/bash-outside; touch bash-inside; echo key=${{EXAMPLE_API_KEY:-none}}"
        )
        line.wait(timeout=30)
        assert "key=none" in line.read()["text"]
        assert (project / "bash-inside").exists() and not (workspace / "bash-outside").exists()


def test_host_gates_refuse_to_run_without_a_backend(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    (result,) = asyncio.run(run_completion_gates((f"touch {marker}",), cwd=tmp_path, timeout=5))
    assert result.ok is False
    assert "danger-full-access" in result.stderr
    assert not marker.exists()


def test_host_gates_are_planned_through_the_sandbox_and_runner_is_untouched(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs["env"]
        return subprocess.CompletedProcess(argv, 0, "pass", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    (result,) = asyncio.run(run_completion_gates(("make test",), cwd=tmp_path, timeout=5))
    assert result.ok and result.stdout == "pass"
    assert seen["argv"][:2] == ["/usr/bin/sandbox-exec", "-p"]
    assert seen["argv"][-3:] == ["/bin/sh", "-c", "make test"]
    assert "EXAMPLE_API_KEY" not in seen["env"]

    # An isolated profile's runner is used as is: the host never spawns.
    seen.clear()

    async def runner(command, timeout):
        return f"ran {command}"

    assert asyncio.run(
        run_completion_gates(("make test",), cwd=tmp_path, timeout=5, runner=runner)
    ) == ["ran make test"]
    assert seen == {}


@needs_backend
def test_host_gates_cannot_write_outside_the_workspace(workspace):
    project = workspace / "project"
    results = asyncio.run(
        run_completion_gates(
            ("touch inside && printf pass", f"touch {workspace}/outside"),
            cwd=project,
            timeout=20,
        )
    )
    assert results[0].ok and results[0].stdout == "pass" and (project / "inside").exists()
    assert not results[1].ok and not (workspace / "outside").exists()
