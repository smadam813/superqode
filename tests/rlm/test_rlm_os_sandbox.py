"""Commands started from model-written RLM Python run under the OS sandbox."""

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from superqode.rlm.kernel import PersistentPythonKernel, Shell
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.policy import SandboxUnavailable

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-rlm-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def test_shell_commands_are_planned_through_the_sandbox(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs["env"]
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    Shell(tmp_path).run(["echo", "hi"], env={"GIVEN": "1"})
    assert seen["argv"][:2] == ["/usr/bin/sandbox-exec", "-p"]
    assert seen["argv"][-2:] == ["echo", "hi"]
    # Host secrets are filtered; what the caller passed for this command is kept.
    assert "EXAMPLE_API_KEY" not in seen["env"]
    assert seen["env"]["GIVEN"] == "1"

    Shell(tmp_path).run("echo hi")
    assert seen["argv"][-3:] == ["/bin/sh", "-c", "echo hi"]


def test_no_backend_refuses_the_command(monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    marker = tmp_path / "ran"
    with pytest.raises(SandboxUnavailable):
        Shell(tmp_path).run(["touch", str(marker)])
    assert not marker.exists()


@needs_backend
def test_kernel_commands_cannot_write_outside_the_workspace(workspace):
    project = workspace / "project"
    checkpoint = workspace / "state" / "root.pkl"
    kernel = PersistentPythonKernel(project, checkpoint_path=checkpoint)
    inside, outside = project / "inside.txt", workspace / "outside.txt"
    stolen = checkpoint.with_name("planted.pkl")
    write = "import sys; open(sys.argv[1], 'w').write('x')"

    code = (
        f"ok = shell.run([{sys.executable!r}, '-c', {write!r}, {str(inside)!r}])\n"
        f"bad = shell.run([{sys.executable!r}, '-c', {write!r}, {str(outside)!r}])\n"
        f"state = shell.run([{sys.executable!r}, '-c', {write!r}, {str(stolen)!r}])\n"
        "kept = 41 + 1\n"
        "(ok.returncode, bad.returncode, state.returncode)"
    )
    result = asyncio.run(kernel.execute(code))

    assert not result.error, result.error
    codes = eval(result.value_repr)  # noqa: S307 - repr of a tuple of ints from this test
    assert codes[0] == 0 and codes[1] != 0 and codes[2] != 0
    assert inside.exists() and not outside.exists()
    # The kernel's own checkpoint is written by the host, not by commands, so
    # commands get no access to the state directory it is restored from.
    assert not stolen.exists()
    assert checkpoint.is_file()
