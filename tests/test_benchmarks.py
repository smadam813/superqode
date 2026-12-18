"""Tests for benchmark harness primitives."""

import json

from superqode.benchmarks import (
    BenchmarkTarget,
    is_target_available,
    load_tasks,
    run_benchmark_task,
)


def test_load_tasks(tmp_path):
    tasks_file = tmp_path / "tasks.json"
    tasks_file.write_text(
        json.dumps({"tasks": [{"id": "t1", "prompt": "inspect", "cwd": str(tmp_path)}]}),
        encoding="utf-8",
    )

    tasks = load_tasks(tasks_file)

    assert tasks[0].id == "t1"
    assert tasks[0].prompt == "inspect"
    assert tasks[0].cwd == tmp_path


def test_unavailable_target_is_skipped(tmp_path):
    target = BenchmarkTarget("missing", ["definitely-not-superqode-command"])

    from superqode.benchmarks import BenchmarkTask

    result = run_benchmark_task(
        BenchmarkTask(id="t1", prompt="noop", cwd=tmp_path),
        target,
    )

    assert is_target_available(target) is False
    assert result["status"] == "skipped"


# --- sandboxing of manifest commands -----------------------------------------

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from superqode import benchmarks
from superqode.benchmarks import BenchmarkTask
from superqode.sandbox import local_sandbox as ls

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


@pytest.fixture
def bench_workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-bench-test-{os.getpid()}"
    (root / "workspace").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


def test_target_and_checks_are_spawned_inside_the_sandbox(monkeypatch, bench_workspace):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    monkeypatch.setenv("PLAIN_SETTING", "1")
    workspace = bench_workspace / "workspace"
    calls = []

    class Finished:
        returncode = 0
        pid = 0

        def communicate(self, timeout=None):
            return "", ""

    def fake_popen(argv, **kwargs):
        calls.append((list(argv), kwargs))
        return Finished()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    result = run_benchmark_task(
        BenchmarkTask(id="t", prompt="do it", cwd=workspace, checks=((sys.executable, "-V"),)),
        BenchmarkTarget("agent", [sys.executable, "-c", "pass"]),
    )

    assert result["status"] == "passed"
    (target_argv, _), (check_argv, _) = calls
    for argv, kwargs in calls:
        assert argv[:2] == ["/usr/bin/sandbox-exec", "-p"]
        assert str(workspace.resolve()) in argv[2].split("(allow file-write*", 1)[1]
        assert kwargs["cwd"] == str(workspace)
        assert "EXAMPLE_API_KEY" not in kwargs["env"] and kwargs["env"]["PLAIN_SETTING"] == "1"
        assert kwargs["start_new_session"] is (os.name == "posix")
    # The target is a peer agent: it gets the egress proxy, set up by an env prefix.
    assert target_argv[-4:] == [sys.executable, "-c", "pass", "do it"]
    assert check_argv[-2:] == [sys.executable, "-V"]
    # The agent under test must reach its model provider whatever the policy
    # says about the network: it always gets the egress proxy, never direct
    # network. A grader just follows the policy.
    assert "(deny network*)" in target_argv[2]
    assert '(allow network-outbound (remote ip "localhost:' in target_argv[2]
    assert any(part.startswith("HTTPS_PROXY=http://127.0.0.1:") for part in target_argv)


def test_benchmark_fails_closed_without_a_sandbox_backend(monkeypatch, bench_workspace):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")

    def forbidden(*args, **kwargs):
        raise AssertionError("a benchmark command was spawned without a sandbox")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    result = run_benchmark_task(
        BenchmarkTask(id="t", prompt="p", cwd=bench_workspace / "workspace", checks=(("true",),)),
        BenchmarkTarget("agent", [sys.executable, "-c", "pass"]),
    )
    assert result["status"] == "failed"
    assert "sandbox unavailable, nothing was run" in result["reason"]
    assert "danger-full-access" in result["reason"]


_WRITER = (
    "import sys\n"
    "for path in sys.argv[1:3]:\n"
    "    try:\n"
    "        open(path, 'w').write('x')\n"
    "    except OSError:\n"
    "        pass\n"
)


@needs_backend
def test_manifest_commands_cannot_write_outside_the_benchmark_workspace(bench_workspace):
    workspace = bench_workspace / "workspace"
    script = workspace / "writer.py"
    script.write_text(_WRITER)
    escapes = [bench_workspace / "from-target.txt", bench_workspace / "from-check.txt"]
    result = run_benchmark_task(
        BenchmarkTask(
            id="t",
            prompt="ignored",
            cwd=workspace,
            checks=((sys.executable, str(script), str(workspace / "check.txt"), str(escapes[1])),),
        ),
        BenchmarkTarget(
            "agent", [sys.executable, str(script), str(workspace / "target.txt"), str(escapes[0])]
        ),
    )
    assert result["status"] == "passed", result
    assert (workspace / "target.txt").exists() and (workspace / "check.txt").exists()
    assert not any(path.exists() for path in escapes)


@needs_backend
def test_sandboxed_benchmark_command_is_still_killed_on_timeout(bench_workspace):
    workspace = bench_workspace / "workspace"
    code, _, _, timed_out = benchmarks._run(
        [sys.executable, "-c", "import time; time.sleep(30)"], workspace, 1
    )
    assert timed_out and code != 0
