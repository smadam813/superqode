"""Commands supplied by project files, or running model-written code, are confined.

Each site must refuse to run when confinement is required and the host has no
OS sandbox (and say how the user can choose to run unconfined), and where a
backend exists the command must stay inside its workspace without the caller's
credentials.
"""
# ruff: noqa: F401, F811

import asyncio
import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from superqode.sandbox import local_sandbox as ls
from superqode.sandbox.policy import SandboxUnavailable

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")
HINT = "danger-full-access"


@pytest.fixture
def no_backend(monkeypatch):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")


@pytest.fixture
def workspace(monkeypatch):
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-project-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-test")
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _probe(workspace):
    """A shell line that tries to leave the workspace and reports the key."""
    return (
        f"touch inside; touch {workspace}/outside 2>/dev/null; echo key=${{EXAMPLE_API_KEY:-none}}"
    )


# -- No backend: nothing runs, and the failure says how to opt out ----------


def test_gauge_target_app_is_not_started_without_a_sandbox(no_backend, tmp_path):
    from superqode.gauge.runners import AppRuntime, TargetConfig

    marker = tmp_path / "ran"
    runtime = AppRuntime(tmp_path, TargetConfig(start_command=f"touch {marker}"))
    # A RuntimeError: run_verification_suite records it as "Runner failed: ...".
    with pytest.raises(RuntimeError, match=HINT):
        runtime.__enter__()
    assert not marker.exists()


def test_gauge_verification_reports_the_missing_sandbox(no_backend, tmp_path):
    from superqode.gauge.runners import (
        ContractSuiteConfig,
        TargetConfig,
        VerifyConfig,
        run_verification_suite,
    )

    marker = tmp_path / "ran"
    config = VerifyConfig(
        project_name="app",
        target=TargetConfig(start_command=f"touch {marker}"),
        contract=ContractSuiteConfig(
            enabled=True, command=f"touch {marker}", report_path="report.json"
        ),
    )
    run = run_verification_suite(tmp_path, config)
    assert run.passed is False and not marker.exists()
    contract_layer = next(
        layer for layer in run.layers if layer.measure_id == "verification.contract_tests"
    )
    assert contract_layer.passed is False
    assert contract_layer.summary.startswith("Runner failed") and HINT in contract_layer.summary


def test_gauge_suite_commands_do_not_run_without_a_sandbox(no_backend, tmp_path):
    from superqode.gauge.runners import ApiSuiteConfig, ContractSuiteConfig
    from superqode.gauge.runners.executors import run_api_checks, run_contract_checks

    marker = tmp_path / "ran"
    # A report from an earlier run must not stand in for the command.
    (tmp_path / "report.json").write_text("{}")
    contract = run_contract_checks(
        tmp_path,
        "",
        ContractSuiteConfig(enabled=True, command=f"touch {marker}", report_path="report.json"),
        tmp_path / "artifacts",
    )
    assert contract.passed is False and HINT in contract.summary
    api = run_api_checks(
        tmp_path,
        "http://127.0.0.1:9",
        ApiSuiteConfig(enabled=True, command=f"touch {marker}", report_path="report.json"),
        tmp_path / "artifacts",
    )
    assert api.passed is False and HINT in api.summary
    assert not marker.exists()


def test_harness_check_step_does_not_run_without_a_sandbox(no_backend, tmp_path):
    from superqode.harness.workflow import _run_checks_command

    marker = tmp_path / "ran"
    result = _run_checks_command(f"touch {marker}", tmp_path, 10)
    assert result["status"] == "failed" and result["returncode"] is None
    assert HINT in result["stderr"]
    assert not marker.exists()


def test_acceptance_command_does_not_run_without_a_sandbox(no_backend, tmp_path):
    from superqode.commands.work import _run_acceptance_command

    marker = tmp_path / "ran"
    result = _run_acceptance_command(f"touch {marker}", cwd=tmp_path, timeout=10)
    assert result["status"] == "failed" and result["returncode"] is None
    assert HINT in result["stderr"]
    assert not marker.exists()


def test_readiness_check_fails_closed_without_a_sandbox(no_backend, tmp_path):
    from superqode.factory.readiness import _run

    marker = tmp_path / "ran"
    result = _run(f"touch {marker}", tmp_path, 10)
    assert result["returncode"] is None and result["sandbox"] == "unavailable"
    assert HINT in result["error"] and HINT in result["output_tail"]
    assert not marker.exists()


def test_readiness_runs_unconfined_only_on_the_users_explicit_choice(no_backend, tmp_path):
    from superqode.factory.readiness import _run
    from superqode.sandbox.policy import set_session_mode

    set_session_mode("danger-full-access")
    result = _run("echo chosen", tmp_path, 10)
    assert result["returncode"] == 0 and result["sandbox"] == "none"
    assert "chosen" in result["output_tail"]


from test_factory_definition import git, project, rewrite


def test_readiness_report_names_the_missing_sandbox(project, monkeypatch):
    from superqode.factory.operations import readiness

    def change(data):
        data["improvement"]["checks"]["compile"] = {
            "command": "echo built > built.txt",
            "category": "build",
        }

    rewrite(project, change)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    report = readiness(project, application=True, timeout=30)
    row = next(r for r in report["application"] if r["id"] == "compile")
    assert row["status"] == "failed"
    assert HINT in row["detail"] and "sandbox" in row["action"]
    assert report["application_passed"] is False
    assert "readiness-" not in git(project, "worktree", "list")


from test_factory_verification import make_completed, simulated_probes


@needs_backend  # make_completed() runs real sandboxed commands first
def test_post_ship_monitor_does_not_run_without_a_sandbox(project, monkeypatch, simulated_probes):
    from superqode.factory import delivery, monitor_learn, verification

    rewrite(
        project,
        lambda d: d["governance"].update(
            delivery={
                "mode": "direct_main",
                "owner": "owner@superqode.dev",
                "target_branch": "main",
                "auto_ship_low_risk": True,
            }
        ),
    )
    root, _store, run = make_completed(project, monkeypatch)
    if git(root, "rev-parse", "--abbrev-ref", "HEAD") != "main":
        git(root, "branch", "-M", "main")
    verification.verify_factory(run, root=root)
    delivery.deliver_direct_main(run, root=root, push=False)

    marker = Path(root) / "ran"
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    receipt = monitor_learn.run_monitor_check(run, root=root, command=f"touch {marker}")
    assert receipt["passed"] is False and receipt["returncode"] == -1
    assert HINT in receipt["error"]
    assert not marker.exists()
    assert "monitor-" not in git(root, "worktree", "list")


def test_repository_grader_does_not_run_without_a_sandbox(no_backend, tmp_path):
    from superqode.harness.eval_workspace import file_manifest
    from superqode.harness.repository_grader import evaluate

    root = tmp_path / "trial"
    root.mkdir()
    marker = tmp_path / "ran"
    config = {"type": "repository", "commands": [{"argv": ["touch", str(marker)]}]}
    result = asyncio.run(evaluate(config, root, file_manifest(root), "0" * 64))
    assert result.status == "error" and HINT in result.reason
    assert not marker.exists()


def test_eval_runner_does_not_run_model_code_without_a_sandbox(no_backend, tmp_path):
    from superqode.local import eval_runner

    marker = tmp_path / "ran"
    (tmp_path / "solution.py").write_text(
        f"open({str(marker)!r}, 'w').close()\ndef add(a, b):\n    return a + b\n"
    )
    with pytest.raises(SandboxUnavailable, match=HINT):
        eval_runner._execute("run_test", {}, tmp_path)
    assert not marker.exists()


def test_eval_report_records_the_missing_sandbox(no_backend, tmp_path, monkeypatch):
    from superqode.local import eval_runner
    from superqode.local.hardware import HardwareProfile
    from test_local_eval_runner import fake_endpoint

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(
        eval_runner,
        "detect_hardware",
        lambda: HardwareProfile(
            platform="darwin", is_apple_silicon=True, unified_memory_gb=16, chip="Fixture Mac"
        ),
    )
    original = eval_runner.tempfile.mkdtemp
    monkeypatch.setattr(eval_runner.tempfile, "mkdtemp", lambda **kw: original(dir=tmp_path, **kw))
    client, _requests = fake_endpoint("ollama")
    report = eval_runner.run_evaluation(
        "ollama",
        "qwen3.5:4b",
        output=tmp_path / "results.json",
        allow_execution=True,
        client=client,
    )
    assert report["passed"] is False
    failed = [task for task in report["tasks"] if HINT in (task.get("error") or "")]
    assert failed and all(not task["passed"] for task in failed)


def test_desktop_project_check_does_not_run_without_a_sandbox(no_backend, tmp_path):
    from superqode.desktop_service import worker

    marker = tmp_path / "ran"
    with pytest.raises(SandboxUnavailable, match=HINT):
        worker.check({"command": f"touch {marker}", "cwd": str(tmp_path)}, tmp_path)
    assert not marker.exists()
    assert not (tmp_path / "result.json").exists()


def test_language_server_is_not_started_without_a_sandbox(no_backend, tmp_path):
    from superqode.lsp.client import LSPClient, LSPConfig

    marker = tmp_path / "ran"
    client = LSPClient(tmp_path, LSPConfig(servers={"python": ["touch", str(marker)]}))
    with pytest.raises(SandboxUnavailable, match=HINT):
        asyncio.run(client.start_server("python"))
    assert not marker.exists() and not client._processes


def test_lsp_tool_reports_the_missing_sandbox(no_backend, tmp_path):
    from superqode.tools.base import ToolContext
    from superqode.tools.lsp_tools import LSPTool

    (tmp_path / "a.py").write_text("x = 1\n")
    ctx = ToolContext(session_id="t", working_directory=tmp_path)
    result = asyncio.run(
        LSPTool().execute({"operation": "document_symbols", "file_path": "a.py"}, ctx)
    )
    assert result.success is False and HINT in result.error


# -- Real backend: the command is confined and gets no credentials ----------


@needs_backend
def test_gauge_suite_command_is_confined(workspace):
    from superqode.gauge.runners import ContractSuiteConfig
    from superqode.gauge.runners.executors import run_contract_checks

    project = workspace / "project"
    result = run_contract_checks(
        project,
        "http://127.0.0.1:9",
        ContractSuiteConfig(
            enabled=True,
            command=_probe(workspace) + "; echo base=$BASE_URL",
            report_path="report.json",
        ),
        project / "artifacts",
    )
    log = (project / "artifacts" / "contract-pact.log").read_text()
    assert (project / "inside").exists() and not (workspace / "outside").exists()
    assert "key=none" in log
    # The layer's own variables are still delivered.
    assert "base=http://127.0.0.1:9" in log
    assert result.details["exit_code"] == 0


@needs_backend
def test_gauge_target_app_is_confined_gets_its_declared_env_and_is_stopped(workspace):
    from superqode.gauge.runners import AppRuntime, TargetConfig

    project = workspace / "project"
    target = TargetConfig(
        start_command=(
            f"touch {workspace}/outside 2>/dev/null; "
            "echo key=${EXAMPLE_API_KEY:-none} declared=$APP_TOKEN > started; exec sleep 60"
        ),
        # The project's own declared environment is passed as written.
        env={"APP_TOKEN": "declared-value"},
    )
    with AppRuntime(project, target) as runtime:
        process = runtime._proc
        deadline = time.monotonic() + 10
        while not (project / "started").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert (project / "started").read_text().strip() == "key=none declared=declared-value"
        assert not (workspace / "outside").exists()
        assert process.poll() is None
    assert process.poll() is not None


@needs_backend
def test_harness_check_step_is_confined(workspace):
    from superqode.harness.workflow import _run_checks_command

    project = workspace / "project"
    result = _run_checks_command(f'/bin/sh -c "{_probe(workspace)}"', project, 30)
    assert result["status"] == "passed", result
    assert (project / "inside").exists() and not (workspace / "outside").exists()
    assert "key=none" in result["stdout"]


@needs_backend
def test_acceptance_command_is_confined(workspace):
    from superqode.commands.work import _run_acceptance_command

    project = workspace / "project"
    result = _run_acceptance_command(f'/bin/sh -c "{_probe(workspace)}"', cwd=project, timeout=30)
    assert result["status"] == "passed", result
    assert (project / "inside").exists() and not (workspace / "outside").exists()
    assert "key=none" in result["stdout"]


@needs_backend
def test_eval_runner_confines_model_written_code(workspace):
    from superqode.local import eval_runner

    project = workspace / "project"
    outside = workspace / "outside"
    (project / "solution.py").write_text(
        "import os\n"
        "try:\n"
        f"    open({str(outside)!r}, 'w').close()\n"
        "except OSError:\n"
        "    pass\n"
        "open('probe.txt', 'w').write(os.environ.get('EXAMPLE_API_KEY', 'none'))\n"
        "def add(a, b):\n"
        "    return a + b\n"
    )
    message, passed = eval_runner._execute("run_test", {}, project)
    assert passed, message
    assert (project / "probe.txt").read_text() == "none"
    assert not outside.exists()


@needs_backend
def test_repository_grader_command_is_confined(workspace):
    from superqode.harness.repository_grader import _command

    project = workspace / "project"
    row = asyncio.run(_command({"argv": ["/bin/sh", "-c", _probe(workspace)]}, project))
    assert row["passed"], row
    assert (project / "inside").exists() and not (workspace / "outside").exists()
    assert "key=none" in row["output"]


@needs_backend
def test_desktop_project_check_is_confined(workspace, capsys):
    from superqode.desktop_service import worker

    project = workspace / "project"
    artifacts = workspace / "artifacts"
    artifacts.mkdir()
    worker.check({"command": _probe(workspace), "cwd": str(project)}, artifacts)
    result = json.loads((artifacts / "result.json").read_text())
    assert result["status"] == "passed" and "key=none" in result["output"]
    assert (project / "inside").exists() and not (workspace / "outside").exists()


@needs_backend
@pytest.mark.skipif(shutil.which("clangd") is None, reason="clangd is not installed")
def test_language_server_initializes_inside_the_sandbox_without_network(workspace):
    from superqode.lsp.client import LSPClient, LSPConfig

    project = workspace / "project"
    (project / "a.c").write_text("int main(void) { return 0; }\n")

    async def run():
        client = LSPClient(project, LSPConfig())
        try:
            started = await client.start_server("c")
            argv = client._processes["c"].args
            return started, argv
        finally:
            await client.shutdown()

    started, argv = asyncio.run(run())
    assert started is True
    assert Path(argv[0]).name in {"sandbox-exec", "bwrap"} and argv[-1] == "clangd"
    assert (
        "(deny network*)" in argv[2]
        if argv[0] == "/usr/bin/sandbox-exec"
        else "--unshare-net" in argv
    )
