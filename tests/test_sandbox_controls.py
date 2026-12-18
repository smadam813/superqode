"""User-facing sandbox controls: --sandbox, :sandbox, sandbox doctor, blocked runs."""

import json

import pytest
from click.testing import CliRunner

from superqode.agent.loop import AgentResponse
from superqode.app.mixins.slash_commands import SlashCommandMixin
from superqode.main import cli_main
from superqode.sandbox import local_sandbox, policy
from superqode.sandbox.local_sandbox import UNAVAILABLE_HELP

HEADLESS = ["-p", "--provider", "openai", "--model", "gpt-5.4", "hello"]


class _Log:
    def __init__(self):
        self.lines: list[tuple[str, str]] = []

    def add_error(self, text):
        self.lines.append(("error", str(text)))

    def add_info(self, text):
        self.lines.append(("info", str(text)))

    def add_success(self, text):
        self.lines.append(("success", str(text)))

    def write(self, renderable):
        self.lines.append(("write", getattr(renderable, "plain", str(renderable))))

    @property
    def text(self):
        return "\n".join(text for _, text in self.lines)


def _sandbox(args: str) -> _Log:
    log = _Log()
    SlashCommandMixin._handle_sandbox(object(), args, log)
    return log


@pytest.fixture(autouse=True)
def _restore_environment():
    """The CLI exports its choices for child processes; keep them out of other tests."""
    import os

    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def no_backend(monkeypatch):
    monkeypatch.setattr(local_sandbox, "_backend_for_platform", lambda: "none")


@pytest.fixture
def seatbelt(monkeypatch):
    monkeypatch.setattr(local_sandbox, "_backend_for_platform", lambda: "seatbelt")


@pytest.fixture
def stub_run(monkeypatch):
    """Replace the agent run; record the session mode it would have run under."""
    import superqode.headless as headless

    seen = {}

    async def fake_run_headless(**kwargs):
        seen["session_mode"] = policy.session_mode()
        seen["resolved"] = policy.resolve_policy().to_public_dict()
        seen["sandbox_backend"] = kwargs["sandbox_backend"]
        return AgentResponse(
            content="ok", messages=[], tool_calls_made=0, iterations=1, stopped_reason="complete"
        )

    monkeypatch.setattr(headless, "run_headless", fake_run_headless)
    return seen


# --sandbox flag ---------------------------------------------------------------


@pytest.mark.parametrize(
    "mode, backend",
    [
        ("read-only", "read-only"),
        ("workspace-write", "local"),
        ("danger-full-access", "local"),
        ("off", "local"),
    ],
)
def test_sandbox_flag_sets_the_session_mode(stub_run, mode, backend):
    import os

    result = CliRunner().invoke(cli_main, [*HEADLESS, "--sandbox", mode])

    assert result.exit_code == 0, result.output
    assert stub_run["session_mode"] == mode
    assert stub_run["resolved"]["mode"] == mode
    assert stub_run["resolved"]["source"] == "session"
    assert stub_run["sandbox_backend"] == backend
    # Exported so child superqode processes resolve the same mode.
    assert os.environ[policy.MODE_ENV] == mode


def test_without_the_flag_the_default_stays_confined(stub_run):
    result = CliRunner().invoke(cli_main, HEADLESS)

    assert result.exit_code == 0, result.output
    assert stub_run["session_mode"] is None
    assert stub_run["resolved"]["mode"] == "workspace-write"
    assert stub_run["resolved"]["confined"] is True


def test_a_backend_profile_does_not_change_the_isolation_mode(stub_run):
    result = CliRunner().invoke(cli_main, [*HEADLESS, "--sandbox", "no-shell"])

    assert result.exit_code == 0, result.output
    assert stub_run["session_mode"] is None
    assert stub_run["sandbox_backend"] == "no-shell"


def test_sandbox_flag_rejects_an_unknown_mode(stub_run):
    result = CliRunner().invoke(cli_main, [*HEADLESS, "--sandbox", "wide-open"])

    assert result.exit_code == 2
    assert "Invalid value for '--sandbox'" in result.output
    assert "session_mode" not in stub_run
    assert policy.session_mode() is None


def test_sandbox_flag_reaches_the_tui_launch(monkeypatch):
    launched = []
    monkeypatch.setattr(
        "superqode.app.run_textual_app", lambda **kw: launched.append(policy.session_mode())
    )
    monkeypatch.setattr("superqode.launch_splash.start_launch_splash", lambda: None)

    result = CliRunner().invoke(cli_main, ["--sandbox", "read-only"])

    assert result.exit_code == 0, result.output
    assert launched == ["read-only"]


# headless run records ---------------------------------------------------------


def test_headless_json_result_records_the_sandbox(stub_run, seatbelt):
    result = CliRunner().invoke(cli_main, [*HEADLESS, "--mode", "json"])

    assert result.exit_code == 0, result.output
    record = json.loads(result.output)["sandbox"]
    assert record == {
        "mode": "workspace-write",
        "source": "default",
        "backend": "seatbelt",
        "confined": True,
        "blocked": False,
    }


def test_headless_jsonl_session_start_records_the_sandbox(stub_run, seatbelt):
    result = CliRunner().invoke(
        cli_main, [*HEADLESS, "--mode", "jsonl", "--sandbox", "danger-full-access"]
    )

    assert result.exit_code == 0, result.output
    events = [json.loads(line) for line in result.output.splitlines() if line.startswith("{")]
    start = next(event for event in events if "session_start" in json.dumps(event))
    assert '"mode": "danger-full-access"' in json.dumps(start)
    assert '"confined": false' in json.dumps(start)


@pytest.mark.asyncio
async def test_blocked_headless_run_fails_before_the_model_is_called(
    no_backend, tmp_path, monkeypatch
):
    import superqode.headless as headless
    from superqode.runtime.errors import HeadlessSetupError

    monkeypatch.setattr(
        headless, "create_runtime", lambda *a, **k: pytest.fail("runtime must not start")
    )

    with pytest.raises(HeadlessSetupError) as excinfo:
        await headless.run_headless(
            prompt="hi", provider="openai", model="gpt-5.4", working_directory=tmp_path
        )

    assert str(excinfo.value) == UNAVAILABLE_HELP


def test_blocked_headless_cli_run_prints_the_help_text(no_backend, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(cli_main, HEADLESS)

    assert result.exit_code == 1
    assert "No OS sandbox is available on this host" in result.output
    assert "--sandbox danger-full-access" in result.output


# :sandbox ---------------------------------------------------------------------


def test_slash_sandbox_sets_and_shows_the_session_mode(seatbelt):
    assert _sandbox("read-only").lines[0][0] == "success"
    assert policy.session_mode() == "read-only"

    shown = _sandbox("").text
    assert "Mode:      read-only" in shown
    assert "Source:    session" in shown
    assert "Backend:   seatbelt" in shown
    assert "Commands:  confined" in shown
    assert "credential paths" in shown
    assert "Writable:" in shown


def test_slash_sandbox_exports_the_choice_for_child_processes(seatbelt):
    import os

    _sandbox("read-only")

    # The session choice decides; the export is only for child superqode
    # processes, which resolve their own policy.
    assert policy.session_mode() == "read-only"
    assert os.environ[policy.MODE_ENV] == "read-only"


@pytest.mark.parametrize("typed", ["off", "danger-full-access"])
def test_slash_sandbox_off_is_shown_as_a_risky_state(seatbelt, typed):
    log = _sandbox(typed)

    assert policy.session_mode() == "danger-full-access"
    assert log.lines[0][0] == "error"
    assert "without isolation" in log.text
    shown = _sandbox("").text
    assert "Mode:      danger-full-access" in shown
    assert "UNCONFINED" in shown


def test_slash_sandbox_rejects_an_unknown_mode(seatbelt):
    log = _sandbox("wide-open")

    assert log.lines[0][0] == "error"
    assert policy.session_mode() is None


def test_slash_sandbox_blocked_prints_the_help_text(no_backend):
    shown = _sandbox("").text
    assert "refused" in shown
    assert UNAVAILABLE_HELP in shown

    log = _sandbox("read-only")
    assert log.lines[0][0] == "error"
    assert UNAVAILABLE_HELP in log.text


# sandbox doctor ---------------------------------------------------------------


def test_sandbox_doctor_prints_the_mode_and_deny_list(seatbelt):
    result = CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os"])

    assert result.exit_code == 0, result.output
    assert "mode:     workspace-write" in result.output
    assert "source:   default" in result.output
    assert "backend:  seatbelt" in result.output
    assert "confined" in result.output
    denied = policy.resolve_policy().deny_read
    assert denied and str(denied[0]) in result.output


def test_sandbox_doctor_json_carries_the_policy(seatbelt):
    result = CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os", "--json"])

    assert result.exit_code == 0, result.output
    (item,) = json.loads(result.output)
    assert item["backend"] == "local-os"
    assert item["policy"]["mode"] == "workspace-write"
    assert item["policy"]["state"] == "confined"
    assert item["policy"]["deny_read"]
    assert item["policy"]["writable"]


def test_sandbox_doctor_blocked_prints_the_help_text(no_backend):
    result = CliRunner().invoke(cli_main, ["sandbox", "doctor", "local-os"])

    assert result.exit_code == 0, result.output
    assert "blocked" in result.output
    assert UNAVAILABLE_HELP in result.output


def test_sandbox_doctor_other_backends_keep_their_output():
    result = CliRunner().invoke(cli_main, ["sandbox", "doctor", "docker"])

    assert result.exit_code == 0, result.output
    assert result.output.startswith("docker  ")
    assert "Local OS sandbox policy" not in result.output
