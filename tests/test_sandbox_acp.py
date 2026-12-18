"""Peer ACP agents start confined, with only their own login and keys."""

import asyncio
import os
import shutil
import sys
import textwrap
from pathlib import Path

import pytest

from superqode.acp.client import ACPClient
from superqode.sandbox import agent_profiles
from superqode.sandbox import local_sandbox as ls
from superqode.sandbox import policy
from superqode.sandbox.policy import SandboxViolation, set_session_mode

HAS_BACKEND = ls._backend_for_platform() != "none"
needs_backend = pytest.mark.skipif(not HAS_BACKEND, reason="no OS sandbox backend on this host")


class _Launched(Exception):
    """Stops start() once the spawn call has been captured."""


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    root.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    monkeypatch.setenv("HOME", str(root))
    return root


@pytest.fixture
def captured(monkeypatch):
    """Record what start() would execute, without starting anything."""
    calls = []

    async def fake_exec(*argv, **kwargs):
        calls.append((list(argv), kwargs))
        raise _Launched("captured")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", fake_exec)
    return calls


def _start(client):
    assert asyncio.run(client.start()) is False


def _denied(profile: str) -> list[str]:
    return [line for line in profile.splitlines() if line.startswith("(deny file-read*")]


def _write_block(profile: str) -> str:
    return profile.split("(allow file-write*", 1)[1].split("(deny", 1)[0]


def test_known_agent_keeps_only_its_own_login_state_and_key(home, captured, monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-own")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-other-agent")
    monkeypatch.setenv("PLAIN_SETTING", "1")
    project = tmp_path / "project"
    project.mkdir()

    client = ACPClient(project_root=project, command="codex-acp")
    _start(client)

    argv, kwargs = captured[0]
    assert argv[:2] == ["sandbox-exec", "-p"]
    assert argv[3:] == ["/bin/sh", "-c", "codex-acp"]
    profile = argv[2]
    denied = "\n".join(_denied(profile))
    # Its own login is readable; every other credential stays denied.
    assert str(home / ".codex/auth.json") not in denied
    for other in (".claude/.credentials.json", ".ssh", ".aws", ".grok/auth.json"):
        assert str(home / other) in denied
    assert str(home / "Library/Keychains") in denied
    writable = _write_block(profile)
    assert f'(subpath "{home / ".codex"}")' in writable
    assert str(home / ".claude") not in writable
    assert str(project.resolve()) in writable

    env = kwargs["env"]
    assert env["OPENAI_API_KEY"] == "sk-own"
    assert env["PLAIN_SETTING"] == "1"
    assert "EXAMPLE_API_KEY" not in env
    assert "ANTHROPIC_API_KEY" not in env
    assert client.sandbox_agent_id == "codex"
    assert {"EXAMPLE_API_KEY", "ANTHROPIC_API_KEY"} <= set(client.sandbox_dropped_env)


def test_launch_argv_is_wrapped_without_a_shell(home, captured, monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    client = ACPClient(
        project_root=tmp_path, command="gemini --acp", launch_argv=["/opt/bin/gemini", "--acp"]
    )
    _start(client)
    argv, _ = captured[0]
    assert argv[3:] == ["/opt/bin/gemini", "--acp"]
    assert str(home / ".gemini/oauth_creds.json") not in "\n".join(_denied(argv[2]))
    assert f'(subpath "{home / ".gemini"}")' in _write_block(argv[2])


def test_unknown_agent_gets_no_exemptions_and_an_explainable_failure(
    home, captured, monkeypatch, tmp_path
):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-not-yours")

    client = ACPClient(project_root=tmp_path, command="mystery-agent --acp")
    _start(client)

    argv, kwargs = captured[0]
    denied = "\n".join(_denied(argv[2]))
    for login in agent_profiles.AGENT_PROFILES:
        for path in login.login_paths:
            assert str(home / path) in denied
    writable = _write_block(argv[2])
    for name in (".codex", ".claude", ".gemini", ".superqode"):
        assert f'"{home / name}"' not in writable
    assert "EXAMPLE_API_KEY" not in kwargs["env"]
    assert "OPENAI_API_KEY" not in kwargs["env"]
    # The failure names the agent id, what was withheld and how to allow it.
    assert "mystery-agent" in client.last_startup_error
    assert "OPENAI_API_KEY" in client.last_startup_error
    assert "sandbox.acp.mystery-agent.env" in client.last_startup_error
    assert "sk-not-yours" not in client.last_startup_error


def test_a_label_never_hands_one_agents_login_to_another_command(home):
    allowance = agent_profiles.allowance_for(agent_identity="claude.com", command="codex-acp")
    assert allowance.agent_id == "codex"
    assert home / ".claude/.credentials.json" not in allowance.allow_read
    wrapped = agent_profiles.allowance_for(agent_identity="claude.com", command="./run-agent.sh")
    assert wrapped.agent_id == "claude" and wrapped.known
    runner = agent_profiles.allowance_for(command="npx -y @agentclientprotocol/claude-agent-acp")
    assert runner.agent_id == "claude"


def test_keychain_is_opened_only_for_agents_that_sign_in_through_it(home, monkeypatch):
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Darwin")
    keychain = home / "Library/Keychains"
    assert keychain in agent_profiles.allowance_for(command="claude-agent-acp").allow_read
    assert keychain not in agent_profiles.allowance_for(command="codex-acp").allow_read
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Linux")
    assert keychain not in agent_profiles.allowance_for(command="claude-agent-acp").allow_read


def test_user_config_extends_an_agents_allowances(home, captured, monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("MYSTERY_API_KEY", "sk-mine")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    config = home / ".superqode.yaml"
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    config.write_text(
        textwrap.dedent(
            """
            sandbox:
              acp:
                mystery-agent:
                  allow_read: [~/.config/gh]
                  allow_write: [~/.mystery]
                  env: [MYSTERY_API_KEY]
            """
        )
    )
    client = ACPClient(project_root=tmp_path, command="mystery-agent --acp")
    _start(client)

    argv, kwargs = captured[0]
    denied = "\n".join(_denied(argv[2]))
    assert f'"{home / ".config/gh"}"' not in denied
    assert str(home / ".ssh") in denied
    assert f'(subpath "{home / ".mystery"}")' in _write_block(argv[2])
    assert kwargs["env"]["MYSTERY_API_KEY"] == "sk-mine"
    assert "EXAMPLE_API_KEY" not in kwargs["env"]


def test_no_backend_is_a_clear_error_and_nothing_is_spawned(home, captured, monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    seen = []

    async def on_thinking(text):
        seen.append(text)

    client = ACPClient(project_root=tmp_path, command="codex-acp", on_thinking=on_thinking)
    _start(client)

    assert captured == []
    assert client._process is None
    assert "sandbox is unavailable" in client.last_startup_error
    assert "danger-full-access" in client.last_startup_error
    assert seen and "sandbox is unavailable" in seen[0]


def test_read_only_mode_does_not_gain_extra_directories(home, captured, monkeypatch, tmp_path):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    set_session_mode("read-only")
    extra = tmp_path.parent / "granted-elsewhere"
    client = ACPClient(
        project_root=tmp_path, command="codex-acp", additional_directories=[str(extra)]
    )
    _start(client)
    assert str(extra) not in _write_block(captured[0][0][2])


def test_host_file_requests_obey_the_sandbox_boundary(home, monkeypatch, workspace):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    project = workspace / "project"
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text("PRIVATE")
    client = ACPClient(project_root=project, command="codex-acp")

    client._handle_write_file({"path": "notes/a.txt", "content": "ok"})
    assert client._handle_read_file({"path": "notes/a.txt"}) == {"content": "ok"}
    with pytest.raises(SandboxViolation):
        client._handle_read_file({"path": str(home / ".ssh" / "id_ed25519")})
    outside = workspace / "outside.txt"
    with pytest.raises(SandboxViolation):
        client._handle_write_file({"path": str(outside), "content": "x"})
    assert not outside.exists()


def test_agent_terminal_cannot_choose_a_directory_outside_the_workspace(
    home, captured, monkeypatch, workspace
):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    project = workspace / "project"
    (project / "sub").mkdir()
    client = ACPClient(project_root=project, command="codex-acp")

    with pytest.raises(Exception, match="outside the workspace"):
        asyncio.run(client._handle_terminal_create({"command": "pwd", "cwd": str(workspace)}))
    assert captured == []

    with pytest.raises(Exception, match="Failed to create terminal"):
        asyncio.run(
            client._handle_terminal_create(
                {
                    "command": "pwd",
                    "cwd": str(project / "sub"),
                    "env": [{"name": "AGENT_TOKEN", "value": "given"}],
                }
            )
        )
    argv, kwargs = captured[0]
    assert argv[:2] == ["sandbox-exec", "-p"] and argv[3:] == ["/bin/sh", "-c", "pwd"]
    assert str(project.resolve()) in _write_block(argv[2])
    assert str(home / ".codex/auth.json") in "\n".join(_denied(argv[2]))
    assert kwargs["env"]["AGENT_TOKEN"] == "given"
    assert "EXAMPLE_API_KEY" not in kwargs["env"]


@pytest.fixture
def workspace():
    # Beside the tests, not in tmp_path: the system temp directory is itself a
    # writable root, so nothing under it can show the workspace boundary.
    root = Path(__file__).resolve().parent / f".sandbox-acp-test-{os.getpid()}"
    (root / "project").mkdir(parents=True)
    yield root
    shutil.rmtree(root, ignore_errors=True)


FAKE_AGENT = """
import json
import os
import sys
from pathlib import Path


def attempt(path):
    try:
        Path(path).write_text("written")
        return "written"
    except OSError as error:
        return type(error).__name__


report = {
    "inside": attempt(sys.argv[1]),
    "outside": attempt(sys.argv[2]),
    "secret": os.environ.get("EXAMPLE_API_KEY", "absent"),
}
Path(sys.argv[3]).write_text(json.dumps(report))

for line in sys.stdin:
    request = json.loads(line)
    if request.get("method") == "initialize":
        result = {
            "protocolVersion": 1,
            "agentCapabilities": {"loadSession": False, "promptCapabilities": {}},
        }
    else:
        result = {}
    if "id" in request:
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"""


@needs_backend
@pytest.mark.asyncio
async def test_a_started_agent_cannot_write_outside_the_workspace(workspace, monkeypatch):
    import json

    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    project = workspace / "project"
    agent = workspace / "fake_agent.py"
    agent.write_text(FAKE_AGENT)
    inside, outside = project / "inside.txt", workspace / "outside.txt"
    report_path = project / "report.json"

    client = ACPClient(
        project_root=project,
        command="fake-agent",
        launch_argv=[sys.executable, str(agent), str(inside), str(outside), str(report_path)],
        initialize_only=True,
        protocol_version=1,
        startup_timeout=20,
    )
    try:
        assert await client.start(), client.last_startup_error
    finally:
        await client.stop()

    report = json.loads(report_path.read_text())
    assert report == {"inside": "written", "outside": "PermissionError", "secret": "absent"}
    assert inside.read_text() == "written"
    assert not outside.exists()
