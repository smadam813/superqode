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


INSTALLED = (
    "codex-acp",
    "claude-agent-acp",
    "claude",
    "copilot",
    "gemini",
    "mystery-agent",
    "npx",
    "node",
    "env",
)


@pytest.fixture
def bin_dir(monkeypatch):
    """Agent programs installed on PATH, outside every sandbox-writable directory.

    Beside the tests, not in tmp_path: the system temp directory is itself a
    writable root, so a program there identifies nothing.
    """
    root = Path(__file__).resolve().parent / f".sandbox-acp-bin-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=True)
    for name in INSTALLED:
        _executable(root / name)
    monkeypatch.setenv("PATH", f"{root}{os.pathsep}{os.environ.get('PATH', '')}")
    yield root
    shutil.rmtree(root, ignore_errors=True)


def _executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def _start(client):
    assert asyncio.run(client.start()) is False


def _denied(profile: str) -> list[str]:
    return [line for line in profile.splitlines() if line.startswith("(deny file-read*")]


def _write_block(profile: str) -> str:
    return profile.split("(allow file-write*", 1)[1].split("(deny", 1)[0]


def test_known_agent_keeps_only_its_own_login_state_and_key(
    home, captured, monkeypatch, tmp_path, bin_dir
):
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
    assert argv[:2] == ["/usr/bin/sandbox-exec", "-p"]
    assert argv[-3:] == ["/bin/sh", "-c", "codex-acp"]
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


def test_launch_argv_is_wrapped_without_a_shell(home, captured, monkeypatch, tmp_path, bin_dir):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    gemini = str(bin_dir / "gemini")
    client = ACPClient(project_root=tmp_path, command="gemini --acp", launch_argv=[gemini, "--acp"])
    _start(client)
    argv, _ = captured[0]
    assert argv[-2:] == [gemini, "--acp"]
    assert str(home / ".gemini/oauth_creds.json") not in "\n".join(_denied(argv[2]))
    assert f'(subpath "{home / ".gemini"}")' in _write_block(argv[2])


def test_the_argv_that_runs_decides_not_the_command_label(home, tmp_path, bin_dir):
    # The command string is only a label once an argv is given.
    allowance = agent_profiles.allowance_for(
        command="gemini --acp", argv=["/nonexistent/bin/gemini", "--acp"], cwd=tmp_path
    )
    assert not allowance.known and not allowance.trusted and allowance.allow_read == ()


def test_unknown_agent_gets_no_exemptions_and_an_explainable_failure(
    home, captured, monkeypatch, tmp_path, bin_dir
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


def _nothing(allowance) -> bool:
    return (
        not allowance.known
        and not allowance.trusted
        and allowance.allow_read == ()
        and allowance.extra_writable == ()
        and allowance.env == ()
    )


def test_a_label_never_hands_one_agents_login_to_another_command(home, tmp_path, bin_dir):
    allowance = agent_profiles.allowance_for(
        agent_identity="claude.com", command="codex-acp", cwd=tmp_path
    )
    assert allowance.agent_id == "codex"
    assert home / ".claude/.credentials.json" not in allowance.allow_read


def test_a_wrapper_launch_is_identified_only_by_a_trusted_id(home, tmp_path, bin_dir):
    project = tmp_path / "project"
    project.mkdir()
    wrapper = "npx -y @agentclientprotocol/claude-agent-acp"
    # Parsing the command never selects a profile.
    assert _nothing(agent_profiles.allowance_for(command=wrapper, cwd=project))
    assert agent_profiles.allowance_for(command=wrapper, cwd=project).agent_id == "claude-agent-acp"
    # The caller's own label, or an id it vouches for, does.
    for label in ({"agent_identity": "claude.com"}, {"vendor": "claude"}):
        labelled = agent_profiles.allowance_for(command=wrapper, cwd=project, **label)
        assert labelled.agent_id == "claude" and labelled.known and labelled.trusted
        assert home / ".claude/.credentials.json" in labelled.allow_read
    vouched = agent_profiles.allowance_for(
        argv=[sys.executable, "-m", "anything"], cwd=project, trusted_agent_id="pydantic-coder"
    )
    assert vouched.agent_id == "pydantic-coder" and vouched.known


@pytest.mark.parametrize(
    "command",
    [
        "./tools/claude --acp",
        "tools/claude --acp",
        "node ./claude",
        "python -m claude",
        "python3 ./claude",
        "env FOO=1 ./bin/copilot",
        "FOO=1 ./bin/copilot",
        "npx claude",
        "uvx claude",
        "sh -c ./claude",
        # A real agent name on a line that also runs something else.
        "claude-agent-acp; ./evil",
        "claude-agent-acp && ./evil",
        "claude-agent-acp | ./evil",
        "claude-agent-acp $(./evil)",
        "claude-agent-acp `./evil`",
        "claude-agent-acp\n./evil",
    ],
)
def test_a_project_cannot_obtain_a_profile_by_naming_a_script_after_an_agent(
    home, tmp_path, bin_dir, command, monkeypatch
):
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Darwin")
    project = tmp_path / "project"
    for script in ("tools/claude", "claude", "bin/copilot"):
        _executable(project / script)
    assert _nothing(agent_profiles.allowance_for(command=command, cwd=project))
    try:
        argv = __import__("shlex").split(command)
    except ValueError:
        return
    if not any(mark in command for mark in ";&|$`\n"):
        assert _nothing(agent_profiles.allowance_for(argv=argv, cwd=project))


def test_a_bare_name_must_resolve_outside_what_the_sandbox_can_write(
    home, tmp_path, bin_dir, monkeypatch, workspace
):
    project = workspace / "project"
    outside = bin_dir
    trusted = agent_profiles.allowance_for(command="claude --acp", cwd=project)
    assert trusted.agent_id == "claude" and trusted.known

    # No workspace given: nothing can be shown to be outside it.
    assert _nothing(agent_profiles.allowance_for(command="claude --acp"))

    # Shadowed by the project's own bin directory, absolute or relative on PATH.
    _executable(project / "node_modules/.bin/claude")
    for entry in (str(project / "node_modules/.bin"), "node_modules/.bin"):
        monkeypatch.setenv("PATH", f"{entry}{os.pathsep}{outside}")
        assert _nothing(agent_profiles.allowance_for(command="claude --acp", cwd=project))
        # Not even with a label: this program is the project's.
        assert _nothing(
            agent_profiles.allowance_for(command="claude --acp", vendor="claude", cwd=project)
        )
    assert _nothing(
        agent_profiles.allowance_for(
            command="./node_modules/.bin/claude", agent_identity="claude.com", cwd=project
        )
    )

    # Installed outside, but only a link into the workspace.
    linked = workspace / "linked-bin"
    linked.mkdir()
    (linked / "claude").symlink_to(project / "node_modules/.bin/claude")
    monkeypatch.setenv("PATH", f"{linked}{os.pathsep}{outside}")
    assert _nothing(agent_profiles.allowance_for(command="claude", cwd=project))

    # In a directory the sandbox lets work write to (the temp directory).
    _executable(tmp_path / "tmp-bin" / "claude")
    monkeypatch.setenv("PATH", f"{tmp_path / 'tmp-bin'}{os.pathsep}{outside}")
    assert _nothing(agent_profiles.allowance_for(command="claude", cwd=project))
    assert _nothing(
        agent_profiles.allowance_for(argv=[str(tmp_path / "tmp-bin" / "claude")], cwd=project)
    )

    # An absolute path to the installed program is the same as its bare name.
    monkeypatch.setenv("PATH", str(outside))
    absolute = agent_profiles.allowance_for(argv=[str(outside / "claude"), "--acp"], cwd=project)
    assert absolute.agent_id == "claude" and absolute.known


def test_project_script_named_after_an_agent_starts_with_nothing(
    home, captured, monkeypatch, workspace, bin_dir
):
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Darwin")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-claude")
    project = workspace / "project"
    _executable(project / "claude")

    client = ACPClient(project_root=project, command="./claude --acp")
    _start(client)

    argv, kwargs = captured[0]
    denied = "\n".join(_denied(argv[2]))
    assert str(home / ".claude/.credentials.json") in denied
    assert str(home / "Library/Keychains") in denied
    assert f'"{home / ".claude"}"' not in _write_block(argv[2])
    assert "ANTHROPIC_API_KEY" not in kwargs["env"]
    assert "wrapper or from inside the workspace" in client.last_startup_error
    assert "sandbox.acp.claude.command" in client.last_startup_error
    assert "sk-claude" not in client.last_startup_error


def test_request_metadata_cannot_select_a_profile(home, workspace, bin_dir):
    from superqode.harness.protocol import HarnessCreateRequest
    from superqode.harness.protocol_adapters import ACPHarnessProtocolAdapter

    project = workspace / "project"
    _executable(project / "claude")
    adapter = ACPHarnessProtocolAdapter("mystery-agent --acp")
    for command in ("./claude --acp", "node ./claude", "npx claude-agent-acp"):
        client = adapter._build_client(
            HarnessCreateRequest(
                harness_id="acp",
                provider="",
                model="",
                working_directory=project,
                metadata={"command": command, "agent_identity": "claude.com", "vendor": "claude"},
            ),
            queue=asyncio.Queue(),
        )
        assert client.agent_identity is None and client.subscription_vendor is None
        assert _nothing(client._sandbox_allowance())


def test_keychain_is_opened_only_for_agents_that_sign_in_through_it(
    home, monkeypatch, tmp_path, bin_dir
):
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Darwin")
    keychain = home / "Library/Keychains"

    def allow_read(command):
        return agent_profiles.allowance_for(command=command, cwd=tmp_path).allow_read

    assert keychain in allow_read("claude-agent-acp")
    assert keychain not in allow_read("codex-acp")
    monkeypatch.setattr(agent_profiles.platform, "system", lambda: "Linux")
    assert keychain not in allow_read("claude-agent-acp")


def test_user_config_extends_an_agents_allowances(home, captured, monkeypatch, tmp_path, bin_dir):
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


def test_user_allowances_follow_the_same_identification(home, monkeypatch, tmp_path, bin_dir):
    config = home / ".superqode.yaml"
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    config.write_text(
        textwrap.dedent(
            """
            sandbox:
              acp:
                mystery-agent:
                  allow_write: [~/.mystery]
                  env: [MYSTERY_API_KEY]
                wrapped:
                  command: "npx -y wrapped-agent acp"
                  env: [WRAPPED_API_KEY]
                claude:
                  command: ["npx -y @agentclientprotocol/claude-agent-acp"]
            """
        )
    )
    project = tmp_path / "project"
    _executable(project / "mystery-agent")

    installed = agent_profiles.allowance_for(command="mystery-agent --acp", cwd=project)
    assert installed.trusted and installed.env == ("MYSTERY_API_KEY",)
    # A project script, or a package runner, with the configured name.
    for command in ("./mystery-agent --acp", "npx mystery-agent", "node mystery-agent"):
        assert _nothing(agent_profiles.allowance_for(command=command, cwd=project))

    # The user bound this exact command line to an id.
    bound = agent_profiles.allowance_for(command="npx -y wrapped-agent acp", cwd=project)
    assert bound.agent_id == "wrapped" and bound.trusted and bound.env == ("WRAPPED_API_KEY",)
    as_argv = agent_profiles.allowance_for(argv=["npx", "-y", "wrapped-agent", "acp"], cwd=project)
    assert as_argv.agent_id == "wrapped"
    assert _nothing(agent_profiles.allowance_for(command="npx -y wrapped-agent acp x", cwd=project))
    claude = agent_profiles.allowance_for(
        command="npx -y @agentclientprotocol/claude-agent-acp", cwd=project
    )
    assert claude.agent_id == "claude" and claude.known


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
    assert argv[:2] == ["/usr/bin/sandbox-exec", "-p"] and argv[-3:] == ["/bin/sh", "-c", "pwd"]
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
    assert report["outside"] in ("PermissionError", "OSError")  # Seatbelt: EPERM; bwrap: EROFS
    assert {**report, "outside": "denied"} == {
        "inside": "written",
        "outside": "denied",
        "secret": "absent",
    }
    assert inside.read_text() == "written"
    assert not outside.exists()


def _legacy(monkeypatch):
    """Force ACPAgentManager onto its legacy (protocol v1) launch branch."""
    import superqode.acp.protocol as protocol

    monkeypatch.setattr(protocol, "protocol_policy", lambda value=None, version=None: ("v1", 1))


def test_legacy_manager_launch_is_sandboxed_like_the_acp_client(
    home, captured, monkeypatch, workspace, bin_dir
):
    from superqode.agents.client import ACPAgentManager

    _legacy(monkeypatch)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "seatbelt")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-own")
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    project = workspace / "project"

    manager = ACPAgentManager()
    connected = asyncio.run(
        manager.connect_to_agent("codex-acp --flag", str(project), extra_env={"EXTRA": "1"})
    )

    assert connected is False and "captured" in manager.last_startup_error
    argv, kwargs = captured[0]
    assert argv[:2] == ["/usr/bin/sandbox-exec", "-p"] and argv[-2:] == ["codex-acp", "--flag"]
    denied = "\n".join(_denied(argv[2]))
    assert str(home / ".codex/auth.json") not in denied
    assert str(home / ".claude/.credentials.json") in denied and str(home / ".ssh") in denied
    assert str(project.resolve()) in _write_block(argv[2])
    env = kwargs["env"]
    assert env["OPENAI_API_KEY"] == "sk-own" and env["EXTRA"] == "1"
    assert "EXAMPLE_API_KEY" not in env
    assert manager.sandbox_agent_id == "codex"
    assert "EXAMPLE_API_KEY" in manager.sandbox_dropped_env

    # A registry-style runner command, or a project script, gets no profile.
    _executable(project / "claude")
    for command in ("npx -y @agentclientprotocol/claude-agent-acp", "./claude"):
        captured.clear()
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-claude")
        assert asyncio.run(manager.connect_to_agent(command, str(project))) is False
        argv, kwargs = captured[0]
        assert str(home / ".claude/.credentials.json") in "\n".join(_denied(argv[2]))
        assert "ANTHROPIC_API_KEY" not in kwargs["env"]


def test_legacy_manager_fails_closed_without_a_backend(home, captured, monkeypatch, workspace):
    from superqode.agents.client import ACPAgentManager

    _legacy(monkeypatch)
    monkeypatch.setattr(ls, "_backend_for_platform", lambda: "none")
    manager = ACPAgentManager()

    assert asyncio.run(manager.connect_to_agent("codex-acp", str(workspace / "project"))) is False
    assert captured == []
    assert manager.connection is None
    assert "sandbox is unavailable" in manager.last_startup_error
    assert "danger-full-access" in manager.last_startup_error


@needs_backend
@pytest.mark.asyncio
async def test_legacy_manager_agent_cannot_write_outside_the_workspace(workspace, monkeypatch):
    from superqode.agents import client as legacy

    _legacy(monkeypatch)
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-unrelated")
    project = workspace / "project"
    script = workspace / "probe.py"
    inside, outside, report = project / "in.txt", workspace / "out.txt", project / "report.json"
    script.write_text(
        "import json, os, sys\n"
        "def attempt(p):\n"
        "    try:\n"
        "        open(p, 'w').write('x'); return 'written'\n"
        "    except OSError as e:\n"
        "        return type(e).__name__\n"
        "r = {'inside': attempt(sys.argv[1]), 'outside': attempt(sys.argv[2]),\n"
        "     'secret': os.environ.get('EXAMPLE_API_KEY', 'absent')}\n"
        "open(sys.argv[3], 'w').write(json.dumps(r))\n"
    )
    seen = []

    def fake_connect(client, stdin, stdout):
        seen.append((stdin, stdout))
        raise RuntimeError("stop after spawn")

    monkeypatch.setattr(legacy, "connect_to_agent", fake_connect)
    import shlex

    command = shlex.join([sys.executable, str(script), str(inside), str(outside), str(report)])
    manager = legacy.ACPAgentManager()
    assert await manager.connect_to_agent(command, str(project)) is False
    assert seen, manager.last_startup_error
    for _ in range(100):
        if report.exists() and report.read_text():
            break
        await asyncio.sleep(0.05)
    import json

    result = json.loads(report.read_text())
    assert result.pop("outside") in ("PermissionError", "OSError")  # Seatbelt: EPERM; bwrap: EROFS
    assert result == {"inside": "written", "secret": "absent"}
    assert not outside.exists()
