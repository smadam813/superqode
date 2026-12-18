"""What a peer coding agent may reach beyond the workspace.

A peer agent (Claude Code, Codex, Gemini CLI, ...) runs under the same OS
sandbox as SuperQode's own tools. It still has to sign in, so each known agent
gets exactly three allowances and nothing else:

- its own login path is exempt from the credential deny-list,
- its own state directory is writable,
- its own key variables survive the secret-filtered environment.

Other agents' logins, ``~/.ssh``, cloud credentials and unrelated API keys
stay out of reach. An agent that is not in the table gets no allowance at all.
The user can add to (never remove from) any agent's allowances in
``~/.superqode.yaml``::

    sandbox:
      acp:
        my-agent:                 # the id named in the startup message
          allow_read: [~/.my-agent/auth.json]
          allow_write: [~/.my-agent]
          env: [MY_AGENT_API_KEY]

``allow_read`` only lifts a deny-list entry when it names that entry exactly
(for example ``~/.config/gh``, not a file inside it).
"""

from __future__ import annotations

import os
import platform
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import policy as _policy

#: macOS login keychain directory, relative to home. Agents that keep their
#: login there cannot sign in while it is deny-listed.
KEYCHAIN_PATH = "Library/Keychains"


@dataclass(frozen=True)
class AgentProfile:
    """Allowances for one bundled agent. Paths are relative to the home directory."""

    agent_id: str
    #: Executable names that launch this agent.
    commands: tuple[str, ...]
    #: ``identity`` values from ``agents/data/*.toml``.
    identities: tuple[str, ...] = ()
    #: Deny-list entries that are this agent's own login.
    login_paths: tuple[str, ...] = ()
    #: Directories (or single files) the agent keeps its own state in.
    state_paths: tuple[str, ...] = ()
    #: Environment variables that carry this agent's own key.
    env: tuple[str, ...] = ()
    #: The agent stores its login in the macOS login keychain.
    keychain: bool = False


# Identities, short names and commands come from ``agents/data/*.toml``. Key
# variables come from the ``api_key_env_vars`` those files declare where they
# do, otherwise from ``providers/subscription_env.VENDOR_API_KEY_ENVS``. Login
# paths are the matching entries of ``secret_paths.AGENT_CREDENTIAL_PATHS``.
AGENT_PROFILES: tuple[AgentProfile, ...] = (
    AgentProfile(
        "claude",
        commands=("claude-agent-acp", "claude-code-acp", "claude"),
        identities=("claude.com",),
        login_paths=(".claude/.credentials.json",),
        state_paths=(".claude", ".claude.json"),
        env=("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"),
        keychain=True,
    ),
    AgentProfile(
        "codex",
        commands=("codex-acp", "codex"),
        identities=("codex.openai.com",),
        login_paths=(".codex/auth.json",),
        state_paths=(".codex",),
        env=("OPENAI_API_KEY", "CODEX_API_KEY"),
    ),
    AgentProfile(
        "gemini",
        commands=("gemini",),
        identities=("geminicli.com",),
        login_paths=(".gemini/oauth_creds.json",),
        state_paths=(".gemini",),
        env=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    AgentProfile(
        "grok",
        commands=("grok",),
        identities=("x.ai",),
        login_paths=(".grok/auth.json",),
        state_paths=(".grok",),
        env=("XAI_API_KEY", "GROK_CODE_XAI_API_KEY"),
    ),
    AgentProfile(
        "copilot",
        commands=("copilot",),
        identities=("copilot.github.com",),
        login_paths=(".config/github-copilot",),
        state_paths=(".copilot",),
        env=("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
        keychain=True,
    ),
    AgentProfile(
        "opencode",
        commands=("opencode",),
        identities=("opencode.ai",),
        # Its auth.json lives in its own data directory, which is not deny-listed.
        state_paths=(".local/share/opencode", ".local/state/opencode", ".config/opencode"),
    ),
    AgentProfile(
        "qwen",
        commands=("qwen",),
        identities=("qwenlm.github.io",),
        state_paths=(".qwen",),
        env=("DASHSCOPE_API_KEY", "QWEN_API_KEY"),
    ),
    AgentProfile(
        "cursor",
        commands=("cursor-agent",),
        identities=("cursor.com",),
        state_paths=(".cursor",),
        env=("CURSOR_API_KEY",),
    ),
    AgentProfile(
        "droid",
        commands=("droid",),
        identities=("factory.ai",),
        state_paths=(".factory",),
        env=("FACTORY_API_KEY",),
    ),
    # SuperQode's own engine: its key store is SuperQode's.
    AgentProfile(
        "pydantic-coder",
        commands=("superqode-pydantic-coder",),
        identities=("pydantic-coder.superqode.dev",),
        login_paths=(".superqode/auth.json",),
        state_paths=(".superqode",),
    ),
)

_BY_COMMAND = {name: profile for profile in AGENT_PROFILES for name in profile.commands}
_BY_IDENTITY = {name: profile for profile in AGENT_PROFILES for name in profile.identities}
_BY_ID = {profile.agent_id: profile for profile in AGENT_PROFILES}

# Launchers that run another program: the agent is named by a later word.
_RUNNERS = frozenset({"npx", "bunx", "pnpx", "uvx", "env", "node", "bun", "deno"})
_PYTHON = re.compile(r"python[0-9.]*")


@dataclass(frozen=True)
class AgentAllowance:
    """The resolved allowances for one agent launch."""

    agent_id: str
    known: bool
    allow_read: tuple[Path, ...] = ()
    extra_writable: tuple[Path, ...] = ()
    env: tuple[str, ...] = ()

    def config_hint(self) -> str:
        """How the user widens this agent's allowances."""
        return (
            f"sandbox.acp.{self.agent_id}.allow_read / allow_write / env in ~/.superqode.yaml"
            if self.agent_id
            else "the sandbox section of ~/.superqode.yaml"
        )


def _words(command: str | Sequence[str] | None) -> list[str]:
    if not command:
        return []
    if isinstance(command, str):
        try:
            return shlex.split(command)
        except ValueError:
            return command.split()
    return [str(part) for part in command]


def command_agent_id(command: str | Sequence[str] | None) -> str:
    """A stable id for the program a command line launches.

    The executable's base name, skipping leading ``NAME=value`` assignments. A
    package runner (``npx -y pkg acp``) is named by its package.
    """
    words = [word for word in _words(command) if word]
    while words and "=" in words[0] and not words[0].startswith(("/", ".")):
        words.pop(0)
    if not words:
        return ""
    name = os.path.basename(words[0])
    if name in _RUNNERS or _PYTHON.fullmatch(name):
        for word in words[1:]:
            if word.startswith("-") or "=" in word:
                continue
            package = word.rsplit("@", 1)[0] if "@" in word[1:] else word
            return os.path.basename(package) or name
    return name


def _label_profile(label: str | None) -> AgentProfile | None:
    key = (label or "").strip().lower()
    if not key:
        return None
    for suffix in ("", "-cli", "-acp", "-sdk", "-code"):
        if suffix and not key.endswith(suffix):
            continue
        base = key[: len(key) - len(suffix)] if suffix else key
        profile = _BY_IDENTITY.get(base) or _BY_ID.get(base)
        if profile is not None:
            return profile
    return None


def resolve_profile(
    *,
    agent_identity: str | None = None,
    vendor: str | None = None,
    command: str | Sequence[str] | None = None,
    argv: Sequence[str] | None = None,
) -> AgentProfile | None:
    """The bundled profile for this launch, or None for an unknown agent.

    A command that names a known executable decides: the allowances belong to
    the program that actually runs. The host's own label for the connection
    (its agent identity or subscription vendor) is used only when the command
    is not recognised, for example a wrapper script.
    """
    for candidate in (command, argv):
        profile = _BY_COMMAND.get(command_agent_id(candidate))
        if profile is not None:
            return profile
    for label in (agent_identity, vendor):
        profile = _label_profile(label)
        if profile is not None:
            return profile
    return None


def _home_paths(names: Sequence[str]) -> list[Path]:
    home = Path.home()
    return [home / name for name in names]


def _user_section(agent_id: str) -> Mapping[str, Any]:
    """``sandbox.acp.<agent_id>`` from the user's own config. Never a project file."""
    if not agent_id:
        return {}
    try:
        section = _policy._sandbox_section(_policy._user_config_path())
    except Exception:  # noqa: BLE001 - an unreadable config grants nothing
        return {}
    agents = section.get("acp")
    if not isinstance(agents, Mapping):
        return {}
    entry = agents.get(agent_id)
    return entry if isinstance(entry, Mapping) else {}


def _user_paths(values: Any) -> list[Path]:
    out: list[Path] = []
    for raw in _policy._strings(values):
        path = _policy._expand(raw)
        if path.is_absolute():
            out.append(path)
    return out


def allowance_for(
    *,
    agent_identity: str | None = None,
    vendor: str | None = None,
    command: str | Sequence[str] | None = None,
    argv: Sequence[str] | None = None,
) -> AgentAllowance:
    """Resolve what this agent launch may reach beyond the workspace."""
    profile = resolve_profile(
        agent_identity=agent_identity, vendor=vendor, command=command, argv=argv
    )
    agent_id = profile.agent_id if profile else command_agent_id(command) or command_agent_id(argv)
    allow_read: list[Path] = []
    writable: list[Path] = []
    env: list[str] = []
    if profile is not None:
        allow_read += _home_paths(profile.login_paths)
        writable += _home_paths(profile.state_paths)
        env += profile.env
        if profile.keychain and platform.system() == "Darwin":
            keychain = Path.home() / KEYCHAIN_PATH
            allow_read.append(keychain)
            writable.append(keychain)
    user = _user_section(agent_id)
    allow_read += _user_paths(user.get("allow_read"))
    writable += _user_paths(user.get("allow_write"))
    env += [name for name in _policy._strings(user.get("env")) if name.strip()]
    return AgentAllowance(
        agent_id=agent_id,
        known=profile is not None,
        allow_read=tuple(dict.fromkeys(allow_read)),
        extra_writable=tuple(dict.fromkeys(writable)),
        env=tuple(dict.fromkeys(env)),
    )


__all__ = [
    "AGENT_PROFILES",
    "AgentAllowance",
    "AgentProfile",
    "allowance_for",
    "command_agent_id",
    "resolve_profile",
]
