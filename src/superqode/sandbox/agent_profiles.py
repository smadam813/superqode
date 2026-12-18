"""What a peer coding agent may reach beyond the workspace.

A peer agent (Claude Code, Codex, Gemini CLI, ...) runs under the same OS
sandbox as SuperQode's own tools. It still has to sign in, so each known agent
gets exactly three allowances and nothing else:

- its own login path is exempt from the credential deny-list,
- its own state directory is writable,
- its own key variables survive the secret-filtered environment,
- its vendor's API and sign-in hosts are added to the egress allow-list, for
  that agent's process only.

Other agents' logins, ``~/.ssh``, cloud credentials and unrelated API keys
stay out of reach. An agent that is not in the table gets no allowance at all.

Which agent a launch is, is never read off a name the project could choose. A
launch is identified only by:

- its program, when that is a bare name ``PATH`` resolves (or an absolute path)
  to a file outside the workspace and every sandbox-writable directory, on a
  command line with no shell syntax; or
- an id the caller vouches for, taken from SuperQode's bundled or user-level
  agent definitions (never from a project file, request metadata or a registry
  entry); or
- an exact command line the user bound to an id in ``~/.superqode.yaml``.

``./tools/claude``, ``node ./claude``, ``python -m claude``, ``npx claude`` and
``env X=1 claude`` therefore identify nothing by themselves.

The user can add to (never remove from) any agent's allowances in
``~/.superqode.yaml``::

    sandbox:
      acp:
        my-agent:                 # the id named in the startup message
          allow_read: [~/.my-agent/auth.json]
          allow_write: [~/.my-agent]
          env: [MY_AGENT_API_KEY]
          hosts: [api.my-agent.example]   # egress allow-list entries
          # Only needed for a wrapper launch, which is otherwise unidentified:
          command: "npx -y my-agent acp"

``allow_read`` only lifts a deny-list entry when it names that entry exactly
(for example ``~/.config/gh``, not a file inside it).
"""

from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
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
    #: Egress allow-list entries this agent needs: its vendor's API and
    #: sign-in hosts. An entry covers the host and its subdomains.
    hosts: tuple[str, ...] = ()
    #: The agent wraps its own commands in Seatbelt on macOS, which refuses a
    #: second profile inside the one SuperQode starts the agent in.
    own_seatbelt: bool = False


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
        # platform.claude.com refreshes the token of every sign-in;
        # console.anthropic.com is its name in older releases.
        hosts=("api.anthropic.com", "claude.ai", "platform.claude.com", "console.anthropic.com"),
    ),
    AgentProfile(
        "codex",
        commands=("codex-acp", "codex"),
        identities=("codex.openai.com",),
        login_paths=(".codex/auth.json",),
        state_paths=(".codex",),
        env=("OPENAI_API_KEY", "CODEX_API_KEY"),
        hosts=("api.openai.com", "chatgpt.com", "auth.openai.com"),
        own_seatbelt=True,
    ),
    AgentProfile(
        "gemini",
        commands=("gemini",),
        identities=("geminicli.com",),
        login_paths=(".gemini/oauth_creds.json",),
        state_paths=(".gemini",),
        env=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        hosts=(
            "generativelanguage.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
        ),
    ),
    AgentProfile(
        "grok",
        commands=("grok",),
        identities=("x.ai",),
        login_paths=(".grok/auth.json",),
        state_paths=(".grok",),
        env=("XAI_API_KEY", "GROK_CODE_XAI_API_KEY"),
        hosts=("api.x.ai",),
    ),
    AgentProfile(
        "copilot",
        commands=("copilot",),
        identities=("copilot.github.com",),
        login_paths=(".config/github-copilot",),
        state_paths=(".copilot",),
        env=("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
        keychain=True,
        # Each plan has its own API host below githubcopilot.com
        # (api.individual, api.business, api.enterprise).
        hosts=("githubcopilot.com", "api.github.com", "github.com"),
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
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "pwsh", "powershell"})
# A shell line with any of these is more than one plain command.
_SHELL_SYNTAX = re.compile(r"[;&|<>()$`\\\n\r{}*?\[\]~!#]")


@dataclass(frozen=True)
class AgentAllowance:
    """The resolved allowances for one agent launch."""

    agent_id: str
    known: bool
    allow_read: tuple[Path, ...] = ()
    extra_writable: tuple[Path, ...] = ()
    env: tuple[str, ...] = ()
    #: Egress allow-list entries for this launch only (vendor API and sign-in
    #: hosts, plus the user's ``sandbox.acp.<id>.hosts``).
    hosts: tuple[str, ...] = ()
    #: False when the launch could not be identified (a wrapper, or a program
    #: inside the workspace). ``agent_id`` is then only a display name and no
    #: allowance, bundled or user-configured, was applied.
    trusted: bool = True
    #: See :attr:`AgentProfile.own_seatbelt`.
    own_seatbelt: bool = False

    def config_hint(self) -> str:
        """How the user widens this agent's allowances."""
        if not self.agent_id:
            return "the sandbox section of ~/.superqode.yaml"
        hint = (
            f"sandbox.acp.{self.agent_id}.allow_read / allow_write / env / hosts "
            "in ~/.superqode.yaml"
        )
        if not self.trusted:
            hint += (
                f", together with sandbox.acp.{self.agent_id}.command set to the exact "
                "launch command (a wrapper or in-project launch is not identified by its name)"
            )
        return hint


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
    """A display name for the program a command line launches.

    The executable's base name, skipping leading ``NAME=value`` assignments. A
    package runner (``npx -y pkg acp``) is named by its package. This is a
    label for messages only: it never selects a profile or a user allowance.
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


def _is_launcher(name: str) -> bool:
    stem = name[:-4] if name.lower().endswith((".exe", ".cmd", ".bat")) else name
    return stem in _RUNNERS or stem in _SHELLS or bool(_PYTHON.fullmatch(stem))


def _launch(
    command: str | Sequence[str] | None, argv: Sequence[str] | None
) -> str | Sequence[str] | None:
    """What actually runs: the argv when there is one, else the shell line."""
    return argv if argv else command


def _program(launch: str | Sequence[str] | None) -> str:
    """The first word of a launch when it plainly is the program, else ''."""
    if not launch:
        return ""
    if isinstance(launch, str):
        if _SHELL_SYNTAX.search(launch):
            return ""
        try:
            words = shlex.split(launch)
        except ValueError:
            return ""
    else:
        words = [str(part) for part in launch]
    word = words[0] if words else ""
    return "" if "=" in word else word


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _locate(program: str, cwd: Path) -> Path | None:
    """Where *program* would be executed from, for a process started in *cwd*."""
    if not program:
        return None
    if os.sep in program or (os.altsep and os.altsep in program):
        path = Path(program).expanduser()
        return path if path.is_absolute() else cwd / path
    # Relative PATH entries are searched from the child's directory.
    entries = [
        entry if os.path.isabs(entry) else str(cwd / (entry or "."))
        for entry in os.environ.get("PATH", os.defpath).split(os.pathsep)
    ]
    found = shutil.which(program, path=os.pathsep.join(entries))
    return Path(found) if found else None


def _confined_roots(cwd: Path) -> tuple[Path, ...]:
    """Everything sandboxed work can write: a program there proves nothing."""
    roots = [cwd, *_policy.writable_roots(cwd)]
    resolved = []
    for root in roots:
        resolved.append(Path(root))
        try:
            resolved.append(Path(root).resolve())
        except OSError:
            pass
    return tuple(dict.fromkeys(resolved))


def _inside_confinement(located: Path, cwd: Path) -> bool:
    """True when the file, or what it links to, is writable by sandboxed work."""
    candidates = [located]
    try:
        candidates.append(located.resolve())
    except OSError:
        return True
    try:
        roots = _confined_roots(cwd)
    except Exception:  # noqa: BLE001 - an unreadable policy identifies nothing
        return True
    return any(_is_within(candidate, root) for candidate in candidates for root in roots)


def trusted_program(
    command: str | Sequence[str] | None = None,
    argv: Sequence[str] | None = None,
    *,
    cwd: Path | str | None = None,
) -> str:
    """The launch's program name when its location identifies it, else ''.

    That needs a workspace (*cwd*), a plain command, and a program that is a
    bare name or an absolute path resolving to an existing file outside the
    workspace and outside every directory the sandbox lets work write to.
    """
    if cwd is None:
        return ""
    try:
        workspace = Path(cwd).expanduser().resolve()
    except OSError:
        return ""
    program = _program(_launch(command, argv))
    has_separator = os.sep in program or bool(os.altsep and os.altsep in program)
    if not program or (has_separator and not Path(program).is_absolute()):
        return ""
    located = _locate(program, workspace)
    if located is None or not located.is_file() or _inside_confinement(located, workspace):
        return ""
    return os.path.basename(program)


def _runs_from_workspace(
    command: str | Sequence[str] | None, argv: Sequence[str] | None, cwd: Path | str | None
) -> bool:
    """True when the launch's own program is a file sandboxed work can write."""
    if cwd is None:
        return False
    try:
        workspace = Path(cwd).expanduser().resolve()
    except OSError:
        return False
    located = _locate(_program(_launch(command, argv)), workspace)
    return located is not None and _inside_confinement(located, workspace)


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


def _user_agents() -> Mapping[str, Any]:
    """``sandbox.acp`` from the user's own config. Never a project file."""
    try:
        section = _policy._sandbox_section(_policy._user_config_path())
    except Exception:  # noqa: BLE001 - an unreadable config grants nothing
        return {}
    agents = section.get("acp")
    return agents if isinstance(agents, Mapping) else {}


def _user_bound_id(command: str | Sequence[str] | None, argv: Sequence[str] | None) -> str:
    """The id the user bound this exact command line to, if any."""
    words = _words(_launch(command, argv))
    if not words:
        return ""
    for agent_id, entry in _user_agents().items():
        if not isinstance(entry, Mapping):
            continue
        for bound in _policy._strings(entry.get("command")):
            if _words(bound) == words:
                return str(agent_id)
    return ""


def _identify(
    *,
    agent_identity: str | None,
    vendor: str | None,
    command: str | Sequence[str] | None,
    argv: Sequence[str] | None,
    cwd: Path | str | None,
    trusted_agent_id: str | None,
) -> tuple[AgentProfile | None, str, bool]:
    """``(profile, agent_id, trusted)`` for a launch."""
    # SuperQode built this launch itself, or the user bound this exact line.
    vouched = (trusted_agent_id or "").strip() or _user_bound_id(command, argv)
    if vouched:
        profile = _label_profile(vouched)
        return profile, profile.agent_id if profile else vouched, True
    # The program that actually runs decides, when its location identifies it.
    program = trusted_program(command, argv, cwd=cwd)
    profile = _BY_COMMAND.get(program)
    if profile is not None:
        return profile, profile.agent_id, True
    # The caller's own label for the connection, for a wrapper launch. It is
    # not honoured for a program that lives where sandboxed work can write.
    if not _runs_from_workspace(command, argv, cwd):
        for label in (agent_identity, vendor):
            profile = _label_profile(label)
            if profile is not None:
                return profile, profile.agent_id, True
    # An unknown agent the user may have configured under its own name. A
    # launcher's name (npx, python, sh) identifies nothing about what it runs.
    if program and not _is_launcher(program):
        return None, program, True
    return None, command_agent_id(_launch(command, argv)), False


def resolve_profile(
    *,
    agent_identity: str | None = None,
    vendor: str | None = None,
    command: str | Sequence[str] | None = None,
    argv: Sequence[str] | None = None,
    cwd: Path | str | None = None,
    trusted_agent_id: str | None = None,
) -> AgentProfile | None:
    """The bundled profile for this launch, or None for an unknown agent.

    *cwd* is the workspace the agent starts in; without it no program is
    identified by location. *agent_identity*, *vendor* and *trusted_agent_id*
    must come from SuperQode's bundled or user-level agent definitions: never
    pass a string a project file, a request or a registry entry controls.
    *trusted_agent_id* additionally asserts that SuperQode built the command
    itself.
    """
    return _identify(
        agent_identity=agent_identity,
        vendor=vendor,
        command=command,
        argv=argv,
        cwd=cwd,
        trusted_agent_id=trusted_agent_id,
    )[0]


def _home_paths(names: Sequence[str]) -> list[Path]:
    home = Path.home()
    return [home / name for name in names]


def _user_section(agent_id: str) -> Mapping[str, Any]:
    """``sandbox.acp.<agent_id>`` from the user's own config. Never a project file."""
    if not agent_id:
        return {}
    entry = _user_agents().get(agent_id)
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
    cwd: Path | str | None = None,
    trusted_agent_id: str | None = None,
) -> AgentAllowance:
    """Resolve what this agent launch may reach beyond the workspace.

    See :func:`resolve_profile` for what the arguments must be. An
    unidentified launch gets nothing, not even the user's own additions.
    """
    profile, agent_id, trusted = _identify(
        agent_identity=agent_identity,
        vendor=vendor,
        command=command,
        argv=argv,
        cwd=cwd,
        trusted_agent_id=trusted_agent_id,
    )
    allow_read: list[Path] = []
    writable: list[Path] = []
    env: list[str] = []
    hosts: list[str] = []
    if profile is not None:
        allow_read += _home_paths(profile.login_paths)
        writable += _home_paths(profile.state_paths)
        env += profile.env
        hosts += profile.hosts
        if profile.keychain and platform.system() == "Darwin":
            keychain = Path.home() / KEYCHAIN_PATH
            allow_read.append(keychain)
            writable.append(keychain)
    user = _user_section(agent_id) if trusted else {}
    allow_read += _user_paths(user.get("allow_read"))
    writable += _user_paths(user.get("allow_write"))
    env += [name for name in _policy._strings(user.get("env")) if name.strip()]
    hosts += [host.strip().lower() for host in _policy._strings(user.get("hosts")) if host.strip()]
    return AgentAllowance(
        agent_id=agent_id,
        known=profile is not None,
        allow_read=tuple(dict.fromkeys(allow_read)),
        extra_writable=tuple(dict.fromkeys(writable)),
        env=tuple(dict.fromkeys(env)),
        hosts=tuple(dict.fromkeys(hosts)),
        trusted=trusted,
        own_seatbelt=profile is not None and profile.own_seatbelt,
    )


def nested_sandbox_notice(allowance: AgentAllowance, cwd: Path | str) -> str:
    """What to tell the user when this agent's own sandbox cannot start, or ""."""
    if not allowance.own_seatbelt or platform.system() != "Darwin":
        return ""
    if not _policy.resolve_policy(cwd).confined:
        return ""
    agent = allowance.agent_id
    return (
        f"[sandbox] '{agent}' puts its own macOS sandbox around each command, and macOS does "
        "not allow that inside the one SuperQode runs it in. If its commands fail with "
        "'sandbox_apply: Operation not permitted', turn off the agent's own sandbox for this "
        "connection; SuperQode's still applies. See Peer agents in the safety documentation."
    )


def confined_agent_env(
    allowance: AgentAllowance, env: Mapping[str, str]
) -> tuple[dict[str, str], list[str]]:
    """The secret-filtered environment for an agent, keeping its own keys.

    Returns the environment and the names (never values) that were withheld.
    """
    from .spawn import spawn_env

    own_keys = {name: env[name] for name in allowance.env if name in env}
    filtered = spawn_env(env, extra=own_keys) or dict(env)
    return filtered, sorted(set(env) - set(filtered))


__all__ = [
    "AGENT_PROFILES",
    "AgentAllowance",
    "AgentProfile",
    "allowance_for",
    "command_agent_id",
    "confined_agent_env",
    "nested_sandbox_notice",
    "resolve_profile",
    "trusted_program",
]
