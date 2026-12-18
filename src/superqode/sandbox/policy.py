"""The isolation policy for model-initiated work.

One object answers "what may the agent's tools touch?" for every enforcement
point: the OS sandbox profiles (``local_sandbox``), the spawn helpers
(``spawn``) and the in-process file tools (``confine_read`` / ``confine_write``).

Resolution, strongest first:

1. A session choice made by the user (``--sandbox`` flag, ``:sandbox``).
2. ``SUPERQODE_SANDBOX`` in the environment.
3. ``sandbox:`` in the user's ``~/.superqode.yaml``.
4. The default, ``workspace-write``.

Project sources (``superqode.yaml`` in the working directory, the governance
bundle) are not trusted to loosen that result. They may only tighten the mode
and add denied paths.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .secret_paths import default_secret_paths

MODE_OFF = "off"
MODE_WORKSPACE_WRITE = "workspace-write"
MODE_READ_ONLY = "read-only"
MODE_DANGER = "danger-full-access"
DEFAULT_MODE = MODE_WORKSPACE_WRITE

VALID_MODES = frozenset({MODE_OFF, MODE_WORKSPACE_WRITE, MODE_READ_ONLY, MODE_DANGER})
_UNCONFINED = frozenset({MODE_OFF, MODE_DANGER})
# Higher is stricter. Project sources can only move the mode up.
_STRICTNESS = {MODE_OFF: 0, MODE_DANGER: 0, MODE_WORKSPACE_WRITE: 1, MODE_READ_ONLY: 2}

MODE_ENV = "SUPERQODE_SANDBOX"

#: Package-manager caches that stay writable in ``workspace-write`` so installs
#: and builds work. Relative to the home directory.
DEFAULT_CACHE_ROOTS = (
    ".cache",
    ".npm",
    "Library/Caches",
    ".cargo/registry",
    ".cargo/git",
    "go/pkg",
)

_TEMP_ROOTS = ("/tmp", "/private/tmp", "/private/var/folders", "/var/tmp")


class SandboxViolation(PermissionError):
    """A tool tried to touch a path the isolation policy does not allow."""


class SandboxUnavailable(RuntimeError):
    """The policy requires an OS sandbox and this host cannot provide one."""


@dataclass(frozen=True)
class IsolationPolicy:
    """Resolved isolation settings for one working directory."""

    mode: str = DEFAULT_MODE
    deny_read: tuple[Path, ...] = ()
    allow_write: tuple[Path, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    source: str = "default"

    @property
    def confined(self) -> bool:
        return self.mode not in _UNCONFINED

    @property
    def allow_network(self) -> bool:
        """Direct network access. ``read-only`` denies it."""
        return self.mode != MODE_READ_ONLY

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "source": self.source,
            "confined": self.confined,
            "deny_read": [str(path) for path in self.deny_read],
            "allow_write": [str(path) for path in self.allow_write],
            "allowed_hosts": list(self.allowed_hosts),
        }


@dataclass
class _Session:
    mode: str | None = None
    allow_write: list[Path] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)


_session = _Session()


def normalize_mode(value: Any) -> str | None:
    """A valid mode name, or None when *value* is not one."""
    mode = str(value or "").strip().lower()
    return mode if mode in VALID_MODES else None


def set_session_mode(mode: str | None) -> None:
    """Record the user's explicit choice for this process (flag or ``:sandbox``).

    Passing None clears it. Only user-facing controls may call this; nothing
    reachable from a model tool call should.
    """
    if mode is None:
        _session.mode = None
        return
    normalized = normalize_mode(mode)
    if normalized is None:
        raise ValueError(
            f"Unknown sandbox mode {mode!r}. Use one of: {', '.join(sorted(VALID_MODES))}"
        )
    _session.mode = normalized


def session_mode() -> str | None:
    return _session.mode


def allow_host_for_session(host: str) -> None:
    """Add *host* to the egress allow-list for this process (user approval)."""
    host = host.strip().lower()
    if host and host not in _session.allowed_hosts:
        _session.allowed_hosts.append(host)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Iterable):
        return tuple(str(item) for item in value if isinstance(item, (str, os.PathLike)))
    return ()


def _load_yaml(path: Path) -> Mapping[str, Any]:
    try:
        import yaml

        with path.open("r", encoding="utf-8") as handle:
            return _mapping(yaml.safe_load(handle))
    except Exception:
        return {}


def _sandbox_section(path: Path) -> Mapping[str, Any]:
    section = _load_yaml(path).get("sandbox")
    # ``sandbox: read-only`` is accepted as shorthand for ``sandbox: {mode: read-only}``.
    if isinstance(section, str):
        return {"mode": section}
    return _mapping(section)


def _user_config_path() -> Path:
    return Path.home() / ".superqode.yaml"


def _expand(raw: Path | str) -> Path:
    """Expand a leading ``~`` against :meth:`Path.home`."""
    text = str(raw)
    if text == "~":
        return Path.home()
    if text.startswith("~/"):
        return Path.home() / text[2:]
    return Path(text)


def _paths(values: Iterable[str], base: Path) -> tuple[Path, ...]:
    out: list[Path] = []
    for raw in values:
        path = _expand(raw)
        if not path.is_absolute():
            path = base / path
        out.append(path)
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved != path:
            out.append(resolved)
    return tuple(dict.fromkeys(out))


def _governance_mode() -> str | None:
    try:
        from superqode.governance import active_governance

        bundle = active_governance()
    except Exception:
        return None
    return normalize_mode(getattr(bundle, "sandbox", "")) if bundle is not None else None


def _tighten(current: str, candidate: str | None) -> str:
    if candidate is None:
        return current
    return candidate if _STRICTNESS[candidate] > _STRICTNESS[current] else current


def resolve_policy(cwd: Path | str | None = None) -> IsolationPolicy:
    """Resolve the policy that applies to work in *cwd* (default: process cwd)."""
    workspace = Path(cwd) if cwd is not None else Path.cwd()
    home = Path.home()
    user = _sandbox_section(_user_config_path())

    env_mode = os.environ.get(MODE_ENV)
    if _session.mode is not None:
        mode, source = _session.mode, "session"
    elif env_mode is not None and normalize_mode(env_mode) is not None:
        mode, source = normalize_mode(env_mode), "environment"
    elif normalize_mode(user.get("mode")) is not None:
        mode, source = normalize_mode(user.get("mode")), "user-config"
    else:
        mode, source = DEFAULT_MODE, "default"

    deny = list(default_secret_paths(home))
    deny += _paths(_strings(user.get("deny_read")), home)
    allow_write = list(_paths(_strings(user.get("allow_write")), home)) + list(_session.allow_write)
    network = _mapping(user.get("network"))
    hosts = list(_strings(network.get("allow"))) + list(_session.allowed_hosts)

    # Project-controlled sources: tighten only.
    project_file = workspace / "superqode.yaml"
    if project_file != _user_config_path() and project_file.is_file():
        project = _sandbox_section(project_file)
        tightened = _tighten(mode, normalize_mode(project.get("mode")))
        if tightened != mode:
            mode, source = tightened, "project-config"
        deny += _paths(_strings(project.get("deny_read")), workspace)
    tightened = _tighten(mode, _governance_mode())
    if tightened != mode:
        mode, source = tightened, "governance"

    # A workspace that itself lives inside a denied directory would be unusable.
    try:
        resolved_workspace = workspace.resolve()
    except OSError:
        resolved_workspace = workspace
    deny = [path for path in deny if not _is_within(resolved_workspace, path)]

    return IsolationPolicy(
        mode=mode,
        deny_read=tuple(dict.fromkeys(deny)),
        allow_write=tuple(dict.fromkeys(allow_write)),
        allowed_hosts=tuple(dict.fromkeys(host.lower() for host in hosts)),
        source=source,
    )


def current_mode() -> str:
    return resolve_policy().mode


def _is_within(path: Path, root: Path) -> bool:
    try:
        return path == root or path.is_relative_to(root)
    except (OSError, ValueError):
        return False


def temp_roots() -> tuple[Path, ...]:
    roots = [Path(root) for root in _TEMP_ROOTS]
    for raw in (os.environ.get("TMPDIR"), tempfile.gettempdir()):
        if raw:
            roots.append(Path(raw))
            try:
                roots.append(Path(raw).resolve())
            except OSError:
                pass
    return tuple(dict.fromkeys(roots))


def writable_roots(cwd: Path | str, policy: IsolationPolicy | None = None) -> tuple[Path, ...]:
    """Directories writes are confined to under *policy* for a workspace at *cwd*.

    ``read-only`` permits temp only. ``workspace-write`` adds the workspace,
    package-manager caches and the user's ``sandbox.allow_write`` entries.
    """
    policy = policy or resolve_policy(cwd)
    roots: list[Path] = []
    if policy.mode == MODE_WORKSPACE_WRITE:
        roots.append(Path(cwd).resolve())
        home = Path.home()
        roots += [home / name for name in DEFAULT_CACHE_ROOTS]
        roots += list(policy.allow_write)
    roots += list(temp_roots())
    return tuple(dict.fromkeys(roots))


def _resolved(path: Path | str, cwd: Path | str | None) -> Path:
    target = _expand(path)
    if not target.is_absolute():
        target = Path(cwd) / target if cwd is not None else Path.cwd() / target
    # Resolve symlinks so a link inside the workspace cannot point a read or
    # write at a denied location. Missing leaves are fine (strict=False).
    return target.resolve()


def confine_read(path: Path | str, cwd: Path | str | None = None) -> Path:
    """Return the resolved *path*, or raise if the policy denies reading it."""
    target = _resolved(path, cwd)
    policy = resolve_policy(cwd)
    if not policy.confined:
        return target
    for denied in policy.deny_read:
        if _is_within(target, denied):
            raise SandboxViolation(
                f"Sandbox policy denies reading {target}: it is a protected credential location."
            )
    return target


def confine_write(path: Path | str, cwd: Path | str) -> Path:
    """Return the resolved *path*, or raise if the policy denies writing it."""
    target = _resolved(path, cwd)
    policy = resolve_policy(cwd)
    if not policy.confined:
        return target
    for denied in policy.deny_read:
        if _is_within(target, denied):
            raise SandboxViolation(
                f"Sandbox policy denies writing {target}: it is a protected credential location."
            )
    for root in writable_roots(cwd, policy):
        if _is_within(target, root) or _is_within(target, _safe_resolve(root)):
            return target
    scope = "temporary directories" if policy.mode == MODE_READ_ONLY else "the workspace"
    raise SandboxViolation(
        f"Sandbox mode '{policy.mode}' confines writes to {scope}; {target} is outside it. "
        "The user can widen this with sandbox.allow_write in ~/.superqode.yaml."
    )


def _safe_resolve(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path


__all__ = [
    "DEFAULT_CACHE_ROOTS",
    "DEFAULT_MODE",
    "IsolationPolicy",
    "MODE_DANGER",
    "MODE_ENV",
    "MODE_OFF",
    "MODE_READ_ONLY",
    "MODE_WORKSPACE_WRITE",
    "SandboxUnavailable",
    "SandboxViolation",
    "VALID_MODES",
    "allow_host_for_session",
    "confine_read",
    "confine_write",
    "current_mode",
    "normalize_mode",
    "resolve_policy",
    "session_mode",
    "set_session_mode",
    "temp_roots",
    "writable_roots",
]
