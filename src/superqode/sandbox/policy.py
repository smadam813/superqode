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
from typing import Any, Callable, Iterable, Mapping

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

#: Never writable, even inside a writable root: user-level configuration that
#: SuperQode trusts (it can turn the sandbox off or start servers).
PROTECTED_WRITE_PATHS = (
    ".superqode.yaml",
    ".superqode/mcp.json",
    ".superqode/agents",
    ".superqode/superqode.yaml",
    # The second place SuperQode reads the user's own MCP servers, skills and
    # instructions from (``mcp.config.user_config_dirs``).
    ".config/superqode",
)


def protected_write_paths() -> tuple[Path, ...]:
    home = Path.home()
    paths = [home / name for name in PROTECTED_WRITE_PATHS]
    return tuple(dict.fromkeys([*paths, *(_safe_resolve(path) for path in paths)]))


def protected_write_parents() -> tuple[Path, ...]:
    """Directories between the home directory and a protected path.

    They must stay where they are: moving ``~/.superqode`` aside and putting a
    prepared directory in its place would replace the files inside it.
    """
    home = Path.home()
    parents = [
        parent
        for name in PROTECTED_WRITE_PATHS
        for parent in (home / name).parents
        if parent != home and parent.is_relative_to(home)
    ]
    ordered = sorted(dict.fromkeys(parents), key=lambda path: len(path.parts))
    return tuple(dict.fromkeys([*ordered, *(_safe_resolve(path) for path in ordered)]))


def pin_protected_paths(roots: Iterable[Path], *, files: bool = True) -> tuple[Path, ...]:
    """Create missing protected paths that sit inside a writable root.

    Their parent directories come first, on every platform: an existing
    directory can be kept in place, while a missing one could be supplied
    ready-made. With *files* (Linux) the protected paths follow. A mount can protect only what exists, so on Linux a command whose writable
    roots include the home directory could create ``~/.superqode.yaml`` and
    turn the sandbox off for the next command. An empty mapping is valid YAML
    and JSON and changes nothing. Raises when the path cannot be created,
    because the command could then create it instead.
    """
    roots = tuple(roots)
    created: list[Path] = []
    parents = protected_write_parents()
    wanted = [Path.home() / name for name in PROTECTED_WRITE_PATHS] if files else []
    for path in (*parents, *wanted):
        if path.exists() or not any(_is_within(_safe_resolve(path), root) for root in roots):
            continue
        try:
            if path not in parents and path.suffix in (".yaml", ".json"):
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as stream:
                    stream.write("{}\n")
            else:
                path.mkdir(parents=True, exist_ok=True)
        except FileExistsError as exc:
            # Another command starting at the same moment created it first,
            # which is as good. A link planted there is not.
            if path.is_symlink() or not path.is_file():
                raise SandboxUnavailable(
                    f"The sandbox cannot protect {path}, which would be writable to this "
                    f"command: something else is in its place ({exc}). The command was not run."
                ) from exc
            continue
        except OSError as exc:
            raise SandboxUnavailable(
                f"The sandbox cannot protect {path}, which would be writable to this command, "
                f"and creating it failed ({exc}). The command was not run."
            ) from exc
        created.append(path)
    return tuple(created)


def harden_host_git() -> None:
    """Stop this process's own git calls from running a workspace's fsmonitor.

    SuperQode runs ``git status`` on the host after sandboxed work. Repository
    config is write-protected inside the sandbox, but this removes the one
    setting that runs a command on a plain status, in case a repository
    arrives already hostile. Uses git's environment config, which outranks
    repository config and is inherited by every git child process.
    """
    if "GIT_CONFIG_COUNT" in os.environ:
        return
    os.environ["GIT_CONFIG_COUNT"] = "1"
    os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
    os.environ["GIT_CONFIG_VALUE_0"] = "false"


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
    #: ``sandbox.network.allow_local`` in the user's config: sandboxed commands
    #: may connect to servers on this machine's loopback (macOS; on Linux the
    #: sandbox has a private loopback either way).
    allow_local: bool = False
    #: Set when a configured mode is not one SuperQode knows. Commands and
    #: writes are then refused: guessing could be looser than what was meant.
    error: str = ""

    @property
    def confined(self) -> bool:
        return self.mode not in _UNCONFINED

    @property
    def allow_network(self) -> bool:
        """Whether sandboxed processes get any network. ``read-only`` denies it.

        In ``workspace-write`` this means allow-listed egress through the
        host proxy, not direct access.
        """
        return self.mode != MODE_READ_ONLY

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "source": self.source,
            "error": self.error,
            "confined": self.confined,
            "deny_read": [str(path) for path in self.deny_read],
            "allow_write": [str(path) for path in self.allow_write],
            "allowed_hosts": list(self.allowed_hosts),
            "allow_local": self.allow_local,
        }


@dataclass
class _Session:
    mode: str | None = None
    allow_write: list[Path] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)


_session = _Session()


def normalize_mode(value: Any) -> str | None:
    """A valid mode name, or None when *value* is not one."""
    if value is False:
        return MODE_OFF  # YAML reads an unquoted ``off`` as False.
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
    # Child ``superqode`` processes (served runs, relaunches) resolve their
    # own policy; the environment is how they learn the user's choice.
    os.environ[MODE_ENV] = normalized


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


_yaml_cache: dict[str, tuple[tuple[int, int], Mapping[str, Any]]] = {}


def _load_yaml(path: Path) -> Mapping[str, Any]:
    """Parse *path*, re-reading only when its size or mtime changes.

    The policy is resolved on every tool call, so an edit to the user's config
    takes effect at once without a YAML parse per call.
    """
    try:
        stat = path.stat()
    except OSError:
        _yaml_cache.pop(str(path), None)
        return {}
    stamp = (stat.st_mtime_ns, stat.st_size)
    cached = _yaml_cache.get(str(path))
    if cached is not None and cached[0] == stamp:
        return cached[1]
    try:
        import yaml

        with path.open("r", encoding="utf-8") as handle:
            data = _mapping(yaml.safe_load(handle))
    except Exception:
        data = {}
    _yaml_cache[str(path)] = (stamp, data)
    return data


def _sandbox_section(path: Path) -> Mapping[str, Any]:
    section = _load_yaml(path).get("sandbox")
    # ``sandbox: read-only`` is accepted as shorthand for ``sandbox: {mode: read-only}``.
    if isinstance(section, (str, bool)):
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


def _governance_mode() -> Any:
    """The governance bundle's ``sandbox`` value as written, or None."""
    try:
        from superqode.governance import active_governance

        bundle = active_governance()
    except Exception:
        return None
    return getattr(bundle, "sandbox", None) if bundle is not None else None


def _mode_error(value: Any, where: str) -> str:
    """Why *value* cannot be used as a mode, or "" when it is unset or valid."""
    if value is None or value == "" or normalize_mode(value) is not None:
        return ""
    return (
        f"Unknown sandbox mode {str(value)!r} in {where}. Nothing was run. "
        f"Use one of: {', '.join(sorted(VALID_MODES))}."
    )


def _tighten(current: str, candidate: str | None) -> str:
    if candidate is None:
        return current
    return candidate if _STRICTNESS[candidate] > _STRICTNESS[current] else current


def resolve_policy(cwd: Path | str | None = None) -> IsolationPolicy:
    """Resolve the policy that applies to work in *cwd* (default: process cwd)."""
    workspace = Path(cwd) if cwd is not None else Path.cwd()
    home = Path.home()
    user = _sandbox_section(_user_config_path())

    env_mode = os.environ.get(MODE_ENV, "").strip()
    error = ""
    if _session.mode is not None:
        mode, source = _session.mode, "session"
    elif env_mode:
        mode, source = normalize_mode(env_mode), "environment"
        error = _mode_error(env_mode, f"the {MODE_ENV} environment variable")
    elif user.get("mode") not in (None, ""):
        mode, source = normalize_mode(user["mode"]), "user-config"
        error = _mode_error(user["mode"], f"sandbox.mode in {_user_config_path()}")
    else:
        mode, source = DEFAULT_MODE, "default"
    # The strictest mode stands in for one that is not known, next to the error.
    mode = mode or MODE_READ_ONLY

    deny = list(default_secret_paths(home))
    deny += _paths(_strings(user.get("deny_read")), home)
    allow_write = list(_paths(_strings(user.get("allow_write")), home)) + list(_session.allow_write)
    network = _mapping(user.get("network"))
    hosts = list(_strings(network.get("allow"))) + list(_session.allowed_hosts)

    # Project-controlled sources: tighten only.
    project_file = workspace / "superqode.yaml"
    if project_file != _user_config_path() and project_file.is_file():
        project = _sandbox_section(project_file)
        error = error or _mode_error(project.get("mode"), f"sandbox.mode in {project_file}")
        tightened = _tighten(mode, normalize_mode(project.get("mode")))
        if tightened != mode:
            mode, source = tightened, "project-config"
        deny += _paths(_strings(project.get("deny_read")), workspace)
    governance = _governance_mode()
    error = error or _mode_error(governance, "the governance bundle's guardrails.sandbox")
    tightened = _tighten(mode, normalize_mode(governance))
    if tightened != mode:
        mode, source = tightened, "governance"

    return IsolationPolicy(
        mode=mode,
        deny_read=tuple(dict.fromkeys(deny)),
        allow_write=tuple(dict.fromkeys(allow_write)),
        allowed_hosts=tuple(dict.fromkeys(host.lower() for host in hosts)),
        source=source,
        # User config only. A project file cannot open the host's loopback.
        allow_local=network.get("allow_local") is True,
        error=error,
    )


def current_mode() -> str:
    return resolve_policy().mode


def _is_within(path: Path, root: Path) -> bool:
    try:
        return path == root or path.is_relative_to(root)
    except (OSError, ValueError):
        return False


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_dev, info.st_ino)


def _denied_by(target: Path, denied: Iterable[Path]) -> bool:
    """True when *target* is one of *denied* or inside one.

    Compared by path and by file identity. Identity catches spellings the
    string comparison misses: another letter case on a case-insensitive
    volume, or macOS's ``/System/Volumes/Data`` alias of the same directory.
    """
    denied = tuple(denied)
    if any(_is_within(target, root) for root in denied):
        return True
    identities = {identity for identity in map(_identity, denied) if identity}
    if not identities:
        return False
    for candidate in (target, *target.parents):
        if _identity(candidate) in identities:
            return True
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
        # A linked worktree, or a workspace below the repository root, keeps
        # its objects and refs outside the workspace. Commits need them.
        roots += list(git_metadata(cwd).dirs)
    roots += list(temp_roots())
    return tuple(dict.fromkeys(roots))


@dataclass(frozen=True)
class GitMetadata:
    """Git directories of the repository a workspace belongs to.

    ``dirs`` are the repository's git directories (the worktree's own and the
    shared one). ``protected`` are the files and directories inside them that
    make git run commands: repository config (``core.fsmonitor``, filters,
    ``core.sshCommand``...) and hooks. Sandboxed work may commit, but must not
    change these, because SuperQode itself runs git on the host afterwards.
    """

    dirs: tuple[Path, ...] = ()
    protected: tuple[Path, ...] = ()

    def _unpinned(self) -> tuple[Path, ...]:
        """Git directories that are not a linked worktree's own entry.

        A linked worktree's entry (the first of two) carries a real
        ``commondir``. Every other one is a repository's main git directory,
        where that file has no business pointing anywhere else.
        """
        return self.dirs[1:] if len(self.dirs) == 2 else self.dirs

    def check_untampered(self) -> None:
        """Refuse to continue when a repository's git directory has grown pointer files.

        ``commondir`` and ``gitdir`` belong only in a linked worktree's entry.
        In a main git directory a ``commondir`` redirects git to another
        directory's config. The only one accepted there is SuperQode's own
        pin, which names the directory itself (see ``pin_commondir``). macOS
        denies creating these files; this catches whatever got past on Linux
        before the next command runs.
        """
        for root in self._unpinned():
            pointer = root / "commondir"
            if (pointer.exists() or pointer.is_symlink()) and not _is_commondir_pin(pointer):
                raise SandboxViolation(_POINTER_MESSAGE.format(path=pointer))
        if len(self.dirs) == 1:
            pointer = self.dirs[0] / "gitdir"
            if pointer.exists() or pointer.is_symlink():
                raise SandboxViolation(_POINTER_MESSAGE.format(path=pointer))

    def pin_commondir(self) -> tuple[Path, ...]:
        """Occupy ``commondir`` in each main git directory. Returns files created.

        A mount can protect only what exists, so on Linux sandboxed work could
        create ``.git/commondir`` and point host-side git at a config of its
        choosing. Writing the file first, with ``.`` (this directory) as its
        content, leaves git's behaviour unchanged and gives the sandbox an
        existing file to mount read-only. The file is left in place: removing
        it would reopen the gap for any command still running.

        Never follows or replaces what is already there; ``check_untampered``
        judges that. A directory that cannot be written is skipped.
        """
        created: list[Path] = []
        roots = list(self._unpinned())
        for root in self.dirs:
            roots += submodule_git_dirs(root)
        for root in dict.fromkeys(roots):
            pointer = root / "commondir"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                handle = os.open(pointer, flags, 0o644)
            except OSError:
                continue
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(COMMONDIR_PIN + "\n")
            created.append(pointer)
        return tuple(created)

    def guards(self, target: Path, workspace: Path) -> bool:
        """True when writing *target* would create or replace a git directory.

        That is any of the repository's git directories themselves, and the
        workspace's own ``.git`` whenever it is not already a real directory:
        creating one there would hand host-side git a config of the sandboxed
        work's choosing, even inside a larger repository.
        """
        if any(target == root for root in self.dirs):
            return True
        guard = workspace_git_guard(workspace)
        return guard is not None and _is_within(target, guard)

    def protects(self, target: Path) -> bool:
        for path in self.protected:
            if _is_within(target, path):
                return True
        for root in self.dirs:
            modules = root / "modules"
            if _is_within(target, modules):
                parts = target.relative_to(modules).parts
                if "hooks" in parts or (parts and parts[-1] in _GIT_CONFIG_NAMES):
                    return True
            worktrees = root / "worktrees"
            if _is_within(target, worktrees):
                parts = target.relative_to(worktrees).parts
                if len(parts) < 2 or parts[1] in _WORKTREE_PROTECTED_NAMES:
                    return True
        return False

    def anchors(self) -> tuple[Path, ...]:
        """Existing directories that must not be moved, parents first.

        Renaming one aside and putting an edited copy in its place would step
        around the protection of the files inside it.
        """
        found: list[Path] = []
        for root in self.dirs:
            found.append(root)
            for module in submodule_git_dirs(root):
                found += [module, *(p for p in module.parents if _is_within(p, root))]
            entries = worktree_entries(root)
            if entries:
                found += [root / "worktrees", *entries]
            if (root / "modules").is_dir():
                found.append(root / "modules")
        ordered = sorted(dict.fromkeys(found), key=lambda path: (len(path.parts), str(path)))
        return tuple(path for path in ordered if path.is_dir() and not path.is_symlink())

    def worktree_files(self) -> tuple[Path, ...]:
        """Pointer and config files of the repository's existing linked worktrees.

        Only existing entries: creating a worktree inside the workspace writes
        a new one, and that stays possible.
        """
        return tuple(
            dict.fromkeys(
                entry / name
                for root in self.dirs
                for entry in worktree_entries(root)
                for name in _WORKTREE_PROTECTED_NAMES
            )
        )


#: Content of SuperQode's ``commondir`` pin: git reads it as "this directory".
COMMONDIR_PIN = "."
_POINTER_MESSAGE = (
    "{path} should not exist in this repository. It redirects git to another "
    "directory's configuration and was probably written by an earlier command. "
    "Inspect and remove it before running git here."
)


def _is_commondir_pin(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip() == COMMONDIR_PIN
    except OSError:
        return False


def submodule_git_dirs(gitdir: Path) -> list[Path]:
    """Git directories of the submodules stored under *gitdir*/modules, nested ones too.

    A git directory holds ``HEAD``, ``objects`` and ``refs`` side by side.
    Looking for ``HEAD`` alone also finds ``refs/remotes/origin/HEAD`` and
    ``logs/HEAD``, and a file written next to those is a corrupt ref to git.
    """
    found: list[Path] = []
    pending = [gitdir / "modules"]
    while pending:
        modules = pending.pop()
        try:
            children = sorted(child for child in modules.iterdir() if child.is_dir())
        except OSError:
            continue
        for child in children:
            if child.is_symlink():
                continue
            if (child / "HEAD").is_file() and (child / "objects").is_dir():
                if (child / "refs").is_dir():
                    found.append(child)
                    pending.append(child / "modules")
                    continue
            # A submodule named ``a/b`` lives at modules/a/b.
            pending.append(child)
    return found


def worktree_entries(gitdir: Path) -> list[Path]:
    """The directories of *gitdir*'s linked worktrees (``worktrees/<name>``)."""
    try:
        return sorted(
            entry
            for entry in (gitdir / "worktrees").iterdir()
            if entry.is_dir() and not entry.is_symlink()
        )
    except OSError:
        return []


_GIT_CONFIG_NAMES = ("config", "config.worktree")
_WORKTREE_PROTECTED_NAMES = ("commondir", "gitdir", "config.worktree")
# ``commondir`` and ``gitdir`` are the pointers that say where a linked
# worktree's repository lives. They decide what is writable, so sandboxed work
# must not be able to rewrite them.
_GIT_PROTECTED_NAMES = (*_GIT_CONFIG_NAMES, "hooks", "commondir", "gitdir")


def _submodule_git_dir(marker: Path, gitdir: Path) -> list[Path]:
    """The git directory of a submodule checked out at *marker*'s directory.

    Believed only when it sits under a superproject's ``modules`` directory,
    outside the workspace, and its own config names this checkout as its
    worktree. Sandboxed work can write neither.
    """
    workspace = marker.parent
    if "modules" not in gitdir.parts or _is_within(gitdir, workspace):
        return []
    try:
        text = (gitdir / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key.strip().lower() == "worktree" and value.strip():
            raw = Path(value.strip())
            target = _safe_resolve(raw if raw.is_absolute() else gitdir / raw)
            return [gitdir] if target == _safe_resolve(workspace) else []
    return []


def workspace_git_guard(workspace: Path | str) -> Path | None:
    """The workspace's ``.git`` path when sandboxed work must not write it."""
    marker = _safe_resolve(Path(workspace)) / ".git"
    if marker.is_dir() and not marker.is_symlink():
        return None
    return marker


def _linked_git_dirs(marker: Path) -> list[Path]:
    """Git directories for a linked worktree whose ``.git`` is the file *marker*.

    A ``.git`` file is one line of text inside the workspace, so sandboxed work
    can write one that points anywhere. It is believed only when the directory
    it names is a real worktree entry that points back at this exact file and
    sits under its repository's ``worktrees`` directory. Neither of those can
    be forged from inside the sandbox.
    """
    try:
        text = marker.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return []
    if not text.startswith("gitdir:"):
        return []
    raw = Path(text[len("gitdir:") :].strip())
    gitdir = _safe_resolve(raw if raw.is_absolute() else marker.parent / raw)
    try:
        back = Path((gitdir / "gitdir").read_text(encoding="utf-8").strip())
        common_raw = Path((gitdir / "commondir").read_text(encoding="utf-8").strip())
    except OSError:
        return _submodule_git_dir(marker, gitdir)
    back = _safe_resolve(back if back.is_absolute() else gitdir / back)
    if back != _safe_resolve(marker):
        return []
    common = _safe_resolve(common_raw if common_raw.is_absolute() else gitdir / common_raw)
    if gitdir.parent != common / "worktrees":
        return []
    return [gitdir, common]


def git_metadata(cwd: Path | str) -> GitMetadata:
    """Locate the git directories for the repository containing *cwd*."""
    try:
        start = Path(cwd).resolve()
    except OSError:
        return GitMetadata()
    for directory in (start, *start.parents):
        marker = directory / ".git"
        if marker.is_symlink():
            # A link is one rename away for sandboxed work; following it would
            # make wherever it points writable.
            return GitMetadata()
        if marker.is_dir():
            dirs = [marker]
        elif marker.is_file():
            dirs = _linked_git_dirs(marker)
            if not dirs:
                return GitMetadata()
        else:
            continue
        dirs = list(dict.fromkeys(dirs))
        protected = [root / name for root in dirs for name in _GIT_PROTECTED_NAMES]
        return GitMetadata(tuple(dirs), tuple(protected))
    return GitMetadata()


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
    if _denied_by(target, policy.deny_read):
        raise SandboxViolation(
            f"Sandbox policy denies reading {target}: it is a protected credential location."
        )
    return target


def read_filter(cwd: Path | str | None = None) -> Callable[[Path], bool]:
    """A predicate for files found by walking a directory the model named.

    The directory itself goes through :func:`confine_read`. This catches an
    entry inside it that resolves to a denied location, such as a symlink to a
    credential file. The policy is resolved once, not per file.
    """
    policy = resolve_policy(cwd)
    if not policy.confined:
        return lambda path: True
    denied = policy.deny_read
    identities = {identity for identity in map(_identity, denied) if identity}
    directories: dict[Path, bool] = {}

    def denied_directory(path: Path) -> bool:
        if path not in directories:
            directories[path] = _identity(path) in identities or (
                path != path.parent and denied_directory(path.parent)
            )
        return directories[path]

    def readable(path: Path) -> bool:
        try:
            target = Path(path).resolve()
        except (OSError, RuntimeError):
            return False
        if any(_is_within(target, root) for root in denied):
            return False
        return _identity(target) not in identities and not denied_directory(target.parent)

    return readable


def confine_write(
    path: Path | str, cwd: Path | str, *, extra_writable: Iterable[Path | str] = ()
) -> Path:
    """Return the resolved *path*, or raise if the policy denies writing it.

    *extra_writable* are directories the user opened besides the workspace.
    They count only in ``workspace-write``, and get the same Git protection.
    """
    target = _resolved(path, cwd)
    policy = resolve_policy(cwd)
    if policy.error:
        raise SandboxViolation(policy.error)
    if not policy.confined:
        return target
    if _denied_by(target, policy.deny_read):
        raise SandboxViolation(
            f"Sandbox policy denies writing {target}: it is a protected credential location."
        )
    if _denied_by(target, protected_write_paths()):
        raise SandboxViolation(
            f"Sandbox policy denies writing {target}: it is user-level configuration that "
            "SuperQode trusts."
        )
    granted = [_safe_resolve(_expand(root)) for root in extra_writable]
    if policy.mode != MODE_WORKSPACE_WRITE:
        granted = []
    for base in (Path(cwd), *granted):
        git = git_metadata(base)
        if git.protects(target):
            raise SandboxViolation(
                f"Sandbox policy denies writing {target}: repository git config and hooks are "
                "protected because git runs them as commands."
            )
        if policy.mode == MODE_WORKSPACE_WRITE and git.guards(target, base):
            raise SandboxViolation(
                f"Sandbox policy denies replacing {target}: sandboxed work may not create, move "
                "or replace the workspace's git directory."
            )
    for root in (*writable_roots(cwd, policy), *granted):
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
    "GitMetadata",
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
    "git_metadata",
    "normalize_mode",
    "read_filter",
    "resolve_policy",
    "session_mode",
    "set_session_mode",
    "temp_roots",
    "writable_roots",
]
