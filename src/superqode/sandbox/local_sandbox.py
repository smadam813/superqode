"""Local OS-level command sandboxing.

Confines shell commands to the workspace using the operating system's own
isolation primitives (macOS Seatbelt ``sandbox-exec`` and Linux Bubblewrap
``bwrap``), so even auto-approved commands cannot write outside the project or
reach the network.

Modes (resolved by :mod:`superqode.sandbox.policy`):
- ``workspace-write`` (default): read anywhere except credential locations,
  write only to the workspace, temp and package caches.
- ``read-only``: same reads, write only to temp, network denied.
- ``off`` / ``danger-full-access``: no sandbox. An explicit user choice.

``build_sandboxed_command`` returns the argv to spawn. When the policy asks for
confinement and this host has no backend it raises :class:`SandboxUnavailable`
instead of running the command unconfined.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from .policy import (
    protected_write_paths,
    workspace_git_guard,
    MODE_DANGER,
    MODE_OFF,
    MODE_READ_ONLY,
    MODE_WORKSPACE_WRITE,
    SandboxUnavailable,
    VALID_MODES as _VALID_MODES,
    git_metadata,
    normalize_mode,
    resolve_policy,
    writable_roots,
)

UNAVAILABLE_HELP = (
    "No OS sandbox is available on this host, so the command was not run. "
    "On Linux install Bubblewrap (bwrap) and enable unprivileged user namespaces; "
    "macOS uses the built-in sandbox-exec. To run without isolation, the user must "
    "choose it explicitly: start with --sandbox danger-full-access, use "
    ":sandbox danger-full-access, or set SUPERQODE_SANDBOX=danger-full-access."
)


@dataclass
class SandboxPlan:
    """Result of planning a sandboxed spawn."""

    argv: list[str]
    applied: bool
    backend: str  # "seatbelt", "bwrap", or "none"
    reason: str = ""


def current_mode() -> str:
    """The active sandbox mode under the isolation policy."""
    return resolve_policy().mode


def _backend_for_platform() -> str:
    system = platform.system()
    if system == "Darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if system == "Linux" and shutil.which("bwrap") and _bwrap_works():
        return "bwrap"
    return "none"


_bwrap_ok: bool | None = None


def _bwrap_works() -> bool:
    """Whether bwrap can actually build a sandbox here, checked once.

    Being on PATH is not enough: a container or a distribution that restricts
    unprivileged user namespaces has the binary but every spawn fails. Then
    the honest answer is "no backend", with the usual advice.
    """
    global _bwrap_ok
    if _bwrap_ok is None:
        import subprocess

        probe = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
        probe += ["--unshare-pid", "--new-session", "--cap-drop", "ALL", "/bin/true"]
        try:
            _bwrap_ok = subprocess.run(probe, capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.SubprocessError):
            _bwrap_ok = False
    return _bwrap_ok


def sandbox_available() -> bool:
    return _backend_for_platform() != "none"


def _hidden_paths() -> list[Path]:
    """Host paths the active Factory worker scope must not expose to commands."""
    try:
        from superqode.factory.protection import (
            hidden_paths,
            worker_boundary,
            worker_credential_paths,
        )
    except Exception:  # pragma: no cover - optional during partial installs
        return []
    paths = [Path(path) for path in hidden_paths()]
    if worker_boundary() is not None:
        paths.extend(worker_credential_paths())
    return list(dict.fromkeys(paths))


def _sb(path) -> str:
    """Quote *path* as an SBPL string. SBPL does not decode unicode escapes."""
    import json

    return json.dumps(str(path), ensure_ascii=False)


def _sb_regex(path) -> str:
    """Escape *path* for use inside an SBPL ``#"..."`` regex literal."""
    return re.escape(str(path)).replace('"', '\\"')


# Keychain items are served by these daemons, not read from the files under
# ~/Library/Keychains, so denying the files alone leaves `security` working.
_KEYCHAIN_SERVICES = (
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.securityd.xpc",
    "com.apple.secd",
)
# Launch Services starts other applications outside this sandbox (`open`).
_LAUNCH_SERVICES = (
    "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb",
    "com.apple.lsd.open",
    "com.apple.coreservices.quarantine-resolver",
)


def _mach_deny(names) -> str:
    return "(deny mach-lookup " + " ".join(f"(global-name {_sb(name)})" for name in names) + ")"


def _seatbelt_profile(
    cwd: Path,
    *,
    allow_network: bool,
    writable: list[Path],
    hidden: list[Path] = (),
    boundary=None,
    git=None,
    write_denied: list[Path] = (),
    git_guard: list[Path] = (),
    agent_socket: Path | None = None,
) -> str:
    """Build a Seatbelt (SBPL) profile: read all, write only to allowed roots."""
    write_block = "\n".join(f"  (subpath {_sb(path)})" for path in writable)
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        "(allow file-write*",
        write_block,
        '  (literal "/dev/null")',
        '  (literal "/dev/stdout")',
        '  (literal "/dev/stderr")',
        '  (literal "/dev/dtracehelper")',
        '  (literal "/dev/tty")',
        '  (literal "/dev/ptmx")',
        '  (regex #"^/dev/ttys[0-9]+$")',
        '  (subpath "/dev/fd")',
        ")",
        # No starting other applications or launchd jobs outside the sandbox.
        _mach_deny(_LAUNCH_SERVICES),
        '(deny process-exec (literal "/bin/launchctl"))',
    ]
    if not allow_network:
        lines.append("(deny network*)")
    for path in hidden:
        lines.append(f"(deny file-read* file-write* (subpath {_sb(path)}))")
    if any(Path(path).name == "Keychains" for path in hidden):
        lines.append(_mach_deny(_KEYCHAIN_SERVICES))
    if agent_socket is not None:
        lines.append(f"(deny network-outbound (literal {_sb(agent_socket)}))")
    for path in write_denied:
        lines.append(f"(deny file-write* (subpath {_sb(path)}))")
    if git is not None:
        # Repository config and hooks make git run commands. SuperQode runs git
        # on the host after sandboxed work, so that work must not change them.
        for path in git.protected:
            lines.append(f"(deny file-write* (subpath {_sb(path)}))")
        for root in git.dirs:
            lines.append(
                f'(deny file-write* (regex #"^{_sb_regex(root / "modules")}'
                '/.*/(config|config\\.worktree|hooks)(/.*)?$"))'
            )
            # The directory itself must stay put: moving it aside, editing the
            # copy and moving it back would step around the rules above.
            for anchor in (root, root / "modules"):
                lines.append(f"(deny file-write-unlink (literal {_sb(anchor)}))")
    for path in git_guard:
        lines.append(f"(deny file-write* (subpath {_sb(path)}))")
    if boundary:
        worker, controller, _ = boundary
        lines.append(f"(deny file-write* (subpath {_sb(worker / '.git')}))")
        exceptions = [worker, *_worker_runtime_roots(controller)]
        filters = " ".join(f"(require-not (subpath {_sb(p)}))" for p in exceptions)
        lines.append(
            f"(deny file-read* file-write* (require-all (subpath {_sb(controller)}) {filters}))"
        )
    return "\n".join(lines)


def _agent_socket() -> Path | None:
    """The user's SSH agent socket, unless they chose to share it."""
    from superqode.tools.env_policy import allowlist, env_policy

    raw = os.environ.get("SSH_AUTH_SOCK")
    if not raw or env_policy() in ("inherit", "off", "none", "") or "SSH_AUTH_SOCK" in allowlist():
        return None
    try:
        return Path(raw).resolve()
    except OSError:
        return Path(raw)


def _worker_runtime_roots(controller):
    return sorted(
        {
            Path(p).resolve()
            for p in (sys.prefix, sys.base_prefix)
            if Path(p).resolve().is_relative_to(controller) and Path(p).resolve() != controller
        }
    )


def _writable_roots(cwd: Path, mode: str, policy=None, extra=()) -> list[Path]:
    """Writable directories for *mode*, with resolved aliases for Seatbelt."""
    from dataclasses import replace

    policy = replace(policy or resolve_policy(cwd), mode=mode)
    roots: list[Path] = []
    for root in (*writable_roots(cwd, policy), *(Path(p) for p in extra)):
        roots.append(root)
        try:
            roots.append(root.resolve())
        except OSError:
            pass
    return list(dict.fromkeys(roots))


def _denied_paths(policy, cwd: Path, allow_read=()) -> list[Path]:
    """Policy deny-list plus Factory hidden paths, minus explicit exemptions."""
    exempt = set()
    for raw in allow_read:
        path = Path(raw)
        exempt.add(path)
        try:
            exempt.add(path.resolve())
        except OSError:
            pass
    denied = [*_hidden_paths(), *policy.deny_read]
    return [path for path in dict.fromkeys(denied) if path not in exempt]


def build_sandboxed_command(command: str, cwd: Path, mode: str | None = None) -> SandboxPlan:
    """Plan how to spawn *command* under the OS sandbox for *mode*.

    Returns a :class:`SandboxPlan`. When no sandbox is applied (``off``,
    ``danger-full-access``, or no backend) the argv runs the command via the
    shell unchanged.
    """
    return build_sandboxed_argv(["/bin/sh", "-c", command], cwd, mode)


def build_sandboxed_argv(
    shell_argv: list[str],
    cwd: Path,
    mode: str | None = None,
    *,
    allow_network: bool | None = None,
    extra_writable: tuple = (),
    allow_read: tuple = (),
    workspace: Path | None = None,
) -> SandboxPlan:
    """Plan a sandboxed spawn of *shell_argv*.

    *cwd* is where the process starts. *workspace* is the directory it may
    write to; it defaults to *cwd*. Pass it when a command starts in a
    subdirectory of the project, so the rest of the project stays writable.

    *extra_writable* adds writable directories for this spawn (for example a
    peer agent's own state directory). *allow_read* exempts paths from the
    credential deny-list (that agent's own login file). Both are for trusted
    callers; never pass model-supplied values.
    """
    root = Path(workspace) if workspace is not None else Path(cwd)
    policy = resolve_policy(root)
    if mode is not None and normalize_mode(mode) is None:
        raise ValueError(f"Unknown sandbox mode {mode!r}")
    mode = normalize_mode(mode) or policy.mode
    from superqode.factory.protection import worker_boundary

    boundary = worker_boundary()
    if boundary:
        worker, controller, network = boundary
        if not Path(cwd).resolve().is_relative_to(worker):
            raise ValueError("Factory commands must run inside the isolated task repository")
        if mode in (MODE_OFF, MODE_DANGER):
            mode = MODE_WORKSPACE_WRITE
        allow_network = network and (allow_network is not False)
    if mode in (MODE_OFF, MODE_DANGER):
        return SandboxPlan(argv=shell_argv, applied=False, backend="none", reason="disabled")

    backend = _backend_for_platform()
    if backend == "none":
        if boundary:
            raise RuntimeError(
                "Factory worker commands require an available OS sandbox for isolation. On Linux install Bubblewrap "
                "(bwrap) and enable unprivileged user namespaces; on macOS use sandbox-exec. "
                "Run `sq factory operations check --probe` to diagnose this host before retrying."
            )
        raise SandboxUnavailable(UNAVAILABLE_HELP)

    if allow_network is None:
        allow_network = mode == MODE_WORKSPACE_WRITE
    cwd = Path(cwd)
    hidden = _denied_paths(policy, root, allow_read)
    writable = _writable_roots(root, mode, policy, extra_writable)
    git = git_metadata(root) if mode == MODE_WORKSPACE_WRITE else None
    if git is not None:
        if backend == "bwrap":
            # bwrap can only protect a file that exists; see pin_commondir.
            git.pin_commondir()
        git.check_untampered()
    # Sandboxed work may not create the workspace's .git: host-side git would
    # then run whatever config it wrote there.
    guard = workspace_git_guard(root) if git is not None else None
    git_guard = [guard] if guard is not None else []
    write_denied = list(protected_write_paths())
    agent_socket = _agent_socket()

    if backend == "seatbelt":
        profile = _seatbelt_profile(
            cwd,
            allow_network=allow_network,
            writable=writable,
            hidden=hidden,
            boundary=boundary,
            git=git,
            write_denied=write_denied,
            git_guard=git_guard,
            agent_socket=agent_socket,
        )
        argv = ["sandbox-exec", "-p", profile, *shell_argv]
        return SandboxPlan(argv=argv, applied=True, backend="seatbelt")

    # Linux bubblewrap: read-only bind the whole FS, rebind writable roots rw.
    # The host's temp directories are shared, not replaced by a private tmpfs:
    # tools hand files to sandboxed commands through them (a patch to apply, a
    # generated linter config), exactly as on macOS.
    argv = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
    for temp in ("/tmp", "/var/tmp"):
        if Path(temp).is_dir():
            argv += ["--bind", temp, temp]
    # Own PID namespace (no signalling or inspecting host processes), no
    # capabilities, and a new session so the child cannot push input into the
    # caller's terminal.
    argv += ["--unshare-pid", "--new-session", "--cap-drop", "ALL"]
    if boundary:
        worker, controller, _ = boundary
        argv += ["--unshare-user", "--unshare-ipc", "--unshare-uts"]
        argv += ["--tmpfs", str(controller)]
        for runtime in _worker_runtime_roots(controller):
            argv += ["--ro-bind", str(runtime), str(runtime)]
        argv += ["--ro-bind", str(worker), str(worker)]
    if mode == MODE_WORKSPACE_WRITE:
        resolved = str(root.resolve())
        argv += ["--bind", resolved, resolved]
        # Caches and user-granted roots. The temp roots are bound above.
        for extra in writable:
            text = str(extra)
            if text in (resolved, "/tmp", "/var/tmp") or text.startswith("/private/"):
                continue
            # Existing directories and single files (an agent's state file).
            # A path that does not exist yet cannot be bound; its parent stays
            # read-only, so first-run state must be created outside the sandbox.
            if extra.exists() and extra.resolve() == extra:
                argv += ["--bind", text, text]
    if git is not None:
        for gitdir in git.dirs:
            # Bound onto itself so it is a mount point: it cannot be renamed
            # aside and replaced by an edited copy.
            if gitdir.is_dir():
                argv += ["--bind", str(gitdir), str(gitdir)]
        # Read-only over the writable binds above. Git replaces config by
        # renaming a lock file onto it, which a bind mount refuses.
        protected = list(git.protected)
        for gitdir in git.dirs:
            modules = gitdir / "modules"
            if modules.is_dir():
                for head in sorted(modules.rglob("HEAD")):
                    protected += [
                        head.parent / n for n in ("config", "config.worktree", "hooks", "commondir")
                    ]
        for path in dict.fromkeys(protected):
            if path.is_symlink():
                continue
            if path.exists():
                argv += ["--ro-bind", str(path), str(path)]
            elif path.name == "hooks" and path.parent.is_dir():
                # A missing hooks directory could otherwise be created and
                # filled. This leaves an empty one behind, which git ignores.
                argv += ["--tmpfs", str(path), "--remount-ro", str(path)]
    for path in write_denied:
        if path.exists() and path.resolve() == path:
            argv += ["--ro-bind", str(path), str(path)]
    if agent_socket is not None and agent_socket.exists():
        argv += ["--ro-bind", "/dev/null", str(agent_socket)]
    if boundary:
        metadata = boundary[0] / ".git"
        argv += ["--ro-bind", str(metadata), str(metadata)]
    for path in hidden:
        # Mask protected evaluators: an empty directory or an empty file.
        # bwrap cannot mount over a symlink; its resolved target is listed too.
        try:
            if path.resolve() != path:
                continue
        except OSError:
            continue
        if path.is_dir():
            argv += ["--tmpfs", str(path)]
        elif path.exists():
            argv += ["--ro-bind", "/dev/null", str(path)]
    if not allow_network:
        argv += ["--unshare-net"]
    argv += ["--die-with-parent", "--chdir", str(cwd), *shell_argv]
    return SandboxPlan(argv=argv, applied=True, backend="bwrap")


def sandbox_status() -> dict:
    """Diagnostics summary for the local sandbox."""
    policy = resolve_policy()
    mode = policy.mode
    backend = _backend_for_platform()
    return {
        "mode": mode,
        "source": policy.source,
        "backend": backend,
        "available": backend != "none",
        "active": mode not in (MODE_OFF, MODE_DANGER) and backend != "none",
        # Confinement is required but cannot be applied: commands are refused.
        "blocked": mode not in (MODE_OFF, MODE_DANGER) and backend == "none",
        "deny_read": [str(path) for path in policy.deny_read],
        "writable": [str(path) for path in writable_roots(Path.cwd(), policy)],
        "allowed_hosts": list(policy.allowed_hosts),
    }


def build_verification_argv(argv: list[str], *, candidate: Path, scratch: Path) -> SandboxPlan:
    """Strict Python-probe sandbox: no host-data reads, source writes or network.

    Unlike interactive sandbox modes, this plan never permits unconfined
    execution. The caller must reject an unapplied plan. Runtime roots contain
    the current interpreter and standard library; no user home is exposed.
    """
    import json
    import sys

    candidate, scratch = candidate.resolve(), scratch.resolve()
    backend = _backend_for_platform()
    if backend == "none":
        return SandboxPlan([], False, "none", "protected verification requires an OS sandbox")
    if (
        candidate == scratch
        or candidate.is_relative_to(scratch)
        or scratch.is_relative_to(candidate)
    ):
        return SandboxPlan(
            [], False, backend, "candidate and scratch must be separate sibling workspaces"
        )
    if not argv or Path(argv[0]).resolve() != Path(sys.executable).resolve():
        return SandboxPlan(
            [], False, backend, "protected probes require the current Python interpreter"
        )
    runtime = {Path(sys.base_prefix).resolve(), Path(sys.prefix).resolve()}
    if any(
        path == Path("/") or path == candidate or candidate.is_relative_to(path) for path in runtime
    ):
        return SandboxPlan(
            [], False, backend, "interpreter runtime root would expose the verification workspace"
        )
    readable = {candidate, scratch, *runtime}
    if backend == "seatbelt":
        # Cryptex library paths are OS assets; never allow /System wholesale,
        # since /System/Volumes/Data also contains customer files.
        readable.update(
            Path(path)
            for path in (
                "/System/Library",
                "/usr/lib",
                "/System/Volumes/Preboot/Cryptexes/OS/usr/lib",
                "/System/Volumes/Preboot/Cryptexes/OS/System/Library",
                "/System/Cryptexes/OS/usr/lib",
                "/System/Cryptexes/OS/System/Library",
            )
        )
        rules = "\n".join(f"  (subpath {json.dumps(str(path))})" for path in sorted(readable))
        executables = {Path(argv[0]).absolute(), Path(argv[0]).resolve()}
        exec_rules = "\n".join(
            f"  (literal {json.dumps(str(path))})" for path in sorted(executables)
        )
        profile = "\n".join(
            [
                "(version 1)",
                "(deny default)",
                f"(allow process-exec\n{exec_rules}\n)",
                "(allow sysctl-read)",
                "(allow file-map-executable)",
                "(allow file-read-metadata)",
                f"(allow file-read*\n{rules}\n",
                '  (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random")',
                '  (subpath "/dev/fd") (literal "/dev/stdout") (literal "/dev/stderr"))',
                # dyld opens the root directory during bootstrap. A literal rule
                # permits that directory, without granting reads below it.
                '(allow file-read-data (literal "/"))',
                f'(allow file-write* (subpath {json.dumps(str(scratch))}) (literal "/dev/null") (literal "/dev/stdout") (literal "/dev/stderr") (subpath "/dev/fd"))',
            ]
        )
        return SandboxPlan(["sandbox-exec", "-p", profile, *argv], True, backend)
    # Mount only the interpreter, system libraries and the candidate. No / bind.
    readable.update(
        path for path in (Path("/lib"), Path("/lib64"), Path("/usr/lib")) if path.exists()
    )
    options = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    for path in sorted(readable, key=lambda item: (len(item.parts), str(item))):
        if path != scratch:
            options += ["--ro-bind", str(path), str(path)]
    options += ["--bind", str(scratch), str(scratch), "--chdir", str(candidate), *argv]
    return SandboxPlan(options, True, backend)
