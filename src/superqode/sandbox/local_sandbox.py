"""Local OS-level command sandboxing.

Confines shell commands to the workspace using the operating system's own
isolation primitives (macOS Seatbelt ``sandbox-exec`` and Linux Bubblewrap
``bwrap``), so even auto-approved commands cannot write outside the project or
reach the network.

Modes (resolved by :mod:`superqode.sandbox.policy`):
- ``workspace-write`` (default): read anywhere except credential locations,
  write only to the workspace, temp and package caches. No direct network:
  the only reachable address is the egress allow-list proxy
  (:mod:`superqode.sandbox.egress_proxy`).
- ``read-only``: same reads, write only to temp, no network at all.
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

from .published_port import PublishedPort
from .policy import (
    pin_protected_paths,
    protected_write_parents,
    protected_write_paths,
    workspace_git_guard,
    MODE_DANGER,
    MODE_OFF,
    MODE_READ_ONLY,
    MODE_WORKSPACE_WRITE,
    SandboxUnavailable,
    VALID_MODES as _VALID_MODES,
    git_metadata,
    submodule_git_dirs,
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
    #: "proxy" (allow-listed egress only), "offline", or "direct" (unconfined).
    network: str = "direct"
    #: Loopback port of the egress proxy as the child sees it, when proxied.
    proxy_port: int | None = None


def current_mode() -> str:
    """The active sandbox mode under the isolation policy."""
    return resolve_policy().mode


# The sandbox program is started by absolute path. A bare name would be looked
# up on the child's PATH, which an agent, a project's MCP configuration or an
# activated in-project virtualenv can point at a program of their own.
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_SYSTEM_BIN_DIRS = (
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/run/wrappers/bin",
    "/run/current-system/sw/bin",
)


def _bwrap_binary() -> str | None:
    """Absolute path of ``bwrap``: a system directory first, then our own PATH."""
    for directory in _SYSTEM_BIN_DIRS:
        candidate = Path(directory) / "bwrap"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    found = shutil.which("bwrap")
    return str(Path(found).resolve()) if found else None


def _trusted_bwrap(writable: list[Path]) -> str:
    """``bwrap``'s path, refused when sandboxed work could have written it."""
    binary = _bwrap_binary()
    if binary is None:
        return f"{_SYSTEM_BIN_DIRS[0]}/bwrap"
    path = Path(binary)
    if str(path.parent) not in _SYSTEM_BIN_DIRS:
        for root in writable:
            if path.is_relative_to(root):
                raise SandboxUnavailable(
                    f"The only bwrap on PATH is {path}, inside {root}, which sandboxed commands "
                    "can write. The command was not run. Install Bubblewrap from your "
                    "distribution, or remove that copy from PATH."
                )
    return binary


def _backend_for_platform() -> str:
    system = platform.system()
    if system == "Darwin" and Path(SANDBOX_EXEC).is_file():
        return "seatbelt"
    if system == "Linux" and _bwrap_binary() and _bwrap_works():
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

        probe = [
            _bwrap_binary() or "bwrap",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
        ]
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


def _control_sockets() -> list[Path]:
    """Sockets of local services that run commands for whoever connects.

    A terminal multiplexer, a container engine or the user service manager
    would carry out a sandboxed command's request outside the sandbox. Both the
    written and the resolved path are listed.
    """
    home = Path.home()
    uid = os.getuid() if hasattr(os, "getuid") else 0
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}")
    temps = [Path(os.environ.get(name) or "/tmp") for name in ("TMUX_TMPDIR", "TMPDIR")]
    paths = [
        # Terminal multiplexers.
        *(temp / f"{name}-{uid}" for temp in (Path("/tmp"), *temps) for name in ("tmux", "zellij")),
        *(temp / ".screen" for temp in temps),
        Path("/tmp/screens"),
        Path("/tmp/uscreens"),
        Path("/run/screen"),
        Path("/var/run/screen"),
        home / ".screen",
        runtime / "zellij",
        # Container engines.
        Path("/var/run/docker.sock"),
        Path("/run/docker.sock"),
        Path("/run/podman"),
        Path("/run/containerd"),
        Path("/run/crio"),
        runtime / "docker.sock",
        runtime / "podman",
        home / ".docker" / "run",
        home / ".docker" / "desktop",
        home / ".orbstack" / "run",
        home / ".rd",
        home / ".colima",
        home / ".lima",
        home / ".local" / "share" / "containers" / "podman" / "machine",
        Path("/run/libvirt"),
        Path("/run/snapd.socket"),
        # systemd and the session bus, which start user services on request.
        runtime / "systemd",
        runtime / "bus",
        Path("/run/dbus/system_bus_socket"),
        Path("/run/systemd/private"),
        # The rest of the user's runtime directory: keyring, portals and
        # whatever else answers there.
        runtime,
    ]
    if os.environ.get("SCREENDIR"):
        paths.append(Path(os.environ["SCREENDIR"]))
    if os.environ.get("TMUX"):
        paths.append(Path(os.environ["TMUX"].split(",")[0]))
    for name in ("DOCKER_HOST", "CONTAINER_HOST", "DBUS_SESSION_BUS_ADDRESS"):
        address = _unix_address(os.environ.get(name))
        if address:
            paths.append(Path(address))
    paths = [path for path in paths if path.is_absolute()]
    resolved = []
    for path in paths:
        try:
            resolved.append(path.resolve())
        except (OSError, RuntimeError):
            pass
    return list(dict.fromkeys([*paths, *resolved]))


def _mach_deny(names) -> str:
    return "(deny mach-lookup " + " ".join(f"(global-name {_sb(name)})" for name in names) + ")"


def _seatbelt_profile(
    cwd: Path,
    *,
    allow_network: bool,
    writable: list[Path],
    hidden: list[Path] = (),
    boundary=None,
    gits: list = (),
    write_denied: list[Path] = (),
    write_anchors: list[Path] = (),
    git_guard: list[Path] = (),
    agent_socket: Path | None = None,
    proxy_port: int | None = None,
    allow_local: bool = False,
    control_sockets: list[Path] = (),
    loopback_ports: tuple[int, ...] = (),
) -> str:
    """Build a Seatbelt (SBPL) profile: read all, write only to allowed roots.

    With *proxy_port* all network is denied, then three things are allowed
    again: binding and accepting on local ports (so a development server can
    start), and outbound TCP to that one loopback port, the egress proxy.
    *allow_local* (the user's ``sandbox.network.allow_local``) widens outbound
    to every loopback port, and *loopback_ports* (a trusted caller's) to just
    those. Unix-domain sockets stay denied, which includes
    mDNSResponder: the child cannot resolve names itself, the proxy does, and
    DNS cannot carry data out.

    Seatbelt's address filter knows only ``localhost`` and ``*``, and applies
    ``localhost`` loosely to listening sockets: a server the command binds to
    ``0.0.0.0`` is reachable from other machines, as it would be unsandboxed.
    """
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
    if proxy_port:
        # Later rules win: deny everything, then re-allow what is listed above.
        targets = ["*"] if allow_local else [int(proxy_port), *map(int, loopback_ports)]
        lines += [
            "(deny network*)",
            '(allow network-bind (local ip "localhost:*"))',
            '(allow network-inbound (local ip "localhost:*"))',
            *(f'(allow network-outbound (remote ip "localhost:{target}"))' for target in targets),
        ]
    elif not allow_network:
        lines.append("(deny network*)")
    for path in hidden:
        lines.append(f"(deny file-read* file-write* (subpath {_sb(path)}))")
    if any(Path(path).name == "Keychains" for path in hidden):
        lines.append(_mach_deny(_KEYCHAIN_SERVICES))
    if agent_socket is not None:
        lines.append(f"(deny network-outbound (literal {_sb(agent_socket)}))")
    for path in control_sockets:
        lines.append(f"(deny network-outbound (subpath {_sb(path)}))")
    for path in write_denied:
        lines.append(f"(deny file-write* (subpath {_sb(path)}))")
    for path in write_anchors:
        # It exists (see pin_protected_paths) and must not be swapped for a copy.
        lines.append(f"(deny file-write-unlink (literal {_sb(path)}))")
    for git in gits:
        # Repository config and hooks make git run commands. SuperQode runs git
        # on the host after sandboxed work, so that work must not change them.
        for path in (*git.protected, *git.worktree_files()):
            lines.append(f"(deny file-write* (subpath {_sb(path)}))")
        for root in git.dirs:
            lines.append(
                f'(deny file-write* (regex #"^{_sb_regex(root / "modules")}'
                '/.*/(config|config\\.worktree|hooks)(/.*)?$"))'
            )
            # The directory itself must stay put: moving it aside, editing the
            # copy and moving it back would step around the rules above.
            for anchor in dict.fromkeys((root, root / "modules", *git.anchors())):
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


def _pin_in_place(directories, inside=None) -> list[str]:
    """bwrap arguments that bind writable *directories* onto themselves.

    A mount point cannot be renamed aside and replaced by an edited copy. With
    *inside*, only directories under one of those writable roots are bound:
    the bind is read-write and must not open anything else.
    """
    argv: list[str] = []
    for path in directories:
        if inside is not None and not any(path.is_relative_to(root) for root in inside):
            continue
        if path.is_dir() and path.resolve() == path:
            argv += ["--bind", str(path), str(path)]
    return argv


def _shared_agent_socket() -> Path | None:
    """The SSH agent socket when the user chose to share it with commands."""
    raw = os.environ.get("SSH_AUTH_SOCK")
    if not raw or _agent_socket() is not None:
        return None
    path = Path(raw)
    try:
        return path if path.is_socket() and path.resolve() == path else None
    except OSError:
        return None


def _unix_address(value: str | None) -> str:
    """The path in ``unix:///run/docker.sock`` or ``unix:path=/run/bus,guid=...``."""
    for address in (value or "").split(";"):
        kind, _, rest = address.strip().partition(":")
        if kind != "unix":
            continue
        for item in rest.split(","):
            path = item.removeprefix("path=").removeprefix("//")
            if path.startswith("/"):
                return path
    return ""


def _present(paths, allow_read, wanted) -> list[Path]:
    """Resolved *paths* of the *wanted* kind, minus those exempted by name."""
    exempt = {Path(path) for path in allow_read}
    listed = {Path(raw) for raw in paths}
    for raw in list(listed):
        try:
            listed.add(raw.resolve())
        except OSError:
            pass

    def lifted(path: Path) -> bool:
        # Named itself, or inside a listed directory that was named itself. A
        # broad entry such as the home directory lifts nothing: it would
        # bring back every service socket beneath it.
        named = exempt & listed
        return path in exempt or any(parent in named for parent in path.parents)

    found = []
    for raw in paths:
        try:
            path = Path(raw).resolve()
            if wanted(path) and not lifted(Path(raw)) and not lifted(path):
                found.append(path)
        except OSError:
            continue
    return list(dict.fromkeys(found))


# Linux: a network namespace does not block Unix sockets, so the services in
# ``_control_sockets`` are hidden by mounting over them, as macOS denies them.
def _host_service_directories(workspace: Path, writable, allow_read=()) -> list[Path]:
    """Listed directories that exist, outermost first, minus those named in *allow_read*."""
    # Never hide the project, or a directory commands may write to.
    keep = [workspace.resolve(), *map(Path, writable)]
    found = [
        path
        for path in _present(_control_sockets(), allow_read, Path.is_dir)
        if not any(root == path or root.is_relative_to(path) for root in keep)
    ]
    # One mount per tree: a directory inside one already hidden is gone.
    return [path for path in found if not any(other in path.parents for other in found)]


def _host_service_sockets(allow_read=()) -> list[Path]:
    """Listed sockets that exist, minus those named in *allow_read*."""
    return _present(_control_sockets(), allow_read, Path.is_socket)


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
    allowed_hosts: tuple = (),
    network_label: str = "",
    loopback_ports: tuple = (),
    publish: PublishedPort | None = None,
) -> SandboxPlan:
    """Plan a sandboxed spawn of *shell_argv*.

    *cwd* is where the process starts. *workspace* is the directory it may
    write to; it defaults to *cwd*. Pass it when a command starts in a
    subdirectory of the project, so the rest of the project stays writable.

    *extra_writable* adds writable directories for this spawn (for example a
    peer agent's own state directory). *allow_read* exempts paths from the
    credential deny-list (that agent's own login file). Both are for trusted
    callers; never pass model-supplied values.

    *allow_network* never grants direct network to a confined process:

    - ``None`` follows the mode: ``workspace-write`` gets allow-listed egress
      through the host proxy, ``read-only`` gets no network.
    - ``False`` means no network at all.
    - ``True`` (a trusted caller asking for network, in any confined mode)
      means allow-listed egress through the proxy, the same as the
      ``workspace-write`` default. Peer agents pass it, so they keep their
      model provider in ``read-only``. Only ``danger-full-access`` is direct.

    *allowed_hosts* are egress allow-list entries for this spawn alone (a
    peer agent's vendor hosts, from :mod:`.agent_profiles`). The proxy gives
    each distinct set its own loopback listener and this spawn's sandbox
    permits only that one, so no other process gains those hosts.
    *network_label* names the spawn in the record of refused destinations.
    Both are for trusted callers.

    *loopback_ports* are ports on this machine's loopback the spawn may reach,
    when it has network at all: a local model server the user picked, or a
    bridge SuperQode runs for it. *publish* makes one server inside the spawn
    reachable on the host's loopback (Linux; elsewhere it already is). Both
    are for trusted callers.

    When proxied, the returned argv also sets ``HTTP_PROXY``, ``HTTPS_PROXY``
    and ``ALL_PROXY`` (both cases) for the child, and replaces its
    ``NO_PROXY``: loopback where the child may connect to it, else nothing.
    This holds for every caller whatever environment it passes. If the proxy
    cannot start, the spawn runs with no network (``plan.reason`` says so).
    """
    root = Path(workspace) if workspace is not None else Path(cwd)
    policy = resolve_policy(root)
    if mode is not None and normalize_mode(mode) is None:
        raise ValueError(f"Unknown sandbox mode {mode!r}")
    mode = normalize_mode(mode) or policy.mode
    if policy.error:
        raise SandboxUnavailable(policy.error)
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
    repositories = [root]
    if mode == MODE_WORKSPACE_WRITE:
        # A granted directory that is a repository of its own gets the same
        # Git rules as the workspace.
        repositories += [p for p in map(Path, extra_writable) if (p / ".git").exists()]
        gits = [git_metadata(path) for path in repositories]
        extra_writable = (*extra_writable, *(d for git in gits[1:] for d in git.dirs))
    else:
        gits = []
    writable = _writable_roots(root, mode, policy, extra_writable)
    for git in gits:
        if backend == "bwrap":
            # bwrap can only protect a file that exists; see pin_commondir.
            git.pin_commondir()
        git.check_untampered()
    pin_protected_paths(writable, files=backend == "bwrap")
    # Sandboxed work may not create the workspace's .git: host-side git would
    # then run whatever config it wrote there.
    guards = [workspace_git_guard(path) for path in repositories] if gits else []
    git_guard = [guard for guard in guards if guard is not None]
    write_denied = list(protected_write_paths())
    write_anchors = list(protected_write_parents())
    agent_socket = _agent_socket()
    control_sockets = _control_sockets()

    proxy, reason = None, ""
    if allow_network:
        proxy, reason = _egress_endpoint(
            allowed_hosts,
            label=network_label,
            unix_socket=backend == "bwrap",
            loopback_ports=loopback_ports,
        )
    network = "proxy" if proxy is not None else "offline"

    if backend == "seatbelt":
        profile = _seatbelt_profile(
            cwd,
            allow_network=False,
            writable=writable,
            hidden=hidden,
            boundary=boundary,
            gits=gits,
            write_denied=write_denied,
            write_anchors=write_anchors,
            git_guard=git_guard,
            agent_socket=agent_socket,
            proxy_port=proxy.port if proxy is not None else None,
            allow_local=policy.allow_local,
            control_sockets=control_sockets,
            loopback_ports=tuple(loopback_ports),
        )
        argv = [SANDBOX_EXEC, "-p", profile]
        if proxy is not None:
            direct = policy.allow_local or bool(loopback_ports)
            argv += _env_prefix(proxy.port, shell_argv, loopback_direct=direct)
        else:
            argv += shell_argv
        return SandboxPlan(
            argv=argv,
            applied=True,
            backend="seatbelt",
            reason=reason,
            network=network,
            proxy_port=proxy.port if proxy is not None else None,
        )

    # Linux bubblewrap: read-only bind the whole FS, rebind writable roots rw.
    # The host's temp directories are shared, not replaced by a private tmpfs:
    # tools hand files to sandboxed commands through them (a patch to apply, a
    # generated linter config), exactly as on macOS.
    argv = [_trusted_bwrap(writable), "--ro-bind", "/", "/"]
    argv += ["--dev", "/dev", "--proc", "/proc"]
    for temp in ("/tmp", "/var/tmp"):
        if Path(temp).is_dir():
            argv += ["--bind", temp, temp]
    # Own PID namespace (no signalling or inspecting host processes), no
    # capabilities, and a new session so the child cannot push input into the
    # caller's terminal.
    argv += ["--unshare-pid", "--new-session", "--cap-drop", "ALL"]
    resolved = str(root.resolve())
    # Caches, user-granted roots, an agent's state directory and a custom
    # TMPDIR, in both modes. The system temp roots are bound above. bwrap
    # applies mounts in order, so everything that hides or protects a path
    # comes after these.
    for extra in writable:
        text = str(extra)
        if text in (resolved, "/tmp", "/var/tmp") or text.startswith("/private/"):
            continue
        # Existing directories and single files (an agent's state file).
        # A path that does not exist yet cannot be bound; its parent stays
        # read-only, so first-run state must be created outside the sandbox.
        if extra.exists() and extra.resolve() == extra:
            argv += ["--bind", text, text]
    argv += _pin_in_place(write_anchors, writable)
    if boundary:
        worker, controller, _ = boundary
        argv += ["--unshare-user", "--unshare-ipc", "--unshare-uts"]
        argv += ["--tmpfs", str(controller)]
        for runtime in _worker_runtime_roots(controller):
            argv += ["--ro-bind", str(runtime), str(runtime)]
        argv += ["--ro-bind", str(worker), str(worker)]
    if mode == MODE_WORKSPACE_WRITE:
        argv += ["--bind", resolved, resolved]
        argv += _pin_in_place(write_anchors, [root.resolve()])
    # Every directory bind before the first read-only one: two checkouts of one
    # repository share a git directory, and binding it again would expose it.
    git_anchors = dict.fromkeys(anchor for git in gits for anchor in git.anchors())
    argv += _pin_in_place(sorted(git_anchors, key=lambda path: len(path.parts)))
    for git in gits:
        # Read-only over the writable binds above. Git replaces config by
        # renaming a lock file onto it, which a bind mount refuses.
        protected = [*git.protected, *git.worktree_files()]
        for gitdir in git.dirs:
            for module in submodule_git_dirs(gitdir):
                protected += [
                    module / n for n in ("config", "config.worktree", "hooks", "commondir")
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
    # Always a private network namespace with its own loopback. Allow-listed
    # egress reaches the host proxy through its Unix socket, relayed from a
    # loopback port inside the namespace by the forwarder that wraps the
    # command.
    argv += ["--unshare-net"]
    from .egress_proxy import prepare_socket_root, proxy_environment

    # After every bind above, so none of them brings a service back; before
    # the proxy socket below, which must stay visible.
    sockets_hidden = _host_service_directories(root, writable, allow_read)
    for directory in sockets_hidden:
        argv += ["--tmpfs", str(directory)]
    for path in _host_service_sockets(allow_read):
        # A socket inside a hidden directory is already gone, and bwrap cannot
        # mount over a path that no longer exists.
        if not any(directory in path.parents for directory in sockets_hidden):
            argv += ["--ro-bind", "/dev/null", str(path)]
    shared_agent = _shared_agent_socket()
    if shared_agent is not None:
        argv += ["--ro-bind", str(shared_agent), str(shared_agent)]
    # Every scope's socket lives here, of this and any other SuperQode process.
    # Hide them all, always, then show this spawn the one it is entitled to: a
    # network namespace does not stop a process from opening a Unix socket.
    sockets = prepare_socket_root()
    if sockets is not None:
        argv += ["--tmpfs", sockets]
    inner, extras = list(shell_argv), []
    if proxy is not None:
        argv += ["--ro-bind", proxy.unix_path, proxy.unix_path]
        # The loopback in here is the command's own, so it goes there directly.
        for name, value in proxy_environment(proxy.port, loopback_direct=True).items():
            argv += ["--setenv", name, value]
        extras += [f"loopback:{int(port)}" for port in loopback_ports]
    if publish is not None:
        path = publish.open()
        argv += ["--bind", os.path.dirname(path), os.path.dirname(path)]
        extras.append(f"publish:{publish.port}={path}")
    if proxy is not None or publish is not None:
        socket_path, port = (proxy.unix_path, proxy.port) if proxy is not None else ("", 0)
        inner = [*_forwarder_argv(socket_path, port, extras), *shell_argv]
    argv += ["--die-with-parent", "--chdir", str(cwd), *inner]
    return SandboxPlan(
        argv=argv,
        applied=True,
        backend="bwrap",
        reason=reason,
        network=network,
        proxy_port=proxy.port if proxy is not None else None,
    )


def _egress_endpoint(extra_hosts=(), *, label: str = "", unix_socket: bool, loopback_ports=()):
    """``(endpoint, "")`` or ``(None, reason)``. Never raises: failure means offline."""
    try:
        from . import egress_proxy

        endpoint = egress_proxy.endpoint_for(
            extra_hosts, label=label, unix_socket=unix_socket, loopback_ports=loopback_ports
        )
        if not endpoint.port or (unix_socket and not endpoint.unix_path):
            raise OSError("the proxy did not report a listening address")
        return endpoint, ""
    except Exception as exc:  # noqa: BLE001 - fail closed: no proxy, no network
        import logging

        logging.getLogger(__name__).warning("sandbox egress proxy unavailable: %s", exc)
        return None, f"egress proxy unavailable, network disabled: {exc}"


def _env_prefix(port: int, shell_argv: list[str], *, loopback_direct: bool = False) -> list[str]:
    """``env`` argv that points the child at the proxy, followed by the command."""
    from .egress_proxy import PROXY_ENV_UNSET, proxy_environment

    prefix = ["/usr/bin/env"]
    for name in PROXY_ENV_UNSET:
        prefix += ["-u", name]
    environment = proxy_environment(port, loopback_direct=loopback_direct)
    prefix += [f"{name}={value}" for name, value in environment.items()]
    if shell_argv and "=" in shell_argv[0]:
        # env would read a program path containing "=" as another assignment.
        return [*prefix, "/bin/sh", "-c", 'exec "$@"', "sh", *shell_argv]
    return [*prefix, *shell_argv]


_forwarder_source_cache: str | None = None


def _forwarder_argv(socket_path: str, port: int, extras=()) -> list[str]:
    """Argv prefix that runs the in-namespace forwarder, then the command.

    The forwarder's source travels on the command line, so it does not have to
    be readable at its installed path from inside the sandbox.
    """
    global _forwarder_source_cache
    if _forwarder_source_cache is None:
        _forwarder_source_cache = (Path(__file__).parent / "egress_forwarder.py").read_text(
            encoding="utf-8"
        )
    return [
        sys.executable,
        "-I",
        "-S",
        "-c",
        _forwarder_source_cache,
        str(socket_path),
        str(port),
        *extras,
        "--",
    ]


def sandbox_status() -> dict:
    """Diagnostics summary for the local sandbox."""
    policy = resolve_policy()
    mode = policy.mode
    backend = _backend_for_platform()
    return {
        "mode": mode,
        "source": policy.source,
        # Why commands are refused, when the reason is the configuration.
        "error": policy.error,
        "backend": backend,
        "available": backend != "none",
        "active": policy.confined and backend != "none" and not policy.error,
        # Confinement is required but cannot be applied: commands are refused.
        "blocked": bool(policy.error) or (policy.confined and backend == "none"),
        "help": policy.error or UNAVAILABLE_HELP,
        "deny_read": [str(path) for path in policy.deny_read],
        "writable": [str(path) for path in writable_roots(Path.cwd(), policy)],
        "allowed_hosts": list(policy.allowed_hosts),
        "network": _network_status(policy, backend),
    }


def _network_status(policy, backend: str) -> dict:
    """How sandboxed commands reach the network under *policy*."""
    from .egress_proxy import proxy_status

    if policy.mode in (MODE_OFF, MODE_DANGER):
        access = "direct"
    elif policy.mode == MODE_READ_ONLY or backend == "none":
        access = "offline"
    else:
        access = "proxy"
    return {"access": access, "allow_local": policy.allow_local, **proxy_status(policy)}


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
        return SandboxPlan([SANDBOX_EXEC, "-p", profile, *argv], True, backend)
    # Mount only the interpreter, system libraries and the candidate. No / bind.
    readable.update(
        path for path in (Path("/lib"), Path("/lib64"), Path("/usr/lib")) if path.exists()
    )
    options = [
        _trusted_bwrap([candidate, scratch]),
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
