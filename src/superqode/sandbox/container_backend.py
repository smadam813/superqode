"""Long-lived container sandbox for model tools (Phase 3 spike, shell only).

One container per session. The container sees the workspace and nothing else
of the host: no home directory, no host environment, no host processes. Model
API calls and credentials stay in the host process; only the commands the model
asks for run inside.

Supported runtimes, in selection order: Apple Container (macOS 26+, Apple
Silicon, service running), Docker, Podman. Only the argv differs between them;
see ``run_argv`` and friends.

``--sandbox container`` turns it on for a session (see ``session_backend``):
the shell tool then runs in the container while everything else stays under
the OS sandbox in ``workspace-write`` mode. Callers can also construct a
backend and put it on ``ToolContext.sandbox_backend``.

Network modes: ``none`` (no interfaces), ``default`` (the runtime's ordinary
network, not an allow-list), and ``proxy``. In ``proxy`` mode the container
joins an internal network with no route out, and a second small container (the
relay) forwards one port to the host egress proxy, so the allow-list of
``superqode.sandbox.egress_proxy`` is the only way out. On Apple Container
the network is host-only and the relay is a listener in this process, bound to
that network's gateway address; see ``_HostRelay`` for what that exposes.
"""

from __future__ import annotations

import asyncio
import atexit
import ipaddress
import json
import os
import platform
import select
import shutil
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping
from uuid import uuid4

from superqode.harness.sandbox import (
    LocalSandboxBackend,
    SandboxPolicy,
    SandboxShellResult,
    require_shell,
)
from superqode.sandbox.apple_container import _IMAGE
from superqode.sandbox.policy import SandboxUnavailable

RUNTIMES = ("apple-container", "docker", "podman")
NAME_PREFIX = "superqode-sbx-"
EXEC_ID_VAR = "SQ_SANDBOX_EXEC_ID"
CONTAINER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# PID 1 only has to stay alive; every tool call is a separate exec.
_IDLE = ("sleep", "2147483647")
_CLIENT_ENV = (
    "HOME",
    "PATH",
    "TMPDIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "CONTAINER_HOST",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
)
# Kill every process that inherited this exec's marker variable. Matching on
# the environment (not the process group) also catches children that called
# setsid or were re-parented to PID 1. Repeats until a pass finds nothing, so a
# process forked during a pass is caught by the next one.
_KILL_SCRIPT = (
    "n=0; while [ $n -lt 25 ]; do found=0; "
    "for d in /proc/[0-9]*; do "
    "if tr '\\0' '\\n' < $d/environ 2>/dev/null | grep -qx \"$1\"; then "
    "kill -9 ${d#/proc/} 2>/dev/null; found=1; fi; done; "
    "[ $found -eq 0 ] && exit 0; n=$((n+1)); done; exit 1"
)

RELAY_PORT = 3128
RELAY_SOCKET_DIR = "/run/superqode-egress"
CONTAINER_ENV = "SUPERQODE_SANDBOX_CONTAINER"
IMAGE_ENV = "SUPERQODE_SANDBOX_IMAGE"
RUNTIME_ENV = "SUPERQODE_SANDBOX_RUNTIME"
NETWORKS = ("default", "none", "proxy")
# Runs in the relay container. Standard library only; started with -I -S.
# argv: PORT tcp HOST PORT | PORT unix PATH
_RELAY_SOURCE = r"""
import select, socket, sys, threading
target = sys.argv[2:]
def upstream():
    if target[0] == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(target[1])
        return s
    s = socket.create_connection((target[1], int(target[2])), 20)
    s.settimeout(None)
    return s
def pump(client):
    up = None
    try:
        up = upstream()
        peers = {client: up, up: client}
        while len(peers) == 2:
            ready, _, _ = select.select(list(peers), [], [], 600)
            if not ready:
                break
            for source in ready:
                data = source.recv(65536)
                if data:
                    peers[source].sendall(data)
                    continue
                other = peers.pop(source)
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if source is up:
                    peers.clear()
                break
        if len(peers) == 1:
            (source, other), = peers.items()
            source.settimeout(30)
            while True:
                data = source.recv(65536)
                if not data:
                    break
                other.sendall(data)
    except OSError:
        pass
    finally:
        for s in (client, up):
            try:
                s and s.close()
            except OSError:
                pass
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("0.0.0.0", int(sys.argv[1])))
listener.listen(128)
while True:
    client, _ = listener.accept()
    threading.Thread(target=pump, args=(client,), daemon=True).start()
"""

_LIVE: set["ContainerSandboxBackend"] = set()
_LIVE_LOCK = threading.Lock()


class ImageMissing(SandboxUnavailable):
    """The pinned image is not in the runtime's local store."""


def _client_env() -> dict[str, str]:
    """Environment for the runtime CLI itself. Never forwarded into the container."""
    return {key: os.environ[key] for key in _CLIENT_ENV if key in os.environ}


def _cli(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        env=_client_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _apple_supported() -> bool:
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        return False
    major = platform.mac_ver()[0].partition(".")[0]
    return major.isdecimal() and int(major) >= 26


def runtime_available(runtime: str) -> str | None:
    """Return the CLI path when ``runtime`` is installed and its service answers."""
    if runtime == "apple-container":
        binary = shutil.which("container") if _apple_supported() else None
        probe = ["system", "status"]
    elif runtime in ("docker", "podman"):
        binary = shutil.which(runtime)
        probe = ["info"]
    else:
        raise ValueError(f"Unknown container runtime: {runtime}")
    if not binary:
        return None
    try:
        return binary if _cli([binary, *probe], 20).returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def detect_runtime(override: str | None = None) -> tuple[str, str]:
    """Pick a runtime: Apple Container, then Docker, then Podman.

    ``override`` names one runtime and disables the fallback: if it is not
    usable this raises rather than quietly choosing a different boundary.
    """
    for runtime in (override,) if override else RUNTIMES:
        binary = runtime_available(runtime)
        if binary:
            return runtime, binary
    wanted = override or "Apple Container, Docker or Podman"
    raise SandboxUnavailable(f"Container sandbox unavailable: {wanted} is not installed or running")


def require_pinned(image: Any) -> str:
    if not isinstance(image, str) or not _IMAGE.fullmatch(image):
        raise ValueError(
            "Container sandbox images must be pinned by SHA-256 digest "
            "(name@sha256:<64 hex>); tags are refused"
        )
    return image


def container_env(
    extra: dict[str, str] | None = None, *, proxy_url: str | None = None
) -> dict[str, str]:
    """The complete environment of the container. Nothing is read from the host.

    ``proxy_url`` is the attachment point for the Phase 2 host egress proxy: it
    is exported as ``HTTP_PROXY``/``HTTPS_PROXY`` (both cases). That only
    points well-behaved clients at the proxy; it becomes an enforced allow-list
    once the container's network also has no direct route out.
    """
    env = {"PATH": CONTAINER_PATH, "HOME": "/tmp", "TERM": "dumb", "LANG": "C.UTF-8"}
    if proxy_url:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env[key] = env[key.lower()] = proxy_url
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1"
        # Node only honours the proxy variables for fetch()/http when asked to.
        env["NODE_USE_ENV_PROXY"] = "1"
    for key, value in (extra or {}).items():
        if not key or "=" in key or "\0" in key or "\0" in value:
            raise ValueError(f"Invalid environment variable name: {key!r}")
        env[key] = value
    return env


def _env_flags(env: dict[str, str]) -> list[str]:
    flags: list[str] = []
    for key, value in env.items():
        # Always KEY=VALUE. A bare KEY would make the CLI copy the host's value.
        flags += ["--env", f"{key}={value}"]
    return flags


def run_argv(
    runtime: str,
    binary: str,
    *,
    name: str,
    image: str,
    workspace: Path,
    env: dict[str, str],
    network: str = "default",
    network_name: str | None = None,
    cpus: str = "2",
    memory: str = "2G",
    uid: int | None = None,
    gid: int | None = None,
    rootless: bool = False,
) -> list[str]:
    """Argv that creates and starts the detached session container.

    ``network="proxy"`` attaches the container to ``network_name`` only, which
    must be an internal network (see ``network_argv``).
    """
    require_pinned(image)
    if network not in NETWORKS:
        raise ValueError("network must be 'default', 'none' or 'proxy'")
    if network == "proxy" and not network_name:
        raise ValueError("network='proxy' needs the internal network's name")
    root = str(workspace)
    if not workspace.is_absolute() or any(c in root for c in ",:\n"):
        raise ValueError("Workspace must be an absolute path without ',' or ':'")
    user = f"{os.getuid() if uid is None else uid}:{os.getgid() if gid is None else gid}"
    argv = [binary, "run", "--detach", "--name", name, "--read-only"]
    if runtime == "apple-container":
        argv += ["--tmpfs", "/tmp", "--volume", f"{root}:{root}"]
        if network == "none":
            argv += ["--network", "none", "--no-dns"]
        elif network == "proxy":
            argv += ["--network", str(network_name)]
    else:
        argv += [
            "--pull",
            "never",
            "--init",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "1024",
            # Docker's tmpfs default is noexec, which breaks builds and test runners.
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,mode=1777",
            "--mount",
            f"type=bind,source={root},target={root}",
        ]
        if network == "none":
            argv += ["--network", "none"]
        elif network == "proxy":
            argv += ["--network", str(network_name)]
        if runtime == "podman" and rootless:
            # Without this a rootless --user maps to a subordinate uid that
            # cannot write the bind mount.
            argv += ["--userns", "keep-id"]
    argv += ["--cpus", cpus, "--memory", memory, "--user", user, "--workdir", root]
    argv += _env_flags(env)
    return [*argv, "--entrypoint", _IDLE[0], image, *_IDLE[1:]]


def exec_argv(
    binary: str, name: str, command: str, *, cwd: str, env: dict[str, str] | None = None
) -> list[str]:
    """Argv that runs one shell line in the session container (same on every runtime)."""
    return [binary, "exec", "--workdir", cwd, *_env_flags(env or {}), name, "sh", "-c", command]


def network_argv(binary: str, action: str, name: str, runtime: str = "docker") -> list[str]:
    """Create (internal: no route out, no external DNS) or remove a network."""
    if action == "create":
        return [binary, "network", "create", "--internal", name]
    return [binary, "network", "delete" if runtime == "apple-container" else "rm", name]


class _HostRelay:
    """Listener on a host-only network's gateway address, forwarding to the egress proxy.

    Apple Container gives each container its own VM. On a host-only network
    the VM can reach this Mac at the gateway address and nothing beyond it,
    while the egress proxy listens on loopback, which a VM cannot reach. This
    relay is the bridge: it accepts connections from that subnet only and
    pipes each one to the proxy's loopback port.

    Limit: the gateway address is this Mac. Any service here that listens on
    all interfaces is reachable from the container directly, without the
    proxy. Docker does not have this exposure.
    """

    def __init__(self, gateway: str, subnet: str, proxy_port: int) -> None:
        self._subnet = ipaddress.ip_network(subnet, strict=False)
        self._proxy_port = proxy_port
        self._closed = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._listener.bind((gateway, 0))
            self._listener.listen(128)
        except OSError:
            self._listener.close()
            raise
        self._listener.settimeout(0.5)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, name="superqode-sbx-relay", daemon=True).start()

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                client, peer = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if ipaddress.ip_address(peer[0]) not in self._subnet:
                client.close()
                continue
            client.settimeout(None)
            threading.Thread(target=self._pump, args=(client,), daemon=True).start()

    def _pump(self, client: socket.socket) -> None:
        upstream = None
        try:
            upstream = socket.create_connection(("127.0.0.1", self._proxy_port), 20)
            upstream.settimeout(None)
            peers = {client: upstream, upstream: client}
            while peers and not self._closed.is_set():
                ready, _, _ = select.select(list(peers), [], [], 1.0)
                for source in ready:
                    data = source.recv(65536)
                    if data:
                        peers[source].sendall(data)
                        continue
                    other = peers.pop(source)
                    try:
                        other.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    if source is upstream:
                        peers.clear()
                    break
        except OSError:
            pass
        finally:
            for sock in (client, upstream):
                try:
                    if sock is not None:
                        sock.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._closed.set()
        try:
            self._listener.close()
        except OSError:
            pass


def relay_argv(
    binary: str,
    *,
    name: str,
    image: str,
    target: tuple[str, ...],
    socket_dir: str | None = None,
    host_gateway: bool = True,
    uid: int | None = None,
    gid: int | None = None,
) -> list[str]:
    """Argv for the relay: one listening port, forwarded to the host egress proxy.

    The relay is the only thing on the internal network that also has a route
    out, and the only program in it is ``_RELAY_SOURCE``; model commands never
    run there. ``target`` is ``("tcp", host, port)`` or ``("unix", path)``.
    """
    require_pinned(image)
    user = f"{os.getuid() if uid is None else uid}:{os.getgid() if gid is None else gid}"
    argv = [
        binary,
        "run",
        "--detach",
        "--name",
        name,
        "--pull",
        "never",
        "--read-only",
        "--init",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--cpus",
        "1",
        "--memory",
        "256M",
        "--user",
        user,
    ]
    if host_gateway:
        argv += ["--add-host", "host.docker.internal:host-gateway"]
    if socket_dir:
        argv += ["--mount", f"type=bind,source={socket_dir},target={RELAY_SOCKET_DIR},readonly"]
    argv += ["--entrypoint", "python3", image, "-I", "-S", "-c", _RELAY_SOURCE]
    return [*argv, str(RELAY_PORT), *target]


def remove_argv(runtime: str, binary: str, name: str) -> list[str]:
    if runtime == "apple-container":
        return [binary, "delete", "--force", name]
    return [binary, "rm", "--force", "--volumes", name]


def list_argv(runtime: str, binary: str) -> list[str]:
    if runtime == "apple-container":
        return [binary, "list", "--all", "--quiet"]
    return [binary, "ps", "--all", "--filter", f"name=^{NAME_PREFIX}", "--format", "{{.Names}}"]


def image_argv(runtime: str, binary: str, action: str, image: str) -> list[str]:
    if action == "pull" and runtime != "apple-container":
        return [binary, "pull", image]
    return [binary, "image", action, image]


def _gone(detail: str) -> bool:
    text = detail.lower()
    return "no such container" in text or "not found" in text or "notfound" in text


def _owner_alive(name: str) -> bool:
    pid = name.removeprefix(NAME_PREFIX).partition("-")[0]
    if not pid.isdecimal():
        return True
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def reap_stale(runtime: str | None = None) -> list[str]:
    """Remove session containers whose owning process is gone. Returns their names.

    Containers are named ``superqode-sbx-<owner pid>-<random>``. Only names with
    that prefix and a dead owner pid are touched, so live sessions and anything
    not created here are left alone. A recycled pid can hide a leftover until a
    later call; it can never cause a live session's container to be removed.
    """
    kind, binary = detect_runtime(runtime)
    listed = _cli(list_argv(kind, binary), 30)
    if listed.returncode:
        raise SandboxUnavailable(f"Could not list {kind} containers: {listed.stderr.strip()}")
    removed = []
    for name in listed.stdout.split():
        if not name.startswith(NAME_PREFIX) or _owner_alive(name):
            continue
        done = _cli(remove_argv(kind, binary, name), 60)
        if done.returncode == 0 or _gone(done.stderr):
            removed.append(name)
    if kind == "apple-container":
        listing = [binary, "network", "list", "--quiet"]
    else:
        listing = [
            binary,
            "network",
            "ls",
            "--filter",
            f"name=^{NAME_PREFIX}",
            "--format",
            "{{.Name}}",
        ]
    nets = _cli(listing, 30)
    for name in nets.stdout.split() if nets.returncode == 0 else ():
        if name.startswith(NAME_PREFIX) and not _owner_alive(name):
            _cli(network_argv(binary, "rm", name, kind), 60)
    return removed


def _close_all() -> None:
    with _LIVE_LOCK:
        live = list(_LIVE)
    for backend in live:
        try:
            backend.close()
        except Exception:
            pass


atexit.register(_close_all)


class ContainerSandboxBackend(LocalSandboxBackend):
    """``SandboxBackend`` whose shell runs in a long-lived, workspace-only container.

    The workspace is bind-mounted read-write at its host path, so paths in
    command output are valid on both sides. The root filesystem is read-only,
    ``/tmp`` is a tmpfs, the user is the host uid/gid, and the environment is
    exactly ``container_env()``.

    File methods (read, write, edit, grep, glob, ...) are inherited from
    ``LocalSandboxBackend`` and run on the host against the workspace path,
    under that class's root confinement. Because the workspace is a bind mount
    this is the same data the container sees, with no per-call exec. It is not
    the same enforcement: these methods are bounded by path checks in this
    process, not by the container.

    Lifecycle: ``prepare()`` checks (or, only when asked, pulls) the image;
    ``start()`` creates the container; ``close()`` force-removes it. ``close``
    also runs at interpreter exit, and ``reap_stale()`` collects containers left
    by a process that was killed before it could clean up. A command that times
    out or is cancelled has its in-container process tree killed and the
    container keeps running; if that kill cannot be confirmed the whole
    container is removed and the next command starts a fresh one.
    """

    provider = "container"

    def __init__(
        self,
        root: str | Path,
        *,
        image: str,
        runtime: str | None = None,
        network: str = "default",
        proxy_url: str | None = None,
        cpus: str = "2",
        memory: str = "2G",
        policy: SandboxPolicy | None = None,
        env: dict[str, str] | None = None,
        start_timeout: float = 120,
    ) -> None:
        """``proxy_url`` points the container at the Phase 2 host egress proxy.

        See ``container_env``. ``runtime`` forces one runtime with no fallback.
        """
        if runtime is not None and runtime not in RUNTIMES:
            raise ValueError(f"Unknown container runtime: {runtime}")
        super().__init__(
            root,
            policy=policy
            or SandboxPolicy(
                allow_read=True, allow_write=True, allow_shell=True, allow_compound_commands=True
            ),
        )
        self.image = require_pinned(image)
        if network not in NETWORKS:
            raise ValueError("network must be 'default', 'none' or 'proxy'")
        self.network = network
        self.cpus = cpus
        self.memory = memory
        self.start_timeout = start_timeout
        self.name = f"{NAME_PREFIX}{os.getpid()}-{uuid4().hex[:12]}"
        self.relay_name = f"{self.name}-egress"
        self.network_name = f"{self.name}-net"
        self.env = container_env(env, proxy_url=proxy_url)
        # Proxy variables for network="proxy". Set at start, once the relay's
        # address is known, and passed on every exec.
        self._exec_env: dict[str, str] = {}
        self._host_relay: _HostRelay | None = None
        # True from the first create call until everything is removed again.
        self._dirty = False
        self._runtime_override = runtime
        self._runtime: tuple[str, str] | None = None
        self._started = False
        self._lock = threading.RLock()
        # Validate the mount and network arguments now, not at first tool call.
        run_argv("docker", "docker", name=self.name, **self._run_options())

    @property
    def id(self) -> str:
        return f"container:{self.name}"

    @property
    def runtime(self) -> str:
        return self._resolve_runtime()[0]

    def _resolve_runtime(self) -> tuple[str, str]:
        if self._runtime is None:
            self._runtime = detect_runtime(self._runtime_override)
        return self._runtime

    def _run_options(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "workspace": self.root,
            "env": self.env,
            "network": self.network,
            "network_name": self.network_name if self.network == "proxy" else None,
            "cpus": self.cpus,
            "memory": self.memory,
        }

    def resolve(self, path: str, *, must_exist: bool = True, write: bool = False) -> Path:
        """Like the local backend, but an absolute path inside the workspace is itself.

        The workspace is mounted at its host path, so the model sees and sends
        real absolute paths; the local backend would re-root them.
        """
        raw = Path(str(path or "."))
        if raw.is_absolute():
            try:
                relative = raw.relative_to(self.root)
            except ValueError as error:
                raise ValueError(f"Path escapes sandbox root: {path}") from error
            return super().resolve(str(relative), must_exist=must_exist, write=write)
        return super().resolve(str(path or "."), must_exist=must_exist, write=write)

    # -- image ---------------------------------------------------------

    def ensure_image(self, *, pull: bool = False) -> None:
        """Require the pinned image locally. Pulls only when ``pull`` is true."""
        runtime, binary = self._resolve_runtime()
        if _cli(image_argv(runtime, binary, "inspect", self.image), 60).returncode == 0:
            return
        if not pull:
            raise ImageMissing(
                f"Container sandbox image {self.image} is not in the local {runtime} store. "
                "Prepare it explicitly before starting a session; it is never pulled "
                "during a tool call."
            )
        pulled = _cli(image_argv(runtime, binary, "pull", self.image), 1800)
        if pulled.returncode:
            raise ImageMissing(f"Could not pull {self.image}: {pulled.stderr.strip()[-400:]}")

    def prepare(self, *, pull: bool = False) -> str:
        """User-facing setup step: pick the runtime and make the image available."""
        self.ensure_image(pull=pull)
        return self.runtime

    # -- lifecycle -----------------------------------------------------

    def start(self) -> None:
        """Create the session container. Idempotent; never pulls."""
        with self._lock:
            if self._started:
                return
            runtime, binary = self._resolve_runtime()
            self.ensure_image()
            rootless = False
            if runtime == "podman":
                probe = _cli([binary, "info", "--format", "{{.Host.Security.Rootless}}"], 20)
                rootless = probe.stdout.strip() == "true"
            argv = run_argv(
                runtime, binary, name=self.name, rootless=rootless, **self._run_options()
            )
            with _LIVE_LOCK:
                _LIVE.add(self)
            self._dirty = True
            try:
                if self.network == "proxy" and runtime == "apple-container":
                    gateway, subnet = self._create_host_only_network(binary)
                elif self.network == "proxy":
                    self._start_relay(runtime, binary)
                    self._use_proxy(f"http://{self.relay_name}:{RELAY_PORT}")
                created = _cli(argv, self.start_timeout)
                if created.returncode:
                    raise SandboxUnavailable(
                        f"Could not start {runtime} sandbox: {created.stderr.strip()[-400:]}"
                    )
                ready = _cli(
                    exec_argv(binary, self.name, "true", cwd=str(self.root)), self.start_timeout
                )
                if ready.returncode:
                    raise SandboxUnavailable(
                        f"{runtime} sandbox did not become ready: {ready.stderr.strip()[-400:]}"
                    )
                if self.network == "proxy" and runtime == "apple-container":
                    self._start_host_relay(gateway, subnet)
            except BaseException:
                # Timeout, Ctrl-C and failure all leave no container behind.
                self._remove(strict=False)
                raise
            self._started = True

    def _use_proxy(self, url: str) -> None:
        proxied = container_env(proxy_url=url)
        self._exec_env = {key: value for key, value in proxied.items() if "prox" in key.lower()}

    def _create_host_only_network(self, binary: str) -> tuple[str, str]:
        """Create the Apple Container host-only network; return (gateway, subnet)."""
        created = _cli(network_argv(binary, "create", self.network_name), self.start_timeout)
        if created.returncode:
            raise SandboxUnavailable(
                f"Could not create the sandbox network: {created.stderr.strip()[-400:]}"
            )
        shown = _cli([binary, "network", "inspect", self.network_name], 30)
        try:
            status = json.loads(shown.stdout)[0]["status"]
            gateway, subnet = str(status["ipv4Gateway"]), str(status["ipv4Subnet"])
            ipaddress.ip_address(gateway)
            ipaddress.ip_network(subnet, strict=False)
        except (ValueError, LookupError, TypeError) as error:
            raise SandboxUnavailable("Could not read the sandbox network's address") from error
        return gateway, subnet

    def _start_host_relay(self, gateway: str, subnet: str) -> None:
        """Bind the relay on the gateway address, which exists once the VM is up."""
        from superqode.sandbox import egress_proxy

        try:
            endpoint = egress_proxy.endpoint_for()
        except OSError as error:
            raise SandboxUnavailable(f"The egress proxy could not start: {error}") from error
        last: OSError | None = None
        for _ in range(50):
            try:
                self._host_relay = _HostRelay(gateway, subnet, endpoint.port)
                break
            except OSError as error:
                last = error
                threading.Event().wait(0.2)
        else:
            raise SandboxUnavailable(f"Could not listen on the sandbox network: {last}")
        self._use_proxy(f"http://{gateway}:{self._host_relay.port}")

    def _start_relay(self, runtime: str, binary: str) -> None:
        """Create the internal network and the relay to the host egress proxy.

        The proxy listens on the host's loopback only. Docker Desktop and
        Podman machine reach it through ``host.docker.internal``; a Linux
        engine cannot reach the host's loopback from a container, so there
        the proxy's Unix socket is mounted into the relay instead.
        """
        from superqode.sandbox import egress_proxy

        unix = platform.system() == "Linux"
        try:
            endpoint = egress_proxy.endpoint_for(unix_socket=unix)
        except OSError as error:
            raise SandboxUnavailable(f"The egress proxy could not start: {error}") from error
        socket_dir = None
        if unix and endpoint.unix_path:
            socket_dir = str(Path(endpoint.unix_path).parent)
            target: tuple[str, ...] = (
                "unix",
                f"{RELAY_SOCKET_DIR}/{Path(endpoint.unix_path).name}",
            )
        else:
            target = ("tcp", "host.docker.internal", str(endpoint.port))
        steps = (
            ("create the sandbox network", network_argv(binary, "create", self.network_name)),
            (
                "start the egress relay",
                relay_argv(
                    binary,
                    name=self.relay_name,
                    image=self.image,
                    target=target,
                    socket_dir=socket_dir,
                    host_gateway=socket_dir is None,
                ),
            ),
            (
                "attach the egress relay",
                [binary, "network", "connect", self.network_name, self.relay_name],
            ),
            (
                # Also proves the image has python3 and the relay is listening.
                "reach the egress relay",
                [
                    binary,
                    "exec",
                    self.relay_name,
                    "python3",
                    "-I",
                    "-S",
                    "-c",
                    "import socket,time\n"
                    "for i in range(50):\n"
                    "    try:\n"
                    f"        socket.create_connection(('127.0.0.1', {RELAY_PORT}), 2).close()\n"
                    "        break\n"
                    "    except OSError:\n"
                    "        time.sleep(0.1)\n"
                    "else:\n"
                    "    raise SystemExit(1)",
                ],
            ),
        )
        for what, argv in steps:
            done = _cli(argv, self.start_timeout)
            if done.returncode:
                raise SandboxUnavailable(
                    f"Could not {what} for the {runtime} sandbox "
                    f"(the image needs python3): {done.stderr.strip()[-400:]}"
                )

    def _remove(self, *, strict: bool) -> None:
        with self._lock:
            self._started = False
            if self._runtime is None or not self._dirty:
                return
            runtime, binary = self._runtime
            failure: str | None = None
            self._exec_env = {}
            if self._host_relay is not None:
                self._host_relay.close()
                self._host_relay = None
            cleanup = [remove_argv(runtime, binary, self.name)]
            if self.network == "proxy":
                if runtime != "apple-container":
                    cleanup.append(remove_argv(runtime, binary, self.relay_name))
                cleanup.append(network_argv(binary, "rm", self.network_name, runtime))
            # Every step runs even when an earlier one fails.
            for argv in cleanup:
                try:
                    done = _cli(argv, 60)
                except (OSError, subprocess.TimeoutExpired) as error:
                    failure = failure or f"Sandbox cleanup failed for {self.name}: {error}"
                    continue
                if done.returncode and not _gone(done.stderr + done.stdout):
                    failure = failure or (
                        f"Could not remove sandbox {self.name}: {done.stderr.strip()[-400:]}"
                    )
            if failure:
                if strict:
                    raise RuntimeError(failure)
                return
            self._dirty = False
            with _LIVE_LOCK:
                _LIVE.discard(self)

    def close(self) -> None:
        """Force-remove the container and everything running in it. Idempotent."""
        self._remove(strict=True)

    def __enter__(self) -> "ContainerSandboxBackend":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- shell ---------------------------------------------------------

    def _exec(
        self, command: str, cwd: str | Path | None, env: dict[str, str] | None
    ) -> tuple[list[str], str]:
        require_shell(self.policy, command)
        workdir = self.resolve(str(cwd) if cwd else ".")
        if not workdir.is_dir():
            raise NotADirectoryError(str(cwd or "."))
        exec_id = uuid4().hex
        container_env(env)  # validates names; per-call values are passed as given
        call_env = {**self._exec_env, **(env or {}), EXEC_ID_VAR: exec_id}
        binary = self._resolve_runtime()[1]
        return exec_argv(binary, self.name, command, cwd=str(workdir), env=call_env), exec_id

    def kill_exec(self, exec_id: str) -> None:
        """Kill one exec's whole in-container process tree, or the container.

        Killing the CLI client does not stop the process in the container, so
        this runs a second exec that kills every process carrying the first
        one's marker. If that cannot be confirmed the container is removed:
        a runaway command must not outlive its timeout.
        """
        if not self._started:
            return
        binary = self._resolve_runtime()[1]
        argv = [
            binary,
            "exec",
            self.name,
            "sh",
            "-c",
            _KILL_SCRIPT,
            "superqode-kill",
            f"{EXEC_ID_VAR}={exec_id}",
        ]
        try:
            killed = _cli(argv, 30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            killed = False
        if not killed:
            self._remove(strict=False)

    def shell(
        self,
        command: str,
        *,
        timeout: int | None = 120,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> SandboxShellResult:
        """Run one shell line in the container and capture its output.

        Raises ``subprocess.TimeoutExpired`` on timeout, like the local
        backend, after the in-container process tree has been killed.
        """
        self.start()
        argv, exec_id = self._exec(command, cwd, env)
        process = subprocess.Popen(
            argv,
            env=_client_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except BaseException:
            self.kill_exec(exec_id)
            process.kill()
            process.communicate()
            raise
        return SandboxShellResult(
            command=command, exit_code=process.returncode, stdout=stdout, stderr=stderr
        )

    async def spawn(
        self, command: str, cwd: str | Path | None = None, env: dict[str, str] | None = None
    ) -> asyncio.subprocess.Process:
        """Start a shell line and return the exec client as an asyncio process.

        Its stdout/stderr pipes stream the command's output as it is produced.
        Stop it with ``stop()``, never with ``process.kill()`` alone.
        """
        await asyncio.to_thread(self.start)
        argv, exec_id = self._exec(command, cwd, env)
        process = await asyncio.create_subprocess_exec(
            *argv,
            env=_client_env(),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        process.superqode_exec_id = exec_id  # type: ignore[attr-defined]
        return process

    async def stop(self, process: asyncio.subprocess.Process) -> None:
        """Kill a spawned command's in-container tree and reap the client."""
        exec_id = getattr(process, "superqode_exec_id", None)
        if exec_id and process.returncode is None:
            # Shielded: a second cancellation must not leave the tree running.
            await asyncio.shield(asyncio.to_thread(self.kill_exec, exec_id))
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.communicate()

    async def shell_stream(
        self,
        command: str,
        *,
        timeout: float | None = 120,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        on_output: Callable[[str, str], Awaitable[None] | None] | None = None,
    ) -> SandboxShellResult:
        """Async ``shell`` that calls ``on_output(stream_name, text)`` per chunk.

        Raises ``TimeoutError`` on timeout. On timeout or cancellation the
        in-container process tree is killed before the exception propagates.
        """
        process = await self.spawn(command, cwd, env)
        chunks: dict[str, list[str]] = {"stdout": [], "stderr": []}

        async def pump(stream: asyncio.StreamReader, label: str) -> None:
            while chunk := await stream.read(65536):
                text = chunk.decode("utf-8", errors="replace")
                chunks[label].append(text)
                if on_output is not None:
                    result = on_output(label, text)
                    if hasattr(result, "__await__"):
                        await result

        async def collect() -> int:
            await asyncio.gather(pump(process.stdout, "stdout"), pump(process.stderr, "stderr"))
            return await process.wait()

        try:
            exit_code = await asyncio.wait_for(collect(), timeout)
        except BaseException:
            await self.stop(process)
            raise
        return SandboxShellResult(
            command=command,
            exit_code=exit_code,
            stdout="".join(chunks["stdout"]),
            stderr="".join(chunks["stderr"]),
        )


# -- session wiring (``--sandbox container``) --------------------------------

_SESSIONS: dict[str, ContainerSandboxBackend] = {}
_SESSIONS_LOCK = threading.Lock()


def _user_setting(key: str) -> str | None:
    """``sandbox.container.<key>`` from the user's own config, never a project's."""
    from superqode.sandbox import policy as _policy

    section = _policy._sandbox_section(_policy._user_config_path()).get("container")
    value = section.get(key) if isinstance(section, Mapping) else None
    return str(value).strip() if value else None


def session_enabled() -> bool:
    """True when this session asked for the container and has not opted out since.

    ``--sandbox container`` sets ``SUPERQODE_SANDBOX_CONTAINER=1``. A later
    explicit ``danger-full-access`` (``:sandbox``) turns the container off
    together with the OS sandbox.
    """
    if os.environ.get(CONTAINER_ENV, "").strip() != "1":
        return False
    from superqode.sandbox.policy import MODE_DANGER, MODE_OFF, resolve_policy

    return resolve_policy().mode not in (MODE_DANGER, MODE_OFF)


def session_backend(workspace: str | Path) -> ContainerSandboxBackend | None:
    """The session's container for *workspace*, or ``None`` when not enabled.

    One container per workspace per process, created on first use and removed
    at exit. Raises ``SandboxUnavailable`` (and runs nothing) when the mode is
    on but no pinned image is configured: there is no fallback to the host.
    """
    if not session_enabled():
        return None
    root = str(Path(workspace).resolve())
    with _SESSIONS_LOCK:
        backend = _SESSIONS.get(root)
        if backend is not None:
            return backend
        image = os.environ.get(IMAGE_ENV, "").strip() or _user_setting("image")
        if not image:
            raise SandboxUnavailable(
                "Container sandbox: no image configured. Set sandbox.container.image in "
                f"~/.superqode.yaml (or {IMAGE_ENV}) to an image pinned by digest "
                "(name@sha256:<digest>) that is already in the local image store."
            )
        runtime = os.environ.get(RUNTIME_ENV, "").strip() or _user_setting("runtime")
        try:
            backend = ContainerSandboxBackend(
                root, image=image, runtime=runtime or None, network="proxy"
            )
        except ValueError as error:
            raise SandboxUnavailable(f"Container sandbox: {error}") from error
        _SESSIONS[root] = backend
        return backend


def close_sessions() -> None:
    """Remove every session container. Also happens at interpreter exit."""
    with _SESSIONS_LOCK:
        backends = list(_SESSIONS.values())
        _SESSIONS.clear()
    for backend in backends:
        try:
            backend.close()
        except Exception:
            pass


__all__ = [
    "CONTAINER_ENV",
    "IMAGE_ENV",
    "RUNTIME_ENV",
    "close_sessions",
    "network_argv",
    "relay_argv",
    "session_backend",
    "session_enabled",
    "ContainerSandboxBackend",
    "ImageMissing",
    "NAME_PREFIX",
    "RUNTIMES",
    "container_env",
    "detect_runtime",
    "exec_argv",
    "reap_stale",
    "require_pinned",
    "run_argv",
    "runtime_available",
]
