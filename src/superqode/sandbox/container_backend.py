"""Long-lived container sandbox for model tools (Phase 3 spike, shell only).

One container per session. The container sees the workspace and nothing else
of the host: no home directory, no host environment, no host processes. Model
API calls and credentials stay in the host process; only the commands the model
asks for run inside.

Supported runtimes, in selection order: Apple Container (macOS 26+, Apple
Silicon, service running), Docker, Podman. Only the argv differs between them;
see ``run_argv`` and friends.

Not wired into ``VALID_MODES`` or the CLI. Callers opt in by constructing a
backend and putting it on ``ToolContext.sandbox_backend``.
"""

from __future__ import annotations

import asyncio
import atexit
import os
import platform
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Awaitable, Callable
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
EXEC_ID_VAR = "SUPERQODE_EXEC_ID"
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
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[key] = proxy_url
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1"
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
    cpus: str = "2",
    memory: str = "2G",
    uid: int | None = None,
    gid: int | None = None,
    rootless: bool = False,
) -> list[str]:
    """Argv that creates and starts the detached session container."""
    require_pinned(image)
    if network not in ("default", "none"):
        raise ValueError("network must be 'default' or 'none'")
    root = str(workspace)
    if not workspace.is_absolute() or any(c in root for c in ",:\n"):
        raise ValueError("Workspace must be an absolute path without ',' or ':'")
    user = f"{os.getuid() if uid is None else uid}:{os.getgid() if gid is None else gid}"
    argv = [binary, "run", "--detach", "--name", name, "--read-only"]
    if runtime == "apple-container":
        argv += ["--tmpfs", "/tmp", "--volume", f"{root}:{root}"]
        if network == "none":
            argv += ["--network", "none", "--no-dns"]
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
        self.network = network
        self.cpus = cpus
        self.memory = memory
        self.start_timeout = start_timeout
        self.env = container_env(env, proxy_url=proxy_url)
        self.name = f"{NAME_PREFIX}{os.getpid()}-{uuid4().hex[:12]}"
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
            "cpus": self.cpus,
            "memory": self.memory,
        }

    def resolve(self, path: str, *, must_exist: bool = True) -> Path:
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
            return super().resolve(str(relative), must_exist=must_exist)
        return super().resolve(str(path or "."), must_exist=must_exist)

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
            try:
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
            except BaseException:
                # Timeout, Ctrl-C and failure all leave no container behind.
                self._remove(strict=False)
                raise
            self._started = True

    def _remove(self, *, strict: bool) -> None:
        with self._lock:
            self._started = False
            if self._runtime is None:
                return
            runtime, binary = self._runtime
            try:
                done = _cli(remove_argv(runtime, binary, self.name), 60)
            except (OSError, subprocess.TimeoutExpired) as error:
                if strict:
                    raise RuntimeError(f"Sandbox cleanup failed for {self.name}") from error
                return
            if done.returncode and not _gone(done.stderr + done.stdout):
                if strict:
                    raise RuntimeError(
                        f"Could not remove sandbox {self.name}: {done.stderr.strip()[-400:]}"
                    )
                return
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
        call_env = {**(env or {}), EXEC_ID_VAR: exec_id}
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


__all__ = [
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
