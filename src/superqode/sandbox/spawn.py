"""The one way model-reachable code starts a process.

Every subprocess a model can cause (shell commands, search helpers, linters,
MCP stdio servers, peer agents, the RLM kernel) goes through this module, so
the isolation policy and the shell environment policy are applied in one
place. A repository test fails when a new spawn site bypasses it.

Network: a confined spawn in a networked mode can reach only the egress
allow-list proxy (:mod:`superqode.sandbox.egress_proxy`). The proxy is started
on the first such spawn, and the wrapped argv itself sets ``HTTP_PROXY``,
``HTTPS_PROXY`` and ``ALL_PROXY`` (upper and lower case) and replaces
``NO_PROXY`` for the child, so callers of :func:`wrap_command` and
:func:`sandboxed_argv`, which build their own environment, get it too.

All helpers raise :class:`~superqode.sandbox.policy.SandboxUnavailable` when
the policy requires confinement and the host cannot provide it. Callers must
let that propagate to the user; never fall back to an unconfined spawn.

Trusted-caller keywords, common to all helpers:

``mode``            override the policy mode for this spawn (never loosen it
                    on a model's say-so).
``allow_network``   False: no network for this spawn. True: allow-listed
                    egress through the host proxy, in any confined mode. A
                    confined process never gets direct network; see
                    :func:`~superqode.sandbox.local_sandbox.build_sandboxed_argv`.
``allowed_hosts``   egress allow-list entries for this spawn only (a peer
                    agent's vendor hosts). Never model-supplied.
``network_label``   name recorded with this spawn's refused destinations
                    (the agent id). Empty for ordinary commands.
``loopback_ports``  ports on this machine's loopback the spawn may reach (a
                    local model server the user picked). Never model-supplied.
``publish``         a :class:`~superqode.sandbox.published_port.PublishedPort`:
                    one server inside the spawn the host must reach.
``extra_writable``  extra writable directories (a peer agent's state dir).
``allow_read``      paths exempt from the credential deny-list (that agent's
                    own login file).
``workspace``       the writable project directory, when the process starts
                    in a subdirectory of it. Defaults to ``cwd``.
``filter_env``      False keeps the caller's environment as given. Default
                    True applies the shell environment policy.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Any, Mapping, Sequence

from .local_sandbox import SandboxPlan, build_sandboxed_argv
from .policy import SandboxUnavailable
from .published_port import PublishedPort

_SHELL = "/bin/sh"


from .policy import harden_host_git as _harden_host_git

_harden_host_git()


def plan_spawn(
    argv: Sequence[str],
    cwd: Path | str,
    *,
    mode: str | None = None,
    allow_network: bool | None = None,
    extra_writable: Sequence[Path | str] = (),
    allow_read: Sequence[Path | str] = (),
    workspace: Path | str | None = None,
    allowed_hosts: Sequence[str] = (),
    network_label: str = "",
    loopback_ports: Sequence[int] = (),
    publish: PublishedPort | None = None,
) -> SandboxPlan:
    """Plan a spawn of *argv* in *cwd* under the isolation policy."""
    return build_sandboxed_argv(
        [str(part) for part in argv],
        Path(cwd),
        mode,
        allow_network=allow_network,
        extra_writable=tuple(extra_writable),
        allow_read=tuple(allow_read),
        workspace=Path(workspace) if workspace is not None else None,
        allowed_hosts=tuple(allowed_hosts),
        network_label=network_label,
        loopback_ports=tuple(loopback_ports),
        publish=publish,
    )


def sandboxed_argv(argv: Sequence[str], cwd: Path | str, **options: Any) -> list[str]:
    """The argv to execute for *argv*: wrapped when confined, unchanged when not."""
    return plan_spawn(argv, cwd, **options).argv


def wrap_command(
    command: str, args: Sequence[str], cwd: Path | str, **options: Any
) -> tuple[str, list[str]]:
    """Wrap a ``command`` + ``args`` pair, for APIs that take them separately."""
    argv = sandboxed_argv([command, *args], cwd, **options)
    return argv[0], list(argv[1:])


def spawn_env(
    base: Mapping[str, str] | None = None,
    *,
    extra: Mapping[str, str] | None = None,
    filter_env: bool = True,
) -> dict[str, str] | None:
    """Environment for a model-reachable child process.

    *base* defaults to this process's environment and is filtered by the shell
    environment policy. *extra* is added afterwards, unfiltered: it is for
    values the user configured for that child on purpose (an MCP server's
    ``env`` block). Returns None only when the child may inherit everything.
    """
    if filter_env:
        from superqode.tools.env_policy import build_shell_env

        env = build_shell_env(dict(base) if base is not None else None)
    else:
        env = dict(base) if base is not None else None
    if extra:
        env = dict(os.environ) if env is None else env
        env.update({str(key): str(value) for key, value in extra.items()})
    return env


def loader_safe(
    argv: Sequence[str], env: Mapping[str, str] | None
) -> tuple[list[str], dict[str, str] | None]:
    """Keep *env*'s dynamic-loader settings away from the sandbox program.

    ``LD_PRELOAD`` from an agent or a project would load code into ``bwrap``
    itself, before it has confined anything. ``bwrap`` sets those variables
    for the command instead. Values this process already runs with are the
    user's own. ``sandbox-exec`` is a system binary and ignores ``DYLD_*``.
    """
    argv = list(argv)
    if env is None or not argv or Path(argv[0]).name != "bwrap":
        return argv, None if env is None else dict(env)
    kept = dict(env)
    moved: list[str] = []
    for name, value in env.items():
        if name.startswith("LD_") and os.environ.get(name) != value:
            moved += ["--setenv", name, value]
            del kept[name]
    return [argv[0], *moved, *argv[1:]], kept


def _split(options: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    plan = {
        key: options.pop(key)
        for key in (
            "mode",
            "allow_network",
            "extra_writable",
            "allow_read",
            "workspace",
            "allowed_hosts",
            "network_label",
            "loopback_ports",
            "publish",
        )
        if key in options
    }
    env = {key: options.pop(key) for key in ("extra_env", "filter_env") if key in options}
    return plan, env, options


def _env(options: dict[str, Any], env_options: dict[str, Any]) -> dict[str, str] | None:
    return spawn_env(
        options.pop("env", None),
        extra=env_options.get("extra_env"),
        filter_env=env_options.get("filter_env", True),
    )


def _launch(
    plan: SandboxPlan, options: dict[str, Any], env_options: dict[str, Any]
) -> tuple[list[str], dict[str, str] | None]:
    """The argv and environment to start *plan* with."""
    env = _env(options, env_options)
    return loader_safe(plan.argv, env) if plan.applied else (plan.argv, env)


async def sandboxed_exec(
    argv: Sequence[str], cwd: Path | str, **options: Any
) -> asyncio.subprocess.Process:
    """``asyncio.create_subprocess_exec`` under the isolation policy.

    Remaining keywords (``stdin``, ``stdout``, ``stderr``, ``env``,
    ``start_new_session``, ...) are passed through.
    """
    plan_options, env_options, rest = _split(dict(options))
    plan = plan_spawn(argv, cwd, **plan_options)
    line, env = _launch(plan, rest, env_options)
    return await asyncio.create_subprocess_exec(*line, cwd=str(cwd), env=env, **rest)


async def sandboxed_shell(
    command: str, cwd: Path | str, **options: Any
) -> asyncio.subprocess.Process:
    """Run a shell command line under the isolation policy.

    Only for commands the model is meant to author as shell (the shell tool).
    Anything that interpolates a model value into a fixed command must build
    an argv and use :func:`sandboxed_exec`.
    """
    plan_options, env_options, rest = _split(dict(options))
    plan = plan_spawn([_SHELL, "-c", command], cwd, **plan_options)
    line, env = _launch(plan, rest, env_options)
    if plan.applied or os.name != "nt":
        return await asyncio.create_subprocess_exec(*line, cwd=str(cwd), env=env, **rest)
    # Unconfined on Windows: there is no /bin/sh, use the platform shell.
    return await asyncio.create_subprocess_shell(command, cwd=str(cwd), env=env, **rest)


def sandboxed_popen(argv: Sequence[str] | str, cwd: Path | str, **options: Any) -> subprocess.Popen:
    """``subprocess.Popen`` under the isolation policy.

    A string *argv* is treated as a shell command line. Pass PTY file
    descriptors through ``stdin``/``stdout``/``stderr`` as usual.
    """
    plan_options, env_options, rest = _split(dict(options))
    rest.pop("shell", None)
    if isinstance(argv, str):
        plan = plan_spawn([_SHELL, "-c", argv], cwd, **plan_options)
        if not plan.applied and os.name == "nt":
            return subprocess.Popen(
                argv, shell=True, cwd=str(cwd), env=_env(rest, env_options), **rest
            )
    else:
        plan = plan_spawn(argv, cwd, **plan_options)
    line, env = _launch(plan, rest, env_options)
    return subprocess.Popen(line, cwd=str(cwd), env=env, **rest)


def sandboxed_run(
    argv: Sequence[str] | str, cwd: Path | str, **options: Any
) -> subprocess.CompletedProcess:
    """``subprocess.run`` under the isolation policy. A string is a shell line."""
    plan_options, env_options, rest = _split(dict(options))
    rest.pop("shell", None)
    if isinstance(argv, str):
        plan = plan_spawn([_SHELL, "-c", argv], cwd, **plan_options)
        if not plan.applied and os.name == "nt":
            # Unconfined on Windows: there is no /bin/sh, use the platform shell.
            return subprocess.run(
                argv, shell=True, cwd=str(cwd), env=_env(rest, env_options), **rest
            )
    else:
        plan = plan_spawn(argv, cwd, **plan_options)
    line, env = _launch(plan, rest, env_options)
    return subprocess.run(line, cwd=str(cwd), env=env, **rest)


__all__ = [
    "SandboxUnavailable",
    "loader_safe",
    "plan_spawn",
    "sandboxed_argv",
    "sandboxed_exec",
    "sandboxed_popen",
    "sandboxed_run",
    "sandboxed_shell",
    "spawn_env",
    "wrap_command",
]
