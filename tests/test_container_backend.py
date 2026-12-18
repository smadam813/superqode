"""Container sandbox backend (Phase 3 spike).

Unit tests need no runtime. Integration tests start real containers and are
skipped for a runtime that is not installed/running or does not already hold
the pinned test image locally; they never pull.
"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from superqode.sandbox import container_backend as cb
from superqode.sandbox.container_backend import (
    ContainerSandboxBackend,
    ImageMissing,
    container_env,
    exec_argv,
    reap_stale,
    remove_argv,
    run_argv,
)
from superqode.sandbox.policy import SandboxUnavailable
from superqode.tools.base import ToolContext
from superqode.tools.shell_tools import BashTool

IMAGE = os.environ.get(
    "SUPERQODE_TEST_SANDBOX_IMAGE",
    "alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc",
)
FAKE = "example/tools@sha256:" + "a" * 64


# ---------------------------------------------------------------- unit


def _run(runtime: str, tmp_path: Path, **overrides) -> list[str]:
    options = {
        "name": "superqode-sbx-1-abc",
        "image": FAKE,
        "workspace": tmp_path,
        "env": container_env(),
        "uid": 501,
        "gid": 20,
    }
    return run_argv(runtime, f"/bin/{runtime}", **(options | overrides))


def _pairs(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i, item in enumerate(argv) if item == flag]


@pytest.mark.parametrize("runtime", ["docker", "podman"])
def test_run_argv_docker_like(runtime: str, tmp_path: Path) -> None:
    argv = _run(runtime, tmp_path)
    assert argv[:5] == [f"/bin/{runtime}", "run", "--detach", "--name", "superqode-sbx-1-abc"]
    assert "--read-only" in argv and "--init" in argv
    assert _pairs(argv, "--pull") == ["never"]
    assert _pairs(argv, "--cap-drop") == ["ALL"]
    assert _pairs(argv, "--security-opt") == ["no-new-privileges"]
    assert _pairs(argv, "--user") == ["501:20"]
    assert _pairs(argv, "--cpus") == ["2"] and _pairs(argv, "--memory") == ["2G"]
    assert _pairs(argv, "--mount") == [f"type=bind,source={tmp_path},target={tmp_path}"]
    assert _pairs(argv, "--workdir") == [str(tmp_path)]
    assert _pairs(argv, "--tmpfs")[0].startswith("/tmp:")
    assert argv[-4:] == ["--entrypoint", "sleep", FAKE, "2147483647"]
    # Exactly one mount, default network, nothing privileged.
    assert "--volume" not in argv and "-v" not in argv and "--network" not in argv
    for forbidden in ("--privileged", "--cap-add", "--pid", "--ipc", "--device", "--env-file"):
        assert forbidden not in argv
    assert "host" not in argv


def test_run_argv_apple(tmp_path: Path) -> None:
    argv = _run("apple-container", tmp_path)
    assert argv[:3] == ["/bin/apple-container", "run", "--detach"]
    assert "--read-only" in argv
    assert _pairs(argv, "--volume") == [f"{tmp_path}:{tmp_path}"]
    assert _pairs(argv, "--tmpfs") == ["/tmp"]
    assert _pairs(argv, "--user") == ["501:20"]
    assert "--mount" not in argv and "--network" not in argv
    assert argv[-4:] == ["--entrypoint", "sleep", FAKE, "2147483647"]


def test_network_none_and_podman_rootless(tmp_path: Path) -> None:
    assert _pairs(_run("docker", tmp_path, network="none"), "--network") == ["none"]
    apple = _run("apple-container", tmp_path, network="none")
    assert _pairs(apple, "--network") == ["none"] and "--no-dns" in apple
    assert _pairs(_run("podman", tmp_path, rootless=True), "--userns") == ["keep-id"]
    assert "--userns" not in _run("podman", tmp_path)
    with pytest.raises(ValueError):
        _run("docker", tmp_path, network="host")


@pytest.mark.parametrize(
    "image",
    ["alpine", "alpine:3", "alpine:latest", "alpine@sha256:abc", f"alpine@sha256:{'A' * 64}", None],
)
def test_tags_and_bad_digests_are_refused(image, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="pinned by SHA-256 digest"):
        _run("docker", tmp_path, image=image)
    with pytest.raises(ValueError, match="pinned by SHA-256 digest"):
        ContainerSandboxBackend(tmp_path, image=image)


def test_workspace_path_cannot_smuggle_mount_options(tmp_path: Path) -> None:
    for bad in (tmp_path / "a,readonly", tmp_path / "a:b", Path("relative")):
        with pytest.raises(ValueError):
            _run("docker", tmp_path, workspace=bad)


def test_env_is_minimal_and_never_inherits_host(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host-secret")
    backend = ContainerSandboxBackend(tmp_path, image=FAKE)
    assert backend.env == {
        "PATH": cb.CONTAINER_PATH,
        "HOME": "/tmp",
        "TERM": "dumb",
        "LANG": "C.UTF-8",
    }
    for runtime in cb.RUNTIMES:
        argv = _run(runtime, tmp_path, env=backend.env)
        joined = "\0".join(argv)
        assert "EXAMPLE_API_KEY" not in joined and "sk-host-secret" not in joined
        # Every --env is KEY=VALUE; a bare KEY would copy the host value.
        assert all("=" in value for value in _pairs(argv, "--env"))
    monkeypatch.setattr(cb, "detect_runtime", lambda override=None: ("docker", "/bin/docker"))
    argv, exec_id = backend._exec("env", None, {"CI": "1"})
    assert _pairs(argv, "--env") == ["CI=1", f"{cb.EXEC_ID_VAR}={exec_id}"]
    assert "EXAMPLE_API_KEY" not in cb._client_env()
    with pytest.raises(ValueError):
        container_env({"A=B": "x"})


def test_proxy_hook_sets_proxy_variables() -> None:
    env = container_env(proxy_url="http://proxy.internal:3128")
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        assert env[key] == "http://proxy.internal:3128"
    assert "HTTP_PROXY" not in container_env()


def test_proxy_network_argv(tmp_path: Path) -> None:
    argv = _run("docker", tmp_path, network="proxy", network_name="sbx-net")
    assert _pairs(argv, "--network") == ["sbx-net"]
    with pytest.raises(ValueError):
        _run("docker", tmp_path, network="proxy")
    with pytest.raises(ValueError):
        _run("docker", tmp_path, network="host")
    apple = _run("apple-container", tmp_path, network="proxy", network_name="sbx-net")
    assert _pairs(apple, "--network") == ["sbx-net"]
    assert cb.network_argv("container", "rm", "n", "apple-container")[1:] == [
        "network",
        "delete",
        "n",
    ]
    assert cb.network_argv("docker", "create", "n") == [
        "docker",
        "network",
        "create",
        "--internal",
        "n",
    ]


def test_relay_argv_runs_only_the_relay() -> None:
    argv = cb.relay_argv(
        "docker", name="r", image=FAKE, target=("tcp", "host.docker.internal", "4000"), uid=7, gid=8
    )
    assert argv[-4:] == ["3128", "tcp", "host.docker.internal", "4000"]
    assert argv[argv.index(FAKE) - 2 : argv.index(FAKE)] == ["--entrypoint", "python3"]
    assert argv[argv.index(FAKE) + 1 : argv.index(FAKE) + 4] == ["-I", "-S", "-c"]
    assert _pairs(argv, "--user") == ["7:8"]
    assert _pairs(argv, "--cap-drop") == ["ALL"]
    assert "--read-only" in argv and "--network" not in argv
    assert not any(flag in argv for flag in ("--mount", "--volume", "--env", "--privileged"))
    unix = cb.relay_argv(
        "docker",
        name="r",
        image=FAKE,
        target=("unix", "/run/superqode-egress/p.sock"),
        socket_dir="/host/dir",
        host_gateway=False,
    )
    assert _pairs(unix, "--mount") == [
        "type=bind,source=/host/dir,target=/run/superqode-egress,readonly"
    ]
    assert "--add-host" not in unix
    with pytest.raises(ValueError):
        cb.relay_argv("docker", name="r", image="python:3", target=("tcp", "h", "1"))


def test_proxy_start_and_close_sequence(monkeypatch, tmp_path: Path) -> None:
    from superqode.sandbox import egress_proxy

    cli = FakeCli(None)
    monkeypatch.setattr(cb, "_cli", cli)
    monkeypatch.setattr(cb, "detect_runtime", lambda override=None: ("docker", "/bin/docker"))
    monkeypatch.setattr(cb.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        egress_proxy, "endpoint_for", lambda *a, **k: egress_proxy.Endpoint(4567, None, (), "")
    )
    backend = ContainerSandboxBackend(tmp_path, image=FAKE, network="proxy")
    assert "HTTPS_PROXY" not in backend.env
    backend.start()
    exec_line, _ = backend._exec("true", None, None)
    assert f"HTTPS_PROXY=http://{backend.relay_name}:3128" in exec_line
    assert cli.verbs() == ["image", "network", "run", "network", "exec", "run", "exec"]
    relay, sandbox = [call for call in cli.calls if call[1] == "run"]
    assert relay[-3:] == ["tcp", "host.docker.internal", "4567"]
    assert _pairs(sandbox, "--network") == [backend.network_name]
    backend.close()
    assert [call[1:] for call in cli.calls[-3:]] == [
        ["rm", "--force", "--volumes", backend.name],
        ["rm", "--force", "--volumes", backend.relay_name],
        ["network", "rm", backend.network_name],
    ]


def test_failed_relay_start_leaves_nothing_and_never_runs_unproxied(
    monkeypatch, tmp_path: Path
) -> None:
    from superqode.sandbox import egress_proxy

    cli = FakeCli({"exec": 1})  # the relay never becomes reachable
    monkeypatch.setattr(cb, "_cli", cli)
    monkeypatch.setattr(cb, "detect_runtime", lambda override=None: ("docker", "/bin/docker"))
    monkeypatch.setattr(
        egress_proxy, "endpoint_for", lambda *a, **k: egress_proxy.Endpoint(4567, None, (), "")
    )
    backend = ContainerSandboxBackend(tmp_path, image=FAKE, network="proxy")
    with pytest.raises(SandboxUnavailable):
        backend.start()
    assert sum(call[1] == "run" for call in cli.calls) == 1  # the relay only
    assert ["network", "rm", backend.network_name] in [call[1:] for call in cli.calls]
    assert backend not in cb._LIVE


def test_session_backend_is_opt_in_and_fails_closed(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cb, "_SESSIONS", {})
    monkeypatch.delenv(cb.CONTAINER_ENV, raising=False)
    monkeypatch.delenv(cb.IMAGE_ENV, raising=False)
    assert cb.session_backend(tmp_path) is None
    monkeypatch.setenv(cb.CONTAINER_ENV, "1")
    with pytest.raises(SandboxUnavailable, match="no image configured"):
        cb.session_backend(tmp_path)
    monkeypatch.setenv(cb.IMAGE_ENV, "python:3.13")
    with pytest.raises(SandboxUnavailable, match="pinned"):
        cb.session_backend(tmp_path)
    monkeypatch.setenv(cb.IMAGE_ENV, FAKE)
    backend = cb.session_backend(tmp_path)
    assert backend is cb.session_backend(tmp_path)
    assert backend.network == "proxy" and backend.root == tmp_path.resolve()
    # An explicit danger-full-access later in the session turns it off.
    from superqode.sandbox.policy import set_session_mode

    set_session_mode("danger-full-access")
    assert cb.session_backend(tmp_path) is None


def test_user_config_supplies_the_image(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cb, "_SESSIONS", {})
    monkeypatch.setenv(cb.CONTAINER_ENV, "1")
    monkeypatch.delenv(cb.IMAGE_ENV, raising=False)
    from superqode.sandbox import policy

    config = tmp_path / "user.yaml"
    config.write_text(f"sandbox:\n  container:\n    image: {FAKE}\n    runtime: docker\n")
    monkeypatch.setattr(policy, "_user_config_path", lambda: config)
    backend = cb.session_backend(tmp_path)
    assert backend.image == FAKE and backend._runtime_override == "docker"


def test_sandbox_flag_container_keeps_the_os_sandbox(monkeypatch) -> None:
    from superqode.main import _apply_sandbox_flag
    from superqode.sandbox.policy import MODE_ENV, resolve_policy

    monkeypatch.delenv(cb.CONTAINER_ENV, raising=False)
    monkeypatch.delenv(MODE_ENV, raising=False)
    assert _apply_sandbox_flag("container") == "local"
    assert os.environ[cb.CONTAINER_ENV] == "1"
    assert resolve_policy().mode == "workspace-write"
    monkeypatch.delenv(cb.CONTAINER_ENV)
    monkeypatch.delenv(MODE_ENV)


@pytest.mark.asyncio
async def test_bash_tool_container_mode_without_image_runs_nothing(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cb, "_SESSIONS", {})
    monkeypatch.setenv(cb.CONTAINER_ENV, "1")
    monkeypatch.delenv(cb.IMAGE_ENV, raising=False)
    marker = tmp_path / "ran"
    ctx = ToolContext(session_id="s", working_directory=tmp_path)
    result = await BashTool().execute({"command": f"touch {marker}"}, ctx)
    assert not result.success and "no image configured" in result.error
    assert not marker.exists()


def test_exec_and_remove_argv() -> None:
    assert exec_argv("/bin/docker", "n", "echo hi", cwd="/w", env={"A": "1"}) == [
        "/bin/docker",
        "exec",
        "--workdir",
        "/w",
        "--env",
        "A=1",
        "n",
        "sh",
        "-c",
        "echo hi",
    ]
    assert remove_argv("docker", "d", "n") == ["d", "rm", "--force", "--volumes", "n"]
    assert remove_argv("podman", "p", "n") == ["p", "rm", "--force", "--volumes", "n"]
    assert remove_argv("apple-container", "c", "n") == ["c", "delete", "--force", "n"]


def test_runtime_selection_order_and_override(monkeypatch) -> None:
    installed = {"docker", "podman"}
    monkeypatch.setattr(cb, "runtime_available", lambda r: f"/bin/{r}" if r in installed else None)
    assert cb.detect_runtime() == ("docker", "/bin/docker")
    assert cb.detect_runtime("podman") == ("podman", "/bin/podman")
    installed.add("apple-container")
    assert cb.detect_runtime()[0] == "apple-container"
    with pytest.raises(SandboxUnavailable):
        installed.clear()
        cb.detect_runtime()
    installed.add("docker")
    with pytest.raises(SandboxUnavailable):  # override never falls back
        cb.detect_runtime("podman")
    with pytest.raises(ValueError):
        ContainerSandboxBackend("/tmp", image=FAKE, runtime="lxc")


class FakeCli:
    """Records runtime CLI calls; ``fail`` maps a subcommand to an outcome."""

    def __init__(self, fail: dict[str, object] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail or {}

    def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        outcome = self.fail.get(argv[1])
        if isinstance(outcome, BaseException):
            raise outcome
        return subprocess.CompletedProcess(argv, int(outcome or 0), "", "boom" if outcome else "")

    def verbs(self) -> list[str]:
        return [call[1] for call in self.calls]


def _fake_backend(
    monkeypatch, tmp_path: Path, fail=None
) -> tuple[ContainerSandboxBackend, FakeCli]:
    cli = FakeCli(fail)
    monkeypatch.setattr(cb, "_cli", cli)
    monkeypatch.setattr(cb, "detect_runtime", lambda override=None: ("docker", "/bin/docker"))
    return ContainerSandboxBackend(tmp_path, image=FAKE), cli


def test_start_and_close_call_sequence(monkeypatch, tmp_path: Path) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path)
    backend.start()
    backend.start()  # idempotent
    assert cli.verbs() == ["image", "run", "exec"]
    assert backend in cb._LIVE
    backend.close()
    assert cli.calls[-1] == ["/bin/docker", "rm", "--force", "--volumes", backend.name]
    assert backend not in cb._LIVE


def test_missing_image_is_an_error_not_a_pull(monkeypatch, tmp_path: Path) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path, {"image": 1})
    with pytest.raises(ImageMissing, match="never pulled"):
        backend.start()
    assert cli.verbs() == ["image"]  # no run, no pull
    with pytest.raises(ImageMissing):
        backend.shell("true")
    assert "run" not in cli.verbs() and "pull" not in cli.verbs()


def test_prepare_pulls_only_when_asked(monkeypatch, tmp_path: Path) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path, {"image": 1})
    with pytest.raises(ImageMissing):
        backend.prepare()
    assert "pull" not in cli.verbs()
    backend.prepare(pull=True)
    assert cli.calls[-1] == ["/bin/docker", "pull", FAKE]


@pytest.mark.parametrize(
    "failure",
    [1, subprocess.TimeoutExpired("docker", 1), KeyboardInterrupt(), asyncio.CancelledError()],
)
def test_failed_timed_out_or_cancelled_start_removes_container(
    monkeypatch, tmp_path: Path, failure
) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path, {"run": failure})
    with pytest.raises((SandboxUnavailable, subprocess.TimeoutExpired, BaseException)):
        backend.start()
    assert cli.calls[-1][1:3] == ["rm", "--force"] and cli.calls[-1][-1] == backend.name
    assert backend not in cb._LIVE and not backend._started


def test_unconfirmed_kill_removes_the_container(monkeypatch, tmp_path: Path) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path)
    backend.start()
    cli.fail["exec"] = 1  # the kill exec reports survivors
    backend.kill_exec("deadbeef")
    assert cli.calls[-1][1] == "rm" and not backend._started


def test_atexit_hook_closes_live_backends(monkeypatch, tmp_path: Path) -> None:
    backend, cli = _fake_backend(monkeypatch, tmp_path)
    backend.start()
    cb._close_all()
    assert cli.calls[-1][1] == "rm" and backend not in cb._LIVE


def test_reap_stale_only_touches_dead_owners(monkeypatch) -> None:
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    names = [
        f"{cb.NAME_PREFIX}{dead.pid}-aaaa",
        f"{cb.NAME_PREFIX}{os.getpid()}-bbbb",
        "someone-elses-container",
        f"{cb.NAME_PREFIX}unparseable",
    ]
    removed: list[str] = []

    def cli(argv, timeout):
        if argv[1] == "ps":
            return subprocess.CompletedProcess(argv, 0, "\n".join(names), "")
        if argv[1:3] == ["network", "ls"]:
            return subprocess.CompletedProcess(argv, 0, "\n".join(f"{n}-net" for n in names), "")
        if argv[1] == "network":
            networks.append(argv[-1])
        else:
            removed.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, "", "")

    networks: list[str] = []
    monkeypatch.setattr(cb, "_cli", cli)
    monkeypatch.setattr(cb, "detect_runtime", lambda override=None: ("docker", "/bin/docker"))
    assert reap_stale() == [names[0]] == removed
    assert networks == [f"{names[0]}-net"]


def test_file_methods_are_confined_to_workspace(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    backend = ContainerSandboxBackend(root, image=FAKE)
    backend.write_file("a/b.txt", "one\ntwo")
    absolute = str(backend.root / "a" / "b.txt")
    assert backend.read_file(absolute) == "one\ntwo"  # same absolute path as in-container
    assert (root / "a" / "b.txt").read_text() == "one\ntwo"
    (tmp_path / "secret.txt").write_text("secret")
    (root / "link").symlink_to(tmp_path / "secret.txt")
    for escape in ("../secret.txt", str(tmp_path / "secret.txt"), "link", "/etc/passwd"):
        with pytest.raises((ValueError, FileNotFoundError)):
            backend.read_file(escape)


@pytest.mark.asyncio
async def test_bash_tool_refuses_background_in_container(tmp_path: Path) -> None:
    ctx = ToolContext(session_id="t", working_directory=tmp_path, sandbox_backend=object())
    result = await BashTool().execute({"command": "sleep 1", "run_in_background": True}, ctx)
    assert not result.success and "container sandbox" in result.error


@pytest.mark.asyncio
async def test_bash_tool_does_not_fall_back_to_host(tmp_path: Path) -> None:
    class Broken:
        async def spawn(self, command, cwd):
            raise SandboxUnavailable("no runtime")

    marker = tmp_path / "ran-on-host"
    ctx = ToolContext(session_id="t", working_directory=tmp_path, sandbox_backend=Broken())
    result = await BashTool().execute({"command": f"touch {marker}"}, ctx)
    assert not result.success and "no runtime" in result.error
    assert not marker.exists()


# --------------------------------------------------------- integration


def _usable(runtime: str) -> str | None:
    binary = cb.runtime_available(runtime)
    if not binary:
        return None
    present = cb._cli(cb.image_argv(runtime, binary, "inspect", IMAGE), 60).returncode == 0
    return binary if present else None


# conftest points HOME at an empty directory for every test. The runtime CLI
# needs the real one (Docker contexts live under it), so snapshot it at import.
_REAL_ENV = dict(os.environ)
_REAL_CLIENT_ENV = cb._client_env()
_USABLE = {runtime: _usable(runtime) for runtime in cb.RUNTIMES}


def _names(runtime: str) -> list[str]:
    listed = subprocess.run(
        cb.list_argv(runtime, _USABLE[runtime]),
        env=_REAL_CLIENT_ENV,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return listed.stdout.split()


@pytest.fixture(params=cb.RUNTIMES)
def runtime(request, monkeypatch) -> str:
    if not _USABLE[request.param]:
        pytest.skip(f"{request.param} is not running here or lacks the pinned test image")
    monkeypatch.setattr(cb, "_client_env", lambda: dict(_REAL_CLIENT_ENV))
    return request.param


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    path = tmp_path / "ws"
    path.mkdir()
    return path.resolve()


@pytest.fixture
def backend(runtime: str, workspace: Path, monkeypatch):
    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host-secret")
    sandbox = ContainerSandboxBackend(workspace, image=IMAGE, runtime=runtime)
    sandbox.start()
    yield sandbox
    sandbox.close()
    assert sandbox.name not in _names(runtime)


def test_container_sees_only_the_workspace(backend, workspace: Path) -> None:
    home = Path(_REAL_ENV["HOME"])
    assert backend.shell("pwd").stdout.strip() == str(workspace)
    assert backend.shell(f"test -e {home}").exit_code != 0
    assert backend.shell(f"test -e {home.parent}").exit_code != 0
    assert backend.shell("ls -A /home /root 2>/dev/null").stdout.split() in (
        ["/home:", "/root:"],
        ["/home:"],
    )
    # Every directory on the way down to the workspace holds nothing else.
    parent = backend.shell(f"ls -A {workspace.parent}").stdout.split()
    assert parent == [workspace.name]
    # Process table: the container's init, its idle sleep and this ps. No host processes.
    ps = backend.shell("ps -o pid,args").stdout.strip().splitlines()[1:]
    assert len(ps) <= 4, ps
    assert all("sleep" in line or "ps" in line or "init" in line for line in ps), ps
    mounts = backend.shell("cat /proc/mounts").stdout
    assert str(workspace) in mounts and str(home) + " " not in mounts


def test_cannot_read_host_file_outside_workspace(backend, workspace: Path) -> None:
    outside = workspace.parent / "outside.txt"
    outside.write_text("host-only-secret")
    result = backend.shell(f"cat {outside}; cat ../outside.txt")
    assert result.exit_code != 0
    assert "host-only-secret" not in result.stdout + result.stderr


def test_write_in_workspace_appears_on_host_with_owner(backend, workspace: Path) -> None:
    result = backend.shell("mkdir -p out && echo made-inside > out/file.txt && id -u")
    assert result.exit_code == 0 and result.stdout.strip() == str(os.getuid())
    target = workspace / "out" / "file.txt"
    assert target.read_text() == "made-inside\n"
    assert target.stat().st_uid == os.getuid()
    assert backend.read_file(str(target)) == "made-inside"  # host-side file method
    backend.write_file("from-host.txt", "hello")
    assert backend.shell("cat from-host.txt").stdout == "hello"


def test_root_is_read_only_and_tmp_is_writable(backend) -> None:
    assert backend.shell("touch /etc/x /x /usr/x").exit_code != 0
    assert backend.shell("echo ok > /tmp/x && cat /tmp/x && echo $HOME").stdout == "ok\n/tmp\n"


def test_no_host_environment(backend) -> None:
    env = backend.shell("env").stdout
    assert "EXAMPLE_API_KEY" not in env and "sk-host-secret" not in env
    names = {line.partition("=")[0] for line in env.splitlines()}
    fixed = {"PATH", "HOME", "TERM", "LANG", "PWD", "SHLVL", "HOSTNAME", cb.EXEC_ID_VAR}
    # Anything else was baked into the image (PYTHON_VERSION and the like),
    # never copied from this machine.
    assert not (names - fixed) & set(_REAL_ENV)
    assert backend.shell("echo $A", env={"A": "per-call"}).stdout == "per-call\n"


def test_exit_code_and_streams(backend) -> None:
    result = backend.shell("echo out; echo err >&2; exit 7")
    assert (result.exit_code, result.stdout, result.stderr) == (7, "out\n", "err\n")


TREE = "(sleep 301 & (setsid sleep 302 || sleep 302) & sleep 303 & wait)"


def _sleepers(sandbox) -> list[str]:
    lines = sandbox.shell("ps -o args").stdout.splitlines()
    return [line for line in lines if "sleep 30" in line and "ps" not in line]


def test_timeout_kills_process_tree_not_just_client(backend) -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        backend.shell(TREE, timeout=2)
    assert _sleepers(backend) == []
    assert backend._started  # the session container survives a command timeout
    assert backend.shell("echo alive").stdout == "alive\n"


def test_killing_only_the_client_would_leak(backend) -> None:
    """Shows why kill_exec exists: the exec client dying does not stop the command."""
    argv, exec_id = backend._exec("sleep 304", None, None)
    client = subprocess.Popen(argv, env=cb._client_env(), stdin=subprocess.DEVNULL)
    for _ in range(50):
        if "sleep 304" in backend.shell("ps -o args").stdout:
            break
    client.kill()
    client.wait()
    assert "sleep 304" in backend.shell("sleep 1; ps -o args").stdout
    backend.kill_exec(exec_id)
    assert "sleep 304" not in backend.shell("ps -o args").stdout


@pytest.mark.asyncio
async def test_shell_stream_streams_and_times_out(backend) -> None:
    seen: list[tuple[str, str]] = []
    result = await backend.shell_stream(
        "echo a; echo b >&2", on_output=lambda label, text: seen.append((label, text))
    )
    assert result.exit_code == 0 and sorted(seen) == [("stderr", "b\n"), ("stdout", "a\n")]
    with pytest.raises(TimeoutError):
        await backend.shell_stream(TREE, timeout=2)
    assert _sleepers(backend) == []


def _ctx(sandbox, workspace: Path, **kwargs) -> ToolContext:
    return ToolContext(
        session_id="t", working_directory=workspace, sandbox_backend=sandbox, **kwargs
    )


@pytest.mark.asyncio
async def test_real_bash_tool_runs_in_container(backend, workspace: Path) -> None:
    result = await BashTool().execute(
        {"command": "uname -s; pwd; echo x > made.txt; env"}, _ctx(backend, workspace)
    )
    assert result.success, result.error
    assert result.output.startswith(f"Linux\n{workspace}\n")
    assert "EXAMPLE_API_KEY" not in result.output
    assert (workspace / "made.txt").read_text() == "x\n"
    failed = await BashTool().execute({"command": "exit 3"}, _ctx(backend, workspace))
    assert not failed.success and failed.metadata["exit_code"] == 3


@pytest.mark.asyncio
async def test_real_bash_tool_streams_before_completion(backend, workspace: Path) -> None:
    loop = asyncio.get_running_loop()
    arrivals: list[tuple[float, str]] = []
    ctx = _ctx(backend, workspace, on_output=lambda text: arrivals.append((loop.time(), text)))
    started = loop.time()
    result = await BashTool().execute({"command": "echo first; sleep 2; echo second"}, ctx)
    finished = loop.time()
    assert result.success and result.metadata["streamed"]
    assert "".join(text for _, text in arrivals) == "first\nsecond\n"
    assert arrivals[0][0] - started < finished - started - 1.5  # first chunk came early


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_real_bash_tool_timeout_kills_tree(backend, workspace: Path, streaming) -> None:
    ctx = _ctx(backend, workspace, on_output=(lambda text: None) if streaming else None)
    result = await BashTool().execute({"command": TREE, "timeout": 2}, ctx)
    assert not result.success and result.metadata["timed_out"]
    assert _sleepers(backend) == []


@pytest.mark.asyncio
async def test_real_bash_tool_cancellation_kills_tree(backend, workspace: Path) -> None:
    task = asyncio.create_task(BashTool().execute({"command": TREE}, _ctx(backend, workspace)))
    for _ in range(100):
        await asyncio.sleep(0.1)
        if len(await asyncio.to_thread(_sleepers, backend)) >= 3:
            break
    else:
        pytest.fail("command never started")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _sleepers(backend) == []
    assert backend.name in _names(backend.runtime)


def test_network_none_has_only_loopback(runtime: str, workspace: Path) -> None:
    with ContainerSandboxBackend(workspace, image=IMAGE, runtime=runtime, network="none") as box:
        assert "eth0" not in box.shell("ls /sys/class/net").stdout.split()
        assert box.shell("cat /proc/net/route").stdout.strip().count("\n") == 0  # header only
    with ContainerSandboxBackend(workspace, image=IMAGE, runtime=runtime) as box:
        assert "eth0" in box.shell("ls /sys/class/net").stdout.split()
        assert box.shell("cat /proc/net/route").stdout.strip().count("\n") >= 1


PY_IMAGE = os.environ.get(
    "SUPERQODE_TEST_SANDBOX_PYTHON_IMAGE",
    "python@sha256:f45f653bdb4fe612ace86462b88f185fbcd54d2a000bff80be87fc09e1605732",
)
_FETCH = (
    'python3 -c "import sys,urllib.request,urllib.error\n'
    "try:\n    print(urllib.request.urlopen(sys.argv[1], timeout=15).status)\n"
    "except urllib.error.HTTPError as e:\n    print('HTTP', e.code)\n"
    "except Exception as e:\n    print('ERR', e)\" "
)
_DIRECT = (
    'python3 -c "import socket\ns=socket.socket(); s.settimeout(4)\n'
    "try:\n    s.connect(('1.1.1.1', 443)); print('DIRECT')\n"
    "except OSError as e:\n    print('blocked', e)\""
)


def _networks(kind: str, binary: str) -> list[str]:
    listing = ["list", "--quiet"] if kind == "apple-container" else ["ls", "--format", "{{.Name}}"]
    listed = subprocess.run(
        [binary, "network", *listing],
        env=_REAL_CLIENT_ENV,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return listed.stdout.split()


def test_host_relay_forwards_only_its_subnet() -> None:
    upstream = socket.socket()
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(1)
    relay = cb._HostRelay("127.0.0.1", "127.0.0.0/8", upstream.getsockname()[1])
    refused = cb._HostRelay("127.0.0.1", "10.99.0.0/24", upstream.getsockname()[1])
    try:
        with socket.create_connection(("127.0.0.1", relay.port), 5) as client:
            server, _ = upstream.accept()
            client.sendall(b"ping")
            assert server.recv(10) == b"ping"
            server.sendall(b"pong")
            assert client.recv(10) == b"pong"
            server.close()
        with socket.create_connection(("127.0.0.1", refused.port), 5) as outsider:
            outsider.settimeout(5)
            assert outsider.recv(10) == b""  # closed without reaching the proxy
        upstream.settimeout(0.5)
        with pytest.raises(socket.timeout):
            upstream.accept()
    finally:
        relay.close()
        refused.close()
        upstream.close()


@pytest.mark.parametrize("kind", ["apple-container", "docker", "podman"])
def test_proxy_network_reaches_only_the_egress_proxy(kind, workspace, monkeypatch) -> None:
    """No route out, no outside DNS, and the one way out is the host allow-list proxy.

    Needs no internet: the refusals come from the proxy itself, which shows the
    path container -> relay -> host proxy is the one in use.
    """
    # The runtime CLI needs the real HOME, which conftest replaces.
    monkeypatch.setattr(cb, "_client_env", lambda: dict(_REAL_CLIENT_ENV))
    binary = cb.runtime_available(kind)
    if not binary or cb._cli(cb.image_argv(kind, binary, "inspect", PY_IMAGE), 60).returncode:
        pytest.skip(f"{kind} is not running here or lacks the pinned python test image")
    from superqode.sandbox import egress_proxy

    def names() -> list[str]:
        return cb._cli(cb.list_argv(kind, binary), 30).stdout.split()

    monkeypatch.setenv("EXAMPLE_API_KEY", "sk-host-secret")
    egress_proxy.clear_denials()
    box = ContainerSandboxBackend(workspace, image=PY_IMAGE, runtime=kind, network="proxy")
    try:
        box.start()
        assert "blocked" in box.shell(_DIRECT).stdout
        assert "sk-host-secret" not in box.shell("env").stdout
        assert box.shell(_FETCH + "http://169.254.169.254/latest/").stdout.strip() == "HTTP 403"
        assert "HTTP 403" in box.shell(_FETCH + "http://10.0.0.1/").stdout  # private range
        assert "403" in box.shell(_FETCH + "https://not-allow-listed.example/").stdout
        hosts = {denial.host for denial in egress_proxy.recent_denials()}
        assert {"169.254.169.254", "not-allow-listed.example"} <= hosts
        assert box.name in names()
    finally:
        box.close()
    assert not {box.name, box.relay_name} & set(names())
    assert box.network_name not in _networks(kind, binary)


def test_container_gone_after_close_and_restartable(runtime: str, workspace: Path) -> None:
    box = ContainerSandboxBackend(workspace, image=IMAGE, runtime=runtime)
    assert box.shell("echo lazy-start").stdout == "lazy-start\n"
    assert box.name in _names(runtime)
    box.close()
    box.close()  # idempotent
    assert box.name not in _names(runtime)


def test_missing_image_fails_without_pulling(runtime: str, workspace: Path) -> None:
    absent = "alpine@sha256:" + "0" * 64
    box = ContainerSandboxBackend(workspace, image=absent, runtime=runtime)
    with pytest.raises(ImageMissing):
        box.shell("true")
    assert box.name not in _names(runtime)


_CHILD = """
import os, sys
from superqode.sandbox.container_backend import ContainerSandboxBackend
box = ContainerSandboxBackend(sys.argv[1], image=sys.argv[2], runtime=sys.argv[3])
box.start()
print(box.name, flush=True)
if sys.argv[4] == "crash":
    os._exit(0)  # no atexit, like SIGKILL
"""


def _child(workspace: Path, runtime: str, mode: str) -> str:
    done = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(_CHILD), str(workspace), IMAGE, runtime, mode],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
        env=_REAL_ENV,
    )
    return done.stdout.strip()


def test_atexit_removes_container_when_session_never_closes(runtime, workspace) -> None:
    name = _child(workspace, runtime, "exit")
    assert name.startswith(cb.NAME_PREFIX) and name not in _names(runtime)


def test_reap_stale_removes_leftover_of_crashed_session(runtime, workspace, backend) -> None:
    name = _child(workspace, runtime, "crash")
    assert name in _names(runtime)  # the crash really leaked it
    assert name in reap_stale(runtime)
    assert name not in _names(runtime)
    assert backend.name in _names(runtime)  # a live session is left alone
