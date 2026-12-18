#!/usr/bin/env python3
"""Drive the Phase 3 container sandbox spike by hand.

    # run the real shell tool inside a container that sees only WORKSPACE
    scripts/container_sandbox_spike.py run --image NAME@sha256:... -C WORKSPACE 'id; pwd; env'

    # latency and throughput on every runtime that is available, vs Phase 1
    scripts/container_sandbox_spike.py bench --image NAME@sha256:...

The image must already be in the runtime's local store; pass --pull to fetch
it (by digest) first. Nothing is pulled otherwise.
"""

from __future__ import annotations

import argparse
import asyncio
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from superqode.sandbox import container_backend as cb
from superqode.sandbox.container_backend import ContainerSandboxBackend
from superqode.tools.base import ToolContext
from superqode.tools.shell_tools import BashTool

BIG = 50 * 1024 * 1024
BIG_COMMAND = f"yes 0123456789abcdef | head -c {BIG}"
FIRST_BYTE_COMMAND = "echo ready; sleep 1"


async def run_tool(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    backend = ContainerSandboxBackend(
        workspace, image=args.image, runtime=args.runtime, network=args.network
    )
    print(f"[runtime: {backend.prepare(pull=args.pull)}  container: {backend.name}]", flush=True)
    try:
        ctx = ToolContext(
            session_id="spike",
            working_directory=workspace,
            sandbox_backend=backend,
            on_output=lambda text: print(text, end="", flush=True),
        )
        result = await BashTool().execute({"command": args.command, "timeout": args.timeout}, ctx)
    finally:
        backend.close()
    print(f"\n[success={result.success} metadata={result.metadata} error={result.error}]")
    return 0 if result.success else 1


def _ms(samples: list[float]) -> str:
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * len(ordered))) - 1)]
    return f"median {statistics.median(ordered) * 1000:7.1f} ms   p95 {p95 * 1000:7.1f} ms"


def _timed(call) -> float:
    started = time.perf_counter()
    call()
    return time.perf_counter() - started


async def _first_byte(spawn) -> float:
    started = time.perf_counter()
    process = await spawn()
    await process.stdout.read(1)
    elapsed = time.perf_counter() - started
    await process.communicate()
    return elapsed


async def _throughput(spawn) -> tuple[int, float]:
    started = time.perf_counter()
    process = await spawn()
    total = 0
    while chunk := await process.stdout.read(1 << 16):
        total += len(chunk)
    await process.wait()
    return total, time.perf_counter() - started


def _host_spawn(command: str, cwd: Path):
    from superqode.sandbox.spawn import sandboxed_shell

    return lambda: sandboxed_shell(
        command, cwd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )


async def bench(args: argparse.Namespace) -> int:
    from superqode.sandbox.policy import current_mode
    from superqode.sandbox.spawn import sandboxed_run

    runs = args.runs
    with tempfile.TemporaryDirectory(prefix="sqbench-", dir=args.workspace) as raw:
        workspace = Path(raw).resolve()
        print(f"Phase 1 OS sandbox (sandboxed_run, mode={current_mode()})")
        sandboxed_run("true", workspace, capture_output=True)
        samples = [
            _timed(lambda: sandboxed_run("true", workspace, capture_output=True))
            for _ in range(runs)
        ]
        print(f"  exec `true` x{runs}:        {_ms(samples)}")
        first = [await _first_byte(_host_spawn(FIRST_BYTE_COMMAND, workspace)) for _ in range(10)]
        print(f"  first output byte x10:    {_ms(first)}")
        total, elapsed = await _throughput(_host_spawn(BIG_COMMAND, workspace))
        print(
            f"  {total / 1e6:.0f} MB stdout:            {elapsed:.2f} s  ({total / 1e6 / elapsed:.0f} MB/s)"
        )

        for runtime in cb.RUNTIMES:
            if args.runtime and runtime != args.runtime:
                continue
            if not cb.runtime_available(runtime):
                print(f"\n{runtime}: not available on this machine, not measured")
                continue
            print(f"\n{runtime}")
            cold = []
            for _ in range(args.cold_runs):
                backend = ContainerSandboxBackend(
                    workspace, image=args.image, runtime=runtime, network=args.network
                )
                backend.prepare(pull=args.pull)
                try:
                    cold.append(_timed(backend.start))
                finally:
                    backend.close()
            print(f"  cold start x{len(cold)} (run + first exec ready): {_ms(cold)}")
            with ContainerSandboxBackend(
                workspace, image=args.image, runtime=runtime, network=args.network
            ) as backend:
                samples = [_timed(lambda: backend.shell("true")) for _ in range(runs)]
                print(f"  exec `true` x{runs}:        {_ms(samples)}")
                first = [
                    await _first_byte(lambda: backend.spawn(FIRST_BYTE_COMMAND)) for _ in range(10)
                ]
                print(f"  first output byte x10:    {_ms(first)}")
                total, elapsed = await _throughput(lambda: backend.spawn(BIG_COMMAND))
                print(
                    f"  {total / 1e6:.0f} MB stdout:            {elapsed:.2f} s  ({total / 1e6 / elapsed:.0f} MB/s)"
                )
                teardown = _timed(backend.close)
                print(f"  close (force remove):     {teardown * 1000:7.1f} ms")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("run", "bench"):
        command = sub.add_parser(name)
        command.add_argument("--image", required=True, help="image pinned as name@sha256:<digest>")
        command.add_argument("--runtime", choices=cb.RUNTIMES)
        command.add_argument("--pull", action="store_true", help="pull the pinned image if absent")
        command.add_argument("-C", "--workspace", default=None)
    for name in ("run", "bench"):
        sub.choices[name].add_argument(
            "--network", choices=("default", "none", "proxy"), default="default"
        )
    sub.choices["run"].add_argument("--timeout", type=int, default=300)
    sub.choices["run"].add_argument("command")
    sub.choices["bench"].add_argument("--runs", type=int, default=50)
    sub.choices["bench"].add_argument("--cold-runs", type=int, default=5)
    args = parser.parse_args()
    if args.mode == "run":
        args.workspace = args.workspace or "."
        return asyncio.run(run_tool(args))
    try:
        return asyncio.run(bench(args))
    except subprocess.CalledProcessError as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
