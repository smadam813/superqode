import asyncio
import os
import shlex
import sys

import pytest

from superqode.codegem.tools import create_tools
from superqode.pipy.signals import AbortController


def _exit_ends_background_jobs() -> bool:
    """True where the sandbox gives each command its own process namespace.

    Under Bubblewrap the namespace ends when the command's shell exits, which
    kills a job it left in the background. ``cmd &`` then returns at once
    instead of holding the output pipe open until Stop or the deadline. The
    property these tests protect is unchanged: the descendant never survives.
    """
    from superqode.sandbox.local_sandbox import _backend_for_platform

    return _backend_for_platform() == "bwrap"


@pytest.mark.skipif(os.name != "posix", reason="POSIX process group contract")
@pytest.mark.parametrize("close_output", [False, True])
async def test_codegem_stop_covers_process_and_output_lifetimes(tmp_path, close_output):
    tool = next(tool for tool in create_tools(tmp_path) if tool.name == "bash")
    controller = AbortController()
    marker = tmp_path / "survived-stop"
    code = f"import time; from pathlib import Path; time.sleep(0.8); Path({str(marker)!r}).write_text('alive')"
    command = f"{shlex.quote(sys.executable)} -c {shlex.quote(code)} &"
    if close_output:
        command = f"exec >/dev/null 2>&1; {command} wait"
    running = asyncio.create_task(
        tool.execute("stop", {"command": command, "timeout": 3}, controller.signal)
    )
    await asyncio.sleep(0.2)
    controller.abort()
    if _exit_ends_background_jobs() and not close_output:
        await asyncio.wait_for(asyncio.gather(running, return_exceptions=True), timeout=2)
    else:
        with pytest.raises(RuntimeError, match="aborted"):
            await asyncio.wait_for(running, timeout=2)
    await asyncio.sleep(0.8)
    assert not marker.exists(), "Descendant survived Stop"


@pytest.mark.skipif(os.name != "posix", reason="POSIX process group contract")
@pytest.mark.parametrize("route", ["codegem", "pipy"])
@pytest.mark.parametrize("stop", ["timeout", "task-cancel"])
async def test_process_deadline_and_task_cancel_reap_descendants(tmp_path, route, stop):
    from superqode.pipy.tools.shell import create_bash_tool

    tool = (
        next(tool for tool in create_tools(tmp_path) if tool.name == "bash")
        if route == "codegem"
        else create_bash_tool(tmp_path)
    )
    marker = tmp_path / "survived"
    code = f"import time; from pathlib import Path; time.sleep(0.8); Path({str(marker)!r}).write_text('alive')"
    command = f"{shlex.quote(sys.executable)} -c {shlex.quote(code)} &"
    running = asyncio.create_task(
        tool.execute("stop", {"command": command, "timeout": 0.15 if stop == "timeout" else 3})
    )
    if _exit_ends_background_jobs():
        await asyncio.wait_for(asyncio.gather(running, return_exceptions=True), timeout=2)
    elif stop == "task-cancel":
        await asyncio.sleep(0.15)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running
    else:
        with pytest.raises((TimeoutError, RuntimeError), match="timed out"):
            await asyncio.wait_for(running, timeout=2)
    await asyncio.sleep(0.8)
    assert not marker.exists()
