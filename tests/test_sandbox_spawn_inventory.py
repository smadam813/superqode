"""Inventory of every direct process spawn outside ``superqode.sandbox``.

A process that a model, a project file or a remote source can cause to start
must go through :mod:`superqode.sandbox.spawn`, so the OS sandbox applies. This
test finds every direct spawn primitive in ``src/superqode`` with the ``ast``
module and compares it with ``tests/data/sandbox_spawn_allowlist.json``:

``allowed``    files that may spawn directly, with a class, an exact call count
               and a reason. A new call in a listed file fails the test.
``open``       known sites that still bypass the sandbox. A MODEL, PROJECT or
               REMOTE entry fails the test until it is fixed, or until its
               reason starts with ``ACCEPTED:``.
``converted``  modules that were moved to ``superqode.sandbox.spawn``. They may
               contain only the leftovers listed for them.

The scan is pure AST: nothing under ``src/superqode`` is imported.
"""

from __future__ import annotations

import ast
import json
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import pytest

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "superqode"
ALLOWLIST_PATH = Path(__file__).resolve().parent / "data" / "sandbox_spawn_allowlist.json"

# The sandbox package is the one place that may call the primitives.
EXEMPT_PREFIX = "sandbox/"

ALLOWED_CLASSES = {"USER", "INTERNAL", "ISOLATED", "AGENT"}
BLOCKING_CLASSES = {"MODEL", "PROJECT", "REMOTE"}
OPEN_CLASSES = ALLOWED_CLASSES | BLOCKING_CLASSES
ACCEPTED_PREFIX = "ACCEPTED:"

HOW_TO_FIX = (
    "Route it through superqode.sandbox.spawn (sandboxed_exec, sandboxed_shell, "
    "sandboxed_popen, sandboxed_run, wrap_command or sandboxed_argv), or add it to "
    "tests/data/sandbox_spawn_allowlist.json with a class "
    "(USER, INTERNAL, ISOLATED or AGENT) and a reason specific to the file."
)

_SUBPROCESS = {
    "run",
    "Popen",
    "call",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
}
_ASYNCIO = {"create_subprocess_exec", "create_subprocess_shell"}
_OS_EXACT = {"system", "popen", "fork", "forkpty", "startfile", "posix_spawn", "posix_spawnp"}
_OS_PREFIXES = ("exec", "spawn")
_PTY = {"spawn", "fork"}
_OTHER = {"anyio.open_process", "anyio.run_process", "pexpect.spawn", "pexpect.run"}
# Stdio transports start the server command they are given. They count wherever
# they are imported from (mcp, fastmcp, a vendored copy).
_TRANSPORTS = {
    "StdioServerParameters",
    "stdio_client",
    "StdioTransport",
    "PythonStdioTransport",
    "NodeStdioTransport",
}
# Methods of an event loop object, whose module cannot be resolved statically.
_LOOP_METHODS = {"subprocess_exec", "subprocess_shell"}
_SPAWN_MODULES = {"subprocess", "asyncio", "asyncio.subprocess", "os", "pty"}


class SpawnSite(NamedTuple):
    line: int
    function: str
    call: str


def _primitive(qualified: str) -> str | None:
    """The canonical primitive name for a resolved dotted name, or None."""
    module, _, name = qualified.rpartition(".")
    if module == "subprocess" and name in _SUBPROCESS:
        return qualified
    if module in {"asyncio", "asyncio.subprocess"} and name in _ASYNCIO:
        return f"asyncio.{name}"
    if module == "os" and (name in _OS_EXACT or name.startswith(_OS_PREFIXES)):
        return qualified
    if module == "pty" and name in _PTY:
        return qualified
    if qualified in _OTHER:
        return qualified
    if name in _TRANSPORTS:
        return name
    return None


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def find_spawn_sites(source: str, filename: str = "<source>") -> list[SpawnSite]:
    """Every direct spawn primitive referenced in *source*.

    Import aliases are resolved (``import subprocess as sp``, ``from subprocess
    import run as r``, ``sp = subprocess``), as is ``getattr(subprocess, "run")``.
    A primitive passed as a value (``asyncio.to_thread(subprocess.run, ...)``)
    counts like a call. Annotations and ``isinstance`` checks do not count, and
    neither do comments or strings, which are not names in the tree.
    """
    tree = ast.parse(source, filename)

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
                else:
                    head = item.name.split(".")[0]
                    aliases[head] = head
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    def resolve(node: ast.AST) -> str | None:
        dotted = _dotted(node)
        if dotted is None:
            return None
        head, _, rest = dotted.partition(".")
        if head in aliases:
            return aliases[head] + (f".{rest}" if rest else "")
        return dotted

    # ``sp = subprocess`` makes ``sp`` a module alias too.
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and resolve(node.value) in _SPAWN_MODULES
        ):
            aliases[node.targets[0].id] = resolve(node.value)  # type: ignore[assignment]

    ignored: set[int] = set()
    call_functions: set[int] = set()
    for node in ast.walk(tree):
        annotations: list[ast.AST | None] = []
        if isinstance(node, (ast.AnnAssign, ast.arg)):
            annotations.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotations.append(node.returns)
        elif isinstance(node, ast.Call):
            call_functions.add(id(node.func))
            if isinstance(node.func, ast.Name) and node.func.id in {"isinstance", "issubclass"}:
                annotations.extend(node.args[1:])
        for annotation in annotations:
            if annotation is not None:
                ignored.update(id(child) for child in ast.walk(annotation))

    sites: list[SpawnSite] = []

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if id(node) in ignored:
            return
        if isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
            qualified = resolve(node)
            hit = _primitive(qualified) if qualified else None
            if (
                hit is None
                and isinstance(node, ast.Attribute)
                and node.attr in _LOOP_METHODS
                and id(node) in call_functions
            ):
                hit = f"loop.{node.attr}"
            if hit:
                sites.append(SpawnSite(node.lineno, function, hit))
                return
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            module = resolve(node.args[0])
            hit = _primitive(f"{module}.{node.args[1].value}") if module else None
            if hit:
                sites.append(SpawnSite(node.lineno, function, hit))
                return
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(tree, "<module>")
    return sorted(sites)


def scan_tree(root: Path = SOURCE_ROOT) -> dict[str, list[SpawnSite]]:
    found: dict[str, list[SpawnSite]] = {}
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root).as_posix()
        if relative.startswith(EXEMPT_PREFIX):
            continue
        sites = find_spawn_sites(path.read_text(encoding="utf-8"), str(path))
        if sites:
            found[relative] = sites
    return found


def _describe(sites: list[SpawnSite]) -> str:
    return ", ".join(f"line {site.line} {site.call} in {site.function}()" for site in sites)


def _keys(sites) -> Counter:
    return Counter((site.function, site.call) for site in sites)


def _entry_keys(entries: list[dict]) -> Counter:
    return Counter((entry["function"], entry["call"]) for entry in entries)


def _is_converted(relative: str, converted: list[str]) -> bool:
    return any(
        relative.startswith(item) if item.endswith("/") else relative == item for item in converted
    )


@pytest.fixture(scope="module")
def allowlist() -> dict:
    assert ALLOWLIST_PATH.is_file(), (
        f"{ALLOWLIST_PATH} is missing. It ships next to this test; "
        "a source distribution must include it."
    )
    return json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def spawn_sites() -> dict[str, list[SpawnSite]]:
    return scan_tree()


def _expected_count(allowlist: dict, relative: str) -> int:
    allowed = allowlist["allowed"].get(relative, {}).get("count", 0)
    return allowed + len(allowlist["open"].get(relative, []))


def test_allowlist_is_well_formed(allowlist):
    problems = []
    for relative, entry in allowlist["allowed"].items():
        if entry.get("class") not in ALLOWED_CLASSES:
            problems.append(
                f"allowed[{relative}]: class must be one of {sorted(ALLOWED_CLASSES)}. "
                "A MODEL, PROJECT or REMOTE site belongs under 'open', never here."
            )
        if type(entry.get("count")) is not int or entry["count"] < 1:
            problems.append(f"allowed[{relative}]: count must be a positive integer")
        if len(str(entry.get("reason") or "").strip()) < 20:
            problems.append(f"allowed[{relative}]: give a reason specific to this file")
    for relative, entries in allowlist["open"].items():
        for entry in entries:
            if entry.get("class") not in OPEN_CLASSES:
                problems.append(f"open[{relative}]: class must be one of {sorted(OPEN_CLASSES)}")
            if not entry.get("function") or not entry.get("call"):
                problems.append(f"open[{relative}]: each entry names its function and call")
            if len(str(entry.get("reason") or "").strip()) < 20:
                problems.append(f"open[{relative}]: give a reason specific to this site")
    reasons = Counter(entry["reason"] for entry in allowlist["allowed"].values())
    problems.extend(
        f"The reason {reason!r} is used for {count} files; write one per file"
        for reason, count in reasons.items()
        if count > 1
    )
    assert not problems, "\n".join(problems)


def test_no_unlisted_direct_spawn(allowlist, spawn_sites):
    """(b) A file with spawn calls is listed, and has no more than recorded."""
    problems = []
    for relative, sites in spawn_sites.items():
        expected = _expected_count(allowlist, relative)
        if expected == 0:
            problems.append(
                f"src/superqode/{relative} starts processes directly and is not in the "
                f"allow-list: {_describe(sites)}."
            )
        elif len(sites) > expected:
            problems.append(
                f"src/superqode/{relative} has {len(sites)} direct spawn calls but the "
                f"allow-list records {expected}: {_describe(sites)}."
            )
    assert not problems, "\n".join(problems) + "\n" + HOW_TO_FIX


def test_allowlist_has_no_stale_entries(allowlist, spawn_sites):
    """(c) The list names only files that still spawn, with the exact count."""
    problems = []
    for relative in sorted(set(allowlist["allowed"]) | set(allowlist["open"])):
        if relative.startswith(EXEMPT_PREFIX):
            problems.append(f"{relative}: the sandbox package is exempt; remove the entry")
            continue
        expected = _expected_count(allowlist, relative)
        actual = len(spawn_sites.get(relative, []))
        if actual == 0:
            problems.append(
                f"{relative} is listed but has no direct spawn calls any more; remove its entry"
            )
        elif actual < expected:
            problems.append(
                f"{relative} records {expected} direct spawn calls but has {actual}; "
                "lower the count (or drop the fixed 'open' entry)"
            )
    for relative, entries in allowlist["open"].items():
        missing = _entry_keys(entries) - _keys(spawn_sites.get(relative, []))
        problems.extend(
            f"open[{relative}]: no {call} in {function}() any more; remove the entry"
            for function, call in missing
        )
    assert not problems, "\n".join(problems)


def test_no_open_model_project_or_remote_spawn(allowlist):
    """A model-, project- or remote-controlled spawn outside the sandbox is a bug."""
    blocking = [
        f"src/superqode/{relative}: {entry['call']} in {entry['function']}() "
        f"[{entry['class']}] {entry['reason']}"
        for relative, entries in sorted(allowlist["open"].items())
        for entry in entries
        if entry["class"] in BLOCKING_CLASSES
        and not str(entry["reason"]).startswith(ACCEPTED_PREFIX)
    ]
    assert not blocking, (
        f"{len(blocking)} direct spawn site(s) are controlled by a model, a project file "
        "or a remote source and bypass the sandbox:\n"
        + "\n".join(blocking)
        + "\nRoute each through superqode.sandbox.spawn and remove its 'open' entry. "
        f"To accept one on purpose, start its reason with '{ACCEPTED_PREFIX}'."
    )


def test_converted_modules_spawn_only_through_the_sandbox(allowlist, spawn_sites):
    """(d) Converted modules keep only their listed, explained leftovers."""
    converted = allowlist["converted"]
    problems = []
    for item in converted:
        target = SOURCE_ROOT / item
        exists = target.is_dir() if item.endswith("/") else target.is_file()
        if not exists:
            problems.append(f"converted: src/superqode/{item} no longer exists; update the list")
    for relative in sorted(allowlist["open"]):
        if _is_converted(relative, converted):
            problems.append(
                f"{relative} is a converted module and cannot have 'open' spawn sites; "
                "route them through superqode.sandbox.spawn"
            )
    for relative, entry in sorted(allowlist["allowed"].items()):
        if not _is_converted(relative, converted):
            continue
        leftovers = entry.get("leftovers")
        if not leftovers or len(leftovers) != entry["count"]:
            problems.append(
                f"allowed[{relative}]: a converted module lists each leftover call under "
                "'leftovers' (function, call, why), one per counted call"
            )
            continue
        if any(len(str(item.get("why") or "").strip()) < 10 for item in leftovers):
            problems.append(f"allowed[{relative}]: every leftover needs a 'why'")
    for relative, sites in sorted(spawn_sites.items()):
        if not _is_converted(relative, converted):
            continue
        leftovers = allowlist["allowed"].get(relative, {}).get("leftovers") or []
        unexplained = _keys(sites) - _entry_keys(leftovers)
        if unexplained:
            where = [site for site in sites if (site.function, site.call) in unexplained]
            problems.append(
                f"src/superqode/{relative} was converted to superqode.sandbox.spawn but "
                f"spawns directly: {_describe(where)}. Use the sandbox helpers, or list "
                "the call under 'leftovers' with class INTERNAL or ISOLATED and why."
            )
        gone = _entry_keys(leftovers) - _keys(sites)
        problems.extend(
            f"allowed[{relative}]: leftover {call} in {function}() is gone; remove it"
            for function, call in gone
        )
    assert not problems, "\n".join(problems)


_DETECTOR_SAMPLE = '''
"""subprocess.run("docstrings do not count")"""
import asyncio
import asyncio as aio
import os
import os as _os
import pty
import subprocess
import subprocess as sp
from asyncio import create_subprocess_exec as spawn_exec
from asyncio.subprocess import create_subprocess_shell
from os import execv, system as shell_out
from subprocess import PIPE, Popen, check_output as co, run
from mcp.client.stdio import StdioServerParameters, stdio_client
from fastmcp.client.transports import StdioTransport

# subprocess.run("comments do not count")
TEXT = "os.system('strings do not count')"
module_alias = subprocess


def direct(command):
    subprocess.run(command)
    subprocess.Popen(command)
    subprocess.call(command)
    subprocess.check_output(command)
    subprocess.check_call(command)
    subprocess.getoutput(command)
    subprocess.getstatusoutput(command)


def aliased(command):
    sp.run(command)
    run(command)
    Popen(command, stdout=PIPE)
    co(command)
    module_alias.call(command)
    getattr(subprocess, "run")(command)


async def asynchronous(command, loop):
    await asyncio.create_subprocess_exec(*command)
    await asyncio.create_subprocess_shell(command)
    await aio.create_subprocess_exec(*command)
    await asyncio.subprocess.create_subprocess_exec(*command)
    await spawn_exec(*command)
    await create_subprocess_shell(command)
    await loop.subprocess_exec(object, *command)
    await asyncio.to_thread(subprocess.run, command)


def low_level(command):
    os.system(command)
    os.popen(command)
    os.execv(command[0], command)
    os.execvpe(command[0], command, {})
    os.spawnlp(os.P_WAIT, "sh", "sh")
    os.posix_spawn(command[0], command, {})
    _os.system(command)
    shell_out(command)
    execv(command[0], command)
    if os.fork() == 0:
        os.execvp(command[0], command)
    pty.spawn(command)
    pty.fork()


def transports(command):
    parameters = StdioServerParameters(command=command)
    stdio_client(parameters)
    StdioTransport(command=command, args=[])


def not_spawns(process: subprocess.Popen, text) -> subprocess.Popen:
    handle: subprocess.Popen = process
    isinstance(process, subprocess.Popen)
    os.path.join("a", "b")
    os.environ.get("HOME")
    subprocess.CompletedProcess(text, 0)
    text.run()
    text.system()
    return handle
'''

_DETECTOR_EXPECTED = {
    "direct": [
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
    ],
    "aliased": [
        "subprocess.run",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.check_output",
        "subprocess.call",
        "subprocess.run",
    ],
    "asynchronous": [
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "loop.subprocess_exec",
        "subprocess.run",
    ],
    "low_level": [
        "os.system",
        "os.popen",
        "os.execv",
        "os.execvpe",
        "os.spawnlp",
        "os.posix_spawn",
        "os.system",
        "os.system",
        "os.execv",
        "os.fork",
        "os.execvp",
        "pty.spawn",
        "pty.fork",
    ],
    "transports": ["StdioServerParameters", "stdio_client", "StdioTransport"],
}


def test_detector_catches_every_primitive_and_alias_form():
    """(e) The detector is the test; prove it on a known source."""
    sites = find_spawn_sites(_DETECTOR_SAMPLE)
    by_function: dict[str, list[str]] = {}
    for site in sites:
        by_function.setdefault(site.function, []).append(site.call)
    assert by_function == _DETECTOR_EXPECTED


def test_detector_ignores_the_sandbox_package_only(tmp_path):
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "pkg").mkdir()
    code = "import subprocess\n\n\ndef go():\n    subprocess.run(['true'])\n"
    (tmp_path / "sandbox" / "spawn.py").write_text(code)
    (tmp_path / "pkg" / "sandbox.py").write_text(code)
    (tmp_path / "pkg" / "clean.py").write_text("import subprocess\nX = subprocess.PIPE\n")
    assert scan_tree(tmp_path) == {"pkg/sandbox.py": [SpawnSite(5, "go", "subprocess.run")]}
