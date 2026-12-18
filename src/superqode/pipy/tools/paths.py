"""Path resolution and the file mutation queue.

Ported from ``path-utils.ts`` and ``file-mutation-queue.ts`` of
earendil-works/pi (MIT).

Every model-supplied path goes through :func:`resolve_to_cwd`, which applies
the isolation policy (``superqode.sandbox.policy``) and then any stricter check
an embedding host supplies. A refusal is raised as ``SandboxViolation``; the
loop turns it into a failed tool result carrying the policy's message.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, TypeVar

T = TypeVar("T")

_mutation_locks: dict[str, asyncio.Lock] = {}


ACCESS_READ = "read"
ACCESS_WRITE = "write"


def resolve_to_cwd(path: str, cwd: str | Path, access: str = ACCESS_WRITE) -> Path:
    """Resolve a tool path argument against the working directory.

    *access* says what the caller is about to do with the path. ``read``
    refuses the credential deny-list; anything else is treated as a write and
    is also confined to the policy's writable roots, so a caller that forgets
    the argument gets the strict check. Symlinks are resolved by the policy,
    so a link inside the workspace cannot redirect the access.
    """
    from superqode.sandbox.policy import confine_read, confine_write

    from .host import validate_path

    candidate = Path(path).expanduser()
    target = candidate if candidate.is_absolute() else Path(cwd) / candidate
    validate_path(target)
    if access == ACCESS_READ:
        confine_read(target, cwd)
    else:
        confine_write(target, cwd)
    if candidate.is_absolute():
        return candidate
    return target.resolve()


def read_filter(cwd: str | Path) -> Callable[[Path], bool]:
    """A predicate for files found by walking a directory the model named.

    The directory itself was checked by :func:`resolve_to_cwd`; this catches an
    entry inside it that resolves to a denied location, such as a symlink to a
    credential file. The policy is resolved once, not per file.
    """
    from superqode.sandbox.policy import resolve_policy

    policy = resolve_policy(cwd)
    if not policy.confined:
        return lambda path: True
    denied = policy.deny_read

    def readable(path: Path) -> bool:
        try:
            target = Path(path).resolve()
        except OSError:
            return False
        return not any(target == root or target.is_relative_to(root) for root in denied)

    return readable


def display_path(path: Path, cwd: str | Path) -> str:
    """Path as the model should see it: relative to cwd when it is inside."""
    try:
        return str(path.relative_to(Path(cwd).resolve()))
    except ValueError:
        return str(path)


@asynccontextmanager
async def file_mutation_lock(path: Path):
    """Serialise mutations of one file.

    Two parallel tool calls editing the same file would otherwise interleave a
    read and a write and silently drop one of the edits. The loop runs tools
    concurrently by default, so this is load-bearing rather than defensive.
    """
    key = str(path)
    lock = _mutation_locks.setdefault(key, asyncio.Lock())
    async with lock:
        yield


async def with_file_mutation_queue(path: Path, operation: Callable[[], Awaitable[T]]) -> T:
    async with file_mutation_lock(path):
        return await operation()


def json_schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    """Small helper so every tool declares its schema the same way."""
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


__all__ = [
    "ACCESS_READ",
    "ACCESS_WRITE",
    "display_path",
    "file_mutation_lock",
    "json_schema",
    "read_filter",
    "resolve_to_cwd",
    "with_file_mutation_queue",
]
