"""Write a file from the host process where sandboxed work may be racing it.

``confine_write`` judges a path at one moment. A tool that then spends seconds
on the network and opens the same path by name can be redirected: a sandboxed
command still running in the workspace may have put a symlink there meanwhile.
"""

from __future__ import annotations

import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator

from .policy import SandboxViolation, confine_write


def _directory_path(descriptor: int) -> Path:
    """Where an open directory really is, whatever its name points to by now."""
    import fcntl

    try:
        if hasattr(fcntl, "F_GETPATH"):
            raw = fcntl.fcntl(descriptor, fcntl.F_GETPATH, b"\0" * 1024)
            return Path(os.fsdecode(raw.rstrip(b"\0")))
        return Path(os.readlink(f"/proc/self/fd/{descriptor}"))
    except OSError as exc:
        raise SandboxViolation(f"Cannot verify the destination directory: {exc}") from exc


@contextmanager
def confined_output(path: Path, cwd: Path | str) -> Iterator[BinaryIO]:
    """A binary stream that becomes *path* when the block ends without error.

    *path* comes from ``confine_write``. The directory is opened and checked
    again, the content goes to a new file inside that open directory, and a
    rename puts it in place. A rename replaces a symlink, it never follows one.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = f".{path.name[:40]}.{secrets.token_hex(6)}.part"
    if os.name == "nt":  # no directory descriptors, and no sandbox to race
        temporary = path.parent / partial
        try:
            with open(temporary, "xb") as stream:
                yield stream
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        return

    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        actual = _directory_path(directory)
        if (actual / path.name).is_symlink():
            raise SandboxViolation(f"{path} became a symbolic link; nothing was written.")
        confine_write(actual / partial, cwd)
        confine_write(actual / path.name, cwd)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        stream = os.fdopen(os.open(partial, flags, 0o666, dir_fd=directory), "wb")
        try:
            with stream:
                yield stream
                try:
                    existing = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    existing = None
                if existing is not None and stat.S_ISREG(existing.st_mode):
                    os.fchmod(stream.fileno(), stat.S_IMODE(existing.st_mode))
            os.replace(partial, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            try:
                os.unlink(partial, dir_fd=directory)
            except OSError:
                pass
            raise
    finally:
        os.close(directory)


__all__ = ["confined_output"]
