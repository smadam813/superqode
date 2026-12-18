"""
Path Validation Utilities.

Provides functions to validate that file paths stay within the working directory,
preventing directory traversal attacks and unauthorized file access.
"""

from pathlib import Path
import os
from typing import List, Optional, Sequence

from superqode.sandbox.policy import SandboxViolation, confine_read, confine_write


SEARCH_ROOTS_ENV = "SUPERQODE_SEARCH_ROOTS"

ACCESS_READ = "read"
ACCESS_WRITE = "write"


class SandboxPathError(SandboxViolation, ValueError):
    """The isolation policy refused a tool path.

    Still a :class:`SandboxViolation` (a ``PermissionError``), and also a
    ``ValueError`` so every existing ``except ValueError`` around the path
    validators turns it into a failed tool result instead of a crash. The
    message is the policy's own, which tells the user how to widen access.
    """


def confine_tool_access(path: Path, working_directory: Path, access: str = ACCESS_WRITE) -> None:
    """Apply the isolation policy to a path a tool is about to touch.

    ``read`` refuses the credential deny-list; ``write`` additionally confines
    the target to the policy's writable roots. Symlinks are resolved by the
    policy, so a link inside the workspace cannot redirect the access. Anything
    other than an explicit ``read`` is treated as a write.
    """
    try:
        if access == ACCESS_READ:
            confine_read(path, working_directory)
        else:
            confine_write(path, working_directory)
    except SandboxPathError:
        raise
    except SandboxViolation as violation:
        raise SandboxPathError(str(violation)) from None


def get_configured_search_roots() -> List[Path]:
    """Extra read-only roots that search/read tools may access.

    Sourced from the ``SUPERQODE_SEARCH_ROOTS`` env var, ``os.pathsep``
    separated (``:`` on POSIX, ``;`` on Windows). Lets a local model search a
    repo downloaded outside the current project without weakening the default
    working-directory sandbox (writes still stay in the cwd). ``~`` is expanded;
    only existing directories are returned, de-duplicated, order preserved.
    """
    roots: List[Path] = []
    seen: set[str] = set()

    raw = os.environ.get(SEARCH_ROOTS_ENV, "").strip()
    for part in raw.split(os.pathsep) if raw else []:
        part = part.strip()
        if not part:
            continue
        resolved = Path(os.path.abspath(os.path.expanduser(part)))
        key = str(resolved)
        if key in seen:
            continue
        if resolved.is_dir():
            seen.add(key)
            roots.append(resolved)

    # Persisted workspace registry (`:workspace add`). Imported lazily to keep
    # this low-level helper free of superqode import cycles.
    try:
        from superqode.search_registry import list_workspace_roots

        for resolved in list_workspace_roots():
            key = str(resolved)
            if key not in seen:
                seen.add(key)
                roots.append(resolved)
    except Exception:
        pass

    return roots


def validate_path_in_working_directory(
    path: str, working_directory: Path, access: str = ACCESS_WRITE
) -> Path:
    """Validate that a path stays within working_directory and the sandbox policy.

    ``access`` selects the isolation-policy check applied to the accepted path.
    The default is ``"write"`` (the strict one), so a caller that forgets to say
    what it does is confined as a writer; read-only callers pass ``"read"``.

    Raises:
        ValueError: If the path escapes working_directory. A policy refusal is
            a :class:`SandboxPathError` (both ``ValueError`` and
            ``SandboxViolation``).
    """
    validated = _validate_in_working_directory(path, working_directory)
    confine_tool_access(validated, working_directory, access)
    return validated


def _validate_in_working_directory(path: str, working_directory: Path) -> Path:
    """Validate that a path stays within working_directory.

    This function prevents directory traversal attacks by ensuring that:
    - Relative paths with `../` cannot escape the working directory
    - Absolute paths outside the working directory are rejected
    - All paths are resolved and normalized before validation

    Args:
        path: Path to validate (can be relative or absolute)
        working_directory: The allowed working directory (must be absolute)

    Returns:
        Resolved absolute path within working_directory

    Raises:
        ValueError: If path escapes working_directory or working_directory is not absolute
    """
    from superqode.factory.protection import confine_tool_path

    candidate = Path(path).expanduser()
    confine_tool_path(candidate if candidate.is_absolute() else working_directory / candidate)
    # Ensure working_directory is absolute without resolving symlinks.
    working_dir = Path(working_directory).absolute()
    working_dir_real = Path(os.path.realpath(working_dir))

    # Resolve the input path without collapsing symlinks so /var stays /var on macOS.
    input_path = Path(path)
    if input_path.is_absolute():
        resolved = Path(os.path.abspath(input_path))
    else:
        resolved = Path(os.path.abspath(working_dir / input_path))

    resolved_real = Path(os.path.realpath(resolved))

    try:
        resolved.relative_to(working_dir)
        return resolved
    except ValueError:
        pass

    try:
        resolved_real.relative_to(working_dir_real)
    except ValueError:
        raise ValueError(
            f"Path '{path}' resolves to '{resolved_real}' which is outside "
            f"working directory '{working_dir_real}'. Access denied for security."
        )

    # Rebase to the non-symlink working directory for consistent relative paths.
    return working_dir / resolved_real.relative_to(working_dir_real)


def validate_path_in_search_scope(
    path: str,
    working_directory: Path,
    search_roots: Optional[Sequence[Path]] = None,
) -> Path:
    """Validate a path for read-only search/read tools.

    Accepts paths inside ``working_directory`` (same rule as
    :func:`validate_path_in_working_directory`) OR inside any configured
    read-only search root. This is the relaxed validator used by search and
    read tools so a local model can explore a downloaded/cloned repo that
    lives outside the project. Writers must keep using the strict
    working-directory validator.

    Args:
        path: Path to validate (relative paths resolve against the cwd).
        working_directory: The primary allowed directory (absolute).
        search_roots: Extra allowed roots. ``None`` falls back to
            :func:`get_configured_search_roots` (the env var).

    Returns:
        Resolved absolute path within the cwd or one of the roots.

    Raises:
        ValueError: If the path escapes both the cwd and every search root.
    """
    from superqode.factory.protection import confine_tool_path

    candidate = Path(path).expanduser()
    confine_tool_path(candidate if candidate.is_absolute() else working_directory / candidate)
    validated = _validate_in_search_scope(path, working_directory, search_roots)
    # Search roots widen where reads may go; the credential deny-list still applies.
    confine_tool_access(validated, working_directory, ACCESS_READ)
    return validated


def _validate_in_search_scope(
    path: str,
    working_directory: Path,
    search_roots: Optional[Sequence[Path]] = None,
) -> Path:
    # Inside the working directory? Keep the existing behavior verbatim.
    try:
        return _validate_in_working_directory(path, working_directory)
    except ValueError:
        pass

    roots = list(search_roots) if search_roots is not None else get_configured_search_roots()

    # Spilled tool output (oversized bash/tool results saved to disk) is always
    # readable - the truncation notice points the model at these paths. Kept
    # out of get_configured_search_roots() so it never shows up in prompts or
    # workspace listings.
    try:
        from .output_spill import get_spill_dir

        spill = get_spill_dir()
        if spill.is_dir():
            roots.append(spill)
    except Exception:
        pass
    if not roots:
        # No extra roots configured — re-raise the original, clearer error.
        return _validate_in_working_directory(path, working_directory)

    input_path = Path(path)
    # Search roots are addressed by absolute path (search tools emit absolute
    # paths for out-of-tree matches). Relative paths still resolve against cwd
    # and were already handled above, so only absolute paths reach here.
    if input_path.is_absolute():
        resolved = Path(os.path.abspath(input_path))
        resolved_real = Path(os.path.realpath(resolved))
        for root in roots:
            root_real = Path(os.path.realpath(root))
            try:
                resolved_real.relative_to(root_real)
                return resolved
            except ValueError:
                continue

    root_list = ", ".join(str(r) for r in roots)
    raise ValueError(
        f"Path '{path}' is outside the working directory '{Path(working_directory).absolute()}' "
        f"and all configured search roots ({root_list}). Access denied for security."
    )


def validate_working_dir_parameter(working_dir: Optional[str], ctx_working_directory: Path) -> Path:
    """Validate a working_dir parameter for shell commands.

    Ensures that the working_dir parameter stays within the context's working directory.

    Args:
        working_dir: Optional working directory parameter from tool call
        ctx_working_directory: The context's working directory (base for validation)

    Returns:
        Validated absolute path within ctx_working_directory

    Raises:
        ValueError: If working_dir escapes ctx_working_directory
    """
    if working_dir is None:
        return ctx_working_directory.resolve()

    # A shell working directory is not itself a write; the OS sandbox confines
    # what the command does there.
    return validate_path_in_working_directory(working_dir, ctx_working_directory, ACCESS_READ)
