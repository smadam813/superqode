"""PiPy's permission policy, stated rather than implied.

pi has no permission system: tools run without asking, and isolation is the
user's job through a container or a VM. PiPy matches the first half: it has no
approval prompts, permission manager or execution policy, which is the opposite
of every other SuperQode harness.

It does not match the second half. PiPy's shell, search and file tools go
through ``superqode.sandbox`` like every other harness, so they run under the
OS sandbox and its environment filter unless the user chooses
``danger-full-access``. PiPy adds no isolation of its own.

This module exists so the choice is discoverable in code review and at runtime
rather than being an absence someone has to notice. Nothing here gates anything.

If you want approvals or an execution policy, switch to the ``core`` or
``workbench`` harness.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Shown wherever PiPy is offered, so nobody opts in unaware.
PURE_PERMISSIONS_NOTICE = (
    "PiPy runs tools without asking. There are no approval prompts and no "
    "execution policy on this harness, matching pi. SuperQode's OS sandbox "
    "still applies to its tools unless you choose danger-full-access. Use core "
    "or workbench for approvals."
)


@dataclass(frozen=True, slots=True)
class PiPyPermissions:
    """A constant, for code that wants to assert the posture explicitly."""

    approvals: bool = False
    #: PiPy configures no sandbox of its own. The session's OS sandbox applies
    #: to its tools regardless; see the module docstring.
    sandbox: bool = False
    network_policy: bool = False
    execution_policy: bool = False

    @property
    def notice(self) -> str:
        return PURE_PERMISSIONS_NOTICE


PURE_PI_PERMISSIONS = PiPyPermissions()


__all__ = ["PURE_PERMISSIONS_NOTICE", "PURE_PI_PERMISSIONS", "PiPyPermissions"]
