"""Shell environment policy: keep secrets out of spawned commands.

Filtering the environment passed to model-initiated commands means a
prompt-injected ``env`` or ``printenv`` can't exfiltrate API keys.
On by default:

- ``filter-secrets`` (default) — drop variables whose names look
  secret-bearing (``*KEY*``, ``*TOKEN*``, ``*SECRET*``, ``*PASSWORD*``,
  ``*CREDENTIAL*``, ``*AUTH*``...), except a small set the agent legitimately
  needs and anything listed in ``SUPERQODE_SHELL_ENV_ALLOW``
  (comma-separated names).
- ``SUPERQODE_SHELL_ENV_POLICY=inherit`` — the user's explicit opt-out: pass
  the full environment.

A governance bundle can require ``filter-secrets``. It cannot loosen the
policy to ``inherit``, because bundles are loaded from project files.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Optional

from superqode.herdr import child_env

POLICY_ENV = "SUPERQODE_SHELL_ENV_POLICY"
ALLOW_ENV = "SUPERQODE_SHELL_ENV_ALLOW"
DEFAULT_POLICY = "filter-secrets"

_SECRET_NAME_RE = re.compile(
    # AUTH and AUTHORIZATION but not AUTHOR (GIT_AUTHOR_NAME); TOKEN but not TOKENIZERS_*.
    r"(API_?KEY|ACCESS_?KEY|SECRET|TOKEN(?!IZ)|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_?KEY|AUTH(?!OR(?:_|$))"
    # A bare KEY word (STRIPE_KEY, KEY_FILE) but not KEYBOARD or MONKEY.
    r"|(?:^|_)KEYS?(?:_|$))",
    re.IGNORECASE,
)

# Names kept even though they match the pattern. Deliberately empty:
# SSH_AUTH_SOCK used to be here, but the agent behind that socket signs with
# every loaded key, which is the same as handing over ~/.ssh. A user who wants
# sandboxed commands to use their SSH agent lists it in SUPERQODE_SHELL_ENV_ALLOW.
_ALWAYS_KEEP: set = set()


# GIT_CONFIG_KEY_<n> names a git setting; it is not a credential, and git
# refuses to run when GIT_CONFIG_COUNT is present without it.
_NOT_SECRET_RE = re.compile(r"^GIT_CONFIG_KEY_\d+$")


def is_secret_name(name: str) -> bool:
    """True when ``name`` looks like a credential-bearing key."""
    return bool(name) and bool(_SECRET_NAME_RE.search(name)) and not _NOT_SECRET_RE.match(name)


def env_policy() -> str:
    try:
        from superqode.governance import active_governance

        bundle = active_governance()
        if bundle is not None and bundle.shell_env.strip().lower() == "filter-secrets":
            return "filter-secrets"
    except Exception:
        pass
    return os.environ.get(POLICY_ENV, "").strip().lower() or DEFAULT_POLICY


def allowlist() -> set:
    raw = os.environ.get(ALLOW_ENV, "")
    return {part.strip() for part in raw.split(",") if part.strip()}


def build_shell_env(base: Optional[Dict[str, str]] = None) -> Optional[Dict[str, str]]:
    """Environment for model-spawned shell commands.

    Returns a filtered copy under the default ``filter-secrets`` policy, or
    None under an explicit ``inherit`` (callers pass env=None so the child
    inherits). Herdr pane variables are always removed.
    """
    if any(key.startswith("HERDR_") for key in (os.environ if base is None else base)):
        base = child_env(base)
    # App-owned decision credentials are not a shell credential, even when a
    # developer deliberately inherits their ordinary command environment.
    source = os.environ if base is None else base
    if "SUPERQODE_SYSTEMONE_API_KEY" in source:
        base = {
            name: value for name, value in source.items() if name != "SUPERQODE_SYSTEMONE_API_KEY"
        }
    policy = env_policy()
    if policy in ("inherit", "off", "none", ""):
        env = None if base is None else dict(base)
    else:
        # Anything that is not an explicit opt-out filters, so a misspelt
        # policy value cannot hand over the whole environment.
        source = dict(base) if base is not None else dict(os.environ)
        allow = allowlist() | _ALWAYS_KEEP
        env = {
            name: value
            for name, value in source.items()
            if name in allow or not is_secret_name(name)
        }
    from superqode.factory.protection import worker_environment

    return worker_environment(env)


__all__ = ["ALLOW_ENV", "POLICY_ENV", "build_shell_env", "env_policy", "is_secret_name"]
