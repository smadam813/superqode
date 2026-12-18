"""Credential locations that sandboxed work must not read.

One list, shared by the interactive sandbox and Factory workers. Entries are
relative to the user's home directory. A deny-list is practical rather than
complete: it covers well-known stores and can be extended with
``sandbox.deny_read`` in the user's ``~/.superqode.yaml``.
"""

from __future__ import annotations

from pathlib import Path

#: Push and signing credentials. Factory workers have always hidden these.
PUSH_CREDENTIAL_PATHS = (
    ".ssh",
    ".git-credentials",
    ".netrc",
    ".config/gh",
    ".config/glab-cli",
    ".config/gitea",
    ".config/hub",
)

#: Cloud, registry and secret-manager credentials.
CLOUD_CREDENTIAL_PATHS = (
    ".aws",
    ".azure",
    ".config/gcloud",
    ".kube",
    ".docker/config.json",
    ".gnupg",
    ".password-store",
    ".config/op",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".terraform.d/credentials.tfrc.json",
)

#: SuperQode's own key store and other agents' login files.
AGENT_CREDENTIAL_PATHS = (
    ".superqode/auth.json",
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".grok/auth.json",
    ".config/github-copilot",
    ".gemini/oauth_creds.json",
)

#: Keychains and browser profiles (cookies, saved logins).
DESKTOP_CREDENTIAL_PATHS = (
    "Library/Keychains",
    "Library/Cookies",
    "Library/Safari",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Chromium",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Firefox",
    "Library/Application Support/Arc",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    ".local/share/keyrings",
)

DEFAULT_SECRET_PATHS = (
    PUSH_CREDENTIAL_PATHS
    + CLOUD_CREDENTIAL_PATHS
    + AGENT_CREDENTIAL_PATHS
    + DESKTOP_CREDENTIAL_PATHS
)


def default_secret_paths(home: Path | str | None = None) -> tuple[Path, ...]:
    """Absolute deny-listed paths under *home*, including resolved aliases.

    OS sandboxes match the real path, so when an entry (or the home directory
    itself) is a symlink both spellings are returned.
    """
    root = Path(home) if home is not None else Path.home()
    paths: list[Path] = []
    for name in DEFAULT_SECRET_PATHS:
        path = root / name
        paths.append(path)
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved != path:
            paths.append(resolved)
    return tuple(dict.fromkeys(paths))


__all__ = [
    "AGENT_CREDENTIAL_PATHS",
    "CLOUD_CREDENTIAL_PATHS",
    "DEFAULT_SECRET_PATHS",
    "DESKTOP_CREDENTIAL_PATHS",
    "PUSH_CREDENTIAL_PATHS",
    "default_secret_paths",
]
