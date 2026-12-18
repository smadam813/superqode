# Sandbox Commands

Manage sandbox execution providers for isolated agent operations.

The local OS sandbox is on by default in `workspace-write` mode. Use
`superqode sandbox doctor` on the command line and `:sandbox` in the TUI to
check it. [Safety and Permissions](../advanced/safety-permissions.md#os-sandbox)
describes the modes, the credential deny-list and the known limits.

---

## sandbox doctor

Show sandbox provider setup status.

```bash
superqode sandbox doctor [backend] [OPTIONS]
```

### Arguments

| Argument | Description |
|----------|-------------|
| `backend` | Check a specific backend (checks all if omitted) |

### Options

| Option | Description |
|--------|-------------|
| `--json` | Emit JSON output |

Checks CLI availability, SDK installation, and authentication for each sandbox backend. Reports `ready`, `missing`, or `unauthenticated` per backend.

Check the local OS sandbox on its own with:

```bash
superqode sandbox doctor local-os
```

For `local-os`, the report adds the active policy: the mode, the source that
selected it (`default`, `session`, `environment`, `user-config`,
`project-config` or `governance`), the backend, whether commands are
`confined`, `blocked` or `unconfined`, the denied credential paths and the
writable roots.

When `local-os` is `missing`, the default `workspace-write` mode cannot be
enforced and SuperQode refuses to run model-issued commands. On Linux, install
Bubblewrap (`bwrap`) and enable unprivileged user namespaces. Windows has no
backend: use WSL, or choose `danger-full-access` explicitly.

---

## sandbox run

Run a command in a sandbox backend.

```bash
superqode sandbox run <backend> [OPTIONS] -- <command>
```

### Arguments

| Argument | Description |
|----------|-------------|
| `backend` | Sandbox backend identifier |
| `command` | Command to execute (after `--`) |

### Options

| Option | Description |
|--------|-------------|
| `--image` | Container image for backends that support it (e.g., `docker`) |

### Examples

```bash
superqode sandbox run docker --image python:3.12 -- pytest -q
superqode sandbox run e2b -- "pytest -q"
```

---

## --sandbox Global Flag

`--sandbox` selects the OS sandbox mode or an execution capability profile for
the session:

```bash
superqode --sandbox <mode>
superqode -p --sandbox <mode> "task"
```

### OS Sandbox Modes

| Mode | Description |
|------|-------------|
| `workspace-write` | Default. Reads anywhere except the credential deny-list. Writes only to the workspace, temporary directories, package caches and `sandbox.allow_write` paths. Direct network allowed |
| `read-only` | Same reads. No workspace writes, no network. On the command line this value also selects the `read-only` capability profile, which removes the write and shell tools |
| `danger-full-access` | No sandbox. Alias: `off`. Must be chosen explicitly by the user |

The flag is the strongest source for the mode. It overrides `SUPERQODE_SANDBOX`
and `sandbox.mode` in `~/.superqode.yaml`. A project's `superqode.yaml` and
governance `guardrails.sandbox` can still tighten the result, and can never
loosen it. In the TUI, `:sandbox <mode>` makes the same session choice and
`:sandbox` shows the active mode.

```bash
superqode --sandbox read-only                           # review a repository without edits
superqode -p --sandbox danger-full-access "git push"    # one run with no sandbox, for example Git over SSH
```

!!! warning "Breaking change"
    Model-issued commands are refused when the mode requires a sandbox and the
    host has no backend. This affects Linux without `bwrap` or user namespaces,
    and every Windows host. Windows users must pass
    `--sandbox danger-full-access` to run commands, or use WSL.

### Capability Profiles

Headless runs also accept execution capability profiles:

| Mode | Description |
|------|-------------|
| `no-shell` | Filesystem access, no shell execution |
| `git-worktree` | Isolated git worktree for side effects |
| `docker` | Local Docker container isolation |
| `e2b` | Remote E2B sandbox |
| `daytona` | Remote Daytona workspace |
| `modal` | Modal cloud sandbox |
| `vercel` | Vercel Sandbox CLI |
| `runloop` | Runloop devbox |
| `agentcore` | AgentCore Code Interpreter |
| `langsmith` | LangSmith sandbox |

`docker` uses the local Docker CLI. `e2b`, `daytona`, `modal`, `runloop`, `agentcore`, and `langsmith` use optional Python SDKs. `vercel` uses the Vercel Sandbox CLI with token or OIDC authentication.
