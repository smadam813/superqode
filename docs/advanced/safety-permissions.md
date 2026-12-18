# Safety and permissions

The selected execution route determines which permissions, isolation and recovery
controls apply. Commands and tools that a model starts on your machine run inside
the [OS sandbox](#os-sandbox) by default. A local working directory on its own is
not an operating-system sandbox. Check the active route details before running an
unfamiliar task.

| Route | Execution and approvals | Recovery boundary |
| --- | --- | --- |
| Native Core | SuperQode tool policy and configured execution backend. Local execution uses the host account, confined by the [OS sandbox](#os-sandbox) unless you choose `danger-full-access`. | Conversation state and bounded Git task checkpoints where available. |
| PiPy and CodeGem | Tools run with host process permissions. These routes have no interactive tool approval manager or tool sandbox. Host-enforced workflow restrictions can still reject calls. | Conversation checkpoints do not snapshot or restore files. |
| Vendor CLI, SDK or ACP agent | The vendor owns its runtime. Supported or negotiated host controls vary by adapter and version. | Native resume, transcript replay and a fresh session are different operations. Inspect the active route. |
| RLM and optional runtimes | Host, container or other execution settings depend on the runtime configuration. | Inspect the selected runtime's checkpoint coverage. Do not infer file recovery from the checkpoint capability alone. |
| Remote harness | The server controls its execution environment and policy. | Recovery depends on the server contract. |

## OS sandbox

The OS sandbox is on by default. It uses macOS Seatbelt (`sandbox-exec`) or Linux
Bubblewrap (`bwrap`) to confine every process a model can start, and the
in-process file tools apply the same path rules.

!!! warning "Breaking change"
    Earlier releases ran model-issued commands without a sandbox unless
    `SUPERQODE_SANDBOX` was set. The default is now `workspace-write`, and
    SuperQode refuses to run a command when the host cannot provide a sandbox.
    Windows has no sandbox backend, so Windows users must choose
    `danger-full-access` explicitly or run SuperQode inside WSL. Secret-named
    environment variables are also removed from model-run commands by default.
    See [Shell environment](#shell-environment).

### Modes

| Mode | Reads | Writes | Direct network |
| --- | --- | --- | --- |
| `workspace-write` (default) | Anywhere except the [credential deny-list](#credential-deny-list) | The workspace, temporary directories, package caches and your `sandbox.allow_write` entries | Allowed in this release |
| `read-only` | Anywhere except the credential deny-list | Temporary directories only | Denied |
| `danger-full-access` (alias `off`) | Unrestricted | Unrestricted | Allowed |

`danger-full-access` applies no sandbox. Only you can select it: a project file
or a governance bundle cannot.

Writable locations in `workspace-write`:

- the working directory of the session
- temporary directories: `/tmp`, `/private/tmp`, `/private/var/folders`, `/var/tmp` and `$TMPDIR`
- package caches under your home directory: `~/.cache`, `~/.npm`, `~/Library/Caches`, `~/.cargo/registry`, `~/.cargo/git` and `~/go/pkg`
- every path listed under `sandbox.allow_write` in `~/.superqode.yaml`

On Linux, `/tmp` inside the sandbox is a private temporary filesystem. Files a
sandboxed command writes there are not visible on the host `/tmp`.

### Mode selection order

The first source that names a valid mode wins:

1. `--sandbox <mode>` on the command line, or `:sandbox <mode>` in the TUI. This choice lasts for the session.
2. The `SUPERQODE_SANDBOX` environment variable.
3. `sandbox:` in `~/.superqode.yaml`.
4. The default, `workspace-write`.

```yaml
# ~/.superqode.yaml
sandbox:
  mode: workspace-write        # workspace-write | read-only | danger-full-access
  deny_read:
    - ~/.npmrc
    - ~/work/secrets
  allow_write:
    - ~/Developer/shared-build-cache
  network:
    allow:
      - registry.npmjs.org
```

| Key | Effect |
| --- | --- |
| `mode` | Sandbox mode when no flag, TUI command or environment variable selects one. `sandbox: read-only` is accepted as shorthand for `sandbox: {mode: read-only}`. |
| `deny_read` | Extra paths added to the credential deny-list. Relative paths resolve against your home directory. |
| `allow_write` | Extra writable directories in `workspace-write`. Relative paths resolve against your home directory. |
| `network.allow` | Hosts for the egress allow-list. The list is recorded and reported in this release. Egress filtering that enforces it is planned. |

A project's `superqode.yaml` and a governance bundle are loaded from repository
files, so they are not trusted to loosen your choice. They can only tighten it:

- `sandbox.mode` in the project's `superqode.yaml` applies only when it is stricter than the mode already selected. `read-only` is stricter than `workspace-write`, which is stricter than `danger-full-access`.
- `sandbox.deny_read` in the project's `superqode.yaml` adds denied paths. Relative paths resolve against the workspace.
- `guardrails.sandbox` in a [governance bundle](contextual-policy.md) sets a minimum mode of `workspace-write` or `read-only`.
- Project `allow_write` and `network.allow` entries are ignored.

### Credential deny-list

Sandboxed commands and the file tools cannot read or write these locations
under your home directory:

| Group | Paths |
| --- | --- |
| Git push and signing | `.ssh`, `.git-credentials`, `.netrc`, `.config/gh`, `.config/glab-cli`, `.config/gitea`, `.config/hub` |
| Cloud, registry and secret managers | `.aws`, `.azure`, `.config/gcloud`, `.kube`, `.docker/config.json`, `.gnupg`, `.password-store`, `.config/op`, `.pypirc`, `.cargo/credentials`, `.cargo/credentials.toml`, `.gem/credentials`, `.terraform.d/credentials.tfrc.json` |
| Agent logins | `.superqode/auth.json`, `.codex/auth.json`, `.claude/.credentials.json`, `.grok/auth.json`, `.config/github-copilot`, `.gemini/oauth_creds.json` |
| Keychains and browser profiles | `Library/Keychains`, `Library/Cookies`, `Library/Safari`, the Chrome, Chromium, Brave, Edge, Firefox and Arc profiles under `Library/Application Support`, `.mozilla`, `.config/google-chrome`, `.config/chromium`, `.config/BraveSoftware`, `.config/microsoft-edge`, `.local/share/keyrings` |

The deny-list holds even when the working directory is inside one of these
locations. To work in such a directory, choose `danger-full-access` for that
session.

### Fail closed

When the selected mode requires a sandbox and the host has no backend, SuperQode
refuses to run the command. It does not fall back to running unconfined. The
refusal message tells you how to proceed:

- **Linux:** install Bubblewrap (`bwrap`) and enable unprivileged user namespaces.
- **macOS:** `sandbox-exec` is built in.
- **Windows:** there is no backend. Run SuperQode inside WSL, or choose `danger-full-access` explicitly.

To run without isolation, select it yourself with `--sandbox danger-full-access`,
`:sandbox danger-full-access` or `SUPERQODE_SANDBOX=danger-full-access`.

### Covered processes and tools

The sandbox and the shell environment policy apply to:

- the shell tool
- persistent shell (PTY) sessions
- code search helpers
- post-edit hooks
- MCP stdio servers
- ACP peer agents, which keep access to their own login and state only
- the RLM kernel

The in-process file, edit and patch tools enforce the same read deny-list and
the same writable roots. They resolve symlinks first, so a link inside the
workspace cannot point a read or a write at a denied location.

### Shell environment

Model-run commands no longer receive secret-named environment variables.
Variables whose names contain `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `SECRET`,
`TOKEN`, `PASSWORD`, `PASSWD`, `CREDENTIAL` or `AUTH` are removed.
`SSH_AUTH_SOCK` is kept because it is a socket path.

```bash
export SUPERQODE_SHELL_ENV_ALLOW=NPM_TOKEN,DATABASE_PASSWORD   # keep specific names
export SUPERQODE_SHELL_ENV_POLICY=inherit                      # opt out: pass everything
```

A governance bundle with `guardrails.shell_env: filter-secrets` keeps filtering
on even when `SUPERQODE_SHELL_ENV_POLICY=inherit` is set. A bundle cannot loosen
the policy to `inherit`. See [Policies & Safety](policies.md).

### Check the active sandbox

```bash
superqode sandbox doctor
```

In the TUI, `:sandbox` shows the mode, the backend and whether commands are
confined. See [Sandbox Commands](../cli-reference/sandbox-commands.md).

### Known limits

- **The deny-list is practical, not complete.** It covers well-known credential stores. It does not find every secret on disk. `~/.npmrc` is deliberately readable because npm fails without it. Add it, and any other private path, under `sandbox.deny_read`.
- **Git over SSH does not work from sandboxed commands,** because `~/.ssh` is denied. Use HTTPS remotes, or run that operation with `danger-full-access`.
- **The macOS keychain is reachable through the system `security` service** even though the keychain files under `~/Library/Keychains` are denied. This is a known gap under review.
- **Direct network access is allowed in `workspace-write`.** Network egress filtering through a host allow-list is planned and is not in this release. A sandboxed command can send any data it is able to read to any host.
- **A container mode is planned** and is not in this release.
- **`sandbox-exec` is deprecated by Apple.** It is still the mechanism SuperQode uses on macOS.
- **`danger-full-access` removes every limit on this page.**

## File conflicts

Core, PiPy and CodeGem full-file write tools require a read before replacing an
existing file. After a developer saves a different version, the agent receives a
conflict and must reread before retrying. Content fingerprints detect changes
that preserve the modification time. Successful writes refresh the observation
so the agent can continue editing its own result.

PiPy and CodeGem replacements use a temporary file and atomic rename, preserving
permission bits and resolving symlinks to their targets. New files use exclusive
creation. This is not an operating-system compare-and-swap: an external writer
can still race the final check and rename. Atomic replacement changes inode
identity and does not preserve every filesystem ACL or extended attribute.
Shell commands, external agents and custom tools do not automatically participate
in this file conflict protocol. Core workspace-manager writes retain that
manager's own tracking behavior.

## Review and verification

The task review displays recorded commands and exit codes separately from the
assistant's answer. Missing exit codes and shell chains whose test status cannot
be established are unverified. Later recorded edits or commands make an earlier
successful check outdated. A failed check remains visible even after a retry.
“Checks recorded” describes command evidence, not proof that every requirement
was met or that no external file changed afterwards.

For supported Core, PiPy and CodeGem shell tools, recognized test commands record
bounded content fingerprints before and after execution. At task completion,
the TUI captures the final workspace off the UI thread. “Checks matched final
snapshot” requires every distinct successful check's latest run to match that
snapshot. Changed files, incomplete capture or missing evidence prevent this
stronger status. This covers Git-visible files, including untracked files, at
the recorded time. Ignored files, external dependencies, services and subsequent
changes remain outside the evidence. Non-Git workspaces, symlinks, submodules or
capture budgets can leave a result unverified. The snapshot is a consistency
observation, not an atomic filesystem snapshot or proof of test coverage.

Use the task diff to review the attempt. A conversation checkpoint is not a
backup of the working tree. Git recovery is bounded by the files captured by
that checkpoint; ignored files, external services and arbitrary shell side
effects may fall outside it. Keep valuable uncommitted work backed up.

## Permissions are route-specific

When an active route switches to different execution controls or uses transcript
replay instead of native runtime continuity, the TUI presents a route review
before changing the connection. Escape keeps the current route. Acceptance is
bound to the current connection and rejected if it changed or became busy while
the review was open. The review describes the boundary; it does not add a sandbox.

Do not assume that secrets, network access, paths outside the repository or
privileged operations are universally blocked. Those guarantees require an
execution boundary that actually enforces them. The [OS sandbox](#os-sandbox)
is that boundary for processes SuperQode starts locally, within its
[known limits](#known-limits). A vendor runtime or a remote harness applies its
own controls. The headless opt-in for pure
permission routes remains required where configured. Selecting a model provider
does not replace the selected harness's execution policy.

For reproducible comparisons, use the [graded benchmark runner](benchmark-runner.md).
Its temporary workspace copies protect the seed from ordinary file edits; they
are not a security sandbox for arbitrary executable agents.
