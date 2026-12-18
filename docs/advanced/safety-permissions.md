# Safety and permissions

The selected execution route determines which permissions, isolation and recovery
controls apply. Commands and tools that SuperQode's native harnesses start on your
machine run inside the [OS sandbox](#os-sandbox) by default. Vendor agent CLIs and
some other routes are [not covered](#what-the-sandbox-does-not-cover). A local
working directory on its own is not an operating-system sandbox. Check the active
route details before running an unfamiliar task.

| Route | Execution and approvals | Recovery boundary |
| --- | --- | --- |
| Native Core | SuperQode tool policy and configured execution backend. Local execution uses the host account, confined by the [OS sandbox](#os-sandbox) unless you choose `danger-full-access`. | Conversation state and bounded Git task checkpoints where available. |
| PiPy and CodeGem | These routes have no interactive tool approval manager. Their tools run under the same [OS sandbox](#os-sandbox) as Core unless you choose `danger-full-access`. Host-enforced workflow restrictions can still reject calls. | Conversation checkpoints do not snapshot or restore files. |
| Vendor CLI, SDK or ACP agent | The vendor owns its runtime. Supported or negotiated host controls vary by adapter and version. A peer agent started through the ACP client runs inside the [OS sandbox](#peer-agents). A vendor CLI or SDK runtime started any other way is not confined by SuperQode. | Native resume, transcript replay and a fresh session are different operations. Inspect the active route. |
| RLM and optional runtimes | Host, container or other execution settings depend on the runtime configuration. The RLM `host` kernel runs model-written Python inside the SuperQode process; the OS sandbox confines only its shell helper. | Inspect the selected runtime's checkpoint coverage. Do not infer file recovery from the checkpoint capability alone. |
| Remote harness | The server controls its execution environment and policy. | Recovery depends on the server contract. |

## OS sandbox

The OS sandbox is on by default. It uses macOS Seatbelt (`sandbox-exec`) or Linux
Bubblewrap (`bwrap`) to confine the processes SuperQode's own tools start for a
model, and the in-process file tools apply the same path rules. It does not
cover every route: read [What the sandbox does not cover](#what-the-sandbox-does-not-cover)
before relying on it.

!!! warning "Breaking changes"
    - Earlier releases ran model-issued commands without a sandbox unless
      `SUPERQODE_SANDBOX` was set. The default is now `workspace-write`.
    - SuperQode refuses to run a command when the host cannot provide a
      sandbox. Windows has no backend, so Windows users must choose
      `danger-full-access` explicitly or run SuperQode inside WSL.
    - Secret-named environment variables are removed from model-run commands.
      See [Shell environment](#shell-environment).
    - `~/.ssh` is unreadable and the SSH agent is withheld, so Git over SSH
      does not work from sandboxed commands. See [Git](#git).
    - Sandboxed commands reach the network only through an allow-list proxy.
      Hosts that are not listed, and all traffic that is not HTTP or HTTPS,
      are blocked. The `fetch`, `download` and direct `web_fetch` tools use
      the same list. See [Network](#network).

### Modes

| Mode | Reads | Writes | Network |
| --- | --- | --- | --- |
| `workspace-write` (default) | Anywhere except the [credential deny-list](#credential-deny-list) | The workspace, temporary directories, package caches and your `sandbox.allow_write` entries, minus the [protected paths](#paths-that-are-never-writable) | [Allow-listed hosts only](#network), through a local proxy |
| `read-only` | Anywhere except the credential deny-list | Temporary directories only | None |
| `danger-full-access` (alias `off`) | Unrestricted | Unrestricted | Unrestricted |

`danger-full-access` applies no sandbox. Only you can select it: a project file
or a governance bundle cannot.

Writable locations in `workspace-write`:

- the workspace, which is the project directory of the session. A command that starts in a subdirectory can still write to the whole project.
- the Git directory of the repository the workspace belongs to, when it lies outside the workspace (a linked worktree, or a workspace below the repository root), so commits work. The [Git](#git) limits apply.
- temporary directories: `/tmp`, `/private/tmp`, `/private/var/folders`, `/var/tmp` and `$TMPDIR`
- package caches under your home directory: `~/.cache`, `~/.npm`, `~/Library/Caches`, `~/.cargo/registry`, `~/.cargo/git` and `~/go/pkg`
- every path listed under `sandbox.allow_write` in `~/.superqode.yaml`

### Paths that are never writable

These paths under your home directory stay read-only in every confined mode,
even when they sit inside a writable root or you list a parent under
`sandbox.allow_write`:

| Path | Reason |
| --- | --- |
| `~/.superqode.yaml`, `~/.superqode/superqode.yaml` | Your SuperQode configuration. It can select `danger-full-access` and widen the sandbox. |
| `~/.superqode/mcp.json` | Your MCP server list. It names commands SuperQode starts. |
| `~/.superqode/agents` | Your agent definitions. They name commands SuperQode starts. |
| `~/.config/superqode` | The second place SuperQode reads your MCP servers, skills and instructions from. |

When your home directory itself is writable to a command (you started SuperQode
there, or `sandbox.allow_write` covers it), SuperQode first creates the missing
parent directories. On Linux it also creates the missing files, with `{}` as
their content, because Bubblewrap can only protect a file that exists. On Linux
a protected path that is a symbolic link has its target protected, not the link.

### Mode selection order

The first source that names a mode wins:

1. `--sandbox <mode>` on the command line, or `:sandbox <mode>` in the TUI. This choice lasts for the session and is passed to child `superqode` processes through `SUPERQODE_SANDBOX`.
2. The `SUPERQODE_SANDBOX` environment variable.
3. `sandbox:` in `~/.superqode.yaml`.
4. The default, `workspace-write`.

A value that is not a mode, such as `readonly`, is an error. SuperQode names the
value and where it came from, and refuses commands and file writes until you
correct it. This applies to the project's `superqode.yaml` and the governance
bundle too.

`--sandbox` also accepts execution capability profiles such as `no-shell` or
`docker`. A capability profile does not change the OS sandbox mode. See
[Sandbox Commands](../cli-reference/sandbox-commands.md).

```yaml
# ~/.superqode.yaml
sandbox:
  mode: workspace-write        # workspace-write | read-only | danger-full-access
  deny_read:
    - ~/.npmrc
    - ~/work/secrets
  allow_write:
    - ~/.gradle
    - ~/Developer/shared-build-cache
  network:
    allow:
      - docs.example.com
      - "*.internal.example.com"
    allow_local: false
  acp:
    my-agent:
      allow_write:
        - ~/.my-agent
      hosts:
        - api.my-agent.example
```

| Key | Effect |
| --- | --- |
| `mode` | Sandbox mode when no flag, TUI command or environment variable selects one. `sandbox: read-only` is accepted as shorthand for `sandbox: {mode: read-only}`. |
| `deny_read` | Extra paths added to the credential deny-list. Relative paths resolve against your home directory. |
| `allow_write` | Extra writable directories in `workspace-write`. Relative paths resolve against your home directory. On Linux the directory must already exist. |
| `network.allow` | Hosts added to the egress allow-list. See [Network](#network) for the entry forms. |
| `network.allow_local` | `true` lets sandboxed commands on macOS connect to ports on this machine. Default `false`. |
| `acp.<id>` | Extra allowances for one peer agent. See [Peer agents](#peer-agents). |

A project's `superqode.yaml` and a governance bundle are loaded from repository
files, so they are not trusted to loosen your choice. They can only tighten it:

- `sandbox.mode` in the project's `superqode.yaml` applies only when it is stricter than the mode already selected. `read-only` is stricter than `workspace-write`, which is stricter than `danger-full-access`.
- `sandbox.deny_read` in the project's `superqode.yaml` adds denied paths. Relative paths resolve against the workspace.
- `guardrails.sandbox` in a [governance bundle](contextual-policy.md) sets a minimum mode of `workspace-write` or `read-only`.
- Project `allow_write`, `network.allow`, `network.allow_local` and `acp` entries are ignored.

### Network

In `workspace-write` a sandboxed command has no direct network access. The
only address it can reach is a proxy that SuperQode runs on `127.0.0.1`. The
proxy forwards HTTP and tunnels HTTPS to hosts on the egress allow-list and
refuses everything else. It starts with the first command that needs it and
stops when SuperQode exits.

| Mode | Network for sandboxed commands |
| --- | --- |
| `workspace-write` (default) | Allow-listed hosts only, through the proxy |
| `read-only` | None. A [peer agent](#peer-agents) still gets the proxy |
| `danger-full-access` | Direct and unrestricted |

Hosts allowed without configuration, each with its subdomains:

| Ecosystem | Hosts |
| --- | --- |
| Python | `pypi.org`, `pypi.python.org`, `files.pythonhosted.org` |
| JavaScript | `registry.npmjs.org`, `registry.yarnpkg.com` |
| Rust | `crates.io`, `static.crates.io`, `index.crates.io` |
| Go | `proxy.golang.org`, `sum.golang.org`, `goproxy.io` |
| Ruby | `rubygems.org` |
| Source hosts | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `gitlab.com`, `bitbucket.org` |
| Containers and models | `ghcr.io`, `registry-1.docker.io`, `auth.docker.io`, `huggingface.co` |
| OS packages | `deb.debian.org`, `archive.ubuntu.com`, `security.ubuntu.com` |

Add a host in one of three ways. Each applies to the next command without a
restart:

- `sandbox.network.allow` in `~/.superqode.yaml`. The file is read again on every request.
- `:sandbox allow <host>` in the TUI. The host is allowed until SuperQode exits.
- `SUPERQODE_NET_ALLOW`, a comma-separated list in the environment SuperQode starts in.

| Entry | Matches |
| --- | --- |
| `example.com` | `example.com` and every subdomain, on any port |
| `*.example.com` or `.example.com` | Subdomains only |
| `example.com:8443` | That port only |
| `203.0.113.7` | That address. A request to a raw IP address is refused unless the address is listed exactly |

Any other use of `*` is ignored, and no entry allows every host. Use
`danger-full-access` for unrestricted network.

Always refused, whatever the allow-list says: loopback (`localhost`,
`127.0.0.0/8`, `::1`), private ranges (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `fc00::/7`), link-local addresses including the cloud
metadata address `169.254.169.254`, carrier-grade NAT (`100.64.0.0/10`),
multicast and unspecified addresses. The proxy checks the addresses a name
resolves to and connects to the address it checked.

When a request is refused:

- An HTTP request gets a 403 whose body names the host and says how to allow it.
- An HTTPS request fails inside the tool, for example `curl: (56) CONNECT tunnel failed, response 403`. The shell tool then appends one line to the failed command's output: `Blocked by the sandbox: <host>. Allow it with :sandbox allow <host> or sandbox.network.allow in ~/.superqode.yaml`.
- `:sandbox` and `superqode sandbox doctor` list recently blocked hosts. Only the host, the port and the time are recorded. URLs, headers and bodies are not.

The same allow-list applies in three places:

- **Sandboxed commands**, through the proxy, as described above.
- **The `fetch`, `download` and direct `web_fetch` tools.** They run inside SuperQode, so they make the same check themselves, on every redirect hop. In `workspace-write` and `read-only` the host must be allow-listed. In `danger-full-access` any public host is allowed. Loopback, private and metadata addresses are refused in every mode. `download` writes only where the sandbox allows writes.
- **The command classifier** that decides whether a network command is prompted for (`SUPERQODE_NET_STRICT` denies it instead). It reads the same entries and matches them the same way. A governance bundle's `allowed_hosts` are added for this classification only. A bundle can come from the project, so it does not widen what the sandbox lets through.

Connections to this machine:

- **macOS.** A sandboxed command can listen on a local port, so a development server can start. It cannot connect to a local port, including one it opened itself, because Seatbelt cannot tell the command's own server from yours. Set `sandbox.network.allow_local: true` in `~/.superqode.yaml` to allow connections to every local port. That also exposes local services that need no login, such as a database or a model server, and the proxy ports of peer agents running at the time, which allow their vendors' hosts. A server the command binds to `0.0.0.0` is reachable from other machines, as it would be without the sandbox.
- **Linux.** Each command has a private network namespace with its own loopback. A command can use servers it starts itself. It cannot reach servers on the host, and `allow_local` does not change that. A server it starts is not reachable from outside the sandbox.
- **A local model you pick for a peer agent** (both systems). SuperQode opens that one port to that agent. This covers the `:connect` rows that let you choose a local model and the desktop app's local harnesses. A local endpoint that only the agent's own configuration names is not opened.
- **Live app verification** (both systems). The app that `verify.yaml` starts is reachable on its loopback port from the host's checks and from the suite commands. A port that another program already uses is not opened to them. If `verify.yaml` has no `start_command`, suite commands cannot reach a server you started yourself, except on macOS with `allow_local: true`.

Limits:

- Only HTTP and HTTPS pass. Git over SSH, raw TCP and UDP sockets and the command's own DNS lookups are blocked. Use `https://` remotes.
- A tool must honor `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`, which SuperQode sets for the command. Your own `NO_PROXY` is not passed on. `curl`, `git`, `pip`, `uv`, `npm`, `cargo` and `go` do. A tool that ignores them cannot connect.
- If SuperQode itself runs behind an HTTP proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` or the macOS system setting), allowed requests go on to that proxy, and `NO_PROXY` hosts are reached directly. The allow-list is checked first. SOCKS proxies are not supported.
- Unix-domain sockets are blocked on macOS, which includes the Docker socket.
- On Linux, Unix-domain sockets are not blocked as a class. SuperQode hides the ones known to act outside the sandbox: Docker, Podman, containerd, CRI-O, libvirt, Colima, Lima, OrbStack and Rancher Desktop, the session and system D-Bus, the systemd manager, snapd, tmux, screen and zellij, everything in `/run/user/<uid>`, and any socket named by `DOCKER_HOST`, `CONTAINER_HOST` or `DBUS_SESSION_BUS_ADDRESS`. Another service that listens on a socket your user can open stays reachable. An agent that keeps its login in the desktop keyring needs `sandbox.acp.<id>.allow_read` with the exact path `/run/user/<uid>`, which also gives it the session bus. A broader entry, such as your home directory or `/run`, does not bring any of these sockets back.
- The proxy sees host names and ports, not HTTPS content. Allowing a host allows uploads to it. The default list includes hosts that accept uploads, such as `github.com` and `huggingface.co`, so the allow-list narrows where data can go and does not prevent every leak.
- `web_fetch` through a cloud extraction provider sends the URL to that provider and is not checked against the allow-list.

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

**macOS keychain.** The keychain is protected on macOS. The files under
`~/Library/Keychains` are denied, and so are the system services that serve
keychain items. `security find-generic-password` fails inside the sandbox, and
so does any tool that stores its login in the keychain, including Git's
`osxkeychain` credential helper. The one exception is a
[peer agent](#peer-agents) whose profile grants the keychain.

**SSH.** `~/.ssh` is unreadable and the SSH agent is unreachable:
`SSH_AUTH_SOCK` is removed from the environment and the agent socket itself is
blocked. The agent signs with every key it has loaded, so reaching it would be
the same as reading `~/.ssh`. To let sandboxed commands use your agent, set
`SUPERQODE_SHELL_ENV_ALLOW=SSH_AUTH_SOCK` before you start SuperQode.

### Git

Sandboxed work can stage and commit. It cannot change the parts of a
repository that make Git run commands, because SuperQode runs Git on the host
after sandboxed work finishes. In `workspace-write`, sandboxed commands and the
file tools cannot:

- write the repository's `config` or `config.worktree`, or anything under `hooks`
- write the same files for submodules under `.git/modules`
- write the `commondir` and `gitdir` pointer files in the Git directory
- write the `commondir`, `gitdir` and `config.worktree` files of linked worktrees that already exist
- move, delete or replace the `.git` directory, or the Git directory of a submodule or linked worktree inside it
- create a `.git` in the workspace root when the workspace has none

What this means in practice:

- **`git config` for repository settings fails.** So do `git remote add`, `git remote set-url`, `git branch --set-upstream-to` and the upstream part of `git push -u`, because each writes `.git/config`. Run these yourself.
- **`git init` in the workspace root fails.** Run `git init` yourself before you start the session. `git init` in a subdirectory works.
- **`git worktree remove`, `move` and `repair` fail** for a worktree that existed when the command started, including one an earlier command made. `git worktree add` to a path inside the workspace works. Run the others yourself.
- **Installing hooks fails.** `pre-commit install`, `husky` and similar tools write under `.git/hooks`. Run them yourself.
- **Git over SSH fails.** Use an HTTPS remote, or run the fetch or push yourself. HTTPS pushes that depend on the macOS keychain, `~/.git-credentials`, `~/.netrc` or the `gh` login also fail, because those are on the deny-list.
- **`git config --global` fails.** `~/.gitconfig` is outside the writable roots.
- **Signed commits fail.** `~/.gnupg` and `~/.ssh` are denied. Commit yourself, or run that session with `danger-full-access`.

SuperQode's own Git calls ignore `core.fsmonitor`, the one setting that runs a
command on a plain `git status`. This covers a repository that arrives already
hostile.

**Linux is weaker here.** Bubblewrap protects a path by mounting over it, so it
can only protect files that already exist when the command starts:

- An existing `config`, `config.worktree` and `hooks` are read-only. A missing `hooks` directory is replaced by an empty read-only one, which can leave an empty `hooks` directory behind.
- Metadata of submodules that exist when the command starts is protected. Metadata of a submodule the command itself adds is not.
- A shell command can create a `.git` in a workspace root that has none. The in-process file tools still refuse.
- **SuperQode writes a `commondir` file into the repository.** A `commondir` file redirects Git to another directory's `config`, and Bubblewrap cannot stop a command creating one. Before the first sandboxed command, SuperQode creates `.git/commondir` with the single line `.`, which Git reads as "this directory", and mounts it read-only. Git behaves as before. The file is left in place, in the main Git directory and in each submodule's. It is safe to delete when no SuperQode session is running; the next sandboxed command writes it again.
- A `commondir` with any other content, or a `gitdir` file in an ordinary repository, makes SuperQode refuse the next command until you remove it.

**Treat a workspace an agent has worked in like a checkout of untrusted code
when you run your own Git in it.** The protections above cover the repository
the workspace belongs to. A nested repository the agent created in a
subdirectory carries its own `config` and `hooks`, and your Git will honor them
if you run it there. Inspect nested repositories before you run Git inside
them.

### Fail closed

When the selected mode requires a sandbox and the host has no backend, SuperQode
refuses to run the command. It does not fall back to running unconfined. The
refusal message tells you how to proceed:

- **Linux:** install Bubblewrap (`bwrap`) and enable unprivileged user namespaces. SuperQode checks once per process that `bwrap` can create a sandbox. A `bwrap` binary that is installed but cannot create one counts as no backend. This is the usual result inside a container, or on a distribution that restricts unprivileged user namespaces.
- **macOS:** `sandbox-exec` is built in.
- **Windows:** there is no backend. Run SuperQode inside WSL, or choose `danger-full-access` explicitly.

Headless runs check this before the first model call. The check is skipped for
vendor runtimes such as `--runtime codex-cli`, which run their own commands
under their own controls.

To run without isolation, select it yourself with `--sandbox danger-full-access`,
`:sandbox danger-full-access` or `SUPERQODE_SANDBOX=danger-full-access`.

CI jobs that run inside a container usually have no working `bwrap`. Either
give the job a runner with unprivileged user namespaces, or set
`SUPERQODE_SANDBOX=danger-full-access` in the job and rely on the container as
the boundary.

### Covered processes and tools

The sandbox and the shell environment policy apply to:

- the shell tool and persistent shell (PTY) sessions
- code search helpers, post-edit hooks and linters
- the shell, search and Python tools of the PiPy and CodeGem harnesses
- commands a project supplies and SuperQode runs for it, such as harness checks and workflow steps
- language servers, which run with no network at all in every mode
- MCP stdio servers. See [MCP servers](#mcp-servers)
- peer agents started through the ACP client, on both protocol versions. See [Peer agents](#peer-agents)
- the agent under test and the check commands of a benchmark manifest
- the shell helper of the RLM host kernel. The kernel itself is [not covered](#what-the-sandbox-does-not-cover)

The in-process file, edit and patch tools, including the PiPy and CodeGem file
tools, enforce the same read deny-list, the same writable roots and the same
protected paths. They resolve symlinks first, so a link inside the workspace
cannot point a read or a write at a denied location.

### Platform behaviour

**macOS**

- Sandboxed commands cannot start other applications. `open` fails.
- `launchctl` cannot be run.
- Keychain services are blocked, as described under [Credential deny-list](#credential-deny-list).

**Linux**

- `/tmp` and `/var/tmp` are shared with the host. A file a sandboxed command writes there is visible outside the sandbox, and the reverse.
- Each command runs in its own process namespace. Background jobs a command starts (`server &`, `nohup`) are stopped when the command ends. Use the shell tool's background mode or a persistent shell session for a long-running process.
- A sandboxed command cannot see or signal host processes.
- A cache or `sandbox.allow_write` directory that does not exist when the command starts is not writable. Create it first.
- A deny-list entry is hidden only if it exists when the command starts.

### Shell environment

Model-run commands do not receive secret-named environment variables. A
variable is removed when its name, in any letter case, contains one of:

- `API_KEY` or `APIKEY`, `ACCESS_KEY` or `ACCESSKEY`, `PRIVATE_KEY` or `PRIVATEKEY`
- `SECRET`, `PASSWORD`, `PASSWD`, `CREDENTIAL`
- `TOKEN`, unless it is followed by `IZ` (so `TOKENIZERS_PARALLELISM` is kept)
- `AUTH`, unless it is followed by `OR` (so `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL` are kept)
- `KEY` or `KEYS` as a whole word between underscores, such as `STRIPE_KEY` or `KEY_FILE` (so `KEYBOARD_LAYOUT` is kept)

`GIT_CONFIG_KEY_<n>` is kept, because it names a Git setting. `SSH_AUTH_SOCK`
matches `AUTH` and is removed.

The filter matches names only. It does not inspect values. A secret under a
name that does not match is passed through. `DATABASE_URL`, `GH_PAT`,
`SENTRY_DSN`, `PGPASS` and `AUTHORIZATION` are examples that do not match.
Unset such variables before you start SuperQode. A
[governance bundle](contextual-policy.md) can keep `filter-secrets` on and deny
specific tool calls. It cannot add names to the filter.

```bash
export SUPERQODE_SHELL_ENV_ALLOW=NPM_TOKEN,SSH_AUTH_SOCK   # keep specific names
export SUPERQODE_SHELL_ENV_POLICY=inherit                  # opt out: pass everything
```

`inherit` also stops the SSH agent socket from being blocked. A governance
bundle with `guardrails.shell_env: filter-secrets` keeps filtering on even when
`SUPERQODE_SHELL_ENV_POLICY=inherit` is set. A bundle cannot loosen the policy
to `inherit`. See [Policies & Safety](policies.md).

### MCP servers

MCP stdio servers start inside the sandbox, in the mode of the session. When
the host has no backend the server is not started.

- **Environment.** A server receives the MCP SDK's short default environment (`PATH`, `HOME`, `USER`, `SHELL`, `TERM` and similar) plus the `env` block of its declaration. It does not inherit the rest of your environment.
- **`${VAR}` references.** In your own configuration (`~/.superqode/mcp.json` or `~/.config/superqode/mcp.json`), `${VAR}` in `env` and `headers` expands from your full environment. In any other source, such as a project's `.superqode/mcp.json`, a harness spec or a file named on the command line, `${VAR}` expands from the secret-filtered environment. A reference to a secret-named variable expands to an empty string and SuperQode reports the variable name. Declare the server in your own `~/.superqode/mcp.json`, or list the variable in `SUPERQODE_SHELL_ENV_ALLOW`.
- **Working directory.** A `cwd` outside the project in a configuration that is not your own is ignored. The server starts in the project.
- **Writes.** The server can write to the workspace and the other writable roots. A server that keeps state elsewhere under your home directory needs a `sandbox.allow_write` entry.

Remote MCP servers (HTTP and SSE) run elsewhere and are not sandboxed by
SuperQode.

### Peer agents

A peer coding agent that SuperQode starts through its ACP client runs inside
the same sandbox, with four allowances of its own and nothing else:

- its own login path is exempt from the credential deny-list
- its own state directory is writable, in `read-only` too
- its own key variables survive the environment filter
- its vendor's API and sign-in hosts are added to the [egress allow-list](#network), for that agent's process only

Other agents' logins, `~/.ssh`, cloud credentials and unrelated API keys stay
out of reach. A peer agent always gets the egress proxy, in `read-only` too,
because the agent has to reach its model provider. It never gets direct
network access. Each agent has its own proxy port, and its sandbox permits
that port alone, so another command cannot use the agent's hosts. Terminal
commands an agent asks SuperQode to run get the plain workspace sandbox with no
per-agent allowance.

| Agent id | Login readable | State writable | Key variables kept |
| --- | --- | --- | --- |
| `claude` | `~/.claude/.credentials.json`, macOS keychain | `~/.claude`, `~/.claude.json` | `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN` |
| `codex` | `~/.codex/auth.json` | `~/.codex` | `OPENAI_API_KEY`, `CODEX_API_KEY` |
| `gemini` | `~/.gemini/oauth_creds.json` | `~/.gemini` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` |
| `grok` | `~/.grok/auth.json` | `~/.grok` | `XAI_API_KEY`, `GROK_CODE_XAI_API_KEY` |
| `copilot` | `~/.config/github-copilot`, macOS keychain | `~/.copilot` | `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN` |
| `opencode` | none needed | `~/.local/share/opencode`, `~/.local/state/opencode`, `~/.config/opencode` | none |
| `qwen` | none needed | `~/.qwen` | `DASHSCOPE_API_KEY`, `QWEN_API_KEY` |
| `cursor` | none needed | `~/.cursor` | `CURSOR_API_KEY` |
| `droid` | none needed | `~/.factory` | `FACTORY_API_KEY` |
| `pydantic-coder` | `~/.superqode/auth.json` | `~/.superqode` | none |

An agent whose profile grants the macOS keychain can read every item your
login keychain releases to it, the same as when you run that agent yourself.

Hosts added for each agent, each with its subdomains:

| Agent id | Hosts |
| --- | --- |
| `claude` | `api.anthropic.com`, `claude.ai`, `platform.claude.com`, `console.anthropic.com` |
| `codex` | `api.openai.com`, `chatgpt.com`, `auth.openai.com` |
| `gemini` | `generativelanguage.googleapis.com`, `cloudcode-pa.googleapis.com`, `oauth2.googleapis.com`, `accounts.google.com` |
| `grok` | `api.x.ai` |
| `copilot` | `githubcopilot.com`, `api.github.com`, `github.com` |
| `opencode`, `qwen`, `cursor`, `droid`, `pydantic-coder` | none built in. Add the hosts your provider uses under `sandbox.acp.<id>.hosts` |

These lists cover the model API and sign-in. An agent that also contacts a
telemetry, update or regional endpoint is refused there. The refused host
appears under `superqode sandbox doctor`. Add it under `sandbox.acp.<id>.hosts`.
An agent must honor `HTTPS_PROXY` to connect at all.

How a launch is identified. A name the project could choose never selects a
profile. SuperQode tries these in order:

1. **A launch SuperQode vouches for, or one you bound.** SuperQode builds some launches itself from its bundled or your user-level agent definitions. You can also bind an exact command line to an id with `sandbox.acp.<id>.command` in `~/.superqode.yaml`.
2. **The program that runs.** The program must be a bare name that `PATH` resolves, or an absolute path, to an existing file outside the workspace and outside every directory the sandbox lets work write to, on a command line with no shell syntax. Its name is then matched against the known agents (`claude`, `claude-agent-acp`, `claude-code-acp`, `codex`, `codex-acp`, `gemini`, `grok`, `copilot`, `opencode`, `qwen`, `cursor-agent`, `droid`, `superqode-pydantic-coder`).
3. **SuperQode's own label for the connection.** For a wrapper launch, the agent identity or subscription vendor from the agent definition is used. It is not honored when the program lives where sandboxed work can write.
4. **An unknown agent, by program name.** A program that passes the location test in step 2 and is not a launcher gets no built-in allowance. Its name is its id, and your `sandbox.acp.<name>` entries apply.
5. **Anything else is unidentified.** It runs in the plain workspace sandbox with no allowance, and your `sandbox.acp` entries are not applied either.

`./tools/claude`, `node ./claude`, `python -m claude`, `npx claude` and
`env X=1 claude` therefore identify nothing by themselves. A program inside the
workspace or inside a writable package cache is not identified by its name,
because sandboxed work could have put it there. For such a launch, install the
agent on `PATH` outside the project, or bind the exact launch command:

```yaml
# ~/.superqode.yaml
sandbox:
  acp:
    my-agent:
      command: "npx -y my-agent acp"   # the exact launch command, for a wrapper launch
      allow_read: [~/.my-agent/auth.json]
      allow_write: [~/.my-agent]
      env: [MY_AGENT_API_KEY]
      hosts: [api.my-agent.example]
```

The id is the one in the table for a known agent. For an unknown agent it is
the program name, or the name you choose when you bind a `command`. You can add
to an agent's allowances, never remove from them, and a project file cannot set
them. When an agent fails to start, the startup message names the id and the
variables that were withheld.

Paths must be absolute or start with `~`. `allow_read` lifts a deny-list entry
only when it names that entry exactly, for example `~/.config/gh` and not a
file inside it. On Linux a state directory must exist before the agent starts:
create it, or sign in to the agent once outside SuperQode.

**Codex on macOS.** Codex puts its own `sandbox-exec` around each command it
runs. macOS does not allow that inside the sandbox SuperQode starts the agent
in, so those commands can fail with `sandbox_apply: Operation not permitted`.
SuperQode says so when you connect. Turn off Codex's own sandbox for that
connection, for example with `sandbox_mode = "danger-full-access"` in its
configuration; SuperQode's sandbox still applies to it. That setting also
applies when you run Codex outside SuperQode, where nothing else confines it.

### Container mode (experimental)

`--sandbox container` runs the shell tool in a container that sees only the workspace. Everything else, including file tools, MCP servers, peer agents and background shell sessions, stays under the OS sandbox in `workspace-write` mode.

```bash
superqode --sandbox container
```

Set a pinned image in your own `~/.superqode.yaml`. Project configuration cannot set it.

```yaml
sandbox:
  container:
    image: python@sha256:<64 hex digits>
    runtime: docker        # optional: apple-container, docker or podman
```

`SUPERQODE_SANDBOX_IMAGE` and `SUPERQODE_SANDBOX_RUNTIME` set the same values for one run.

- **Image.** The image must be pinned by digest, must already be in the local image store and must contain `python3`. SuperQode never pulls an image during a tool call.
- **Filesystem.** The workspace is mounted read-write at its real path. The root filesystem is read-only and `/tmp` is a temporary filesystem. Your home directory is not mounted.
- **Environment.** The container gets a fixed minimal environment. No host variable is passed in.
- **Network.** The container is on an internal network with no route out and no outside DNS. A relay forwards one port to the egress allow-list proxy described in [Network](#network), so the same allow-list applies. On Docker and Podman the relay is a second small container. On Apple Container it is a listener inside SuperQode on the network's gateway address.
- **Lifetime.** One container per workspace is created on the first command and removed when SuperQode exits. A command that times out or is cancelled has its whole process tree killed inside the container.
- **No fallback.** With no image, no runtime or a failed start, the command is refused. It never runs on the host instead.

Limits of this mode:

- Docker and Apple Container on macOS are the combinations that have been run. Linux and Podman are untested.
- **Apple Container can reach services on your Mac.** Its network's gateway address is your Mac, so a service that listens on all interfaces, such as a development server, is reachable from the container without the proxy. Services bound to `127.0.0.1` are not reachable. Docker does not have this exposure.
- Removing an Apple Container sandbox takes about three seconds at exit.
- The shell tool refuses `run_in_background` in container mode. A session opened with the `shell_session` tool runs on the host under the OS sandbox, not in the container.
- `:sandbox container` and `SUPERQODE_SANDBOX=container` are not recognised. Use the command-line flag.
- Tools installed on your machine are not in the container. Choose an image that has what your project needs.

### Check the active sandbox

```bash
superqode sandbox doctor
```

The report includes the network access, the proxy state, the full allow-list
and recently blocked hosts. In the TUI, `:sandbox` shows the mode, the backend,
whether commands are confined and recently blocked hosts, and
`:sandbox allow <host>` allows a host for the session. See
[Sandbox Commands](../cli-reference/sandbox-commands.md).

### What the sandbox does not cover

- **Vendor agent CLIs and SDK runtimes launched outside the ACP client.** Claude Code, Codex, Gemini CLI, Grok, Antigravity, Devin, OpenCode, Muse and similar routes that SuperQode starts through their own CLI or SDK runner run with the vendor's controls and are not confined by SuperQode. This includes vendor CLIs used as quorum reviewers.
- **The RLM host kernel.** The `host` kernel profile runs model-written Python inside the SuperQode process, with your full user access. Only its shell helper is confined. Use the `docker` or `monty` kernel profile for isolation. See [RLM](rlm.md).
- **Windows.** There is no backend. Commands are refused until you choose `danger-full-access`, and then nothing on this page applies.
- **Uploads to allow-listed hosts.** Egress is limited to the [allow-list](#network), and the proxy filters by host name, not by content. A sandboxed command can send anything it can read to a host on the list. The default list includes hosts that accept uploads, such as `github.com` and `huggingface.co`.
- **Network use by tools that run inside SuperQode.** Web search, cloud extraction providers and model provider calls are made by SuperQode itself and do not pass through the proxy. The `fetch`, `download` and direct `web_fetch` tools do apply the allow-list.
- **A server bound to all interfaces on macOS.** A sandboxed command that listens on `0.0.0.0` is reachable from other machines on your network.
- **Package caches are writable.** `~/.cache`, `~/.npm`, `~/Library/Caches`, `~/.cargo/registry`, `~/.cargo/git` and `~/go/pkg` can be changed by sandboxed work so that installs and builds work. Code cached there, such as `npx` packages and pre-commit hook environments, runs later outside the sandbox.
- **`~/.npmrc` is readable.** npm fails without it, and it often holds a registry token. Add it under `sandbox.deny_read` if yours does.
- **Secrets inside the workspace.** A `.env` file or any other secret in the project is readable. The deny-list covers well-known credential stores under your home directory. It does not find every secret on disk. Add private paths under `sandbox.deny_read`.
- **Secrets in environment variables whose names do not match the filter.** See [Shell environment](#shell-environment).
- **Other local services.** Sockets of services that run commands on request are blocked: tmux, screen, zellij, Docker, Podman, containerd, Colima, Lima, OrbStack and Rancher Desktop at their usual paths or the path in `TMUX`, `DOCKER_HOST` and similar variables, and on Linux the systemd and D-Bus sockets. On macOS every other Unix socket is blocked too, and local TCP ports are blocked unless you set `allow_local`. On Linux any other Unix socket you can open is reachable, and so are abstract sockets. A service that starts while a command is already running on Linux is not blocked for that command. See [Network](#network) for the full list.
- **Git metadata on Linux, and nested repositories on every platform.** See [Git](#git).
- **Installers and commands you trigger.** `superqode agents install`, runtime setup steps and anything you type yourself, including `!` commands in the TUI, run with your full user access.
- **Remote harnesses and remote MCP servers.** They run under the remote server's controls.
- **`sandbox-exec` is deprecated by Apple.** It is still the mechanism SuperQode uses on macOS. [Container mode](#container-mode-experimental) is an experimental alternative for the shell tool only.
- **`danger-full-access` removes every limit on this page.**

### Common failures and fixes

Each of these is the sandbox working as designed. Choose the narrowest fix:
add a directory under `sandbox.allow_write` in `~/.superqode.yaml`, run the
step yourself in your own terminal, or start that one session with
`--sandbox danger-full-access`. A wide `allow_write` entry weakens the sandbox.
A directory of executables on your `PATH`, such as `~/.cargo/bin`, lets
sandboxed work replace programs you run later.

| Symptom | Cause | Fix |
| --- | --- | --- |
| Gradle, Android or Xcode builds fail to write | `~/.gradle`, `~/.android` and `~/Library/Developer` are outside the writable roots | Add the ones you need to `sandbox.allow_write` |
| `cargo install`, `rustup`, `uv tool install`, a `pnpm` store or Homebrew fails | They write to `~/.cargo/bin`, `~/.rustup`, `~/.local`, the pnpm store or the Homebrew prefix | Run the install yourself, or add the directory to `sandbox.allow_write` |
| `git config`, `git remote add` or `git push -u` fails | Repository `config` is protected | Run it yourself |
| `git config --global` fails | `~/.gitconfig` is outside the writable roots | Run it yourself |
| `git init` fails in the project root | Sandboxed work cannot create the workspace's `.git` | Run `git init` yourself before the session |
| `git worktree add ../x` fails | The target is outside the workspace | Run it yourself, or add the parent directory to `sandbox.allow_write` |
| `git push` or `git fetch` over SSH fails | `~/.ssh` is denied and the SSH agent is withheld | Use an HTTPS remote, push yourself, or set `SUPERQODE_SHELL_ENV_ALLOW=SSH_AUTH_SOCK` |
| Signed commits fail | `~/.gnupg` and `~/.ssh` are denied | Commit yourself, or use `--sandbox danger-full-access` for that session |
| `aws`, `gcloud`, `kubectl` or `gh` reports that it is not logged in | Their login files are on the deny-list and their token variables are filtered | Run the step yourself, pass one named variable with `SUPERQODE_SHELL_ENV_ALLOW`, or use `--sandbox danger-full-access` for that session |
| `security` or a keychain-backed login fails on macOS | Keychain services are blocked | Run the step yourself |
| `docker`, `podman` or `tmux` cannot connect | Their sockets are blocked, because the service would run the command outside the sandbox | Run the step yourself, or use `--sandbox danger-full-access` for that session |
| "Unknown sandbox mode" and nothing runs | `SUPERQODE_SANDBOX` or a `sandbox.mode` entry is misspelt | Use `workspace-write`, `read-only` or `danger-full-access` |
| `open` or `launchctl` fails on macOS | Sandboxed commands cannot start other applications or launchd jobs | Run it yourself |
| A language server cannot download a toolchain or dependencies | Language servers run without network access | Run the download yourself once, then restart the session |
| `curl`, a script or an installer reports `CONNECT tunnel failed, response 403`, or an HTTP 403 that names a host | The host is not on the egress allow-list | `:sandbox allow <host>`, or add it to `sandbox.network.allow` in `~/.superqode.yaml`. The next command can reach it |
| `pip`, `uv`, `npm`, `cargo`, `go` or `git` over HTTPS fails against a private registry or mirror | Only the public registries are allowed by default | Add the registry host to `sandbox.network.allow` |
| `git clone git@github.com:...`, `ssh`, `nc` or a database client cannot connect | Only HTTP and HTTPS pass the proxy | Use an `https://` remote, or run the step yourself |
| `Could not resolve host` from a tool | The tool ignored the proxy variables and tried to connect directly. Sandboxed commands cannot do DNS lookups | Pass the tool its proxy option with the value of `$HTTPS_PROXY`, or run the step yourself |
| A request to `localhost`, `127.0.0.1`, a `10.x` or `192.168.x` address or `169.254.169.254` is refused | Loopback, private and metadata addresses are never reachable through the proxy and cannot be allow-listed | On macOS set `sandbox.network.allow_local: true` for local ports. Otherwise run the step yourself |
| A test suite that starts a local server cannot connect to it on macOS | Sandboxed commands may listen on local ports, not connect to them | Set `sandbox.network.allow_local: true` in `~/.superqode.yaml` |
| A peer agent starts and then cannot reach its provider | The agent uses a host outside its built-in list, or ignores `HTTPS_PROXY` | Check `superqode sandbox doctor` for the blocked host and add it under `sandbox.acp.<id>.hosts` |
| A fetch or download tool refuses a URL | The host is not allow-listed, or it resolves to a private address | Allow the host as above. Private addresses stay refused |
| A background process disappears on Linux | Background jobs end with the command that started them | Use the shell tool's background mode or a persistent shell session |
| An MCP server starts without its token | `${VAR}` for a secret-named variable is withheld from project configuration | Declare the server in `~/.superqode/mcp.json`, or list the variable in `SUPERQODE_SHELL_ENV_ALLOW` |
| A peer agent cannot sign in | It has no profile, keeps its login somewhere else, or was started through a wrapper that does not identify it | Add `sandbox.acp.<id>` entries. For a wrapper launch, also set `sandbox.acp.<id>.command` to the exact launch command |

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
[stated limits](#what-the-sandbox-does-not-cover). A vendor runtime or a remote harness applies its
own controls. The headless opt-in for pure
permission routes remains required where configured. Selecting a model provider
does not replace the selected harness's execution policy.

For reproducible comparisons, use the [graded benchmark runner](benchmark-runner.md).
Its temporary workspace copies protect the seed from ordinary file edits; they
are not a security sandbox for arbitrary executable agents.
