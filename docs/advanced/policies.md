# Policies & Safety

Four layers decide what the agent may do, evaluated in a fixed order for every tool call. This page shows each layer procedurally: what to write, where to put it, and what happens at runtime.

## Order of authority

```text
1. permission_request hooks      (harness policies / plugins: can veto anything)
2. exec-policy rules             (your YAML: allow / deny / ask for shell commands)
3. permission manager            (built-in: dangerous-command guards, tool config)
4. ask flow                      (TUI prompt, or pause in harness runs)
```

Two invariants no layer can break:

- A **hard deny** (dangerous-command guard like `rm -rf`, deny pattern, explicit DENY config) always wins: a permissive hook, rule, or session grant cannot override it.
- A user **`ask`** rule always forces a prompt, even for commands that would auto-allow.

## Exec policy: your allow/deny/ask rules

Write declarative rules for shell commands. Project rules take precedence over user rules:

```yaml
# .superqode/execpolicy.yaml  (project)   or   ~/.superqode/execpolicy.yaml  (user)
rules:
  - pattern: "pytest*"            # glob against the full command
    action: allow                  # skip the prompt
  - pattern: "git push*"
    action: ask                    # always confirm, even if auto-allowed
  - pattern: "re:^rm\\s+-rf\\s+/"  # 're:' prefix = regex
    action: deny
    reason: "refuse rm -rf on absolute paths"
  - pattern: "npm publish*"
    action: deny
    reason: "no publishing from agents"
```

First matching rule decides; no match means no opinion. `SUPERQODE_EXEC_POLICY=<path>` prepends an explicit file (CI, tests). A denied command returns `Command blocked by exec policy: <reason>` to the model.

Try it:

```bash
mkdir -p .superqode
cat > .superqode/execpolicy.yaml <<'EOF'
rules:
  - pattern: "pytest*"
    action: allow
EOF
superqode -p "run the test suite"   # pytest now runs without a prompt
```

## Shell env policy: keep secrets out of spawned commands

Secret filtering is the default (`filter-secrets`), so a prompt-injected `printenv` in a model-run command does not print your API keys. Earlier releases passed the full environment unless you opted in.

```bash
export SUPERQODE_SHELL_ENV_ALLOW=OPENAI_API_KEY   # exceptions, comma-separated
export SUPERQODE_SHELL_ENV_POLICY=inherit         # opt out: pass the full environment
```

Variables whose names contain `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASSWD`, `CREDENTIAL` or `AUTH`, or have `KEY` as a whole word, are dropped from model-run commands. `GIT_AUTHOR_*` and `TOKENIZERS_PARALLELISM` are kept. `SSH_AUTH_SOCK` is dropped and the agent socket is blocked, because the SSH agent signs with every loaded key; list it in `SUPERQODE_SHELL_ENV_ALLOW` to share your agent. The filter matches names only: `DATABASE_URL` or `GH_PAT` pass through, so unset such variables before starting. A governance bundle can require `filter-secrets`; it cannot loosen the policy to `inherit`. The exact pattern is in [Safety & Permissions](safety-permissions.md#shell-environment).

## `request_permissions`: escalation with consent

When the agent keeps hitting ask-prompts for the same tool, it can make **one explicit, justified request**:

```text
agent → request_permissions(tools=["web_fetch"],
        justification="need to read the upstream changelog for the fix")
you   → approve / decline (normal approval prompt, justification shown)
```

Approval upgrades those tools from ask-each-time to allowed *for this session only*; `:permissions` state resets with the session, and explicit denies remain unbreakable. A declined request tells the model not to retry.

## The built-in permission manager

Configure per-tool and per-group permissions in `superqode.yaml` (see [Safety & Permissions](safety-permissions.md) for the full schema):

```yaml
permissions:
  default: ask
  tools:
    read_file: allow
    bash: ask
  deny_patterns: ["bash:sudo *"]
```

The manager also auto-allows known read-only commands (`ls`, `git status`, and similar) and trusted-registry network commands when the policy would otherwise prompt, cutting prompt fatigue without weakening safety. Dangerous commands are hard-denied regardless of any other setting.

## OS sandbox

The OS sandbox is on by default in `workspace-write` mode. Even auto-approved commands are confined by the OS through macOS Seatbelt (`sandbox-exec`) or Linux Bubblewrap (`bwrap`): they cannot write outside the workspace, temporary directories and package caches, they cannot change repository Git `config` or `hooks`, and they cannot read a deny-list of credential locations such as `~/.ssh`, `~/.aws` and the macOS keychain. Direct network access is still allowed in this mode. Vendor agent CLIs and the RLM host kernel are [not covered](safety-permissions.md#what-the-sandbox-does-not-cover).

Choose a mode with `--sandbox <mode>`, `:sandbox <mode>`, `SUPERQODE_SANDBOX` or `sandbox.mode` in `~/.superqode.yaml`. `read-only` removes workspace writes and network. `danger-full-access` removes the sandbox and must be your explicit choice. When no backend is available, commands are refused instead of running unconfined; this includes every Windows host outside WSL. See [Safety & Permissions](safety-permissions.md#os-sandbox) for the full rules and what the sandbox does not cover.

Harness specs select sandbox backends per run (`execution_policy.sandbox`); `superqode harness doctor` verifies the backend is available.

## Loop-level guards

Two more protections live in the agent loop itself, documented in [Inside the Agent Loop](agent-loop.md):

- the **doom-loop guard** (repeated identical tool calls intercepted, runs that refuse to move on are stopped), and
- **mutation-safe parallelism** (concurrent execution only for all-read-only batches).
