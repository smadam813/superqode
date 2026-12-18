---
title: Sandboxes
description: Configure local, container, cloud, and experimental sandbox backends.
---

# Sandboxes

Run `superqode sandbox doctor` before selecting a backend. Local execution
inside the OS sandbox is the default path; cloud providers are explicit
integrations.

## Local OS sandbox (default)

The local OS sandbox is on by default. Commands and tools that SuperQode's
native harnesses start for a model run in `workspace-write` mode through macOS
Seatbelt (`sandbox-exec`) or Linux Bubblewrap (`bwrap`). MCP stdio servers and
peer agents started through the ACP client run inside it too. Vendor agent CLIs
and SDK runtimes that SuperQode launches any other way are not confined. See
[What the sandbox does not cover](../advanced/safety-permissions.md#what-the-sandbox-does-not-cover).

| Mode | Behaviour |
| --- | --- |
| `workspace-write` (default) | Reads anywhere except a deny-list of credential locations, which includes `~/.ssh` and the macOS keychain. The SSH agent is withheld. Writes only to the workspace, temporary directories, package caches and your `sandbox.allow_write` paths. Repository Git `config` and `hooks` and your SuperQode configuration are never writable. Direct network is allowed in this release. |
| `read-only` | Same reads. No workspace writes and no network. |
| `danger-full-access` (alias `off`) | No sandbox. You must choose it explicitly. |

Select a mode with `--sandbox <mode>`, `:sandbox <mode>` in the TUI,
`SUPERQODE_SANDBOX`, or `sandbox.mode` in `~/.superqode.yaml`. A project's
`superqode.yaml` and governance `guardrails.sandbox` can tighten the mode and
add `deny_read` paths. They cannot loosen it.

!!! warning "Breaking change: no backend means no commands"
    SuperQode fails closed. On a host without a backend, model-issued commands
    are refused with a message that explains how to proceed. Linux needs
    `bwrap` and unprivileged user namespaces. A `bwrap` that is installed but
    cannot create a sandbox, which is common inside containers, counts as no
    backend. Windows has no backend at all: choose `danger-full-access`
    explicitly, or use WSL.

| Platform | Backend | Requirement |
| --- | --- | --- |
| macOS | Seatbelt (`sandbox-exec`) | Built in. Apple has deprecated `sandbox-exec`; it is still the mechanism used. Sandboxed commands cannot reach the keychain, start other applications (`open`) or run `launchctl`. |
| Linux | Bubblewrap (`bwrap`) | Install `bwrap` and enable unprivileged user namespaces. SuperQode probes once that `bwrap` can create a sandbox. `/tmp` and `/var/tmp` are shared with the host, background jobs end with the command that started them, and Git metadata protection is weaker than on macOS. |
| Windows | None | Use WSL, or choose `danger-full-access`. |

Sandboxed commands reach the network only through a
[host allow-list](../advanced/safety-permissions.md#network). An experimental
[container mode](../advanced/safety-permissions.md#container-mode-experimental)
runs the shell tool in a container. Read the full reference, including the
credential deny-list, the Git rules, the per-agent profiles for peer agents,
the list of what is not covered and the common failures with their fixes, in
[Safety and Permissions](../advanced/safety-permissions.md#os-sandbox).

## Core and popular backends

| Sandbox | Install | Authentication | First run |
| --- | --- | --- | --- |
| Local OS | **Included and on by default**; uses macOS Seatbelt or Linux Bubblewrap | None | `superqode sandbox doctor local-os` |
| Docker | Install the Docker CLI and daemon | None | `superqode sandbox run docker --image python:3.12 -- pytest -q` |
| Podman | Install Podman | None | `superqode sandbox doctor podman` |
| Apple Container | Install the Apple `container` CLI; status support is experimental | None | `superqode sandbox doctor apple-container` |
| E2B | `uv tool install "superqode[sandbox-e2b]"` | `E2B_API_KEY` | `superqode sandbox run e2b -- "pytest -q"` |
| Daytona | `uv tool install "superqode[sandbox-daytona]"` | `DAYTONA_API_KEY` | `superqode sandbox doctor daytona` |
| Modal | `uv tool install "superqode[sandbox-modal]"` | Modal account configuration | `superqode sandbox doctor modal` |
| Vercel Sandbox | Install the Vercel Sandbox CLI | `VERCEL_OIDC_TOKEN` or `VERCEL_TOKEN` | `superqode sandbox doctor vercel` |

Install the three bundled Python cloud providers together with:

```bash
uv tool install "superqode[sandbox-cloud]"
```

## Experimental backends

| Sandbox | Separate installation | Authentication | Verification |
| --- | --- | --- | --- |
| Runloop | `uv pip install runloop_api_client langchain-runloop` | `RUNLOOP_API_KEY` | `superqode sandbox doctor runloop` |
| Amazon Bedrock AgentCore | `uv pip install bedrock-agentcore langchain-agentcore-codeinterpreter` | AWS credentials | `superqode sandbox doctor agentcore` |
| LangSmith | `uv pip install langsmith deepagents` | `LANGSMITH_API_KEY` | `superqode sandbox doctor langsmith` |

The OpenAI Agents runtime also recognizes optional `agents-e2b`,
`agents-daytona`, `agents-modal`, `agents-vercel`, `agents-runloop`,
`agents-blaxel`, and `agents-cloudflare` sandbox client packages. Install those
directly into the active environment when using the OpenAI Agents sandbox
surface.

See [Sandbox Commands](../cli-reference/sandbox-commands.md) and
[Safety and Permissions](../advanced/safety-permissions.md).

## Network egress allow-list

In the default `workspace-write` mode a sandboxed command has no direct network
access. Its HTTP and HTTPS traffic goes through a proxy that SuperQode runs on
`127.0.0.1`, which allows package registries, source hosts and the hosts you
add, and refuses everything else, including loopback, private and cloud
metadata addresses. `read-only` has no network. `danger-full-access` is
unrestricted.

How each backend enforces it:

- **macOS (Seatbelt).** All network is denied except listening on local ports and outbound connections to the proxy's loopback port. Commands cannot resolve host names themselves. The proxy resolves them.
- **Linux (Bubblewrap).** The command runs in its own network namespace (`--unshare-net`). The proxy's Unix socket is mounted into the sandbox, and a small forwarder inside the namespace relays `127.0.0.1:<port>` to it. SuperQode keeps these sockets in `~/.superqode/run/sandbox`, which every sandbox hides.

A peer agent gets a proxy port of its own that also allows its vendor's hosts.
Its sandbox permits that port alone.

Allow another host with `:sandbox allow <host>` in the TUI or with
`sandbox.network.allow` in `~/.superqode.yaml`:

```yaml
sandbox:
  network:
    allow:
      - docs.example.com
```

Git over SSH, raw sockets and DNS lookups from the command are blocked. See
[Network](../advanced/safety-permissions.md#network) for the default hosts, the
entry forms, connections to this machine and the full list of limits.
