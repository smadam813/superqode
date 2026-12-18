"""SuperQode 'sandbox' CLI: sandbox doctor/run."""

import json
from pathlib import Path
import click
import click

import click


@click.group()
def sandbox():
    """Inspect and run sandbox execution backends."""
    pass


@sandbox.command("doctor")
@click.argument("backend", required=False)
@click.option("--json", "json_output", is_flag=True, help="Emit JSON")
def sandbox_doctor(backend, json_output):
    """Show setup status for sandbox providers."""
    from superqode.sandbox import (
        get_sandbox_capabilities,
        sandbox_provider_status,
        supported_sandbox_backends,
    )

    backends = [backend] if backend else supported_sandbox_backends(include_cloud=True)
    payload = []
    for name in backends:
        status = sandbox_provider_status(name).to_dict()
        try:
            caps = get_sandbox_capabilities(name)
            status["capabilities"] = {
                "can_read": caps.can_read,
                "can_write": caps.can_write,
                "can_shell": caps.can_shell,
                "can_network": caps.can_network,
                "description": caps.description,
            }
        except ValueError:
            status["capabilities"] = None
        if name == "local-os":
            status["policy"] = _local_policy_report()
        payload.append(status)

    if json_output:
        click.echo(json.dumps(payload, indent=2))
        return

    for item in payload:
        marker = "ready" if item["available"] else "missing"
        click.echo(f"{item['backend']}  {marker}  {item['detail']}")
    for item in payload:
        if item.get("policy"):
            _echo_local_policy(item["policy"])


def _local_policy_report() -> dict:
    """The isolation policy the local OS sandbox applies to agent commands."""
    from superqode.sandbox.local_sandbox import UNAVAILABLE_HELP, sandbox_status

    status = sandbox_status()
    if status["blocked"]:
        state = "blocked"
    elif status["active"]:
        state = "confined"
    else:
        state = "unconfined"
    report = {
        "mode": status["mode"],
        "source": status["source"],
        "backend": status["backend"],
        "state": state,
        "active": status["active"],
        "blocked": status["blocked"],
        "deny_read": status["deny_read"],
        "writable": status["writable"],
        "allowed_hosts": status["allowed_hosts"],
        "network": status["network"],
    }
    if status["blocked"]:
        report["help"] = UNAVAILABLE_HELP
    return report


def _echo_local_policy(policy: dict) -> None:
    states = {
        "confined": "confined (agent commands run inside the OS sandbox)",
        "blocked": "blocked (no OS sandbox on this host; agent commands are refused)",
        "unconfined": "UNCONFINED (agent commands run with your full user access)",
    }
    click.echo("")
    click.echo("Local OS sandbox policy")
    click.echo(f"  mode:     {policy['mode']}")
    click.echo(f"  source:   {policy['source']}")
    click.echo(f"  backend:  {policy['backend']}")
    click.echo(f"  state:    {states[policy['state']]}")
    if policy.get("help"):
        click.echo(f"  {policy['help']}")
    click.echo(f"  denied credential paths ({len(policy['deny_read'])}):")
    for path in policy["deny_read"]:
        click.echo(f"    {path}")
    click.echo(f"  writable roots ({len(policy['writable'])}):")
    for path in policy["writable"]:
        click.echo(f"    {path}")
    network = policy.get("network") or {}
    access = {
        "proxy": "allow-listed hosts only, through the egress proxy",
        "offline": "none",
        "direct": "unrestricted",
    }.get(network.get("access"), "unknown")
    click.echo(f"  network:  {access}")
    if network.get("access") == "proxy":
        if network.get("proxy") == "running":
            click.echo(f"  egress proxy: running on 127.0.0.1:{network.get('port')}")
        else:
            click.echo("  egress proxy: starts with the first sandboxed command that uses it")
        local = "allowed" if network.get("allow_local") else "blocked (sandbox.network.allow_local)"
        click.echo(f"  connections to this machine's own ports: {local}")
        allow = network.get("allow", [])
        click.echo(f"  allowed hosts ({len(allow)}), each with its subdomains:")
        for host in allow:
            click.echo(f"    {host}")
        if policy["allowed_hosts"]:
            click.echo(f"  added by you: {', '.join(policy['allowed_hosts'])}")
        click.echo(
            "  add one: sandbox.network.allow in ~/.superqode.yaml, or :sandbox allow <host>"
        )
        for denial in network.get("recent_denials", [])[-10:]:
            click.echo(
                f"  recently blocked: {denial['host']}:{denial['port']} ({denial['reason']})"
            )


@sandbox.command("run", context_settings={"ignore_unknown_options": True})
@click.argument(
    "backend",
    type=click.Choice(
        [
            "local",
            "local-os",
            "docker",
            "podman",
            "apple-container",
            "e2b",
            "daytona",
            "modal",
            "vercel",
        ]
    ),
)
@click.argument("command", nargs=-1, required=True)
@click.option("--cwd", type=click.Path(file_okay=False, path_type=Path), default=Path.cwd)
@click.option("--timeout", type=int, default=300, show_default=True)
@click.option("--image", default="python:3.12-slim", show_default=True)
@click.option("--json", "json_output", is_flag=True, help="Emit JSON")
def sandbox_run(backend, command, cwd, timeout, image, json_output):
    """Run a command in a local or explicitly configured cloud sandbox provider."""
    from superqode.sandbox import run_in_sandbox

    shell_command = " ".join(command).strip()
    if not shell_command:
        raise click.UsageError("sandbox run requires a command")

    try:
        result = run_in_sandbox(backend, shell_command, cwd, timeout=timeout, image=image)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    if json_output:
        click.echo(json.dumps(result.to_dict(), indent=2))
        raise SystemExit(result.exit_code)

    if result.stdout:
        click.echo(result.stdout, nl=not result.stdout.endswith("\n"))
    if result.stderr:
        click.echo(result.stderr, err=True, nl=not result.stderr.endswith("\n"))
    raise SystemExit(result.exit_code)
