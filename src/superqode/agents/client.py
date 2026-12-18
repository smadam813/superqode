"""ACP client implementation for SuperQode."""

import asyncio
import logging
import os
import sys
import pathlib
from pathlib import Path
from typing import Any

# Ensure CWD exists before importing acp (which imports logfire that resolves CWD)
# This prevents FileNotFoundError when CWD doesn't exist.
#
# Never fall back to the home folder: anything that scans the working directory
# from there walks into macOS protected folders (Music, Photos, Desktop,
# Documents, Downloads) and triggers privacy prompts. Use the engine state
# folder when known, otherwise the system temporary folder.


def _safe_working_directory() -> str:
    import tempfile

    state = os.environ.get("SUPERQODE_STATE_DIR", "")
    if state and os.path.isdir(state):
        return state
    return tempfile.gettempdir()


try:
    cwd = os.getcwd()
    if not pathlib.Path(cwd).exists():
        os.chdir(_safe_working_directory())
except (OSError, FileNotFoundError):
    try:
        os.chdir(_safe_working_directory())
    except Exception:
        pass  # Last resort - let it fail naturally

# Now safe to import acp
from acp import (
    PROTOCOL_VERSION,
    Client,
    RequestError,
    connect_to_agent,
)
from acp.core import ClientSideConnection
from acp.schema import (
    AgentMessageChunk,
    AgentPlanUpdate,
    AgentThoughtChunk,
    AudioContentBlock,
    AvailableCommandsUpdate,
    ClientCapabilities,
    CreateTerminalResponse,
    CurrentModeUpdate,
    EmbeddedResourceContentBlock,
    EnvVariable,
    ImageContentBlock,
    Implementation,
    KillTerminalResponse,
    PermissionOption,
    ReadTextFileResponse,
    ReleaseTerminalResponse,
    RequestPermissionResponse,
    ResourceContentBlock,
    TerminalOutputResponse,
    TextContentBlock,
    ToolCall,
    ToolCallProgress,
    ToolCallStart,
    UserMessageChunk,
    WaitForTerminalExitResponse,
    WriteTextFileResponse,
)


def text_block(text: str) -> TextContentBlock:
    return TextContentBlock(type="text", text=text)


from superqode.herdr import child_env
from superqode.sandbox.policy import SandboxUnavailable


class SuperQodeACPClient(Client):
    """ACP client implementation for SuperQode."""

    def __init__(self):
        self.message_queue: asyncio.Queue = asyncio.Queue()
        self.current_session_id: str | None = None

    async def request_permission(
        self, options: list[PermissionOption], session_id: str, tool_call: ToolCall, **kwargs: Any
    ) -> RequestPermissionResponse:
        """Handle permission requests from agent."""
        # For now, auto-approve all permissions
        # In the future, this could show a UI for user approval
        return RequestPermissionResponse(
            permission="approved", message="Auto-approved by SuperQode"
        )

    async def write_text_file(
        self, content: str, path: str, session_id: str, **kwargs: Any
    ) -> WriteTextFileResponse:
        """Handle file write requests."""
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            return WriteTextFileResponse(success=True)
        except Exception as e:
            return WriteTextFileResponse(success=False, message=str(e))

    async def read_text_file(
        self,
        path: str,
        session_id: str,
        limit: int | None = None,
        line: int | None = None,
        **kwargs: Any,
    ) -> ReadTextFileResponse:
        """Handle file read requests."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            return ReadTextFileResponse(success=True, content=content)
        except Exception as e:
            return ReadTextFileResponse(success=False, message=str(e))

    async def create_terminal(
        self,
        command: str,
        session_id: str,
        args: list[str] | None = None,
        cwd: str | None = None,
        env: list[EnvVariable] | None = None,
        output_byte_limit: int | None = None,
        **kwargs: Any,
    ) -> CreateTerminalResponse:
        """Handle terminal creation requests."""
        raise RequestError.method_not_found("terminal/create")

    async def kill_terminal(
        self, session_id: str, signal: int | None = None, **kwargs: Any
    ) -> KillTerminalResponse:
        """Handle terminal kill requests."""
        raise RequestError.method_not_found("terminal/kill")

    async def release_terminal(self, session_id: str, **kwargs: Any) -> ReleaseTerminalResponse:
        """Handle terminal release requests."""
        raise RequestError.method_not_found("terminal/release")

    async def wait_for_terminal_exit(
        self, session_id: str, **kwargs: Any
    ) -> WaitForTerminalExitResponse:
        """Handle terminal wait requests."""
        raise RequestError.method_not_found("terminal/wait")

    async def on_connect(self, conn: Any) -> None:
        """Handle agent connection."""
        logging.info(f"Connected to agent: {conn}")
        self.current_session_id = getattr(conn, "session_id", None)

    async def on_disconnect(self, conn: Any) -> None:
        """Handle agent disconnection."""
        logging.info(f"Disconnected from agent: {conn}")
        self.current_session_id = None


class ACPAgentManager:
    """Manages ACP agent connections."""

    def __init__(self):
        self.client: SuperQodeACPClient | None = None
        self.connection: ClientSideConnection | None = None
        self._response_queue: asyncio.Queue = asyncio.Queue()
        self._primary = None
        # Why the last connect_to_agent() returned False, for the caller to show.
        self.last_startup_error = ""
        # Names (never values) the sandbox kept out of the agent's environment,
        # and the id its allowances were resolved under.
        self.sandbox_dropped_env: list[str] = []
        self.sandbox_agent_id = ""

    async def connect_to_agent(
        self,
        command: str,
        cwd: str | None = None,
        *,
        extra_env: dict[str, str] | None = None,
        protocol_policy: str | None = None,
        permission_callback=None,
    ) -> bool:
        """Connect to an ACP agent.

        Args:
            command: The command to run the agent
            cwd: Working directory for the connection

        Returns:
            True if connection successful, False otherwise
        """
        self.last_startup_error = ""
        try:
            from superqode.acp.protocol import protocol_policy as resolve_policy

            selected_policy, version = resolve_policy(protocol_policy)
            if protocol_policy is not None or version == 2:
                from superqode.acp.terminal_client import TerminalACPClient as ACPClient
                from prompt_toolkit import PromptSession

                approval_lock = asyncio.Lock()

                async def permission(options, subject):
                    import json

                    async with approval_lock:
                        details = subject.get("subject") or subject.get("rawInput") or {}
                        message = subject.get("title", "Allow operation?")
                        if subject.get("description"):
                            message += "\n" + str(subject["description"])
                        if details:
                            message += "\n" + json.dumps(details, ensure_ascii=False)
                        try:
                            answer = await PromptSession().prompt_async(message + " [y/N] ")
                        except EOFError:
                            return ""
                    kind = "allow_once" if answer.strip().lower() == "y" else "reject_once"
                    return next((o["optionId"] for o in options if o.get("kind") == kind), "")

                self._primary = ACPClient(
                    Path(cwd or os.getcwd()),
                    command,
                    protocol_policy=selected_policy,
                    extra_env=extra_env,
                    on_permission_request=permission_callback or permission,
                )
                return await self._primary.start()
            # Parse command
            import shlex

            cmd_parts = shlex.split(command)
            program = cmd_parts[0]
            args = cmd_parts[1:] if len(cmd_parts) > 1 else []

            # Check if the program exists
            program_path = Path(program)
            if program_path.exists():
                # If it's a Python script, run it with python
                if program_path.suffix == ".py":
                    program = sys.executable
                    args = [str(program_path)] + args
                else:
                    program = program
                    args = args

            # The legacy protocol path starts the agent under the same OS
            # sandbox, per-agent allowances and filtered environment as
            # acp/client.py. SandboxUnavailable is reported, never bypassed.
            from superqode.sandbox.agent_profiles import allowance_for, confined_agent_env
            from superqode.sandbox.spawn import sandboxed_exec

            workspace = Path(cwd or os.getcwd())
            argv = [program, *args]
            allowance = allowance_for(argv=argv, cwd=workspace)
            env, dropped = confined_agent_env(allowance, dict(os.environ))
            env.update({str(k): str(v) for k, v in (extra_env or {}).items()})
            self.sandbox_agent_id = allowance.agent_id
            self.sandbox_dropped_env = dropped
            proc = await sandboxed_exec(
                argv,
                workspace,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                # Already filtered above, with this agent's own keys kept.
                env=child_env(env),
                filter_env=False,
                allow_read=allowance.allow_read,
                extra_writable=allowance.extra_writable,
                # An agent cannot work without reaching its model provider:
                # the egress proxy, with this agent's vendor hosts added for
                # this process only.
                allow_network=True,
                allowed_hosts=allowance.hosts,
                network_label=allowance.agent_id if allowance.trusted else "",
            )

            if proc.stdin is None or proc.stdout is None:
                logging.error("Agent process does not expose stdio pipes")
                return False

            # Connect to the agent
            self.connection = connect_to_agent(self.client, proc.stdin, proc.stdout)

            # Initialize the connection
            await self.connection.initialize(
                protocol_version=PROTOCOL_VERSION,
                client_capabilities=ClientCapabilities(),
                client_info=Implementation(
                    name="SuperQode", title="SuperQode ACP Client", version="0.1.0"
                ),
            )

            return True

        except SandboxUnavailable as e:
            # Fail closed: the agent is never launched unconfined as a fallback.
            self.last_startup_error = f"Agent not started, the sandbox is unavailable. {e}"
            logging.error(self.last_startup_error)
            return False
        except Exception as e:
            self.last_startup_error = str(e) or type(e).__name__
            logging.error(f"Failed to connect to agent: {e}")
            return False

    async def disconnect(self) -> None:
        """Disconnect from the current agent."""
        if self._primary:
            await self._primary.stop()
            self._primary = None
        if self.connection:
            await self.connection.close()
            self.connection = None
        if self.client:
            del self.client
            self.client = None

    async def send_message(self, message: str) -> None:
        """Send a message to the agent."""
        if self._primary:
            await self._primary.send_prompt(message)
            await self._response_queue.put(self._primary.get_message_buffer())
            return
        if not self.connection:
            raise RuntimeError("Not connected to an agent")

        # Create text block
        text_content = text_block(text=message)
        chunk = UserMessageChunk(role="user", content=[text_content])

        await self.connection.send(chunk)

    async def receive_messages(self) -> list:
        """Receive all pending messages from the agent."""
        if self._primary:
            messages = []
            while not self._response_queue.empty():
                messages.append(self._response_queue.get_nowait())
            return messages
        messages = []
        while not self.client.message_queue.empty():
            try:
                msg = self.client.message_queue.get_nowait()
                messages.append(msg)
            except asyncio.QueueEmpty:
                break
        return messages

    async def is_connected(self) -> bool:
        """Check if currently connected to an agent."""
        if self._primary:
            return self._primary.is_running()
        return self.connection is not None
