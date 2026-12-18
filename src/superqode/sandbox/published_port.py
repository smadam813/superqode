"""Let the host reach one server that runs inside a sandboxed process.

On Linux a sandboxed process has a loopback of its own, so a server it starts
on ``127.0.0.1:3000`` is not on the host's port 3000. A :class:`PublishedPort`
puts it there: it listens on the host's loopback and relays each connection
through a Unix socket into the sandbox, where the forwarder
(:mod:`.egress_forwarder`) hands it to the server. Nothing else changes for
the sandboxed process: it gains no way out.

macOS has one loopback for everything, so there the object does nothing.
"""

from __future__ import annotations

import os
import shutil
import socket
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlsplit

from . import egress_forwarder
from .egress_proxy import prepare_socket_root

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def loopback_port(url: str | None) -> int | None:
    """The port *url* names on this machine's loopback, or None."""
    text = str(url or "").strip()
    if not text:
        return None
    try:
        parts = urlsplit(text if "://" in text else "http://" + text)
        if parts.hostname not in _LOOPBACK_HOSTS:
            return None
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme.lower())
    except ValueError:
        return None


class PublishedPort:
    """One host loopback port backed by a server inside one sandboxed spawn.

    Pass it to a spawn helper as ``publish`` and close it when the process has
    ended. Use a new one for each spawn.
    """

    def __init__(self, port: int) -> None:
        self.port = int(port)
        self._directory: str | None = None
        self._listener = None

    def open(self) -> str:
        """Start relaying. Returns the Unix socket path the sandbox must serve.

        Called by the Linux spawn planner. Raises ``OSError`` when the port is
        taken, so a stale server is never mistaken for the new one.
        """
        if self._directory is None:
            root = prepare_socket_root()
            if root is None:
                raise OSError("cannot create the sandbox socket directory")
            self._listener = egress_forwarder._listen(self.port)
            self._directory = tempfile.mkdtemp(prefix="p-", dir=root)
            path = self.socket_path
            threading.Thread(
                target=egress_forwarder.serve,
                args=(
                    [(self._listener, lambda: egress_forwarder.connect_unix(path))],
                    lambda: self._listener is not None,
                ),
                name=f"superqode-published-port-{self.port}",
                daemon=True,
            ).start()
        return self.socket_path

    @property
    def socket_path(self) -> str:
        return os.path.join(self._directory or "", "app.sock")

    def close(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            # Closing alone leaves the port open on Linux while the relay
            # thread is still waiting on it. This stops it at once.
            try:
                listener.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # macOS: a listening socket has nothing to shut down
            listener.close()
        directory, self._directory = self._directory, None
        if directory is not None:
            shutil.rmtree(Path(directory), ignore_errors=True)


__all__ = ["PublishedPort", "loopback_port"]
