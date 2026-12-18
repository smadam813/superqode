"""Loopback-to-Unix-socket forwarder that runs INSIDE a Linux sandbox.

A Bubblewrap sandbox with ``--unshare-net`` has its own empty network
namespace: no route to the host, not even to the host's loopback. The egress
proxy therefore also listens on a Unix socket, which is bind-mounted into the
sandbox. This helper listens on ``127.0.0.1:<port>`` inside the namespace and
relays every connection to that socket, so ordinary tools can use
``HTTP_PROXY=http://127.0.0.1:<port>``.

Usage (as the first thing inside the sandbox)::

    python -I -S -c <this source> <socket path> <port> -- <command> [args...]

It binds the port, forks a relay child, then ``exec``s the command in the
original process, so the command keeps its pid, exit status and signals. The
relay exits when that process does.

Standard library only, and no imports from the rest of the package: the source
is passed on the command line and must run with ``-I -S``.
"""

import os
import select
import socket
import sys
import threading


def _pump(client, socket_path):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(socket_path)
        peers = {client: upstream, upstream: client}
        open_sides = 2
        while open_sides:
            readable, _, _ = select.select(list(peers), [], [], 600)
            if not readable:
                break
            for source in readable:
                data = source.recv(65536)
                if data:
                    peers[source].sendall(data)
                    continue
                # One direction finished: pass the half-close on.
                target = peers.pop(source)
                open_sides -= 1
                try:
                    target.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if source is upstream:
                    open_sides = 0
                    break
    except OSError:
        pass
    finally:
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass


def serve(listener, socket_path, parent_pid=None):
    """Relay connections until the process that started us goes away."""
    listener.settimeout(1.0)
    while parent_pid is None or os.getppid() == parent_pid:
        try:
            client, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        client.settimeout(None)
        threading.Thread(target=_pump, args=(client, socket_path), daemon=True).start()


def main(argv):
    if len(argv) < 4 or argv[2] != "--":
        sys.stderr.write("usage: egress_forwarder SOCKET PORT -- COMMAND [ARGS...]\n")
        return 2
    socket_path, port, command = argv[0], int(argv[1]), argv[3:]
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", port))
        listener.listen(64)
    except OSError as exc:
        # Run the command anyway: it simply has no network.
        sys.stderr.write("superqode sandbox: network proxy unavailable (%s)\n" % exc)
        listener.close()
        listener = None
    if listener is not None:
        parent = os.getpid()
        if os.fork() == 0:
            # Relay child. Let go of the command's stdio so pipes close on time.
            try:
                devnull = os.open(os.devnull, os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(devnull, fd)
                serve(listener, socket_path, parent)
            finally:
                os._exit(0)
        listener.close()
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        sys.stderr.write("superqode sandbox: cannot run %s: %s\n" % (command[0], exc))
        return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
