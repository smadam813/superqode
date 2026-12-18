"""Loopback-to-Unix-socket forwarder that runs INSIDE a Linux sandbox.

A Bubblewrap sandbox with ``--unshare-net`` has its own empty network
namespace: no route to the host, not even to the host's loopback. The egress
proxy therefore also listens on a Unix socket, which is bind-mounted into the
sandbox. This helper listens on ``127.0.0.1:<port>`` inside the namespace and
relays every connection to that socket, so ordinary tools can use
``HTTP_PROXY=http://127.0.0.1:<port>``.

Usage (as the first thing inside the sandbox)::

    python -I -S -c <this source> <socket path> <port> [extras...] -- <command> [args...]

An empty socket path means no network. Two kinds of extras, both for trusted
callers only:

``loopback:<port>``         the host's own loopback port, under the same number
                            in here (a local model server). Reached by asking
                            the proxy for it, which allows it for this spawn.
``publish:<port>=<path>``   the other direction: relays a Unix socket at
                            <path>, in a directory the host can see, to a
                            server the command runs on that port.

It binds the ports, forks a relay child, then ``exec``s the command in the
original process, so the command keeps its pid, exit status and signals. The
relay exits when that process does.

Standard library only, and no imports from the rest of the package: the source
is passed on the command line and must run with ``-I -S``.
"""

import os
import select
import signal
import socket
import sys
import threading
import time


def connect_unix(path):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(path)
    except OSError:
        upstream.close()
        raise
    return upstream


def connect_loopback(port):
    """A server on this loopback. Some listen on ::1 only."""
    try:
        return socket.create_connection(("127.0.0.1", port), 10)
    except OSError:
        return socket.create_connection(("::1", port), 10)


def connect_host_port(path, port):
    """The host's loopback *port*, through the proxy behind the Unix socket."""
    upstream = connect_unix(path)
    try:
        request = "CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % port
        upstream.sendall(request.encode("ascii"))
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            byte = upstream.recv(1)
            if not byte or len(head) > 8192:
                raise OSError("the proxy closed the connection")
            head += byte
        if head.split(b" ", 2)[1] != b"200":
            raise OSError("the proxy refused the port")
    except (OSError, IndexError) as exc:
        upstream.close()
        raise OSError(str(exc))
    return upstream


def relay(client, connect):
    """Copy bytes both ways between *client* and what *connect* returns."""
    try:
        upstream = connect()
    except OSError:
        client.close()
        return
    try:
        upstream.settimeout(None)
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


def serve(listeners, alive):
    """Relay connections on ``(listener, connect)`` pairs while *alive* says so."""
    table = dict(listeners)
    while alive():
        try:
            ready, _, _ = select.select(list(table), [], [], 1.0)
            for listener in ready:
                client, _ = listener.accept()
                client.settimeout(None)
                threading.Thread(target=relay, args=(client, table[listener]), daemon=True).start()
        except (OSError, ValueError):
            if any(listener.fileno() < 0 for listener in table):
                break  # closed by the owner
            time.sleep(0.05)  # out of descriptors, say: do not spin


def _listen(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", port))
        listener.listen(64)
    except OSError:
        listener.close()
        raise
    return listener


def _open(socket_path, port, extras):
    """``(listener, connect)`` for each thing to relay; failures are reported."""
    wanted = []
    if socket_path:
        wanted.append((lambda: _listen(port), lambda: connect_unix(socket_path)))
    for extra in extras:
        kind, _, value = extra.partition(":")
        number, _, path = value.partition("=")
        number = int(number)
        if kind == "loopback":
            wanted.append(
                (
                    lambda number=number: _listen(number),
                    lambda number=number: connect_host_port(socket_path, number),
                )
            )
        elif kind == "publish":

            def publish(path=path):
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listener.bind(path)
                listener.listen(64)
                return listener

            wanted.append((publish, lambda number=number: connect_loopback(number)))
    listeners = []
    for listen, connect in wanted:
        try:
            listeners.append((listen(), connect))
        except OSError as exc:
            # Run the command anyway: it simply has less network.
            sys.stderr.write("superqode sandbox: network proxy unavailable (%s)\n" % exc)
    return listeners


def main(argv):
    split = argv.index("--") if "--" in argv else 0
    if split < 2 or len(argv) < split + 2:
        sys.stderr.write("usage: egress_forwarder SOCKET PORT [EXTRA...] -- COMMAND [ARGS...]\n")
        return 2
    command = argv[split + 1 :]
    listeners = _open(argv[0], int(argv[1]), argv[2:split])
    if listeners:
        parent = os.getpid()
        if os.fork() == 0:
            # Relay child. Let go of the command's stdio so pipes close on time.
            try:
                devnull = os.open(os.devnull, os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(devnull, fd)
                serve(listeners, lambda: os.getppid() == parent)
            finally:
                os._exit(0)
        for listener, _ in listeners:
            listener.close()
    # Python ignores these at startup and exec passes that on. Commands expect
    # the defaults: without them `yes | head -1` never stops.
    for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), signal.SIG_DFL)
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        sys.stderr.write("superqode sandbox: cannot run %s: %s\n" % (command[0], exc))
        return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
