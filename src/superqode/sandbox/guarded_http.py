"""``urlopen`` for the model's fetch and download tools, behind the egress check.

The fetch tools run in the host process, outside the OS sandbox, so they apply
the same decision as the egress proxy themselves:

- Every request, including every redirect hop, goes through
  :func:`superqode.sandbox.egress_proxy.check_host`.
- The connection is made to an address that was checked, with the original
  host name kept for TLS (SNI and certificate) and the ``Host`` header, so a
  second DNS answer cannot redirect it to a private address.
- Loopback, private, link-local and cloud-metadata addresses are refused in
  every sandbox mode, ``danger-full-access`` included. The allow-list itself
  applies whenever the policy is confined (``workspace-write``, ``read-only``).

If the user's environment configures an outbound HTTP proxy, requests still
go through it. The host is checked first, and so are its addresses when it
resolves here; the proxy does its own resolution, and on some networks is the
only one that can.
"""

from __future__ import annotations

import functools
import http.client
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from .egress_proxy import (
    REASON_UNRESOLVABLE,
    Decision,
    check_host,
    outbound_proxies,
    outbound_proxy,
    record_denial,
)
from .policy import IsolationPolicy, resolve_policy

# Test seams. Module attributes only: nothing in configuration reaches them.
_resolver = None  # (host, port) -> iterable of address strings
_connect = socket.create_connection  # ((address, port), timeout) -> socket


class EgressDenied(urllib.error.URLError):
    """The egress policy refused a destination."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.message)
        self.decision = decision

    def __str__(self) -> str:
        return self.decision.message


def check_url_host(
    host: str, port: int, policy: IsolationPolicy | None = None, *, via_proxy: bool = False
) -> Decision:
    """The egress decision for an in-process request to ``host:port``."""
    policy = policy or resolve_policy()
    return check_host(
        host,
        port,
        policy,
        resolver=_resolver,
        enforce_allow_list=policy.confined,
        via_proxy=via_proxy,
    )


def _dial(addresses: tuple[str, ...], port: int, timeout: Any) -> socket.socket:
    error: OSError | None = None
    for address in addresses:
        try:
            return _connect((address, port), timeout)
        except OSError as exc:
            error = exc
    raise error or OSError("no address to connect to")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, pinned: tuple[str, ...] = (), **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._pinned = pinned

    def connect(self) -> None:
        self.sock = _dial(self._pinned, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, pinned: tuple[str, ...] = (), **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._pinned = pinned

    def connect(self) -> None:
        sock = _dial(self._pinned, self.port, self.timeout)
        # The certificate is still verified against the host name.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _Guard(urllib.request.BaseHandler):
    """Checks each request (and so each redirect hop) before it is opened."""

    handler_order = 10  # before proxy handling rewrites the request's host

    def __init__(self, policy: IsolationPolicy) -> None:
        self._policy = policy

    def _check(self, request: urllib.request.Request) -> urllib.request.Request:
        host, port = _host_port(request)
        proxied = outbound_proxy(request.type, host, port) is not None
        decision = check_url_host(host, port, self._policy, via_proxy=proxied)
        if not decision.allowed:
            record_denial(decision)
            raise EgressDenied(decision)
        request._sq_target = request.host  # type: ignore[attr-defined]
        request._sq_pinned = decision.addresses  # type: ignore[attr-defined]
        return request

    http_request = _check
    https_request = _check


def _host_port(request: urllib.request.Request) -> tuple[str, int]:
    default = 443 if request.type == "https" else 80
    netloc = request.host or ""
    try:
        parts = urlsplit("//" + netloc)
        return parts.hostname or "", parts.port or default
    except ValueError:
        return netloc, -1


def _pinned(request: urllib.request.Request) -> tuple[str, ...]:
    """Checked addresses, or () when an outbound proxy now stands in for the host."""
    if request.has_proxy() or getattr(request, "_tunnel_host", None):
        return ()
    pinned = getattr(request, "_sq_pinned", ())
    if not pinned or getattr(request, "_sq_target", None) != request.host:
        # A direct connection only ever goes to an address that was checked.
        host, port = _host_port(request)
        raise EgressDenied(Decision(False, host, port, REASON_UNRESOLVABLE))
    return pinned


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        pinned = _pinned(req)
        if not pinned:
            return super().http_open(req)
        return self.do_open(functools.partial(_PinnedHTTPConnection, pinned=pinned), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        pinned = _pinned(req)
        if not pinned:
            return super().https_open(req)
        return self.do_open(
            functools.partial(_PinnedHTTPSConnection, pinned=pinned),
            req,
            context=self._context,
        )


def guarded_urlopen(
    request: urllib.request.Request | str,
    *,
    timeout: float | None = None,
    context: ssl.SSLContext | None = None,
    policy: IsolationPolicy | None = None,
) -> Any:
    """Like ``urllib.request.urlopen``, but only for destinations the policy allows.

    Raises :class:`EgressDenied` (a ``URLError``) for a refused destination,
    whether it is the URL asked for or one a redirect leads to. Only
    ``http`` and ``https`` are served.

    *policy* is the caller's, resolved for its working directory. Resolve it
    before handing the call to a worker thread: the governance bundle that can
    tighten it lives in a context variable, which ``run_in_executor`` does not
    carry over.
    """
    if isinstance(request, str):
        request = urllib.request.Request(request)
    if request.type not in ("http", "https"):
        raise urllib.error.URLError("Only http:// and https:// URLs are supported")
    opener = urllib.request.OpenerDirector()
    for handler in (
        _Guard(policy or resolve_policy()),
        urllib.request.ProxyHandler(outbound_proxies()),
        urllib.request.UnknownHandler(),
        _HTTPHandler(),
        _HTTPSHandler(context=context or ssl.create_default_context()),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    if timeout is None:
        return opener.open(request)
    return opener.open(request, timeout=timeout)


__all__ = ["EgressDenied", "check_url_host", "guarded_urlopen"]
