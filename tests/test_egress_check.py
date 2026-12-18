"""The egress decision: allow-list matching and the always-blocked ranges."""

import pytest

from superqode.sandbox.egress_proxy import (
    DEFAULT_ALLOWED_HOSTS,
    REASON_BLOCKED_ADDRESS,
    REASON_INVALID,
    REASON_NOT_LISTED,
    REASON_RAW_IP,
    REASON_UNRESOLVABLE,
    allowed_hosts,
    blocked_address_kind,
    check_host,
    host_matches,
)
from superqode.sandbox.policy import IsolationPolicy, allow_host_for_session, resolve_policy

PUBLIC = "93.184.216.34"


def resolver(table):
    calls = []

    def resolve(host, port):
        calls.append(host)
        return table.get(host, [])

    resolve.calls = calls
    return resolve


def policy(*hosts):
    return IsolationPolicy(allowed_hosts=tuple(hosts))


def test_default_registries_and_git_hosts_are_allowed():
    resolve = resolver({host: [PUBLIC] for host in DEFAULT_ALLOWED_HOSTS})
    for host in (
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "proxy.golang.org",
        "sum.golang.org",
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "raw.githubusercontent.com",
        "gitlab.com",
    ):
        decision = check_host(host, 443, policy(), resolver=resolve)
        assert decision.allowed, host
        assert decision.addresses == (PUBLIC,)


def test_unlisted_host_is_denied_without_a_dns_lookup():
    resolve = resolver({"evil.example": [PUBLIC]})
    decision = check_host("evil.example", 443, policy(), resolver=resolve)
    assert not decision.allowed and decision.reason == REASON_NOT_LISTED
    assert resolve.calls == []
    assert "evil.example" in decision.message
    assert "sandbox.network.allow" in decision.message and "~/.superqode.yaml" in decision.message
    assert "session" in decision.message


@pytest.mark.parametrize(
    ("entry", "host", "port", "expected"),
    [
        ("example.com", "example.com", 443, True),
        ("example.com", "api.example.com", 443, True),
        ("example.com", "a.b.example.com", 8443, True),
        ("example.com", "EXAMPLE.com.", 443, True),
        ("example.com", "notexample.com", 443, False),
        ("example.com", "example.com.evil.org", 443, False),
        ("*.example.com", "api.example.com", 443, True),
        ("*.example.com", "example.com", 443, False),
        (".example.com", "api.example.com", 443, True),
        (".example.com", "example.com", 443, False),
        ("example.com:8443", "example.com", 8443, True),
        ("example.com:8443", "example.com", 443, False),
        ("https://Example.com/some/path", "example.com", 443, True),
        ("*", "example.com", 443, False),
        ("*.com*", "example.com", 443, False),
        ("exa*.com", "example.com", 443, False),
        ("", "example.com", 443, False),
        ("203.0.113.7", "203.0.113.7", 443, True),
        ("203.0.113.7", "203.0.113.8", 443, False),
        ("3.0.113.7", "203.0.113.7", 443, False),
        ("113.7", "203.0.113.7", 443, False),
        ("[2606:4700::1111]:443", "2606:4700::1111", 443, True),
        ("[2606:4700::1111]:443", "2606:4700::1111", 80, False),
    ],
)
def test_allow_list_entry_semantics(entry, host, port, expected):
    assert host_matches(host, port, [entry]) is expected


def test_user_entries_extend_the_defaults():
    resolve = resolver({"internal.example": [PUBLIC], "api.internal.example": [PUBLIC]})
    assert not check_host("internal.example", 443, policy(), resolver=resolve).allowed
    allowed = policy("internal.example")
    assert check_host("internal.example", 443, allowed, resolver=resolve).allowed
    assert check_host("api.internal.example", 443, allowed, resolver=resolve).allowed
    assert set(DEFAULT_ALLOWED_HOSTS) <= set(allowed_hosts(allowed))


def test_session_approval_reaches_the_decision_through_the_policy():
    resolve = resolver({"later.example": [PUBLIC]})
    assert not check_host("later.example", 443, resolve_policy(), resolver=resolve).allowed
    allow_host_for_session("later.example")
    assert check_host("later.example", 443, resolve_policy(), resolver=resolve).allowed


@pytest.mark.parametrize(
    ("address", "kind"),
    [
        ("127.0.0.1", "loopback"),
        ("127.8.9.10", "loopback"),
        ("::1", "loopback"),
        ("10.0.0.1", "private"),
        ("172.16.5.4", "private"),
        ("172.31.255.255", "private"),
        ("192.168.1.1", "private"),
        ("fc00::1", "private"),
        ("fd12:3456::1", "private"),
        ("169.254.169.254", "link-local"),
        ("169.254.0.1", "link-local"),
        ("fe80::1", "link-local"),
        ("100.64.0.1", "carrier-grade NAT"),
        ("100.127.255.254", "carrier-grade NAT"),
        ("224.0.0.1", "multicast"),
        ("ff02::1", "multicast"),
        ("0.0.0.0", "unspecified"),
        ("::", "unspecified"),
        ("::ffff:127.0.0.1", "loopback"),
        ("::ffff:10.0.0.1", "private"),
        ("::ffff:169.254.169.254", "link-local"),
        ("64:ff9b::7f00:1", "loopback"),
        ("2002:7f00:1::", "loopback"),
        ("240.0.0.1", "reserved"),
        ("255.255.255.255", "reserved"),
    ],
)
def test_blocked_ranges(address, kind):
    assert blocked_address_kind(address) == kind
    # As a raw destination it is refused even when the user lists it.
    decision = check_host(address, 80, policy(address), resolver=resolver({}))
    assert not decision.allowed and decision.reason == REASON_BLOCKED_ADDRESS
    assert "cannot be allow-listed" in decision.message
    # And with the allow-list switched off (fetch tools, danger-full-access).
    assert not check_host(address, 80, policy(), enforce_allow_list=False).allowed


@pytest.mark.parametrize("address", ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses_are_not_in_a_blocked_range(address):
    assert blocked_address_kind(address) == ""


def test_raw_ip_is_denied_unless_listed_exactly():
    decision = check_host(PUBLIC, 443, policy(), resolver=resolver({}))
    assert not decision.allowed and decision.reason == REASON_RAW_IP
    assert PUBLIC in decision.message and "sandbox.network.allow" in decision.message
    listed = check_host(PUBLIC, 443, policy(PUBLIC), resolver=resolver({}))
    assert listed.allowed and listed.addresses == (PUBLIC,)
    assert check_host(f"[{'2606:4700::1111'}]", 443, policy("2606:4700::1111")).allowed
    # Without the allow-list a public raw IP is fine.
    assert check_host(PUBLIC, 443, policy(), enforce_allow_list=False).allowed


@pytest.mark.parametrize(
    "answer",
    [
        ["10.1.2.3"],
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["::1"],
        [PUBLIC, "192.168.0.10"],  # one private answer poisons the set
        ["::ffff:10.0.0.1"],
    ],
)
def test_allowed_name_resolving_to_a_blocked_address_is_denied(answer):
    resolve = resolver({"rebind.example": answer})
    decision = check_host("rebind.example", 443, policy("rebind.example"), resolver=resolve)
    assert not decision.allowed and decision.reason == REASON_BLOCKED_ADDRESS
    assert decision.addresses == ()
    assert "rebind.example" in decision.message
    # The same holds when only the range block applies.
    assert not check_host(
        "rebind.example", 443, policy(), resolver=resolve, enforce_allow_list=False
    ).allowed


def test_decision_carries_the_checked_addresses_to_dial():
    resolve = resolver({"multi.example": ["93.184.216.34", "2606:2800:220:1::1"]})
    decision = check_host("multi.example", 443, policy("multi.example"), resolver=resolve)
    assert decision.allowed
    assert decision.addresses == ("93.184.216.34", "2606:2800:220:1::1")
    assert resolve.calls == ["multi.example"]  # resolved exactly once


def test_localhost_names_and_numeric_tricks_do_not_slip_through():
    loop = resolver(
        {"localhost": ["127.0.0.1"], "2130706433": ["127.0.0.1"], "0x7f.1": ["127.0.0.1"]}
    )
    for host in ("localhost", "2130706433", "0x7f.1"):
        assert not check_host(host, 80, policy(), resolver=loop).allowed
        assert not check_host(host, 80, policy(host), resolver=loop).allowed
        assert not check_host(host, 80, policy(), resolver=loop, enforce_allow_list=False).allowed


def test_unresolvable_and_invalid_hosts():
    decision = check_host("gone.example", 443, policy("gone.example"), resolver=resolver({}))
    assert not decision.allowed and decision.reason == REASON_UNRESOLVABLE
    for host, port in (("", 443), ("a b.example", 443), ("user@host.example", 443)):
        assert check_host(host, port, policy(host)).reason == REASON_INVALID
    assert check_host("github.com", 0, policy()).reason == REASON_INVALID
    assert check_host("github.com", 70000, policy()).reason == REASON_INVALID
