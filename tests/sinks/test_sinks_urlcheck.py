"""Outbound URL checks: https only, and no private, loopback or link-local targets."""

import ipaddress

import pytest

from trailgrep.sinks import UrlNotAllowed
from trailgrep.sinks.urlcheck import (check_host, check_url, is_blocked_ip, is_metadata_ip,
                                   literal_ip, resolve_checked)


@pytest.mark.parametrize("url, expected", [
    ("https://hooks.example.com/x", ("https", "hooks.example.com", 443)),
    ("https://hooks.example.com:8443/x?y=1", ("https", "hooks.example.com", 8443)),
    ("HTTPS://Hooks.Example.COM/x", ("https", "hooks.example.com", 443)),
    ("https://203.0.113.10/hook", ("https", "203.0.113.10", 443)),
    ("https://[2001:db8::10]/hook", ("https", "2001:db8::10", 443)),
])
def test_allowed_urls(url, expected):
    assert check_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://hooks.example.com/x",                 # plain http
    "ftp://hooks.example.com/x",
    "file:///etc/passwd",
    "gopher://hooks.example.com/",
    "hooks.example.com/x",                        # no scheme
    "https:///path-only",
    "",
    "https://user:password@hooks.example.com/",   # credentials in the URL
    "https://hooks.example.com/a b",              # a space
    "https://hooks.example.com/\r\nHost: evil",   # header smuggling
    "https://hooks.example.com:99999/",           # impossible port
    # loopback, in every spelling
    "https://127.0.0.1/", "https://127.1/", "https://2130706433/", "https://0x7f000001/",
    "https://0x7f.0.0.1/", "https://0177.0.0.1/", "https://[::1]/", "https://localhost/",
    "https://LOCALHOST./", "https://app.localhost/", "https://[::ffff:127.0.0.1]/",
    "https://0.0.0.0/", "https://[::]/",
    # private ranges
    "https://10.0.0.1/", "https://172.16.5.4/", "https://172.31.255.255/",
    "https://192.168.1.1/", "https://[fd12:3456::1]/", "https://[fc00::1]/",
    "https://100.64.0.1/",                        # carrier-grade NAT
    "https://[::ffff:10.0.0.1]/", "https://[64:ff9b::a00:1]/", "https://[2002:a00:1::]/",
    # link-local and cloud metadata
    "https://169.254.169.254/latest/meta-data/", "https://[fe80::1]/",
    "https://metadata.google.internal/computeMetadata/v1/", "https://metadata/",
    # other unroutable space
    "https://224.0.0.1/", "https://255.255.255.255/", "https://[ff02::1]/",
    "https://198.18.0.1/", "https://192.0.0.8/",
    # internal names
    "https://intranet/", "https://db.internal/", "https://printer.local/",
    "https://router.home.arpa/",
])
def test_refused_urls(url):
    with pytest.raises(UrlNotAllowed) as caught:
        check_url(url)
    assert caught.value.code == "url_not_allowed"
    assert url not in str(caught.value) or url == ""          # the URL is never quoted


def test_allow_http_and_allow_private_are_separate_switches():
    assert check_url("http://hooks.example.com/x", allow_http=True) == \
        ("http", "hooks.example.com", 80)
    assert check_url("https://10.0.0.1/x", allow_private=True)[1] == "10.0.0.1"
    assert check_url("https://localhost:9000/x", allow_private=True) == \
        ("https", "localhost", 9000)
    with pytest.raises(UrlNotAllowed):
        check_url("http://10.0.0.1/x", allow_private=True)    # still plain http
    with pytest.raises(UrlNotAllowed):
        check_url("http://10.0.0.1/x", allow_http=True)       # still private
    with pytest.raises(UrlNotAllowed):
        check_url("ftp://hooks.example.com/", allow_private=True, allow_http=True)
    with pytest.raises(UrlNotAllowed):
        check_url("https://user:pw@10.0.0.1/", allow_private=True)


def test_error_names_the_field():
    with pytest.raises(UrlNotAllowed) as caught:
        check_url("http://x.example.com", what="webhook_url")
    assert caught.value.field == "webhook_url" and "webhook_url" in str(caught.value)
    assert caught.value.to_dict() == {"code": "url_not_allowed", "field": "webhook_url",
                                      "message": str(caught.value)}


@pytest.mark.parametrize("host, expected", [
    ("127.0.0.1", "127.0.0.1"), ("127.1", "127.0.0.1"), ("2130706433", "127.0.0.1"),
    ("0x7f.1", "127.0.0.1"), ("017700000001", "127.0.0.1"), ("10.1", "10.0.0.1"),
    ("1.2.3", "1.2.0.3"), ("[::1]", "::1"), ("fe80::1%eth0", "fe80::1"),
    ("example.com", None), ("1.2.3.4.5", None), ("256.1.1.1", None), ("0x.com", None),
    ("1e3", None), ("", None),
])
def test_literal_ip_understands_every_spelling(host, expected):
    found = literal_ip(host)
    assert (str(found) if found is not None else None) == expected


@pytest.mark.parametrize("address, blocked", [
    ("8.8.8.8", False), ("203.0.113.10", False), ("2001:db8::1", False),
    ("2606:4700::1111", False),
    ("10.255.255.255", True), ("172.15.255.255", False), ("172.16.0.0", True),
    ("172.32.0.0", False), ("192.168.0.0", True), ("169.254.0.1", True), ("100.63.255.255", False),
    ("100.64.0.0", True), ("127.255.255.255", True), ("0.1.2.3", True), ("239.1.1.1", True),
    ("::ffff:8.8.8.8", False), ("::ffff:169.254.169.254", True), ("64:ff9b::7f00:1", True),
    ("2002:7f00:1::", True), ("2002:808:808::", False), ("fec0::1", True),
])
def test_is_blocked_ip(address, blocked):
    assert is_blocked_ip(ipaddress.ip_address(address)) is blocked


def test_check_host():
    check_host("syslog.example.com")
    check_host("10.0.0.5", allow_private=True)
    for host in ("", "localhost", "10.0.0.5", "collector"):
        with pytest.raises(UrlNotAllowed):
            check_host(host)


# ------------------------------------------------------------------------- DNS


def resolver_for(*addresses):
    def resolver(host, port):
        return list(addresses)
    return resolver


def test_resolve_checked_returns_the_address_to_connect_to():
    assert resolve_checked("hooks.example.com", 443, resolver=resolver_for(
        "203.0.113.10", "203.0.113.11")) == "203.0.113.10"
    assert resolve_checked("203.0.113.10", 443, resolver=resolver_for("10.0.0.1")) == \
        "203.0.113.10"                                         # a literal is not resolved


@pytest.mark.parametrize("addresses", [
    ["10.0.0.1"], ["203.0.113.10", "10.0.0.1"], ["127.0.0.1"], ["169.254.169.254"], ["::1"],
    ["fe80::1%en0"], ["not-an-address"], [],
])
def test_resolve_checked_refuses_names_that_lead_inside(addresses):
    with pytest.raises(UrlNotAllowed):
        resolve_checked("rebind.example.com", 443, resolver=resolver_for(*addresses))


def test_resolve_checked_with_allow_private_and_failures():
    assert resolve_checked("relay.example.com", 25, allow_private=True,
                           resolver=resolver_for("10.0.0.25")) == "10.0.0.25"
    assert resolve_checked("10.0.0.25", 25, allow_private=True) == "10.0.0.25"
    with pytest.raises(UrlNotAllowed):
        resolve_checked("127.0.0.1", 443)

    def failing(host, port):
        raise OSError("name or service not known")

    with pytest.raises(UrlNotAllowed) as caught:
        resolve_checked("missing.example.com", 443, resolver=failing)
    assert "does not resolve" in str(caught.value)


# ------------------------------------------------------------------------- cloud metadata

METADATA_HOSTS = [
    "169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "192.0.0.192",
    "168.63.129.16", "[fd00:ec2::254]", "[::ffff:169.254.169.254]", "[64:ff9b::a9fe:a9fe]",
    "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518",
    "metadata.google.internal", "metadata", "METADATA.GOOGLE.INTERNAL.", "instance-data",
]


@pytest.mark.parametrize("host", METADATA_HOSTS)
def test_a_metadata_service_is_refused_even_with_allow_private(host):
    for options in ({}, {"allow_private": True}, {"allow_private": True, "allow_http": True}):
        with pytest.raises(UrlNotAllowed):
            check_url("https://%s/latest/meta-data/" % host, **options)
    with pytest.raises(UrlNotAllowed) as caught:
        check_host(host.strip("[]"), allow_private=True)
    assert "metadata" in str(caught.value)


@pytest.mark.parametrize("address", ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.170.2",
                                     "168.63.129.16"])
def test_a_name_that_resolves_to_a_metadata_service_is_refused_even_with_allow_private(address):
    for answers in ([address], ["203.0.113.10", address]):
        with pytest.raises(UrlNotAllowed) as caught:
            resolve_checked("alerts.example.com", 443, allow_private=True,
                            resolver=lambda host, port: answers)
        assert "metadata" in str(caught.value)
    with pytest.raises(UrlNotAllowed):
        resolve_checked(address, 443, allow_private=True)


def test_allow_private_still_reaches_ordinary_internal_addresses():
    for host in ("10.0.0.5", "192.168.1.20", "169.254.10.10", "127.0.0.1", "syslog.internal"):
        check_host(host, allow_private=True)
    assert is_metadata_ip(ipaddress.ip_address("169.254.169.254"))
    assert not is_metadata_ip(ipaddress.ip_address("169.254.10.10"))
    assert not is_metadata_ip(ipaddress.ip_address("203.0.113.10"))
