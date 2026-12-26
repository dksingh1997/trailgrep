"""Fetching a lookup table from a URL cannot be turned against the network the server
sits in: the host is resolved right before the connection, every address it has must be
public, and the connection goes to the address that was checked. The resolver and the
connection are fakes; nothing here touches DNS or the network."""

import socket

import pytest

from trailgrep.lookups import refresh
from trailgrep.lookups.errors import LookupsError

URL = "https://feeds.example.com/lists/assets.csv?v=2"
PUBLIC = "203.0.113.9"


class Dns(object):
    """A resolver that answers from a script: one list of addresses per call (the last
    one again after that), or an error to raise."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, host, port):
        self.calls.append((host, port))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return list(answer)


class Answer(object):
    def __init__(self, status=200, body=b"ip\n203.0.113.5\n", headers=None):
        self.status, self.body = status, body
        self.headers = headers or {"Content-Type": "text/csv", "ETag": '"v2"'}

    def read(self, limit=None):
        return self.body if limit is None else self.body[:limit]

    def getheaders(self):
        return list(self.headers.items())


class Wire(object):
    """Stands in for `refresh._connect`: records where each connection went."""

    def __init__(self, answer=None, error=None):
        self.answer, self.error = answer or Answer(), error
        self.opened, self.sent, self.closed = [], [], 0

    def __call__(self, host, port, address, timeout):
        self.opened.append((host, port, address))
        return self

    def request(self, method, target, body=None, headers=None):
        if self.error is not None:
            raise self.error
        self.sent.append((method, target, dict(headers or {})))

    def getresponse(self):
        return self.answer

    def close(self):
        self.closed += 1


def fetch(dns, wire, url=URL, **options):
    send = refresh.default_transport(resolver=dns, connect=wire, **options)
    return send(refresh.Request("GET", url, {"Accept": "*/*"}))


def refused(dns, url=URL):
    wire = Wire()
    with pytest.raises(LookupsError) as caught:
        fetch(dns, wire, url)
    assert wire.opened == [], "a refused fetch must not open a connection"
    return caught.value


# -- the connection goes to the address that was checked --------------------------------------

def test_a_public_host_is_fetched_from_the_address_that_was_checked():
    dns, wire = Dns([PUBLIC]), Wire()
    answer = fetch(dns, wire)
    assert dns.calls == [("feeds.example.com", 443)]            # resolved once ...
    assert wire.opened == [("feeds.example.com", 443, PUBLIC)]  # ... and that address used
    assert wire.sent == [("GET", "/lists/assets.csv?v=2", {"Accept": "*/*"})]
    assert (answer.status, answer.body) == (200, b"ip\n203.0.113.5\n")
    assert answer.headers == {"content-type": "text/csv", "etag": '"v2"'}
    assert wire.closed == 1


def test_the_port_of_the_url_is_the_port_checked_and_used():
    dns, wire = Dns([PUBLIC]), Wire()
    fetch(dns, wire, "https://feeds.example.com:8443/t.csv")
    assert dns.calls == [("feeds.example.com", 8443)]
    assert wire.opened == [("feeds.example.com", 8443, PUBLIC)]
    assert wire.sent[0][1] == "/t.csv"


def test_the_real_connection_dials_the_checked_address_not_the_name(monkeypatch):
    dialled = []

    def create_connection(address, timeout=None, *more):
        dialled.append(address)
        raise OSError("stop here: the test only wants to know who is dialled")

    monkeypatch.setattr(socket, "create_connection", create_connection)
    send = refresh.default_transport(resolver=Dns([PUBLIC]))
    with pytest.raises(LookupsError) as caught:
        send(refresh.Request("GET", URL))
    assert dialled == [(PUBLIC, 443)]
    assert caught.value.status == 502 and caught.value.code == "refresh_failed"
    assert "?v=2" not in caught.value.message                  # no query string in errors


# -- what a name may not resolve to ------------------------------------------------------------

@pytest.mark.parametrize("addresses", [
    ["10.0.0.5"], ["127.0.0.1"], ["192.168.1.10"], ["172.16.4.4"], ["100.64.0.9"],
    ["169.254.169.254"], ["169.254.170.2"], ["0.0.0.0"],
    ["::1"], ["fd00::5"], ["fe80::1"], ["fd00:ec2::254"],
    ["::ffff:10.0.0.5"], ["64:ff9b::a9fe:a9fe"],
])
def test_a_name_that_resolves_to_a_private_or_metadata_address_is_refused(addresses):
    err = refused(Dns(addresses))
    assert err.status == 400 and err.details.get("field") == "refresh.url"
    assert "resolves to a private or local address (feeds.example.com)" in err.message
    assert addresses[0] not in err.message        # what it resolved to is not echoed


def test_one_private_record_among_public_ones_is_enough_to_refuse():
    refused(Dns([PUBLIC, "10.0.0.5"]))
    refused(Dns(["10.0.0.5", PUBLIC]))
    refused(Dns([PUBLIC, "198.51.100.4", "fd00::5"]))


def test_a_name_that_does_not_resolve_is_refused_in_plain_words():
    for answer in (socket.gaierror(8, "nodename nor servname provided"), [], ["not-an-ip"]):
        err = refused(Dns(answer))
        assert err.status == 400
        assert err.message == ("The host of the refresh URL (feeds.example.com) does not "
                               "resolve to an address.")


def test_dns_that_changes_its_answer_after_the_table_was_saved_is_caught_at_the_fetch():
    """Rebinding: public when the table is saved, the metadata service when fetched."""
    dns = Dns([PUBLIC], ["169.254.169.254"])
    assert refresh.check_url(URL, resolver=dns) == URL          # saved: looked fine
    err = refused(dns)                                          # fetched: refused
    assert "private or local" in err.message
    assert len(dns.calls) == 2


def test_dns_cannot_change_between_the_check_and_the_connection():
    """One lookup per fetch: the address that passed is the one dialled, so a second,
    different answer has nothing to be used for."""
    dns, wire = Dns([PUBLIC], ["169.254.169.254"]), Wire()
    fetch(dns, wire)
    assert len(dns.calls) == 1 and wire.opened[0][2] == PUBLIC


# -- the URL as written ------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://127.1/t.csv", "https://2130706433/t.csv", "https://0x7f.0.0.1/t.csv",
    "https://0177.0.0.1/t.csv", "https://[::ffff:10.0.0.1]/t.csv",
    "https://[::ffff:169.254.169.254]/t.csv", "https://metadata/t.csv",
    "https://metadata.google.internal/t.csv", "https://intranet/t.csv",
    "https://100.100.100.200/t.csv", "https://192.0.0.192/t.csv",
    "https://10.0.0.1/t.csv", "https://localhost/t.csv", "https://[fe80::1]/t.csv",
])
def test_an_address_in_any_spelling_is_refused_without_a_lookup(url):
    dns = Dns([PUBLIC])
    with pytest.raises(LookupsError) as caught:
        refresh.check_url(url)
    assert "private or local address" in caught.value.message
    err = refused(dns, url)
    assert err.status == 400 and dns.calls == []


@pytest.mark.parametrize("url", [
    "https://example.com/t.csv", "https://203.0.113.9/t.csv",
    "https://feeds.example.com:8443/a/b.json?x=1", "https://[2001:db8::7]/t.csv",
])
def test_a_public_url_passes_as_written_and_no_lookup_is_made(url):
    assert refresh.check_url(url) == url


def test_saving_a_table_resolves_nothing_unless_asked():
    dns = Dns([PUBLIC])
    assert refresh.check_config({"url": URL, "every": "1h"})["url"] == URL
    assert dns.calls == []
    assert refresh.check_url(URL, resolver=dns) == URL and len(dns.calls) == 1
    with pytest.raises(LookupsError):
        refresh.check_url(URL, resolver=Dns(["10.0.0.5"]))


def test_a_public_literal_address_needs_no_resolver():
    dns, wire = Dns(OSError("no DNS here")), Wire()
    fetch(dns, wire, "https://203.0.113.9/t.csv")
    assert dns.calls == [] and wire.opened == [("203.0.113.9", 443, "203.0.113.9")]


# -- redirects and failures --------------------------------------------------------------------

def test_a_redirect_is_not_followed():
    wire = Wire(Answer(302, b"", {"Location": "http://169.254.169.254/latest/meta-data/"}))
    answer = fetch(Dns([PUBLIC]), wire)
    assert answer.status == 302 and len(wire.opened) == 1
    assert answer.headers["location"].startswith("http://169.254.169.254")


def test_a_connection_that_fails_is_a_502_without_the_query_string():
    wire = Wire(error=ConnectionResetError(54, "Connection reset by peer"))
    with pytest.raises(LookupsError) as caught:
        fetch(Dns([PUBLIC]), wire, "https://feeds.example.com/t.csv?token=abc")
    assert caught.value.status == 502 and "token=abc" not in caught.value.message
    assert "ConnectionResetError" in caught.value.message and wire.closed == 1


def test_an_answer_is_read_up_to_the_cap_and_no_further():
    wire = Wire(Answer(200, b"x" * 100))
    assert len(fetch(Dns([PUBLIC]), wire, max_bytes=10).body) == 11    # one past: "too big"
    assert refresh.MAX_FETCH_BYTES > 200 * 1024 * 1024


def test_only_https_is_fetched_even_when_a_transport_is_handed_another_url():
    for url in ("http://feeds.example.com/t.csv", "ftp://feeds.example.com/t.csv",
                "https://ana:pw@feeds.example.com/t.csv"):
        dns = Dns([PUBLIC])
        err = refused(dns, url)
        assert err.status == 400 and dns.calls == []
