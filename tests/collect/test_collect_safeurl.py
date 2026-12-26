"""Where a collector may connect: the checks of `trailgrep.collect.safeurl`.

Nothing here opens a connection: the resolver and the connection are fakes.
"""

import io
import socket

import pytest

from trailgrep.collect import (CheckedTransport, CollectorError, HttpError, Request, Response,
                            TransportError, UrlRefused, get_collector_class)
from trailgrep.collect import safeurl
from trailgrep.collect.base import Collector, ConfigField

PUBLIC = "203.0.113.10"
NAMES = {
    "api.example.com": [PUBLIC],
    "github.example.com": [PUBLIC],
    "rebind.example.com": ["169.254.169.254"],          # a public name, a metadata address
    "mixed.example.com": [PUBLIC, "10.1.2.3"],          # one public and one private record
    "intranet.example.com": ["10.1.2.3"],
    "sixtofour.example.com": ["::ffff:127.0.0.1"],
}


def resolver(host, port):
    if host not in NAMES:
        raise socket.gaierror("nodename nor servname provided")
    return list(NAMES[host])


class Answer:
    def __init__(self, status=200, headers=None, body=b"{}"):
        self.status = status
        self.headers = list(headers or [("Content-Type", "application/json")])
        self.stream = io.BytesIO(body)

    def getheaders(self):
        return self.headers

    def read(self, amount=None):
        return self.stream.read(amount)

    def readline(self):
        return self.stream.readline()


class Net:
    """Stands in for the network: records each connection and answers from a queue."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.opened = []       # (scheme, host, port, address)
        self.sent = []         # (method, target, headers, body)
        self.fail = None

    def __call__(self, scheme, host, port, address, timeout):
        self.opened.append((scheme, host, port, address))
        return self

    def request(self, method, target, body=None, headers=None):
        if self.fail is not None:
            raise self.fail
        self.sent.append((method, target, dict(headers or {}), body))

    def getresponse(self):
        return self.answers.pop(0) if self.answers else Answer()

    def close(self):
        pass


def no_proxy(scheme, host):
    return None


def make(net, **more):
    return CheckedTransport(resolver=resolver, connection_factory=net, proxies=no_proxy, **more)


def test_the_request_goes_to_the_address_that_was_checked():
    net = Net(Answer(200, [("Content-Type", "application/json"), ("Link", "<a>"),
                           ("Link", "<b>")], b'{"ok": true}'))
    reply = make(net)(Request("POST", "https://api.example.com/v1/logs?since=1",
                              {"Authorization": "Bearer t"}, b"a=1"))
    assert net.opened == [("https", "api.example.com", 443, PUBLIC)]
    method, target, headers, body = net.sent[0]
    assert (method, target, body) == ("POST", "/v1/logs?since=1", b"a=1")
    assert headers["Authorization"] == "Bearer t"
    assert headers["User-Agent"] == safeurl.USER_AGENT
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert isinstance(reply, Response) and reply.status == 200 and reply.json() == {"ok": True}
    assert reply.header("link") == "<a>, <b>"


@pytest.mark.parametrize("url,words", [
    ("https://rebind.example.com/latest/meta-data/", "cloud metadata"),
    ("https://mixed.example.com/x", "private"),
    ("https://intranet.example.com/x", "private"),
    ("https://sixtofour.example.com/x", "private"),
    ("https://169.254.169.254/latest/meta-data/", "cloud metadata"),
    ("https://2130706433/x", "private"),
    ("https://localhost/x", "local"),
    ("https://gitlab.internal/x", "local"),
    ("https://[::1]/x", "private"),
    ("http://api.example.com/x", "https"),
    ("https://user:secret@api.example.com/x", "user name or password"),
    ("ftp://api.example.com/x", "https"),
])
def test_an_address_that_may_not_be_reached_is_refused_before_any_connection(url, words):
    net = Net()
    with pytest.raises(UrlRefused) as err:
        make(net)(Request("GET", url, {"Authorization": "Bearer t"}))
    assert words in str(err.value)
    assert "secret" not in str(err.value) and "meta-data" not in str(err.value)
    assert net.opened == [] and net.sent == []


def test_a_connection_may_allow_a_private_address_but_never_a_metadata_one():
    net = Net()
    make(net)(Request("GET", "https://intranet.example.com/x", allow_private=True))
    assert net.opened == [("https", "intranet.example.com", 443, "10.1.2.3")]
    make(net)(Request("GET", "http://10.1.2.3:8080/x", allow_private=True, allow_http=True))
    assert net.opened[-1] == ("http", "10.1.2.3", 8080, "10.1.2.3")
    for url in ("https://rebind.example.com/x", "https://169.254.169.254/x",
                "https://metadata.google.internal/x"):
        with pytest.raises(UrlRefused):
            make(net)(Request("GET", url, allow_private=True, allow_http=True))
    with pytest.raises(UrlRefused):  # allow_http alone does not open the private network
        make(net)(Request("GET", "http://10.1.2.3/x", allow_http=True))
    assert len(net.opened) == 2


def test_a_redirect_is_not_followed():
    net = Net(Answer(302, [("Location", "http://10.1.2.3/admin")], b""))
    reply = make(net)(Request("GET", "https://api.example.com/x"))
    assert reply.status == 302 and reply.header("location") == "http://10.1.2.3/admin"
    assert len(net.opened) == 1


def test_a_failed_connection_is_a_transport_error_without_the_query():
    net = Net()
    net.fail = ConnectionRefusedError(61, "Connection refused")
    with pytest.raises(TransportError) as err:
        make(net)(Request("GET", "https://api.example.com/x?token=abc"))
    assert "Connection refused" in str(err.value) and "abc" not in str(err.value)
    net.fail = socket.timeout("timed out")
    with pytest.raises(TransportError) as err:
        make(net)(Request("GET", "https://api.example.com/x"))
    assert "timed out" in str(err.value)


def test_a_name_that_does_not_resolve_is_a_network_failure_and_is_tried_again():
    net, sleeps = Net(), []
    with pytest.raises(TransportError) as err:
        make(net)(Request("GET", "https://nowhere.example.com/x?token=abc"))
    assert not isinstance(err.value, UrlRefused)
    assert "does not resolve" in str(err.value) and "abc" not in str(err.value)
    with pytest.raises(TransportError):
        probe(net, sleeps, base_url="https://nowhere.example.com").read()
    assert len(sleeps) == 3 and net.opened == []       # the usual retries, then it gives up


def test_an_endless_response_is_read_for_a_bounded_time():
    net = Net(Answer(200, [], b'{"n": 1}\n{"n": 2}\n'))
    reply = make(net)(Request("GET", "https://api.example.com/stream", stream_seconds=5))
    assert reply.body == b'{"n": 1}\n{"n": 2}\n'


def test_with_an_outbound_proxy_the_name_is_still_checked():
    passed = []

    def proxied(request):
        passed.append(request.url)
        return Response(200, {}, b"{}")

    def proxy(scheme, host):
        return "http://proxy.example.com:3128"

    net = Net()
    send = CheckedTransport(resolver=resolver, connection_factory=net, proxies=proxy,
                            proxied=proxied)
    assert send(Request("GET", "https://api.example.com/x")).status == 200
    # A name only the proxy can resolve is let through; the proxy's rules decide.
    assert send(Request("GET", "https://nowhere.example.com/x")).status == 200
    assert passed == ["https://api.example.com/x", "https://nowhere.example.com/x"]
    for url in ("https://rebind.example.com/x", "https://intranet.example.com/x",
                "https://10.1.2.3/x", "http://api.example.com/x", "https://localhost/x"):
        with pytest.raises(UrlRefused):
            send(Request("GET", url))
    assert len(passed) == 2 and net.opened == []


def test_the_environment_proxy_is_read_per_scheme(monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "getproxies",
                        lambda: {"https": "http://proxy.example.com:3128"})
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: host == "api.example.com")
    assert safeurl.environment_proxy("https", "github.example.com") \
        == "http://proxy.example.com:3128"
    assert safeurl.environment_proxy("https", "api.example.com") is None
    assert safeurl.environment_proxy("http", "github.example.com") is None


# -- through a collector -----------------------------------------------------------------


class Probe(Collector):
    source_type = "test:probe"
    config_fields = (ConfigField("base_url", "URL"), ConfigField("token", "Token", secret=True))

    def read(self, path="/api/v1/events"):
        return self.send(Request("GET", self.config["base_url"] + path,
                                 {"Authorization": "Bearer %s" % self.config["token"]}))


def probe(net, sleeps, **config):
    values = {"base_url": "https://github.example.com", "token": "tok-123456"}
    values.update(config)
    return Probe(values, transport=make(net), clock=lambda: 0.0, sleep=sleeps.append)


def test_a_collector_whose_url_resolves_to_a_metadata_address_never_sends_its_token():
    net, sleeps = Net(), []
    with pytest.raises(UrlRefused) as err:
        probe(net, sleeps, base_url="https://rebind.example.com").read()
    assert isinstance(err.value, CollectorError) and "cloud metadata" in str(err.value)
    assert net.opened == [] and sleeps == []       # refused once, not retried
    assert "tok-123456" not in str(err.value)


def test_a_collector_does_not_follow_a_redirect_to_a_private_address():
    net, sleeps = Net(Answer(302, [("Location", "https://10.1.2.3/")], b"")), []
    with pytest.raises(HttpError) as err:
        probe(net, sleeps).read()
    assert err.value.status == 302
    assert net.opened == [("https", "github.example.com", 443, PUBLIC)] and len(net.sent) == 1


def test_a_collector_reaches_a_private_server_only_with_the_two_settings():
    net, sleeps = Net(), []
    with pytest.raises(UrlRefused) as err:
        probe(net, sleeps, base_url="https://intranet.example.com").read()
    assert "allow_private in the connection's settings" in str(err.value)
    with pytest.raises(UrlRefused) as err:
        probe(net, sleeps, base_url="http://intranet.example.com",
              allow_private=True).read()
    assert "allow_http in the connection's settings" in str(err.value)
    assert net.opened == []
    probe(net, sleeps, base_url="http://intranet.example.com", allow_private=True,
          allow_http="true").read()
    assert net.opened == [("http", "intranet.example.com", 80, "10.1.2.3")]
    # A setting that is not a clear yes stays off.
    for unclear in ("maybe", 1, "", None, [True]):
        with pytest.raises(UrlRefused):
            probe(net, sleeps, base_url="https://intranet.example.com",
                  allow_private=unclear).read()


def test_a_vendor_collector_with_a_fixed_host_is_not_affected():
    net = Net(Answer(200, [], b"[]"))
    cls = get_collector_class("github:audit")
    collector = cls({"name": "example-org", "token": "ghp_x", "scope": "organisation"},
                    transport=CheckedTransport(
                        resolver=lambda host, port: ["140.82.112.6"],
                        connection_factory=net, proxies=no_proxy),
                    clock=lambda: 1797768000.0, sleep=lambda seconds: None)
    events, cursor = collector.poll(None)
    assert events == [] and net.opened[0][:3] == ("https", "api.github.com", 443)


def test_a_self_managed_base_url_on_a_private_network_is_refused_by_default():
    net = Net()
    cls = get_collector_class("github:audit")
    collector = cls({"name": "example-org", "token": "ghp_x", "scope": "organisation",
                     "base_url": "https://intranet.example.com/api/v3"},
                    transport=make(net), clock=lambda: 1797768000.0,
                    sleep=lambda seconds: None)
    with pytest.raises(UrlRefused):
        collector.poll(None)
    assert net.opened == []
