"""Where a threat-intelligence feed may be fetched from.

The resolver and the connection are fakes: nothing here opens a connection.
"""

import io
import socket

import pytest

from trailgrep.enrich import threatintel
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import Feed, FeedError, Request, refresh

NOW = "2026-12-20T10:00:00Z"
PUBLIC = "203.0.113.10"
NAMES = {
    "feeds.example.com": [PUBLIC],
    "cdn.example.net": ["203.0.113.99"],
    "rebind.example.com": ["169.254.169.254"],      # a public name, a metadata address
    "mixed.example.com": [PUBLIC, "192.168.1.5"],   # one public and one private record
    "misp.example.com": ["10.1.2.3"],
}


def resolver(host, port):
    if host not in NAMES:
        raise socket.gaierror("nodename nor servname provided")
    return list(NAMES[host])


class Answer:
    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self.headers = list((headers or {}).items())
        self.stream = io.BytesIO(body)

    def getheaders(self):
        return self.headers

    def read(self, amount=None):
        return self.stream.read(amount)


class Net:
    """Stands in for the network. `pages` maps `host + path` to an Answer."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.opened = []     # (scheme, host, port, address)
        self.sent = []       # (host, target, headers)
        self._host = None

    def __call__(self, scheme, host, port, address, timeout):
        self.opened.append((scheme, host, port, address))
        self._host = host
        return self

    def request(self, method, target, body=None, headers=None):
        self.sent.append((self._host, target, dict(headers or {})))
        self._target = target

    def getresponse(self):
        found = self.pages.get(self._host + self._target.split("?", 1)[0])
        if found is None:
            return Answer(404)
        return Answer(found.status, found.stream.getvalue(), dict(found.headers))

    def close(self):
        pass


def real(net, **more):
    return threatintel.urllib_transport(resolver=resolver, connection_factory=net,
                                        proxies=lambda scheme, host: None, **more)


@pytest.fixture
def store(tmp_path):
    return LookupTableStore(tmp_path / "tables")


def test_a_feed_is_fetched_from_the_address_that_was_checked(store):
    net = Net({"feeds.example.com/list.txt": Answer(200, b"198.51.100.7\n198.51.100.8\n")})
    feed = Feed("blocklist", "https://feeds.example.com/list.txt?key=k-1234567890", "plain",
                bearer_token="tok-abcdef")
    result = refresh(feed, real(net), NOW, store)
    assert result.total == 2 and result.added == 2
    assert net.opened == [("https", "feeds.example.com", 443, PUBLIC)]
    host, target, headers = net.sent[0]
    assert target == "/list.txt?key=k-1234567890"
    assert headers["Authorization"] == "Bearer tok-abcdef"
    assert headers["User-Agent"] == threatintel.USER_AGENT


@pytest.mark.parametrize("url,words", [
    ("https://rebind.example.com/latest/meta-data/iam/", "cloud metadata"),
    ("https://mixed.example.com/list.txt", "private"),
    ("https://misp.example.com/feed/", "private"),
    ("https://169.254.169.254/latest/", "cloud metadata"),
    ("https://127.0.0.1/list.txt", "private"),
    ("https://localhost/list.txt", "local"),
    ("https://taxii.internal/api/", "local"),
    ("https://nowhere.example.com/list.txt", "does not resolve"),
])
def test_a_feed_at_a_private_local_or_metadata_address_is_not_fetched(store, url, words):
    net = Net()
    with pytest.raises(FeedError) as err:
        refresh(Feed("blocked", url, "plain", bearer_token="tok-abcdef"), real(net), NOW, store)
    assert words in str(err.value) and str(err.value).startswith("feed blocked: ")
    assert "tok-abcdef" not in str(err.value)
    assert net.opened == [] and not store.exists("blocked")


def test_plain_http_needs_the_feed_to_say_so(store):
    with pytest.raises(FeedError, match="allow_http: true"):
        Feed("plain", "http://feeds.example.com/list.txt", "plain")
    with pytest.raises(FeedError, match="must be true or false"):
        Feed("plain", "http://feeds.example.com/list.txt", "plain", allow_http="yes")
    net = Net({"feeds.example.com/list.txt": Answer(200, b"198.51.100.7\n")})
    feed = Feed("plain", "http://feeds.example.com/list.txt", "plain", allow_http=True)
    assert refresh(feed, real(net), NOW, store).total == 1
    assert net.opened == [("http", "feeds.example.com", 80, PUBLIC)]
    assert Feed.from_dict(feed.to_dict()).allow_http is True


def test_a_feed_on_your_own_network_needs_allow_private_and_metadata_stays_closed(store):
    net = Net({"misp.example.com/list.txt": Answer(200, b"198.51.100.7\n")})
    feed = Feed("inside", "https://misp.example.com/list.txt", "plain", allow_private=True)
    assert refresh(feed, real(net), NOW, store).total == 1
    assert net.opened == [("https", "misp.example.com", 443, "10.1.2.3")]
    for url in ("https://rebind.example.com/x", "https://169.254.169.254/x",
                "https://metadata.google.internal/x"):
        with pytest.raises(FeedError, match="cloud metadata"):
            refresh(Feed("meta", url, "plain", allow_private=True, allow_http=True),
                    real(net), NOW, store)
    assert len(net.opened) == 1


def test_a_redirect_to_a_private_address_is_refused(store):
    net = Net({"feeds.example.com/list.txt": Answer(
        302, b"", {"Location": "https://misp.example.com/admin"})})
    with pytest.raises(FeedError) as err:
        refresh(Feed("moved", "https://feeds.example.com/list.txt", "plain"), real(net), NOW,
                store)
    assert "a redirect led somewhere that may not be fetched" in str(err.value)
    assert "private" in str(err.value)
    assert net.opened == [("https", "feeds.example.com", 443, PUBLIC)]   # the hop never opened
    for target in ("http://169.254.169.254/latest/meta-data/", "http://cdn.example.net/x",
                   "https://localhost/x", "file:///etc/hosts"):
        net = Net({"feeds.example.com/list.txt": Answer(302, b"", {"Location": target})})
        with pytest.raises(FeedError, match="a redirect led somewhere"):
            refresh(Feed("moved", "https://feeds.example.com/list.txt", "plain"), real(net),
                    NOW, store)
        assert len(net.opened) == 1


def test_a_redirect_to_another_public_host_is_followed_without_the_feeds_headers(store):
    net = Net({
        "feeds.example.com/list.txt": Answer(302, b"", {"Location": "/v2/list.txt"}),
        "feeds.example.com/v2/list.txt": Answer(
            301, b"", {"Location": "https://cdn.example.net/files/list.txt"}),
        "cdn.example.net/files/list.txt": Answer(200, b"198.51.100.7\n"),
    })
    feed = Feed("moved", "https://feeds.example.com/list.txt", "plain",
                bearer_token="tok-abcdef", headers={"X-Api-Key": "key-123456"})
    assert refresh(feed, real(net), NOW, store).total == 1
    assert [row[:2] for row in net.sent] == [
        ("feeds.example.com", "/list.txt"), ("feeds.example.com", "/v2/list.txt"),
        ("cdn.example.net", "/files/list.txt")]
    same_host, other_host = net.sent[1][2], net.sent[2][2]
    assert same_host["Authorization"] == "Bearer tok-abcdef" and "X-Api-Key" in same_host
    assert "Authorization" not in other_host and "X-Api-Key" not in other_host
    assert other_host["User-Agent"] == threatintel.USER_AGENT
    assert net.opened[-1] == ("https", "cdn.example.net", 443, "203.0.113.99")


def test_redirects_end_after_five_hops(store):
    net = Net({"feeds.example.com/loop": Answer(302, b"", {"Location": "/loop"})})
    with pytest.raises(FeedError, match="redirected more than 5 times"):
        refresh(Feed("loop", "https://feeds.example.com/loop", "plain"), real(net), NOW, store)
    assert len(net.opened) == 6


def test_an_answer_that_is_too_long_and_a_failed_connection_are_feed_errors():
    net = Net({"feeds.example.com/big": Answer(200, b"x" * 50)})
    send = real(net, max_bytes=10)
    with pytest.raises(FeedError, match="sent more than 10 bytes"):
        send(Request("https://feeds.example.com/big"))

    class Down(Net):
        def request(self, method, target, body=None, headers=None):
            raise ConnectionResetError(54, "Connection reset by peer")

    with pytest.raises(FeedError) as err:
        real(Down())(Request("https://feeds.example.com/x?apikey=k-123456789012345678901234"))
    assert "Connection reset" in str(err.value)
    assert "k-123456789012345678901234" not in str(err.value)


def test_behind_a_proxy_the_name_is_still_checked():
    passed = []

    def proxied(method, url, headers, body, timeout, max_bytes):
        passed.append(url)
        return threatintel.safeurl.Reply(200, {}, b"198.51.100.7\n")

    send = threatintel.urllib_transport(
        resolver=resolver, connection_factory=Net(),
        proxies=lambda scheme, host: "http://proxy.example.com:3128", proxied=proxied)
    assert send(Request("https://feeds.example.com/list.txt")).status == 200
    for url in ("https://rebind.example.com/x", "https://misp.example.com/x",
                "http://feeds.example.com/x"):
        with pytest.raises(FeedError):
            send(Request(url))
    assert passed == ["https://feeds.example.com/list.txt"]


def test_the_check_as_written_also_guards_a_transport_of_your_own(store):
    asked = []

    def transport(request):
        asked.append(request.url)
        return threatintel.Response(200, b"198.51.100.7\n")

    with pytest.raises(FeedError, match="private"):
        refresh(Feed("inside", "https://10.1.2.3/list.txt", "plain"), transport, NOW, store)
    assert asked == []
    refresh(Feed("inside", "https://10.1.2.3/list.txt", "plain", allow_private=True),
            transport, NOW, store)
    assert asked == ["https://10.1.2.3/list.txt"]
