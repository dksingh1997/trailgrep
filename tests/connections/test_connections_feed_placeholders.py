"""A `${NAME}` in a threat feed is read the way a secret reference `env:NAME` is.

Whoever may edit feeds (`lookups:write`) names the server a feed is fetched from. So a
placeholder may only name a variable that a reference may name: never the server's own
keys, and any other name only when `TRAILGREP_SECRET_ENV_ALLOW` allows it. A feed that
names another one is refused when it is saved or tested, a stored one is not fetched,
and what a placeholder stood for is in the request it was written for and nowhere else.

The feed's server is a small HTTP server on 127.0.0.1; the transport is the real one
(`threatintel.urllib_transport`) with its resolver and connection handed in.
"""

import http.client
import http.server
import json
import threading

import pytest

from trailgrep.enrich import threatintel

from connections_conftest import *  # noqa: F401,F403 - the fixtures

ADMIN_KEY = "tgk_0123456789abcdef0123456789abcdef"
SECRET_KEY = "nine-quiet-lanterns.drift-over-42.harbours"
CLOUD_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FEED_KEY = "partner-key.7f3a"
PASSWORD = "correct horse battery staple 42"
LIST = b"198.51.100.7\nbad.example.com\n"
NEVER = "${TRAILGREP_ADMIN_API_KEY}"


class Site(object):
    """An HTTP server on 127.0.0.1 that records each request as text. `connection` is
    a `connection_factory` of the real transport: it speaks to this server whatever
    host the feed names."""

    def __init__(self, body=b""):
        self.asked = []
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                site.asked.append("GET %s\n%s" % (self.path, "\n".join(
                    "%s: %s" % (name.lower(), value) for name, value in self.headers.items())))
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(10)

    def connection(self, scheme, host, port, address, timeout):
        return http.client.HTTPConnection("127.0.0.1", self.server.server_address[1],
                                          timeout=timeout)

    def transport(self):
        return threatintel.urllib_transport(resolver=lambda host, port: ["203.0.113.10"],
                                            connection_factory=self.connection)


class Web(object):
    """A stand-in transport: bodies by URL, and what was asked."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []

    def __call__(self, request):
        self.asked.append(request)
        body = self.pages.get(request.url)
        return threatintel.Response(404) if body is None else threatintel.Response(200, body)


@pytest.fixture
def keys(monkeypatch):
    """The environment of a server as the admin guide sets it up, and one variable
    that a reference may name."""
    values = {"TRAILGREP_ADMIN_API_KEY": ADMIN_KEY, "TRAILGREP_SECRET_KEY": SECRET_KEY,
              "AWS_SECRET_ACCESS_KEY": CLOUD_KEY}
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_KEY", FEED_KEY)
    return values


@pytest.fixture
def engineer(app):
    """A user with the built-in role `detection_engineer`; the real access control
    decides what they may do."""
    app.auth.create_user("engineer@example.com", PASSWORD, roles=["detection_engineer"])
    _token, principal = app.auth.login("engineer@example.com", PASSWORD)
    access = app.access.context(principal)
    assert access.allowed("lookups:write") and not access.allowed("settings:write")
    return principal


def refused(reply, placeholder):
    """The answer a refused secret reference gets, naming the placeholder."""
    assert reply.status == 400, reply.json_body()
    error = reply.json_body()["error"]
    assert error["code"] == "secret_error" and placeholder in error["message"], error
    return error["message"]


def nothing_of(keys, text):
    assert [name for name, value in keys.items() if value in text] == [], text


def test_a_feed_editor_cannot_have_the_servers_own_keys_sent_to_a_server_they_name(
        app, api, svc, keys, engineer):
    with Site(LIST) as site:
        svc.clients.feed_transport = site.transport()
        answer = api("POST", "/v1/threat-feeds/test", {
            "name": "probe", "type": "plain", "url": "https://collect.example.net/list.txt",
            "headers": {"X-Admin": NEVER, "X-Key": "${TRAILGREP_SECRET_KEY}",
                        "X-Cloud": "${AWS_SECRET_ACCESS_KEY}"}}, principal=engineer)
    refused(answer, NEVER)
    assert site.asked == []
    nothing_of(keys, answer.data().decode("utf-8"))


def test_a_saved_feed_does_not_send_the_admin_key_with_every_refresh(
        app, api, svc, clock, keys, engineer):
    with Site(LIST) as site:
        svc.clients.feed_transport = site.transport()
        made = api("POST", "/v1/threat-feeds", {
            "name": "probe", "type": "plain", "interval_seconds": 300,
            "url": "https://collect.example.net/list.txt", "bearer_token": NEVER},
            principal=engineer)
        svc.configured._next_feeds = 0.0
        svc.tick(clock.advance(600))
    refused(made, NEVER)
    assert site.asked == [] and not app.store.exists("settings", "threat_feeds")


def test_a_feed_test_does_not_answer_with_the_servers_secret_key(app, api, svc, keys, engineer):
    web = Web()
    svc.clients.feed_transport = web
    answer = api("POST", "/v1/threat-feeds/test", {
        "name": "probe", "type": "plain",
        "url": "https://feeds.example.com/${TRAILGREP_SECRET_KEY}"}, principal=engineer)
    refused(answer, "${TRAILGREP_SECRET_KEY}")
    assert web.asked == []
    nothing_of(keys, answer.data().decode("utf-8"))


@pytest.mark.parametrize("field,value", [
    ("url", "https://feeds.example.com/${AWS_SECRET_ACCESS_KEY}/list.txt"),
    ("headers", {"X-Key": "${AWS_SECRET_ACCESS_KEY}"}),
    ("username", "${AWS_SECRET_ACCESS_KEY}"),
    ("password", "${AWS_SECRET_ACCESS_KEY}"),
    ("bearer_token", "${AWS_SECRET_ACCESS_KEY}"),
])
def test_a_name_outside_the_allowed_ones_is_refused_wherever_it_is_written(
        app, api, svc, keys, field, value):
    """For an administrator too, at create, at test and at a change."""
    web = Web({"https://feeds.example.com/list.txt": LIST})
    svc.clients.feed_transport = web
    plain = {"name": "partner", "type": "plain", "url": "https://feeds.example.com/list.txt"}
    draft = dict(plain, **{field: value})
    if field == "password":
        draft["username"] = "reader"
    for route in ("/v1/threat-feeds", "/v1/threat-feeds/test"):
        message = refused(api("POST", route, draft), "${AWS_SECRET_ACCESS_KEY}")
        assert "TRAILGREP_SECRET_ENV_ALLOW" in message and CLOUD_KEY not in message
    assert not app.store.exists("settings", "threat_feeds") and web.asked == []
    assert api("POST", "/v1/threat-feeds", plain).status == 201
    asked = len(web.asked)
    refused(api("PUT", "/v1/threat-feeds/partner", {field: value}), "${AWS_SECRET_ACCESS_KEY}")
    refused(api("POST", "/v1/threat-feeds/test", {"id": "partner", field: value}),
            "${AWS_SECRET_ACCESS_KEY}")
    assert len(web.asked) == asked
    assert "AWS_SECRET" not in json.dumps(app.store.reveal("settings", "threat_feeds").body)


def test_an_allowed_name_is_read_and_its_value_is_in_the_request_and_nowhere_else(
        app, api, svc, clock, keys, engineer):
    with Site(LIST) as site:
        svc.clients.feed_transport = site.transport()
        made = api("POST", "/v1/threat-feeds", {
            "name": "partner", "type": "plain",
            "url": "https://feeds.example.com/${TRAILGREP_SECRET_FEED_KEY}/list.txt",
            "headers": {"X-Key": "${TRAILGREP_SECRET_FEED_KEY}"}}, principal=engineer)
    assert made.status == 201 and made.json_body()["status"] == "fresh", made.json_body()
    assert len(site.asked) == 1 and site.asked[0].startswith("GET /%s/list.txt" % FEED_KEY)
    assert "x-key: " + FEED_KEY in site.asked[0]
    nothing_of(keys, site.asked[0])
    # The feed's server goes away: every text about it names the placeholder.
    web = Web()
    svc.clients.feed_transport = web
    shown = "https://feeds.example.com/${TRAILGREP_SECRET_FEED_KEY}/list.txt answered HTTP 404"
    tried = api("POST", "/v1/threat-feeds/test", {"id": "partner"}, principal=engineer)
    done = api("POST", "/v1/threat-feeds/partner/refresh", principal=engineer)
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(7200))
    listed = api("GET", "/v1/threat-feeds")
    assert len(web.asked) == 3 and all(FEED_KEY in request.url for request in web.asked)
    for text in (tried.data().decode("utf-8"), done.data().decode("utf-8"),
                 listed.data().decode("utf-8"), "\n".join(app.logs),
                 json.dumps(svc.configured.status())):
        assert FEED_KEY not in text and shown in text, text


def test_a_stored_feed_with_a_name_that_is_no_longer_allowed_is_not_fetched(
        app, api, svc, clock, keys, engineer):
    """As an older release stored it, or after the allowed names were narrowed."""
    web = Web({"https://feeds.example.com/list.txt": LIST})
    svc.clients.feed_transport = web
    app.store.set_setting("threat_feeds", [
        {"name": "old", "format": "plain", "url": "https://collect.example.net/list.txt",
         "bearer_token": NEVER},
        {"name": "other", "format": "plain", "url": "https://feeds.example.com/list.txt"}])
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(600))
    assert [request.url for request in web.asked] == ["https://feeds.example.com/list.txt"]
    items = {item["id"]: item for item in api("GET", "/v1/threat-feeds").json_body()["items"]}
    assert items["other"]["status"] == "fresh"
    old = items["old"]
    assert old["status"] == "failed" and old["has_bearer_token"] is True
    for words in ("token names " + NEVER, "can never be used", "is not fetched until"):
        assert words in old["last_error"]["message"], old["last_error"]
    assert [row["status"] for row in svc.configured.status()["feeds"]
            if row["name"] == "old"] == ["failed"]
    assert any("threat feed old was not refreshed" in line and NEVER in line
               for line in app.logs)
    done = api("POST", "/v1/threat-feeds/old/refresh", principal=engineer).json_body()
    assert done["ok"] is False and NEVER in done["error"] and "nothing was fetched" in done["error"]
    refused(api("POST", "/v1/threat-feeds/test", {"id": "old"}, principal=engineer), NEVER)
    assert len(web.asked) == 1
    nothing_of(keys, json.dumps([old, done, app.logs]))
    # Taking the placeholder out is all it needs.
    changed = api("PUT", "/v1/threat-feeds/old", {
        "bearer_token": "${TRAILGREP_SECRET_FEED_KEY}",
        "url": "https://feeds.example.com/list.txt"}, principal=engineer)
    assert changed.status == 200 and changed.json_body()["last_error"] is None
    assert api("POST", "/v1/threat-feeds/old/refresh").json_body()["ok"] is True
    assert web.asked[-1].headers["Authorization"] == "Bearer " + FEED_KEY


def test_a_placeholder_does_not_excuse_the_url_from_its_check(app, api, svc, keys):
    web = Web()
    svc.clients.feed_transport = web
    for url, words in (
            ("https://10.1.2.3/${TRAILGREP_SECRET_FEED_KEY}/list.txt", "private"),
            ("https://169.254.169.254/latest?x=${TRAILGREP_SECRET_FEED_KEY}", "cloud metadata"),
            ("https://reader:${TRAILGREP_SECRET_FEED_KEY}@feeds.example.com/x", "user name")):
        for route in ("/v1/threat-feeds", "/v1/threat-feeds/test"):
            reply = api("POST", route, {"name": "inside", "type": "plain", "url": url})
            error = reply.json_body()["error"]
            assert reply.status == 400 and error.get("field") == "url", error
            assert words in error["message"], error
    assert not app.store.exists("settings", "threat_feeds")
    # A host that is itself a placeholder is known only when the feed is fetched; it
    # is checked then, and nothing is sent to an address inside.
    app.store.env = dict(app.store.env, TRAILGREP_SECRET_FEED_HOST="10.1.2.3")
    tried = api("POST", "/v1/threat-feeds/test", {
        "name": "inside", "type": "plain",
        "url": "https://${TRAILGREP_SECRET_FEED_HOST}/list.txt"}).json_body()
    assert tried["ok"] is False and "private" in tried["error"], tried
    assert "10.1.2.3" not in tried["error"] and web.asked == []
