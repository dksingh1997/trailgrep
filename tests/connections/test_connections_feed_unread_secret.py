"""One threat feed whose stored secret cannot be read does not stop the others.

All feeds made through the API are one settings record. A password or token may be a
secret reference (`env:NAME`, `file:/path`), and a reference can stop resolving: the
variable is gone from the environment, the allowed names were narrowed, the file is
missing. That feed is then `invalid` with the reason and is not fetched; the list, the
other feeds and the routes of the feed itself go on. A reference that cannot be read
when a feed is created or changed is refused and nothing is saved, and a draft is
fetched with what the reference stands for, never with its text.
"""

import json

import pytest

from trailgrep.enrich import threatintel
from trailgrep.store import SecretError
from trailgrep.store.secrets import SecretPolicy

from connections_conftest import *  # noqa: F401,F403 - the fixtures

TOKEN = "partner-token.5c1e"
GOOD_URL = "https://feeds.example.com/good.txt"
KEYED_URL = "https://feeds.example.com/keyed.txt"
KEYED = {"name": "keyed", "type": "plain", "url": KEYED_URL,
         "bearer_token": "env:TRAILGREP_SECRET_FEED_TOKEN"}
GOOD = {"name": "good", "type": "plain", "url": GOOD_URL, "password": "typed-pw-1",
        "username": "reader"}


class Web(object):
    def __init__(self):
        self.asked = []

    def __call__(self, request):
        self.asked.append(request)
        return threatintel.Response(200, b"198.51.100.7\n")


@pytest.fixture
def web(svc):
    svc.clients.feed_transport = Web()
    return svc.clients.feed_transport


def gone_from_the_environment(app, monkeypatch, tmp_path):
    monkeypatch.delenv("TRAILGREP_SECRET_FEED_TOKEN")
    return "environment variable TRAILGREP_SECRET_FEED_TOKEN is not set"


def no_longer_allowed(app, monkeypatch, tmp_path):
    app.store.policy = SecretPolicy(env_allow=["TRAILGREP_SECRET_SINK_*"])
    return "environment variable TRAILGREP_SECRET_FEED_TOKEN is not allowed"


def file_is_missing(app, monkeypatch, tmp_path):
    (tmp_path / "held" / "feed-token").unlink()
    return "feed-token cannot be read"


@pytest.mark.parametrize("stops,reference", [
    (gone_from_the_environment, "env:TRAILGREP_SECRET_FEED_TOKEN"),
    (no_longer_allowed, "env:TRAILGREP_SECRET_FEED_TOKEN"),
    (file_is_missing, None),
])
def test_a_reference_that_stops_resolving_makes_that_feed_invalid_and_no_other(
        app, api, svc, clock, web, monkeypatch, tmp_path, stops, reference):
    folder = tmp_path / "held"
    folder.mkdir()
    (folder / "feed-token").write_text(TOKEN + "\n")
    if reference is None:
        reference = "file:%s" % (folder / "feed-token",)
        app.store.policy = SecretPolicy(file_dirs=[str(folder)])
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_TOKEN", TOKEN)
    assert api("POST", "/v1/threat-feeds", dict(KEYED, bearer_token=reference)).status == 201
    assert api("POST", "/v1/threat-feeds", GOOD).status == 201
    assert web.asked[0].headers["Authorization"] == "Bearer " + TOKEN
    reason = stops(app, monkeypatch, tmp_path)
    with pytest.raises(SecretError):
        app.store.reveal("settings", "threat_feeds")        # as every other caller reads

    listed = api("GET", "/v1/threat-feeds")
    assert listed.status == 200, listed.json_body()
    items = {item["id"]: item for item in listed.json_body()["items"]}
    assert items["good"]["status"] == "fresh"
    shown = api("GET", "/v1/threat-feeds/keyed").json_body()
    assert shown == items["keyed"] and shown["status"] == "invalid"
    for words in ("The feed's token cannot be read", reason, "is not fetched until"):
        assert words in shown["last_error"]["message"], shown
    assert TOKEN not in listed.data().decode("utf-8")
    # The other feed is fetched on its schedule; this one is not, by the tick or by hand.
    asked = len(web.asked)
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(7200))
    assert [request.url for request in web.asked[asked:]] == [GOOD_URL]
    assert web.asked[-1].headers["Authorization"].startswith("Basic ")
    assert any("threat feed keyed: The feed's token cannot be read" in line for line in app.logs)
    assert [row["status"] for row in svc.configured.status()["feeds"]
            if row["name"] == "keyed"] == ["failed"]
    for route, body in (("/v1/threat-feeds/keyed/refresh", None),
                        ("/v1/threat-feeds/test", {"id": "keyed"})):
        refused = api("POST", route, body)
        assert refused.status == 400 and reason in refused.json_body()["error"]["message"]
    assert len(web.asked) == asked + 1
    # The others can be changed and made beside it, and it keeps its reference.
    assert api("PUT", "/v1/threat-feeds/good", {"title": "Renamed"}).status == 200
    assert api("POST", "/v1/threat-feeds", dict(GOOD, name="third")).status == 201
    stored = app.store.get_setting("threat_feeds")
    assert stored[0]["bearer_token"]["ref"] == reference
    # It can be given its secret again, or deleted.
    changed = api("PUT", "/v1/threat-feeds/keyed", dict(KEYED, bearer_token="typed-token-9"))
    assert changed.status == 200 and changed.json_body()["status"] != "invalid"
    assert api("POST", "/v1/threat-feeds/keyed/refresh").json_body()["ok"] is True
    assert web.asked[-1].headers["Authorization"] == "Bearer typed-token-9"
    assert api("DELETE", "/v1/threat-feeds/keyed").json_body()["deleted"] is True
    assert sorted(item["id"] for item in api("GET", "/v1/threat-feeds").json_body()[
        "items"]) == ["good", "third"]


def test_an_invalid_feed_can_be_deleted_as_it_is(app, api, svc, web, monkeypatch):
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_TOKEN", TOKEN)
    for body in (GOOD, KEYED, dict(GOOD, name="last")):
        assert api("POST", "/v1/threat-feeds", body).status == 201
    monkeypatch.delenv("TRAILGREP_SECRET_FEED_TOKEN")
    gone = api("DELETE", "/v1/threat-feeds/keyed")
    assert gone.status == 200 and gone.json_body()["deleted"] is True
    items = api("GET", "/v1/threat-feeds").json_body()["items"]
    assert [(item["id"], item["status"]) for item in items] == [("good", "fresh"),
                                                               ("last", "fresh")]
    assert api("POST", "/v1/threat-feeds/last/refresh").json_body()["ok"] is True
    assert web.asked[-1].headers["Authorization"].startswith("Basic ")


@pytest.mark.parametrize("field", ["bearer_token", "password"])
def test_a_reference_that_cannot_be_read_now_is_refused_and_nothing_is_saved(
        app, api, svc, web, monkeypatch, field):
    monkeypatch.delenv("TRAILGREP_SECRET_NOT_SET", raising=False)
    draft = dict(GOOD, **{field: "env:TRAILGREP_SECRET_NOT_SET"})
    for route in ("/v1/threat-feeds", "/v1/threat-feeds/test"):
        refused = api("POST", route, draft)
        assert refused.status == 400, refused.json_body()
        error = refused.json_body()["error"]
        assert error["code"] == "secret_error"
        assert "TRAILGREP_SECRET_NOT_SET is not set" in error["message"]
    assert not app.store.exists("settings", "threat_feeds") and web.asked == []
    assert api("GET", "/v1/threat-feeds").json_body()["items"] == []
    # The same for a change: the feed stays as it was.
    assert api("POST", "/v1/threat-feeds", GOOD).status == 201
    before = json.dumps(app.store.get_setting("threat_feeds"), sort_keys=True)
    refused = api("PUT", "/v1/threat-feeds/good", {field: "env:TRAILGREP_SECRET_NOT_SET"})
    assert refused.status == 400 and refused.json_body()["error"]["code"] == "secret_error"
    assert json.dumps(app.store.get_setting("threat_feeds"), sort_keys=True) == before
    assert api("GET", "/v1/threat-feeds").json_body()["items"][0]["status"] == "fresh"


def test_a_draft_is_fetched_with_what_its_reference_stands_for(
        app, api, svc, clock, web, monkeypatch):
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_TOKEN", TOKEN)
    tried = api("POST", "/v1/threat-feeds/test", KEYED)
    assert tried.json_body()["ok"] is True
    made = api("POST", "/v1/threat-feeds", KEYED)                 # its first fetch
    assert made.status == 201 and made.json_body()["status"] == "fresh"
    again = api("POST", "/v1/threat-feeds/test", {"id": "keyed", "title": "Renamed"})
    assert again.json_body()["ok"] is True
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(7200))                                # and the scheduled one
    assert len(web.asked) == 4
    assert [request.headers["Authorization"] for request in web.asked] == ["Bearer " + TOKEN] * 4
    for reply in (tried, made, again):
        assert TOKEN not in reply.data().decode("utf-8")
    assert app.store.get_setting("threat_feeds")[0]["bearer_token"]["source"] == "env"
