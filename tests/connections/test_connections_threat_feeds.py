"""Threat-intelligence feeds through the API: list, add, change, delete, refresh, test,
and the word to the detections service when a refresh adds indicators."""

import json

from trailgrep.auth import Principal
from trailgrep.enrich import threatintel

from connections_conftest import *  # noqa: F401,F403 - the fixtures

FEEDS = threatintel.FEEDS

KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", "vendorProject": "Example",
     "product": "Widget", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-0002", "dateAdded": "2026-12-10", "vendorProject": "Example",
     "product": "Gadget", "knownRansomwareCampaignUse": "Known"}]}).encode("utf-8")
LIST_URL = "https://feeds.example.com/list.txt?apikey=k-1234567890abcdef"
MINE = {"name": "blocklist", "title": "Our blocklist", "type": "plain", "url": LIST_URL,
        "interval_seconds": 1800, "bearer_token": "tok-secret-abcdef",
        "headers": {"X-Org": "org-secret-42", "Accept": "text/plain"}}
SECRETS = ("k-1234567890abcdef", "tok-secret-abcdef", "org-secret-42", "pw-secret-9")


class Web(object):
    """Stands in for the feeds' servers: bodies by URL, and what was asked."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []

    def __call__(self, request):
        self.asked.append(request)
        body = self.pages.get(request.url)
        return threatintel.Response(404) if body is None else threatintel.Response(200, body)


class Lookups(object):
    """Analyst rights: lookup tables and feeds, not workspace settings."""

    scope = None
    role_names = ["detection_engineer"]

    def allowed(self, permission, resource=None):
        return permission in ("lookups:read", "lookups:write")

    def explain(self, permission, resource=None):
        return self.allowed(permission), "stand-in"


class Detect(object):
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def feed_refreshed(self, table, added):
        self.calls.append((table, added))
        if self.fail:
            raise RuntimeError("the hunt could not start")


def no_secret(reply):
    text = reply.data().decode("utf-8")
    for secret in SECRETS:
        assert secret not in text, secret
    return reply.json_body()


def test_the_list_offers_the_presets_with_their_licence(api):
    listed = api("GET", "/v1/threat-feeds").json_body()
    assert listed["items"] == [] and listed["total"] == 0
    assert listed["types"] == ["plain", "csv", "misp", "stix", "taxii"]
    presets = {preset["id"]: preset for preset in listed["presets"]}
    assert sorted(presets) == ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]
    for preset in presets.values():
        assert "CC0" in preset["licence"] and preset["terms_url"].startswith("https://")
        assert preset["needs_key"] is False and preset["enabled"] is False
        assert preset["url"].startswith("https://") and preset["terms_read_on"]


def test_a_preset_is_added_refreshed_and_listed_with_its_figures(api, svc, clock):
    web = Web({FEEDS["cisa_kev"].url: KEV})
    svc.clients.feed_transport = web
    made = api("POST", "/v1/threat-feeds", {"preset": "cisa_kev"})
    assert made.status == 201, made.json_body()
    feed = made.json_body()
    assert feed["id"] == "cisa_kev" and feed["preset"] is True and feed["managed_by"] == "api"
    assert feed["schedule"]["interval_seconds"] == 86400 and feed["schedule"]["every"] == "1d"
    assert "CC0" in feed["licence"]
    # Adding it fetched it once: the table is filled when the answer comes.
    assert feed["status"] == "fresh" and feed["last_error"] is None and len(web.asked) == 1
    assert feed["indicators"]["total"] == 2 and sum(feed["indicators"]["by_kind"].values()) == 2
    assert feed["last_change"]["added"] == 2 and feed["last_change"]["removed"] == 0
    assert feed["last_refresh"]["at"] and feed["schedule"]["next_refresh_at"]

    done = api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()
    assert done["ok"] is True and done["error"] is None, done["error"]
    assert done["result"]["added"] == 0 and done["result"]["total"] == 2
    assert done["feed"]["status"] == "fresh" and done["feed"]["indicators"]["total"] == 2

    listed = api("GET", "/v1/threat-feeds").json_body()
    assert [item["id"] for item in listed["items"]] == ["cisa_kev"]
    assert {p["id"]: p["enabled"] for p in listed["presets"]}["cisa_kev"] is True
    # The tick keeps it fresh from now on: not due yet, due a day later.
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(600))
    assert len(web.asked) == 2
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(86400))
    assert len(web.asked) == 3
    # A preset takes its schedule and nothing else.
    assert api("PUT", "/v1/threat-feeds/cisa_kev", {"interval_seconds": 7200}).json_body()[
        "schedule"]["every"] == "2h"
    refused = api("PUT", "/v1/threat-feeds/cisa_kev", {"url": "https://feeds.example.com/x"})
    assert refused.status == 400 and "built-in feed" in refused.json_body()["error"]["message"]
    assert api("POST", "/v1/threat-feeds", {"preset": "cisa_kev"}).status == 409


def test_a_first_fetch_that_fails_still_saves_the_feed(api, svc, clock):
    web = Web()
    svc.clients.feed_transport = web
    made = api("POST", "/v1/threat-feeds", MINE)
    assert made.status == 201, made.json_body()
    feed = no_secret(made)
    assert feed["status"] == "failed" and "HTTP 404" in feed["last_error"]["message"]
    assert feed["indicators"] == {"total": 0, "by_kind": {}} and feed["last_change"] is None
    assert feed["last_refresh"]["wrote_table_at"] is None
    assert [item["id"] for item in api("GET", "/v1/threat-feeds").json_body()["items"]] == [
        "blocklist"]
    # It is tried again on its schedule, and by hand.
    web.pages[LIST_URL] = b"198.51.100.7\n"
    done = api("POST", "/v1/threat-feeds/blocklist/refresh").json_body()
    assert done["ok"] is True and done["result"]["added"] == 1
    assert done["feed"]["status"] == "fresh"
    assert done["feed"]["last_refresh"]["wrote_table_at"] == "2026-12-20T12:00:00.000Z"


def test_a_feed_of_your_own_never_shows_its_secrets(api, svc, app):
    web = Web({LIST_URL: b"198.51.100.7\nbad.example.com\n198.51.100.0/28\n"})
    svc.clients.feed_transport = web
    made = api("POST", "/v1/threat-feeds", dict(MINE, password="pw-secret-9", username="reader"))
    assert made.status == 201, made.json_body()
    feed = no_secret(made)
    assert feed["type"] == "plain" and feed["url"] == "https://feeds.example.com/list.txt"
    assert feed["url_has_credentials"] is True
    assert feed["headers"] == {"X-Org": "***", "Accept": "text/plain"}
    assert feed["has_bearer_token"] is True and feed["has_password"] is True
    assert feed["schedule"]["every"] == "30m"
    no_secret(api("GET", "/v1/threat-feeds"))
    no_secret(api("GET", "/v1/threat-feeds/blocklist"))
    # At rest the settings store keeps them encrypted.
    stored = json.dumps(app.store.get_setting("threat_feeds"))
    for secret in SECRETS:
        assert secret not in stored

    # The fetch that the create did was sent with them.
    assert feed["status"] == "fresh" and len(web.asked) == 1
    assert feed["indicators"] == {"total": 3, "by_kind": {"cidr": 1, "domain": 1, "ip": 1}}
    done = no_secret(api("POST", "/v1/threat-feeds/blocklist/refresh"))
    assert done["ok"] is True and done["result"]["added"] == 0 and done["result"]["total"] == 3
    assert done["feed"]["indicators"]["by_kind"] == {"cidr": 1, "domain": 1, "ip": 1}
    sent = web.asked[-1]
    assert sent.url == LIST_URL and sent.headers["Authorization"] == "Bearer tok-secret-abcdef"
    assert sent.headers["X-Org"] == "org-secret-42"

    # Sent back as it was shown, everything secret is kept.
    changed = api("PUT", "/v1/threat-feeds/blocklist", {
        "url": feed["url"], "headers": feed["headers"], "title": "Our blocklist, renamed",
        "interval_seconds": 3600})
    assert changed.status == 200, changed.json_body()
    assert no_secret(changed)["title"] == "Our blocklist, renamed"
    api("POST", "/v1/threat-feeds/blocklist/refresh")
    sent = web.asked[-1]
    assert sent.url == LIST_URL and sent.headers["X-Org"] == "org-secret-42"
    assert sent.headers["Authorization"] == "Bearer tok-secret-abcdef"

    # A failing fetch is an answer, not an HTTP error, and names no secret.
    web.pages = {}
    failed = no_secret(api("POST", "/v1/threat-feeds/blocklist/refresh"))
    assert failed["ok"] is False and "HTTP 404" in failed["error"]
    assert failed["feed"]["status"] == "failed"
    assert "HTTP 404" in failed["feed"]["last_error"]["message"]
    assert failed["feed"]["indicators"]["total"] == 3          # the table is as it was

    gone = api("DELETE", "/v1/threat-feeds/blocklist").json_body()
    assert gone == {"deleted": True, "id": "blocklist", "table": "blocklist",
                    "table_kept": True}
    assert api("GET", "/v1/threat-feeds/blocklist").status == 404
    assert api("GET", "/v1/threat-feeds").json_body()["items"] == []


def test_a_draft_is_fetched_and_parsed_without_saving(api, svc, app):
    lines = "".join("198.51.100.%d\n" % number for number in range(1, 31)) + "evil.example.com\n"
    web = Web({LIST_URL: lines.encode("utf-8")})
    svc.clients.feed_transport = web
    tried = no_secret(api("POST", "/v1/threat-feeds/test", MINE))
    assert tried["ok"] is True and tried["shown"] == 20 and len(tried["indicators"]) == 20
    assert tried["indicators"][0] == {
        "indicator": "198.51.100.1", "type": "ip", "first_seen": "2026-12-20T12:00:00.000Z",
        "last_seen": "2026-12-20T12:00:00.000Z", "confidence": None, "tags": []}
    assert tried["counts"] == {"total": 31, "listed": 31, "by_kind": {"domain": 1, "ip": 30}}
    assert api("GET", "/v1/threat-feeds").json_body()["items"] == []
    assert not app.store.exists("settings", "threat_feeds")
    assert not svc.configured.lookup_store().exists("blocklist")

    missing = no_secret(api("POST", "/v1/threat-feeds/test", dict(MINE, url=LIST_URL + "x")))
    assert missing["ok"] is False and "HTTP 404" in missing["error"] and missing["indicators"] == []
    # A saved feed is tested with the secrets it has.
    api("POST", "/v1/threat-feeds", MINE)
    again = api("POST", "/v1/threat-feeds/test", {"id": "blocklist"}).json_body()
    assert again["ok"] is True and web.asked[-1].headers["X-Org"] == "org-secret-42"


def test_what_cannot_be_a_feed_is_refused_with_the_field(api):
    for body, field, words in (
            ({"name": "x", "type": "plain"}, "url", "needs `url`"),
            ({"name": "x", "url": "https://feeds.example.com/x"}, "type", "needs `format`"),
            ({"name": "x", "type": "plain", "url": "http://feeds.example.com/x"}, None,
             "plain http"),
            ({"name": "x", "type": "plain", "url": "https://10.1.2.3/x"}, "url", "private"),
            ({"name": "x", "type": "plain", "url": "https://169.254.169.254/x",
              "allow_private": True}, "url", "cloud metadata"),
            ({"name": "x", "type": "csv", "url": "https://feeds.example.com/x"}, None,
             "options.mapping.indicator"),
            ({"name": "x", "type": "plain", "url": "https://feeds.example.com/x",
              "colour": "red"}, "colour", "no field named colour"),
            ({"preset": "urlhaus"}, "preset", "no built-in feed"),
    ):
        refused = api("POST", "/v1/threat-feeds", body)
        assert refused.status == 400, body
        error = refused.json_body()["error"]
        assert words in error["message"], error
        assert error.get("field") == field, error
    assert api("PUT", "/v1/threat-feeds/nothing", {"title": "x"}).status == 404
    assert api("POST", "/v1/threat-feeds/nothing/refresh").status == 404


def test_a_feed_from_the_configuration_is_listed_and_changed_there(api, app, svc):
    app.config["threat_feeds"] = ["cisa_kev", {"name": "bad", "url": "ftp://x", "format": "plain"}]
    svc.clients.feed_transport = Web({FEEDS["cisa_kev"].url: KEV})
    items = {item["id"]: item for item in api("GET", "/v1/threat-feeds").json_body()["items"]}
    assert items["cisa_kev"]["managed_by"] == "configuration"
    assert items["bad"]["status"] == "invalid" and "https" in items["bad"]["last_error"]["message"]
    for method, body in (("PUT", {"interval_seconds": 7200}), ("DELETE", None)):
        refused = api(method, "/v1/threat-feeds/cisa_kev", body)
        assert refused.status == 409
        assert refused.json_body()["error"]["code"] == "managed_by_configuration"
    assert api("POST", "/v1/threat-feeds", {"preset": "cisa_kev"}).status == 409
    assert api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()["ok"] is True
    # The API's feeds run beside it.
    assert api("POST", "/v1/threat-feeds", {"preset": "tor_exit_nodes"}).status == 201
    assert [feed.name for feed in svc.configured.feeds()] == ["cisa_kev", "tor_exit_nodes"]


def test_reaching_the_private_network_takes_the_settings_permission(api, svc):
    svc.clients.feed_transport = Web({"https://10.1.2.3/list.txt": b"198.51.100.7\n"})
    inside = {"name": "inside", "type": "plain", "url": "https://10.1.2.3/list.txt",
              "allow_private": True}
    who = Principal("user", user_id="u-de", username="engineer")

    def limited(method, url, body=None):
        return api(method, url, body, principal=who, access=Lookups())

    for url in ("/v1/threat-feeds", "/v1/threat-feeds/test"):
        refused = limited("POST", url, inside)
        assert refused.status == 403 and "settings:write" in refused.json_body()["error"]["message"]
    assert limited("POST", "/v1/threat-feeds", dict(
        MINE, name="outside")).status == 201                       # public feeds stay open
    assert api("POST", "/v1/threat-feeds", inside).status == 201   # an administrator may
    assert api("POST", "/v1/threat-feeds/test", inside).json_body()["ok"] is True
    # Someone without that permission cannot repoint it, but can refresh it as saved.
    assert limited("PUT", "/v1/threat-feeds/inside",
                   {"url": "https://10.9.9.9/other.txt"}).status == 403
    assert limited("POST", "/v1/threat-feeds/test",
                   {"id": "inside", "url": "https://10.9.9.9/other.txt"}).status == 403
    assert limited("POST", "/v1/threat-feeds/inside/refresh").json_body()["ok"] is True
    assert limited("GET", "/v1/threat-feeds/inside").json_body()["allow_private"] is True


def test_new_indicators_are_told_to_the_detections_service(api, app, svc, clock):
    web = Web({FEEDS["cisa_kev"].url: KEV})
    svc.clients.feed_transport = web
    detect = Detect()
    app.services["detect"] = detect
    api("POST", "/v1/threat-feeds", {"preset": "cisa_kev"})
    assert detect.calls == [("cisa_kev", 2)]              # by the fetch of the create
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(10))
    assert detect.calls == [("cisa_kev", 2)]
    # Nothing new, nothing said: the same list again, by the tick and by hand.
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(86400))
    assert api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()["ok"] is True
    assert detect.calls == [("cisa_kev", 2)]
    # One more indicator: told again, with the number that is new.
    more = json.loads(KEV.decode("utf-8"))
    more["vulnerabilities"].append({"cveID": "CVE-2026-0003", "dateAdded": "2026-12-19"})
    web.pages[FEEDS["cisa_kev"].url] = json.dumps(more).encode("utf-8")
    done = api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()
    assert done["result"]["added"] == 1 and detect.calls[-1] == ("cisa_kev", 1)
    # And by the scheduled refresh.
    more["vulnerabilities"].append({"cveID": "CVE-2026-0004", "dateAdded": "2026-12-20"})
    web.pages[FEEDS["cisa_kev"].url] = json.dumps(more).encode("utf-8")
    svc.configured._next_feeds = 0.0
    svc.tick(clock.advance(86400))
    assert detect.calls[-1] == ("cisa_kev", 1) and len(detect.calls) == 3


def test_a_detections_service_that_fails_or_is_absent_does_not_fail_the_refresh(
        api, app, svc, clock):
    svc.clients.feed_transport = Web({FEEDS["cisa_kev"].url: KEV})
    app.services["detect"] = Detect(fail=True)
    made = api("POST", "/v1/threat-feeds", {"preset": "cisa_kev"})
    assert made.status == 201 and made.json_body()["status"] == "fresh"
    assert app.services["detect"].calls == [("cisa_kev", 2)]
    svc.configured.lookup_store().delete("cisa_kev")
    done = api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()
    assert done["ok"] is True and done["feed"]["status"] == "fresh"
    assert app.services["detect"].calls == [("cisa_kev", 2)] * 2
    assert any("could not start its check" in line and "the hunt could not start" in line
               for line in app.logs)
    # A service without the method, and no service at all.
    for stand_in in (object(), None):
        if stand_in is None:
            app.services.pop("detect")
        else:
            app.services["detect"] = stand_in
        svc.configured.lookup_store().delete("cisa_kev")
        assert api("POST", "/v1/threat-feeds/cisa_kev/refresh").json_body()["ok"] is True
