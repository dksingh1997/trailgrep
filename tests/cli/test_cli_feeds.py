"""`trailgrep feeds`: threat-intelligence feeds.

Adding, refreshing and testing a feed makes the server fetch it. The tests on a data
directory give every app a stand-in for the feeds' servers before the first command
runs, so nothing here reaches the network; the rest runs against a scripted server and
checks the requests the commands send and what they print for the answers."""

import json

import pytest

from cli_testlib import API_URL, Cli, Scripted, denied_cli, one_error, refused

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", "vendorProject": "Example",
     "product": "Widget", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-0002", "dateAdded": "2026-12-10", "vendorProject": "Example",
     "product": "Gadget", "knownRansomwareCampaignUse": "Known"}]}).encode("utf-8")
LIST_URL = "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY"
SECRETS = ("EXAMPLEKEY", "tok-secret-abcdef", "org-secret-42", "pw-secret-9")

FEED = {
    "id": "blocklist", "name": "blocklist", "title": "Partner blocklist", "managed_by": "api",
    "preset": False, "type": "plain", "format": "plain",
    "url": "https://feeds.example.com/blocklist.txt", "source": "blocklist",
    "table": "blocklist", "licence": None, "terms_url": None,
    "schedule": {"interval_seconds": 1800, "every": "30m",
                 "next_refresh_at": "2026-12-24T10:30:00Z"},
    "expire_after_seconds": 2592000, "max_age_seconds": None, "options": {},
    "headers": {"X-Org": "***", "Accept": "text/plain"}, "username": None,
    "has_password": False, "has_bearer_token": True, "url_has_credentials": True,
    "allow_private": False, "allow_http": False, "status": "fresh",
    "last_refresh": {"at": "2026-12-24T10:00:00Z",
                     "wrote_table_at": "2026-12-24T10:00:00.000Z", "changed": True},
    "indicators": {"total": 3, "by_kind": {"cidr": 1, "domain": 1, "ip": 1}},
    "last_change": {"added": 3, "removed": 0, "updated": 0, "listed": 3,
                    "at": "2026-12-24T10:00:00.000Z"},
    "last_error": None,
}
RESULT = {"table": "blocklist", "changed": True, "not_modified": False, "fetched": 4,
          "added": 1, "updated": 3, "kept": 0, "expired": 2, "total": 4}
TRIED = {"ok": True, "error": None, "shown": 1,
         "indicators": [{"indicator": "198.51.100.7", "type": "ip", "confidence": None,
                         "first_seen": "2026-12-24T10:00:00.000Z",
                         "last_seen": "2026-12-24T10:00:00.000Z", "tags": []}],
         "counts": {"total": 25, "listed": 25, "by_kind": {"ip": 25}}}


class FeedServers(object):
    """Stands in for the servers the feeds are fetched from: bodies by URL."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []

    def __call__(self, request):
        from trailgrep.enrich import threatintel
        self.asked.append((request.url, dict(request.headers)))
        body = self.pages.get(request.url)
        return threatintel.Response(404) if body is None else threatintel.Response(200, body)


@pytest.fixture
def local(tmp_path):
    """A command line on a data directory whose apps fetch feeds from the stand-in."""
    cli = Cli(tmp_path)
    cli.web = FeedServers({KEV_URL: KEV,
                           LIST_URL: b"198.51.100.7\n198.51.100.0/28\nbad.example.com\n"})
    cli.prepare.append(lambda app: setattr(app.service("connections").clients,
                                           "feed_transport", cli.web))
    return cli


def scripted(tmp_path, *answers):
    transport = Scripted(*answers)
    cli = Cli(tmp_path, transport_factory=lambda url: transport)
    cli.transport = transport
    return cli


def remote(cli, *argv, **options):
    return cli.run(*(argv + ("--api-url", API_URL)), data_dir=False, **options)


def sent(cli):
    return [(call["method"], call["path"]) for call in cli.transport.calls]


def record(out):
    """The `name  value` lines of one resource, as a dict."""
    found = {}
    for line in out.splitlines():
        name, _, value = line.partition("  ")
        found[name.strip()] = value.strip()
    return found


def no_secret(result):
    for secret in SECRETS:
        assert secret not in result.out and secret not in result.err, secret
    return result


# ----------------------------------------------------------------- on a data directory


def test_the_list_is_empty_at_first_and_names_the_built_in_feeds(local):
    empty = local.ok("feeds", "list")
    assert empty.out.startswith("No threat feed yet.") and "--preset cisa_kev" in empty.out
    shown = local.ok("feeds", "list", "--json").json()
    assert shown["items"] == [] and "plain" in shown["types"]
    assert sorted(preset["id"] for preset in shown["presets"]) == \
        ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]

    presets = local.ok("feeds", "list", "--presets")
    lines = presets.out.splitlines()
    assert lines[0].split() == ["PRESET", "WHAT", "EVERY", "ON", "NEEDS", "A", "KEY"]
    assert [line.split()[0] for line in lines[1:4]] == \
        ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]
    assert lines[1].split()[-3:] == ["1d", "no", "no"]
    # The licence and where the publisher states it are printed whole, not cut.
    assert lines[4] == "" and "licence of each feed" in lines[5]
    assert lines[6].split(None, 1) == ["cisa_kev", "CC0 1.0 Universal"]
    assert lines[7].strip().startswith("https://www.cisa.gov/") and "(read on " in lines[7]
    assert "trailgrep feeds add --preset NAME" in presets.err
    listed = local.ok("feeds", "list", "--presets", "--json").json()
    assert [preset["id"] for preset in listed["items"]] == \
        ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]
    assert local.web.asked == [], "listing fetches nothing"


def test_a_built_in_feed_is_added_shown_refreshed_and_removed(local):
    added = local.ok("feeds", "add", "--preset", "cisa_kev", "--every", "12h")
    assert added.out.startswith(
        "Added the feed cisa_kev (CISA Known Exploited Vulnerabilities catalog), fetched "
        "every 12h into the lookup table cisa_kev.")
    assert "Licence: CC0 1.0 Universal." in added.err
    assert "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt" in added.err
    assert {url for url, _ in local.web.asked} == {KEV_URL}

    done = local.ok("feeds", "refresh", "cisa_kev")
    assert done.out.startswith("Refreshed the feed cisa_kev: 2 indicators in the lookup "
                               "table cisa_kev (2 listed,")
    assert local.ok("feeds", "refresh", "cisa_kev", "--json").json()["result"]["total"] == 2

    row = local.ok("feeds", "list").out.splitlines()
    assert row[0].split() == ["NAME", "TYPE", "EVERY", "STATUS", "INDICATORS", "LAST",
                              "REFRESH", "TABLE", "MANAGED", "BY"]
    assert row[1].split() == ["cisa_kev", "json", "12h", "fresh", "2",
                              "2026-12-24T10:00:00Z", "cisa_kev", "api"]
    shown = record(local.ok("feeds", "show", "cisa_kev").out)
    assert shown["status"] == "fresh" and shown["indicators"] == "2 (2 cve)"
    assert shown["credentials"] == "none" and shown["expires"] == "never"
    assert shown["licence"] == "CC0 1.0 Universal"
    assert local.ok("feeds", "show", "cisa_kev", "--json").json()["schedule"]["every"] == "12h"
    assert [preset["enabled"] for preset in
            local.ok("feeds", "list", "--presets", "--json").json()["items"]
            if preset["id"] == "cisa_kev"] == [True]

    tried = local.ok("feeds", "test", "--preset", "cisa_kev")
    assert tried.out.splitlines()[0] == ("The built-in feed cisa_kev can be fetched and "
                                         "parsed: 2 indicators (2 cve). Nothing was saved.")
    assert tried.out.splitlines()[2].split()[:2] == ["CVE-2026-0001", "cve"]

    one_error(local.run("feeds", "add", "--preset", "cisa_kev"), 1,
              "There is already a threat feed named cisa_kev.")
    gone = local.ok("feeds", "remove", "cisa_kev")
    assert gone.out == ("Removed the feed cisa_kev. Its lookup table cisa_kev stays, because "
                        "rules and enrichment steps may read it. `trailgrep lookup rm cisa_kev` "
                        "deletes the table.\n")
    assert "cisa_kev" in local.ok("lookup", "list").out
    one_error(local.run("feeds", "show", "cisa_kev"), 1,
              "There is no threat feed named cisa_kev.", "`trailgrep feeds list` lists them.")
    local.ok("lookup", "rm", "cisa_kev")
    assert "cisa_kev" not in local.ok("lookup", "list").out


def test_a_feed_of_your_own_keeps_its_secrets_from_every_output(local):
    tried = no_secret(local.ok("feeds", "test", "--url", LIST_URL, "--type", "plain"))
    lines = tried.out.splitlines()
    assert lines[0] == ("The feed at https://feeds.example.com/blocklist.txt can be fetched "
                        "and parsed: 3 indicators (1 cidr, 1 domain, 1 ip). Nothing was saved.")
    assert lines[1].split() == ["INDICATOR", "TYPE", "FIRST", "SEEN", "LAST", "SEEN",
                                "CONFIDENCE", "TAGS"]
    assert [line.split()[0] for line in lines[2:]] == \
        ["198.51.100.7", "198.51.100.0/28", "bad.example.com"]
    assert local.ok("feeds", "list", "--json").json()["items"] == [], "a test saves nothing"

    added = no_secret(local.ok(
        "feeds", "add", "blocklist", "--url", LIST_URL, "--type", "plain",
        "--title", "Partner blocklist", "--every", "30m", "--expire-after", "never",
        "--username", "feeds", "--password", "--token", "--secret-header", "X-Org",
        "--header", "Accept: text/plain",
        stdin="pw-secret-9\ntok-secret-abcdef\norg-secret-42\n"))
    assert added.out == ("Added the feed blocklist (Partner blocklist), fetched every 30m "
                         "into the lookup table blocklist. The first fetch found 3 "
                         "indicators (1 cidr, 1 domain, 1 ip).\n")
    assert added.err == "", "a feed of your own has no licence to print"
    # The stand-in was asked with what was typed: the secrets reached the feed's server.
    url, headers = local.web.asked[-1]
    assert url == LIST_URL and headers["X-Org"] == "org-secret-42"
    assert headers["Accept"] == "text/plain"
    assert headers["Authorization"].startswith(("Bearer tok-secret-abcdef", "Basic "))

    shown = no_secret(local.ok("feeds", "show", "blocklist"))
    assert "url           https://feeds.example.com/blocklist.txt\n" in shown.out
    assert ("credentials   a key or a user name in the URL, a password, a bearer token, the "
            "header X-Org\n") in shown.out
    assert "expires       never\n" in shown.out
    assert "last change   3 added, 0 updated, 0 removed, 3 listed, at 2026-12-24T10:00:00Z\n" \
        in shown.out
    as_json = no_secret(local.ok("feeds", "show", "blocklist", "--json")).json()
    assert as_json["headers"] == {"X-Org": "***", "Accept": "text/plain"}
    assert as_json["has_password"] is True and as_json["expire_after_seconds"] is None
    no_secret(local.ok("feeds", "list", "--json"))

    assert no_secret(local.ok("feeds", "test", "blocklist")).out.startswith(
        "The feed blocklist can be fetched and parsed: 3 indicators")

    # The feed's server stops answering: the refresh fails, the table stays.
    local.web.pages.pop(LIST_URL)
    failed = no_secret(local.run("feeds", "refresh", "blocklist"))
    line = one_error(failed, 1, "The feed blocklist could not be fetched:", "404",
                     "Its lookup table is as it was.")
    assert "feed blocklist: " not in line, "the reason does not name the feed twice"
    assert failed.out == ""
    as_json = no_secret(local.run("feeds", "refresh", "blocklist", "--json"))
    assert as_json.code == 1 and as_json.json()["ok"] is False
    assert as_json.json()["feed"]["indicators"]["total"] == 3
    one_error(no_secret(local.run("feeds", "test", "blocklist")), 1,
              "The feed blocklist could not be fetched or parsed:", "Nothing was saved.")

    gone = local.ok("feeds", "remove", "blocklist", "--json").json()
    assert gone == {"deleted": True, "id": "blocklist", "table": "blocklist",
                    "table_kept": True}


def test_a_feed_whose_first_fetch_fails_is_saved_and_the_command_fails(local):
    result = local.run("feeds", "add", "other", "--url",
                       "https://feeds.example.com/other.txt", "--type", "plain")
    assert result.out == "Added the feed other, fetched every 1h into the lookup table other.\n"
    one_error(result, 1, "The feed other is saved but its first fetch failed:", "404",
              "`trailgrep feeds refresh other` tries now",
              "`trailgrep feeds remove other` takes the feed out.")
    assert [feed["id"] for feed in local.ok("feeds", "list", "--json").json()["items"]] == \
        ["other"]
    assert local.ok("feeds", "remove", "other").out == \
        "Removed the feed other. It had written no lookup table.\n"

    one_error(local.run("feeds", "test", "--url", "https://feeds.example.com/gone.txt",
                        "--type", "plain"), 1,
              "The feed at https://feeds.example.com/gone.txt could not be fetched or "
              "parsed:", "404", "Nothing was saved.")
    one_error(local.run("feeds", "add", "--preset", "no_such_feed"), 1,
              "There is no built-in feed named no_such_feed.")
    # Where a feed may be fetched from is the server's rule; the command names its option.
    for url in ("http://feeds.example.com/a.txt", "https://localhost/a.txt"):
        refusal = local.run("feeds", "add", "inside", "--url", url, "--type", "plain")
        assert refusal.code == 1 and refusal.out == ""
    assert local.ok("feeds", "list", "--json").json()["items"] == []
    assert all(url.startswith("https://feeds.example.com/") for url, _ in local.web.asked)


# -------------------------------------------------------------- against a scripted server


def test_add_sends_a_preset_with_its_schedule_or_a_whole_definition(tmp_path):
    preset = dict(FEED, id="tor_exit_nodes", title="Tor Project: exit relay addresses",
                  table="tor_exit_nodes", licence="CC0 (Tor Metrics)", status="never_fetched",
                  terms_url="https://metrics.torproject.org/about.html",
                  schedule={"interval_seconds": 7200, "every": "2h", "next_refresh_at": None})
    cli = scripted(tmp_path, (201, preset), (201, FEED))
    added = remote(cli, "feeds", "add", "--preset", "tor_exit_nodes", "--every", "2h",
                   "--expire-after", "never", "--max-age", "90d")
    assert added.code == 0 and added.out.startswith(
        "Added the feed tor_exit_nodes (Tor Project: exit relay addresses), fetched every "
        "2h into the lookup table tor_exit_nodes.")
    assert "The first fetch" not in added.out
    notes = added.err.splitlines()
    assert "Licence: CC0 (Tor Metrics)." in notes[0]
    assert "https://metrics.torproject.org/about.html" in notes[0]
    assert "`trailgrep feeds refresh tor_exit_nodes` fetches it now" in notes[1]
    call = cli.transport.calls[-1]
    assert (call["method"], call["path"]) == ("POST", "/v1/threat-feeds")
    assert call["body"] == {"preset": "tor_exit_nodes", "interval_seconds": 7200,
                            "expire_after_seconds": None, "max_age_seconds": 7776000}

    remote(cli, "feeds", "add", "blocklist", "--url", "https://taxii.example.com/api1/",
           "--type", "taxii", "--title", "Partner blocklist", "--table", "partner_iocs",
           "--option", "collection=indicators", "--option", "page_size=500",
           "--option", 'type_map={"ipv4": "ip"}', "--every", "900",
           "--header", "Accept: application/taxii+json;version=2.1",
           "--username", "feeds", "--password", "--token", "--secret-header", "X-Org",
           "--allow-http", "--allow-private",
           stdin="pw-secret-9\ntok-secret-abcdef\norg-secret-42\n")
    assert cli.transport.calls[-1]["body"] == {
        "name": "blocklist", "url": "https://taxii.example.com/api1/", "type": "taxii",
        "title": "Partner blocklist", "table": "partner_iocs", "interval_seconds": 900,
        "options": {"collection": "indicators", "page_size": 500, "type_map": {"ipv4": "ip"}},
        "headers": {"Accept": "application/taxii+json;version=2.1", "X-Org": "org-secret-42"},
        "username": "feeds", "password": "pw-secret-9", "bearer_token": "tok-secret-abcdef",
        "allow_http": True, "allow_private": True}


def test_a_failed_first_fetch_and_a_refused_change_are_exit_status_one(tmp_path):
    failing = dict(FEED, status="failed", last_refresh={"at": None}, last_change=None,
                   indicators={"total": 0, "by_kind": {}},
                   last_error={"at": "2026-12-24T10:00:00Z",
                               "message": "feed blocklist: https://feeds.example.com/"
                                          "blocklist.txt answered HTTP 503"})
    cli = scripted(tmp_path, (201, failing), (200, {"items": [failing], "presets": [],
                                                    "types": []}), (200, failing))
    added = remote(cli, "feeds", "add", "blocklist", "--url",
                   "https://feeds.example.com/blocklist.txt", "--type", "plain", "--json")
    assert added.json()["status"] == "failed"
    one_error(added, 1, "The feed blocklist is saved but its first fetch failed: "
                        "https://feeds.example.com/blocklist.txt answered HTTP 503. The "
                        "server tries again when the feed is due.")
    listed = remote(cli, "feeds", "list")
    assert listed.code == 0 and listed.out.splitlines()[1].split()[3] == "failed"
    assert listed.err == ("note: blocklist is failed: feed blocklist: https://feeds.example"
                          ".com/blocklist.txt answered HTTP 503\n")
    shown = remote(cli, "feeds", "show", "blocklist")
    assert ("last error    feed blocklist: https://feeds.example.com/blocklist.txt answered "
            "HTTP 503 (at 2026-12-24T10:00:00Z)\n") in shown.out

    read_only = (409, {"error": {
        "code": "managed_by_configuration",
        "message": "The feed partner comes from the server's configuration (the "
                   "threat_feeds setting), so it is changed there. The API changes the "
                   "feeds it made."}})
    cli = scripted(tmp_path, read_only)
    one_error(remote(cli, "feeds", "remove", "partner"), 1,
              "The feed partner comes from the server's configuration")
    assert sent(cli) == [("DELETE", "/v1/threat-feeds/partner")]

    for message, option in (
            ("Feed x: 'url' uses plain http, which anyone on the way can change; use "
             "https, or add allow_http: true to the feed to fetch it anyway.",
             "add --allow-http to the command"),
            ("The feed's URL cannot be used. The URL names a local or internal host; set "
             "allow_private on the feed to permit it.", "pass --allow-private"),
            ("There is no threat feed named x. GET /v1/threat-feeds lists them.",
             "`trailgrep feeds list` lists them.")):
        cli = scripted(tmp_path, (400, {"error": {"code": "invalid_request",
                                                  "message": message}}))
        line = one_error(remote(cli, "feeds", "add", "x", "--url",
                                "https://feeds.example.com/x", "--type", "plain"), 1, option)
        assert "allow_http: true" not in line and "GET /v1" not in line

    refused(denied_cli(tmp_path), "feeds", "list")
    refused(denied_cli(tmp_path), "feeds", "refresh", "blocklist")


def test_refresh_says_what_changed_and_fails_when_the_fetch_did(tmp_path):
    cli = scripted(tmp_path, (200, {"ok": True, "result": RESULT, "error": None, "feed": FEED}),
                   (200, {"ok": True, "error": None, "feed": FEED,
                          "result": dict(RESULT, not_modified=True, changed=False)}),
                   (200, {"ok": False, "result": None, "feed": FEED,
                          "error": "feed blocklist: the feed's server closed the "
                                   "connection."}),
                   (409, {"error": {"code": "refresh_running",
                                    "message": "Another refresh is still running. Try "
                                               "again in a moment."}}))
    assert remote(cli, "feeds", "refresh", "blocklist").out == (
        "Refreshed the feed blocklist: 4 indicators in the lookup table blocklist "
        "(4 listed, 1 added, 3 updated, 2 expired).\n")
    assert remote(cli, "feeds", "refresh", "blocklist").out == (
        "The feed blocklist has not changed since the last fetch: 4 indicators in the "
        "lookup table blocklist.\n")
    failed = remote(cli, "feeds", "refresh", "blocklist")
    one_error(failed, 1, "The feed blocklist could not be fetched: the feed's server "
                         "closed the connection. Its lookup table is as it was.")
    one_error(remote(cli, "feeds", "refresh", "blocklist"), 1,
              "Another refresh is still running.")
    assert sent(cli) == [("POST", "/v1/threat-feeds/blocklist/refresh")] * 4
    assert all(call["body"] is None for call in cli.transport.calls)


def test_test_sends_a_saved_feed_a_preset_or_a_draft(tmp_path):
    cli = scripted(tmp_path, (200, TRIED))
    saved = remote(cli, "feeds", "test", "blocklist")
    assert saved.out.splitlines()[0] == ("The feed blocklist can be fetched and parsed: 25 "
                                         "indicators (25 ip). Nothing was saved.")
    assert saved.err == "note: Showing the first 1 of 25 indicators.\n"
    assert cli.transport.calls[-1]["body"] == {"id": "blocklist"}
    remote(cli, "feeds", "test", "blocklist", "--url", "https://feeds.example.com/v2.txt",
           "--token", stdin="tok-secret-abcdef\n")
    assert cli.transport.calls[-1]["body"] == {
        "id": "blocklist", "url": "https://feeds.example.com/v2.txt",
        "bearer_token": "tok-secret-abcdef"}
    remote(cli, "feeds", "test", "--preset", "feodo_tracker")
    assert cli.transport.calls[-1]["body"] == {"preset": "feodo_tracker"}
    draft = remote(cli, "feeds", "test", "--url",
                   "https://reader:pw-secret-9@feeds.example.com/list.csv?key=EXAMPLEKEY",
                   "--type", "csv", "--option", 'mapping={"indicator": "ip"}')
    assert draft.out.startswith("The feed at https://feeds.example.com/list.csv can be")
    no_secret(draft)
    assert cli.transport.calls[-1]["body"] == {
        "url": "https://reader:pw-secret-9@feeds.example.com/list.csv?key=EXAMPLEKEY",
        "type": "csv", "options": {"mapping": {"indicator": "ip"}}}
    assert remote(cli, "feeds", "test", "blocklist", "--json").json() == TRIED
    assert {(call["method"], call["path"]) for call in cli.transport.calls} == \
        {("POST", "/v1/threat-feeds/test")}

    cli = scripted(tmp_path, (200, {"ok": False, "error": "Feed test: line 1 is not an "
                                    "indicator.", "indicators": [], "shown": 0,
                                    "counts": {"total": 0, "listed": 0, "by_kind": {}}}))
    failed = remote(cli, "feeds", "test", "--preset", "cisa_kev", "--json")
    assert failed.json()["ok"] is False
    one_error(failed, 1, "The built-in feed cisa_kev could not be fetched or parsed: line "
                         "1 is not an indicator. Nothing was saved.")


@pytest.mark.parametrize("argv, fragments", [
    (["add"], ["Name the feed", "--preset cisa_kev"]),
    (["add", "x"], ["needs --url and --type"]),
    (["add", "x", "--url", "https://feeds.example.com/x"], ["needs --type"]),
    (["add", "x", "--preset", "cisa_kev"], ["keeps its own name"]),
    (["add", "--preset", "cisa_kev", "--url", "https://feeds.example.com/x"],
     ["takes only its schedule", "not --url"]),
    (["add", "--preset", "cisa_kev", "--token"], ["takes only its schedule", "not --token"]),
    (["add", "--preset", "cisa_kev", "--every", "soon"], ["--every", "not a duration"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain",
      "--expire-after", "0"], ["--expire-after", "not a duration"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain",
      "--header", "Accept"], ["--header takes"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain",
      "--option", "collection"], ["--option takes NAME=VALUE"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain",
      "--secret-header", "X-Org: org-secret-42"], ["--secret-header takes the name"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain",
      "--password"], ["--password goes with --username"]),
    (["add", "x", "--url", "https://feeds.example.com/x", "--type", "plain", "--token"],
     ["Bearer token for the feed was not given"]),
    (["test"], ["Say which feed to test"]),
    (["test", "--type", "plain"], ["Say which feed to test"]),
    (["test", "blocklist", "--preset", "cisa_kev"], ["keeps its own name"]),
    (["test", "--preset", "cisa_kev", "--every", "1h"], ["--every has no meaning"]),
])
def test_what_cannot_be_sent_is_a_usage_error_before_anything_is_asked(tmp_path, argv,
                                                                       fragments):
    cli = scripted(tmp_path, (200, {}))
    result = remote(cli, "feeds", *argv)
    one_error(result, 2, *fragments)
    assert result.out == "" and cli.transport.calls == []
    assert "org-secret-42" not in result.err
