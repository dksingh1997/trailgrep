"""Capture what the threat-feed handlers answer, for the Library page tests.

    /usr/bin/python3 tests/web/payloads/library/capture_threatfeeds.py

A `FakeApp` with the connections service, whose routes hold /v1/threat-feeds. Each
handler the Threat feeds tab uses is called and its JSON is written next to this file as
threat_*.json; capture.py beside it writes the other files and is left alone. The feeds'
servers are a stand-in that answers from memory, so nothing opens a socket. An error
answer is saved with its HTTP status: {"status", "body"}.

tests/web/web_pages_library_threatfeeds.test.mjs loads these files. Run it again after
the server changes.
"""

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import connections as connection_routes  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.connections import Clients, ConnectionsService  # noqa: E402
from trailgrep.enrich import threatintel  # noqa: E402

NOW = 1797768000.0   # 2026-12-20T12:00:00Z
FEEDS = threatintel.FEEDS
KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", "vendorProject": "Example",
     "product": "Widget", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-0002", "dateAdded": "2026-12-10", "vendorProject": "Example",
     "product": "Gadget", "knownRansomwareCampaignUse": "Known"}]}).encode("utf-8")
LIST_URL = "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY-0123456789"
LIST = b"198.51.100.7\n198.51.100.0/28\nbad.example.com\n"
MINE = {"name": "blocklist", "title": "Partner blocklist", "type": "plain", "url": LIST_URL,
        "interval_seconds": 1800, "bearer_token": "tok-secret-abcdef",
        "headers": {"X-Org": "org-secret-42", "Accept": "text/plain"}}
SECRETS = ("EXAMPLEKEY-0123456789", "tok-secret-abcdef", "org-secret-42")


class Clock(object):
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now


class Web(object):
    """Stands in for the feeds' servers: bodies by URL."""

    def __init__(self, pages):
        self.pages = dict(pages)

    def __call__(self, request):
        body = self.pages.get(request.url)
        return threatintel.Response(404) if body is None else threatintel.Response(200, body)


def main():
    tmp = tempfile.mkdtemp(prefix="trailgrep-capture-threat-feeds-")
    clock = Clock()
    app = FakeApp(os.path.join(tmp, "data"), now=clock,
                  config={"public_url": "https://trailgrep.example.com"})
    os.makedirs(app.data_dir, exist_ok=True)
    svc = ConnectionsService(app, clients=Clients(app.config, clock=clock,
                                                  sleep=lambda seconds: None))
    app.services["connections"] = svc
    web = Web({FEEDS["cisa_kev"].url: KEV, LIST_URL: LIST})
    svc.clients.feed_transport = web
    router = Router()
    connection_routes.register(router)
    written = []

    def ask(method, url, body=None, **options):
        return call(app, router, method, url, body, **options)

    def save(name, response, expect):
        payload = response.json_body()
        if response.status != expect:
            raise SystemExit("%s: expected HTTP %s, got %s: %s"
                             % (name, expect, response.status, json.dumps(payload)[:600]))
        text = json.dumps(payload if expect < 400 else {"status": response.status,
                                                         "body": payload},
                          indent=1, sort_keys=True, ensure_ascii=False)
        for secret in SECRETS:
            if secret in text:
                raise SystemExit("%s holds a secret the server should not answer" % name)
        with open(os.path.join(HERE, "threat_" + name + ".json"), "w", encoding="utf-8") as out:
            out.write(text.replace(tmp, "/var/lib/trailgrep") + "\n")
        written.append("threat_" + name)
        return payload

    # Nothing yet: the list offers the three presets.
    save("feeds_empty", ask("GET", "/v1/threat-feeds"), 200)

    # A draft is fetched and parsed, and what cannot be a feed is refused with its field.
    save("test_ok", ask("POST", "/v1/threat-feeds/test", MINE), 200)
    save("test_failed", ask("POST", "/v1/threat-feeds/test",
                            dict(MINE, url="https://feeds.example.com/gone.txt")), 200)
    save("error_url", ask("POST", "/v1/threat-feeds", {
        "name": "inside", "type": "plain", "url": "https://10.1.2.3/list.txt"}), 400)
    save("error_test_url", ask("POST", "/v1/threat-feeds/test", {
        "type": "plain", "url": "https://10.1.2.3/list.txt"}), 400)
    save("error_csv_mapping", ask("POST", "/v1/threat-feeds", {
        "name": "columns", "type": "csv", "url": "https://feeds.example.com/list.csv"}), 400)
    save("error_header", ask("POST", "/v1/threat-feeds", dict(
        MINE, name="masked", headers={"X-Org": "***"})), 400)

    # A preset and a feed of your own, each with its first fetch.
    save("preset_created", ask("POST", "/v1/threat-feeds", {"preset": "cisa_kev"}), 201)
    save("error_preset_taken", ask("POST", "/v1/threat-feeds", {"preset": "cisa_kev"}), 409)
    save("created", ask("POST", "/v1/threat-feeds", MINE), 201)
    save("error_name_taken", ask("POST", "/v1/threat-feeds", MINE), 409)
    save("error_table_taken", ask("POST", "/v1/threat-feeds", dict(
        MINE, name="second", table="blocklist")), 409)
    save("refreshed_preset", ask("POST", "/v1/threat-feeds/cisa_kev/refresh"), 200)
    save("refreshed", ask("POST", "/v1/threat-feeds/blocklist/refresh"), 200)
    save("feed", ask("GET", "/v1/threat-feeds/blocklist"), 200)
    save("updated", ask("PUT", "/v1/threat-feeds/blocklist", {
        "title": "Partner blocklist, hourly", "interval_seconds": 3600}), 200)
    save("preset_updated", ask("PUT", "/v1/threat-feeds/cisa_kev",
                               {"interval_seconds": 43200}), 200)
    save("error_preset_field", ask("PUT", "/v1/threat-feeds/cisa_kev",
                                   {"url": "https://feeds.example.com/x"}), 400)

    # The publisher's server stops answering: the refresh says why and changes nothing.
    web.pages.pop(LIST_URL)
    save("refresh_failed", ask("POST", "/v1/threat-feeds/blocklist/refresh"), 200)

    # Two feeds named by the server's configuration, one of which cannot be used.
    app.config["threat_feeds"] = ["tor_exit_nodes",
                                  {"name": "legacy", "url": "ftp://feeds.example.com/x",
                                   "format": "plain"}]
    save("feeds", ask("GET", "/v1/threat-feeds"), 200)
    save("error_managed", ask("PUT", "/v1/threat-feeds/tor_exit_nodes",
                              {"interval_seconds": 7200}), 409)
    save("error_not_found", ask("GET", "/v1/threat-feeds/nothing"), 404)

    # Roles: a reader lists, an ingest key does not; a detection engineer may not open
    # the server's own network.
    users = {}

    def user(role):
        if role not in users:
            record = app.auth.create_user("%s-user" % role, roles=[role])
            users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return users[role]

    save("feeds_as_reader", ask("GET", "/v1/threat-feeds", principal=user("reader")), 200)
    save("error_forbidden", ask("GET", "/v1/threat-feeds", principal=user("ingest")), 403)
    save("error_write_forbidden", ask("POST", "/v1/threat-feeds", {"preset": "feodo_tracker"},
                                      principal=user("reader")), 403)
    save("error_private", ask("POST", "/v1/threat-feeds", {
        "name": "inside", "type": "plain", "url": "https://10.1.2.3/list.txt",
        "allow_private": True}, principal=user("detection_engineer")), 403)

    save("deleted", ask("DELETE", "/v1/threat-feeds/blocklist"), 200)
    print("wrote %d files to %s" % (len(written), HERE))
    for name in written:
        print("  " + name + ".json")


if __name__ == "__main__":
    main()
