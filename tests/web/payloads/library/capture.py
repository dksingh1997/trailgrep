"""Capture what the real saved-query and lookup-table handlers answer.

    /usr/bin/python3 tests/web/payloads/library/capture.py

A `FakeApp` with the query and lookup services. Each handler the Library page uses is
called once; the answers are written next to this file and the page tests load them.
No socket, synthetic data only.
"""

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import lookups, query, saved  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.lookups import service as lookups_service  # noqa: E402

NOW = 1798106700.0   # 2026-12-24T10:05:00Z
CSV = {"Content-Type": "text/csv"}
ASSETS = (b"ip,owner,team\n"
          b"198.51.100.7,ana,web\n"
          b"198.51.100.0/24,ben,platform\n"
          b"203.0.113.0/24,chi,data\n")
FEED = (b"indicator,type,source,confidence,first_listed_at\n"
        b"203.0.113.9,scanner,example,80,2026-12-01\n"
        b"203.0.113.128/25,proxy,example,60,2026-12-10\n")
ASSETS_V2 = (b"ip,owner,team\n"
             b"198.51.100.7,dee,web\n"
             b"203.0.113.0/25,eli,data\n")


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def main():
    app = FakeApp(tempfile.mkdtemp(prefix="trailgrep-capture-"), now=lambda: NOW)
    app.services["lookups"] = lookups_service.create(app)
    router = Router()
    for module in (query, saved, lookups):
        module.register(router)
    app.engine.add("main", [{"_time": "2026-12-24T09:%02d:00Z" % minute, "_type": "aws:cloudtrail",
                             "_id": "e%02d" % minute, "eventName": "ConsoleLogin",
                             "sourceIPAddress": "198.51.100.7"} for minute in range(5)])
    users = {}

    def user(role, name=None):
        name = name or "%s-user" % role
        if name not in users:
            record = app.auth.create_user(name, roles=[role])
            users[name] = Principal("user", user_id=record.id, username=name)
        return users[name]

    def send(method, url, body=None, role="admin", name=None, **options):
        if isinstance(body, bytes):                     # sent as it is (CSV), not as JSON
            return call(app, router, method, url, None, principal=user(role, name), body=body, **options)
        return call(app, router, method, url, body, principal=user(role, name), **options)

    def ask(method, url, body=None, role="admin", status=None, name=None, **options):
        response = send(method, url, body, role, name, **options)
        found = response.json_body()
        if status is not None:
            assert response.status == status, (method, url, response.status, found)
        else:
            assert response.status < 300, (method, url, response.status, found)
        return found

    # --- saved queries -------------------------------------------------------------
    save("saved_empty", ask("GET", "/v1/saved-queries"))
    logins = ask("POST", "/v1/saved-queries", {
        "name": "Console logins by address", "description": "Who signed in to the console, and from where.",
        "query": "eventName=ConsoleLogin | stats count() by sourceIPAddress", "start": "-24h", "end": "now",
        "tags": ["aws"], "sharing": "workspace"}, role="analyst", status=201)
    save("saved_created", logins)
    ask("POST", "/v1/saved-queries", {"name": "Server errors", "query": "status>=500", "start": "-7d", "end": "now"},
        role="analyst", status=201)
    ask("POST", "/v1/saved-queries", {"name": "My private look", "query": "eventName=AssumeRole"},
        role="analyst", name="other-analyst", status=201)
    save("saved", ask("GET", "/v1/saved-queries", role="analyst"))
    save("saved_mine", ask("GET", "/v1/saved-queries?mine=true", role="analyst"))
    save("saved_search", ask("GET", "/v1/saved-queries?q=console", role="analyst"))
    save("saved_as_reader", ask("GET", "/v1/saved-queries", role="reader"))
    url = "/v1/saved-queries/" + logins["id"]
    save("saved_one", ask("GET", url, role="analyst"))
    save("saved_updated", ask("PUT", url, dict(logins, name="Console logins by source address", sharing="private"),
                              role="analyst"))
    save("saved_invalid", ask("POST", "/v1/saved-queries", {"name": "", "query": "a=b"}, role="analyst", status=400))
    save("saved_bad_query", send("POST", "/v1/saved-queries", {"name": "Broken", "query": "a= | where"},
                                 role="analyst").json_body())
    save("saved_change_forbidden", send("PUT", url, dict(logins, name="Mine now"), role="analyst",
                                        name="other-analyst").json_body())
    save("saved_write_forbidden", ask("POST", "/v1/saved-queries", {"name": "x", "query": "a=b"}, role="reader",
                                      status=403))
    save("saved_forbidden", ask("GET", "/v1/saved-queries", role="ingest", status=403))
    save("saved_not_found", ask("GET", "/v1/saved-queries/sq_missing", role="analyst", status=404))
    save("saved_deleted", ask("DELETE", url, role="analyst"))

    # --- lookup tables -------------------------------------------------------------
    save("tables_builtin_only", ask("GET", "/v1/lookup-tables"))
    made = ask("PUT", "/v1/lookup-tables/assets?key_column=ip&key_type=cidr&description=Who+owns+each+address+range",
               body=ASSETS, headers=CSV, status=201)
    save("table_created", made)
    save("table_created_from_json", ask("POST", "/v1/lookup-tables", {
        "name": "vip_users", "key_column": "user", "key_type": "ci", "description": "People whose accounts get extra attention.",
        "csv": "user,department\nana@example.com,finance\nben@example.com,security\n"}, status=201))
    save("tables", ask("GET", "/v1/lookup-tables"))
    save("tables_uploaded", ask("GET", "/v1/lookup-tables?builtin=false"))
    save("table", ask("GET", "/v1/lookup-tables/assets?references=true"))
    save("rows", ask("GET", "/v1/lookup-tables/assets/rows?limit=2"))
    save("rows_page2", ask("GET", "/v1/lookup-tables/assets/rows?limit=2&offset=2"))
    save("rows_search", ask("GET", "/v1/lookup-tables/assets/rows?q=platform"))
    save("table_replaced", ask("PUT", "/v1/lookup-tables/assets", body=ASSETS_V2, headers=CSV))
    save("rows_appended", ask("POST", "/v1/lookup-tables/assets/rows", {"rows": [{"ip": "203.0.113.200", "owner": "fay", "team": "data"}]}))
    save("table_patched", ask("PATCH", "/v1/lookup-tables/assets", {"description": "Owners of address ranges."}))
    save("table_rolled_back", ask("POST", "/v1/lookup-tables/assets/rollback"))
    builtin = [item for item in ask("GET", "/v1/lookup-tables")["items"] if item.get("builtin")]
    if builtin:
        save("table_builtin", ask("GET", "/v1/lookup-tables/%s?references=true" % builtin[0]["name"]))
        save("rows_builtin", ask("GET", "/v1/lookup-tables/%s/rows?limit=5" % builtin[0]["name"]))

    # A rule that uses the table: it shows under "where it is used", and blocks a delete.
    app.store.create("rules", {"id": "net.unowned-address", "name": "Traffic from an address nobody owns",
                               "severity": "low", "status": "staging",
                               "query": "ecs.source.ip:* | lookup assets ip=ecs.source.ip | where isnull(owner)"},
                     id="net.unowned-address")
    save("table_with_references", ask("GET", "/v1/lookup-tables/assets?references=true"))
    save("table_in_use", send("DELETE", "/v1/lookup-tables/assets").json_body())
    save("table_bad_csv", send("PUT", "/v1/lookup-tables/broken?key_column=nope", body=ASSETS, headers=CSV).json_body())
    save("table_name_taken", send("POST", "/v1/lookup-tables?name=assets", body=ASSETS, headers=CSV).json_body())
    save("table_bad_name", send("PUT", "/v1/lookup-tables/Bad%20Name", body=ASSETS, headers=CSV).json_body())
    save("table_not_found", ask("GET", "/v1/lookup-tables/missing", status=404))
    save("tables_forbidden", ask("GET", "/v1/lookup-tables", role="ingest", status=403))
    save("table_write_forbidden", send("PUT", "/v1/lookup-tables/assets", body=ASSETS, headers=CSV,
                                       role="analyst").json_body())
    save("table_deleted", ask("DELETE", "/v1/lookup-tables/vip_users"))

    # --- feeds: tables fetched from a URL on a schedule ------------------------------
    # The service never opens a connection itself; it calls a transport. This one
    # answers from memory, so nothing here touches the network.
    from trailgrep.lookups import refresh as refreshing
    feed = {"fail": False}

    def transport(request):
        if feed["fail"]:
            return refreshing.Response(500, b"busy")
        return refreshing.Response(200, FEED, {"Content-Type": "text/csv"})

    app.services["lookups"].transport = transport
    config = {"url": "https://feeds.example.com/indicators.csv", "every": "6h", "format": "csv"}
    save("feed_created", ask("POST", "/v1/lookup-tables", {
        "name": "intel_example", "key_column": "indicator", "key_type": "cidr",
        "description": "Addresses an example feed lists as scanners.", "refresh": config}, status=201))
    save("feed_refreshed", ask("POST", "/v1/lookup-tables/intel_example/refresh"))
    save("tables_with_feed", ask("GET", "/v1/lookup-tables?builtin=false"))
    feed["fail"] = True
    save("feed_refresh_failed", send("POST", "/v1/lookup-tables/intel_example/refresh").json_body())
    save("feed_failed", ask("GET", "/v1/lookup-tables/intel_example?references=true"))
    save("feed_bad_url", send("POST", "/v1/lookup-tables", {
        "name": "intel_plain", "refresh": {"url": "http://feeds.example.com/indicators.csv"}}).json_body())
    save("feed_bad_every", send("POST", "/v1/lookup-tables", {
        "name": "intel_fast", "refresh": {"url": "https://feeds.example.com/indicators.csv", "every": "1m"}}).json_body())
    save("feed_no_url", send("POST", "/v1/lookup-tables/assets/refresh").json_body())
    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
