"""The client through `LocalTransport`: the real router, store and services on a temp
folder with the fake engine. No server and no socket."""

import pytest

from trailgrep.auth import Principal
from trailgrep.sdk import ApiError, Client, LocalTransport

from sdk_testlib import make_app

PASSWORD = "walnut-tram-Signal-88"

RULE = """\
id: test.team-a-seen
name: Team a was seen
severity: low
status: staging
query: team=a
window: 15m
every: 5m
"""


@pytest.fixture
def app(tmp_path):
    made = make_app(tmp_path)
    yield made
    made.close()


@pytest.fixture
def client(app):
    return Client(transport=LocalTransport(app))


def test_status_and_identity(client):
    assert client.healthz()["status"] == "ok"
    assert client.status()["engine"]["status"] == "ok"
    me = client.me()
    assert me["user"]["type"] == "system"


def test_query_returns_rows_from_the_engine(client):
    events = client.query("team=a", start="-1h", limit=10)
    assert len(events) == 3 and not events.is_table
    assert {event["team"] for event in events} == {"a"}
    table = client.query("* | stats count() by team | sort team", start="-1h")
    assert table == [{"team": "a", "count": 3}, {"team": "b", "count": 3}]
    assert table.columns == ["team", "count"]


def test_a_bad_query_raises_with_the_position(client):
    with pytest.raises(ApiError) as caught:
        client.query("team=")
    assert caught.value.status == 400
    assert caught.value.code == "invalid_query"
    assert caught.value.position == 5


def test_query_iter_pages_a_background_job(client):
    rows = list(client.query_iter("team=b", start="-1h", page_size=2, poll=0.01))
    assert len(rows) == 3 and {row["team"] for row in rows} == {"b"}


def test_query_iter_says_when_a_job_holds_fewer_rows_than_match(client):
    whole = client.query_iter("team=b", start="-1h", poll=0.01)
    assert len(list(whole)) == 3 and whole.more is False
    first = client.query_iter("team=b", start="-1h", max_rows=2, poll=0.01)
    assert len(list(first)) == 2                 # the caller asked for two: no error
    assert first.more is True and first.notes


def test_audit_iter_reads_through_a_second_that_holds_more_events_than_a_page(client, app):
    app.engine.add("audit", [
        {"_time": "2026-12-24T09:50:00.%03d000Z" % (number + 1),
         "event_id": "aud_probe_%05d" % number, "action": "probe.make", "outcome": "success",
         "actor": {"id": "usr_probe", "name": "probe@example.com", "type": "user"}}
        for number in range(120)])
    wanted = ["aud_probe_%05d" % number for number in range(119, -1, -1)]
    read = [item["id"] for item in client.audit.iter(action="probe.*", page_size=50)]
    assert read == wanted
    some = [item["id"] for item in client.audit.iter(action="probe.*", page_size=50, limit=70)]
    assert some == wanted[:70]
    page = client.audit.list(action="probe.*", limit=50)
    assert page["truncated"] is True
    after = client.audit.list(action="probe.*", limit=50, cursor=page["next"])
    assert after["items"][0]["id"] == wanted[50]


def test_indexes_create_describe_fields_delete(client, app):
    made = client.indexes.create("cloudtrail", profile="lean", retention_days=30)
    assert made["name"] == "cloudtrail" and made["profile"] == "lean"
    assert app.engine.index_exists("cloudtrail")
    assert [item["name"] for item in client.indexes.iter()] == ["cloudtrail", "main"]
    assert client.indexes.get("main")["events"] == 6
    fields = client.indexes.fields("main", start="-1h")
    assert "team" in [field["name"] for field in fields["fields"]]
    assert client.indexes.delete("cloudtrail") == {"deleted": True, "name": "cloudtrail"}
    with pytest.raises(ApiError) as caught:
        client.indexes.get("cloudtrail")
    assert caught.value.status == 404


def test_users_keys_and_roles(client):
    user = client.users.create("ana@example.com", password=PASSWORD, roles=["analyst"])
    assert user["roles"] == ["analyst"]
    key = client.keys.create("ana-script", roles=["analyst"], user_id=user["id"])
    assert key["key"].startswith("tgk_") and key["roles"] == ["analyst"]
    assert [item["name"] for item in client.keys.iter()] == ["ana-script"]
    changed = client.users.set_roles(user["id"], ["analyst", "detection_engineer"])
    assert changed["roles"] == ["analyst", "detection_engineer"]
    assert client.keys.revoke(key["id"]) == {"deleted": True, "id": key["id"]}
    assert "admin" in [role["name"] for role in client.roles.list()["items"]]
    with pytest.raises(ApiError) as caught:
        client.users.create("bo@example.com", password="short")
    assert caught.value.status == 400


def test_rules_lifecycle(client):
    made = client.rules.create(RULE)
    assert made["id"] == "test.team-a-seen" and made["status"] == "staging"
    assert client.rules.validate(RULE)["valid"] is True
    assert [rule["id"] for rule in client.rules.iter()] == ["test.team-a-seen"]
    promoted = client.rules.promote("test.team-a-seen")
    assert promoted["status"] == "active"
    report = client.rules.backtest("test.team-a-seen", start="-1h", end="now")
    assert "days" in report
    assert client.rules.delete("test.team-a-seen")["deleted"] is True


def test_lookup_tables(client):
    saved = client.lookups.put("hunt_iocs", data="ip,note\n198.51.100.9,scanner\n",
                               format="csv")
    assert saved["name"] == "hunt_iocs" and saved["rows"] == 1
    assert client.lookups.rows("hunt_iocs")["items"] == [{"ip": "198.51.100.9",
                                                          "note": "scanner"}]
    names = [table["name"] for table in client.lookups.iter(builtin=False)]
    assert names == ["hunt_iocs"]
    client.lookups.delete("hunt_iocs")
    with pytest.raises(ApiError) as caught:
        client.lookups.get("hunt_iocs")
    assert caught.value.status == 404


def test_a_successful_write_is_audited(client, app):
    client.indexes.create("cloudtrail")
    actions = [event["action"] for event in app.store.drain_audit(limit=500)]
    assert "index.create" in actions


def test_the_principal_decides_what_is_allowed(app, client):
    user = client.users.create("ro@example.com", password=PASSWORD, roles=["reader"])
    reader = Principal("user", user_id=user["id"], username="ro@example.com")
    limited = Client(transport=LocalTransport(app, reader))
    assert limited.indexes.list()["items"]
    with pytest.raises(ApiError) as caught:
        limited.indexes.create("nope")
    assert caught.value.status == 403
    assert caught.value.code == "forbidden"
    assert caught.value.needs


def test_the_groups_added_for_newer_routes_answer(client):
    """Playbooks, compliance packs, the demo and sink types: each reaches its service."""
    assert client.playbooks.list()["items"] == []
    assert list(client.playbooks.iter_runs()) == []
    assert isinstance(client.playbooks.actions()["items"], list)
    packs = client.compliance.packs()["items"]
    assert packs and client.compliance.pack(packs[0]["id"])["id"] == packs[0]["id"]
    assert client.demo.status()["state"] == "absent"
    assert client.demo.remove() == {"removed": {}}
    kinds = [kind["type"] if "type" in kind else kind.get("id")
             for kind in client.sinks.types()["items"]]
    assert "webhook" in kinds
    with pytest.raises(ApiError) as caught:
        client.playbooks.get("pb_nope")
    assert caught.value.status == 404 and caught.value.path == "/v1/playbooks/pb_nope"


def test_the_groups_of_the_fourth_round_answer(client, app):
    """Tail, alert metrics, service accounts and secrets: each reaches its route."""
    # Tail is a filter only, and its answer carries the cursor for the next call.
    first = client.query.tail("team=a", limit=5)
    assert set(first) >= {"items", "next", "poll_after_ms"}
    again = client.query.tail("team=a", after=first["next"])
    assert again["items"] == []
    with pytest.raises(ApiError) as caught:
        client.query.tail("team=a | count")
    assert caught.value.status == 400 and caught.value.code == "unsupported_query"

    metrics = client.alerts.metrics(start="-7d", group_by="severity")
    assert metrics["totals"]["opened"] == 0 and metrics["group_by"] == "severity"

    account = client.service_accounts.create("ci-sync", ["reader"], description="CI")
    listed = client.service_accounts.list()["items"]
    assert [item["id"] for item in listed] == [account["id"]]
    made = client.service_accounts.create_key(account["id"], "ci", expires_in_days=30)
    assert made["key"].startswith("tgk_")
    keys = client.service_accounts.keys(account["id"])["items"]
    assert len(keys) == 1 and "key" not in keys[0], "the key is shown once"
    client.service_accounts.revoke_key(account["id"], keys[0]["id"])
    client.service_accounts.delete(account["id"])
    assert client.service_accounts.list()["items"] == []

    client.sinks.create({"name": "hook", "type": "webhook", "config": {
        "url": "https://hooks.example.com/a", "hmac_secret": "hook-hmac-7f3a9c"}})
    status = client.secrets.status()
    assert status["current"] == 1 and status["needs_rotation"] is False
    assert "hook-hmac-7f3a9c" not in repr(status)
    assert client.secrets.rotate()["rotated"] == 0


def test_rejected_records_templates_and_the_intake_catalogue_answer(client):
    """Read-only, and a push connection only: nothing here opens a port or calls out."""
    made = client.connections.create({"source_type": "custom:json", "method": "push",
                                      "name": "App logs"})
    found = client.connections.rejects(made["id"])
    assert found["items"] == [] and found["total"] == 0 and found["next"] is None
    assert list(client.connections.iter_rejects(made["id"], reason="invalid_json")) == []
    with pytest.raises(ApiError) as caught:
        client.connections.rejects(made["id"], reason="no_such_reason")
    assert caught.value.status == 400
    with pytest.raises(ApiError) as caught:
        client.connections.clear_rejects(made["id"], "Another name")
    assert caught.value.status == 400 and caught.value.expected == {"name": "App logs"}
    assert client.connections.clear_rejects(made["id"], "App logs")["cleared"] == 0

    templates = client.playbooks.templates()["items"]
    assert templates and all("playbook" in item for item in templates)

    assert client.intake.listeners()["items"] == []
    doors = client.intake.endpoints()
    assert isinstance(doors, dict) and doors
    with pytest.raises(ApiError) as caught:
        client.intake.get_listener("lsn_nope")
    assert caught.value.status == 404


def test_push_carries_the_receiver_token_through_the_local_transport(app):
    """The token of a push receiver is that route's own credential, so it must reach
    the route, while an API key is still left out: the principal is set by hand."""
    client = Client(transport=LocalTransport(app), api_key="tgk_" + "0" * 32)
    made = client.connections.create({"source_type": "custom:json", "method": "push",
                                      "name": "App logs"})
    receiver = made["receiver"]
    sent = client.push(receiver["id"], [{"msg": "one"}, {"msg": "two"}], receiver["token"])
    assert (sent["accepted"], sent["rejected"]) == (2, 0)
    with pytest.raises(ApiError) as caught:
        client.push(receiver["id"], [{"msg": "three"}], "trailgrep_push_not-the-token")
    assert (caught.value.status, caught.value.code) == (403, "invalid_token")
    # The unknown key above was never looked at: the other routes still answer.
    assert client.me()["user"]["type"] == "system"


class FeedServers(object):
    """Stands in for the servers the feeds are fetched from: bodies by URL. A real app
    in these tests gets one before any feed exists, so that nothing reaches the
    network."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.asked = []

    def __call__(self, request):
        from trailgrep.enrich import threatintel
        self.asked.append(request.url)
        body = self.pages.get(request.url)
        return threatintel.Response(404) if body is None else threatintel.Response(200, body)


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV = (b'{"vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", '
       b'"vendorProject": "Example", "product": "Widget", '
       b'"knownRansomwareCampaignUse": "Unknown"}, {"cveID": "CVE-2026-0002", '
       b'"dateAdded": "2026-12-10", "vendorProject": "Example", "product": "Gadget", '
       b'"knownRansomwareCampaignUse": "Known"}]}')
LIST_URL = "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY"


def test_threat_feeds_through_the_real_routes(client, app):
    web = FeedServers({KEV_URL: KEV,
                       LIST_URL: b"198.51.100.7\n198.51.100.0/28\nbad.example.com\n"})
    app.service("connections").clients.feed_transport = web

    listed = client.threat_feeds.list()
    assert listed["items"] == [] and "plain" in listed["types"]
    presets = {preset["id"]: preset for preset in client.threat_feeds.presets()}
    assert sorted(presets) == ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]
    assert presets["cisa_kev"]["enabled"] is False and presets["cisa_kev"]["licence"]

    made = client.threat_feeds.add_preset("cisa_kev", interval_seconds=43200)
    assert (made["id"], made["managed_by"], made["table"]) == ("cisa_kev", "api", "cisa_kev")
    assert made["schedule"]["interval_seconds"] == 43200
    # The server fetches a feed once as it makes it; the stand-in answered.
    assert made["status"] in ("fresh", "never_fetched") and made["last_error"] is None
    assert client.threat_feeds.get("cisa_kev")["id"] == "cisa_kev"
    assert [preset["enabled"] for preset in client.threat_feeds.presets()
            if preset["id"] == "cisa_kev"] == [True]
    with pytest.raises(ApiError) as caught:
        client.threat_feeds.add_preset("cisa_kev")
    assert (caught.value.status, caught.value.code) == (409, "name_taken")
    with pytest.raises(ApiError) as caught:
        client.threat_feeds.update("cisa_kev", {"url": "https://feeds.example.com/other"})
    assert caught.value.status == 400 and caught.value.field == "url"

    done = client.threat_feeds.refresh("cisa_kev")
    assert done["ok"] is True and done["error"] is None
    assert (done["result"]["table"], done["result"]["total"]) == ("cisa_kev", 2)
    assert done["feed"]["status"] == "fresh"
    assert done["feed"]["indicators"] == {"total": 2, "by_kind": {"cve": 2}}
    assert set(web.asked) == {KEV_URL}

    draft = {"type": "plain", "url": LIST_URL}
    tried = client.threat_feeds.test(draft)
    assert tried["ok"] is True and tried["shown"] == 3
    assert tried["counts"] == {"total": 3, "listed": 3,
                               "by_kind": {"cidr": 1, "domain": 1, "ip": 1}}
    assert tried["indicators"][0]["indicator"] == "198.51.100.7"
    assert client.threat_feeds.test(preset="cisa_kev")["counts"]["total"] == 2
    missing = client.threat_feeds.test({"type": "plain",
                                        "url": "https://feeds.example.com/gone.txt"})
    assert missing["ok"] is False and "404" in missing["error"]
    assert missing["indicators"] == []
    assert [feed["id"] for feed in client.threat_feeds.list()["items"]] == ["cisa_kev"], \
        "a test saves nothing"

    mine = client.threat_feeds.create(dict(draft, name="blocklist", title="Partner blocklist",
                                           bearer_token="tok-secret-abcdef"))
    assert mine["url"] == "https://feeds.example.com/blocklist.txt"
    assert mine["url_has_credentials"] is True and mine["has_bearer_token"] is True
    assert "tok-secret-abcdef" not in repr(mine) and "EXAMPLEKEY" not in repr(mine)
    changed = client.threat_feeds.update("blocklist", {"interval_seconds": 7200,
                                                       "expire_after_seconds": None})
    assert changed["schedule"]["every"] == "2h" and changed["expire_after_seconds"] is None
    assert client.threat_feeds.test(feed_id="blocklist")["counts"]["total"] == 3, \
        "the saved query string was kept by the change"
    assert client.threat_feeds.refresh("blocklist")["result"]["total"] == 3

    web.pages.pop(LIST_URL)
    failed = client.threat_feeds.refresh("blocklist")
    assert failed["ok"] is False and failed["result"] is None and "404" in failed["error"]
    assert "EXAMPLEKEY" not in failed["error"]
    assert failed["feed"]["status"] == "failed"
    assert failed["feed"]["indicators"]["total"] == 3, "a failed fetch leaves the table"

    gone = client.threat_feeds.delete("blocklist")
    assert gone == {"deleted": True, "id": "blocklist", "table": "blocklist",
                    "table_kept": True}
    with pytest.raises(ApiError) as caught:
        client.threat_feeds.get("blocklist")
    assert caught.value.status == 404
    for refused in (lambda: client.threat_feeds.add_preset("no_such_feed"),
                    lambda: client.threat_feeds.create({"name": "inside", "type": "plain",
                                                        "url": "https://localhost/list"})):
        with pytest.raises(ApiError) as caught:
            refused()
        assert caught.value.status == 400
    assert all(url.startswith(("https://www.cisa.gov/", "https://feeds.example.com/"))
               for url in web.asked), "every fetch went to the stand-in"


def test_a_reader_lists_feeds_and_cannot_change_them(app):
    app.service("connections").clients.feed_transport = FeedServers()
    admin = Client(transport=LocalTransport(app))
    user = admin.users.create("ro@example.com", password=PASSWORD, roles=["reader"])
    reader = Client(transport=LocalTransport(app, Principal(
        "user", user_id=user["id"], username="ro@example.com")))
    listed = reader.threat_feeds.list()
    assert listed["items"] == [] and len(listed["presets"]) == 3
    for write in (lambda: reader.threat_feeds.add_preset("cisa_kev"),
                  lambda: reader.threat_feeds.test(preset="cisa_kev"),
                  lambda: reader.threat_feeds.refresh("cisa_kev"),
                  lambda: reader.threat_feeds.delete("cisa_kev")):
        with pytest.raises(ApiError) as caught:
            write()
        assert (caught.value.status, caught.value.code) == (403, "forbidden")
    assert app.service("connections").clients.feed_transport.asked == []
