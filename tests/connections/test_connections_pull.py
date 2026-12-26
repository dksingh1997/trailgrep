"""A pull source through a fake vendor transport: test, preview, create, tick, and the
cursor that only moves once the engine has accepted the events."""

from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.collect.errors import AuthError, RateLimited
from trailgrep.connections import source_bytes

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def _since(request):
    return parse_qs(urlsplit(request.url).query)["since"][0]


def _amount(app, metric="bytes_ingested"):
    return sum(row["amount"] for row in app.usage_log if row["metric"] == metric)


def test_pull_flow_test_preview_create_tick(app, api, svc, transport, clock):
    events = [okta_event(1, 50), okta_event(2, 55)]
    transport.add(200, events)
    tested = api("POST", "/v1/connections/test", DRAFT).json_body()
    assert tested["ok"] is True
    assert [check["id"] for check in tested["checks"]] == ["config", "read"]
    assert "returned 2 events" in tested["checks"][1]["detail"]
    assert transport.requests[0].headers["Authorization"] == "SSWS 00secret-token-value"

    transport.add(200, events)
    shown = api("POST", "/v1/connections/preview", DRAFT).json_body()
    assert shown["origin"] == "vendor" and len(shown["events"]) == 2
    assert shown["events"][0]["timestamp"]["field"] == "published"
    assert shown["events"][0]["normalised"]

    transport.add(200, events)  # the checks that create runs
    created = api("POST", "/v1/connections", DRAFT)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["index"] == INDEX and made["interval"] == "1m"
    # The secret is stored, encrypted, and is in no reply.
    assert "00secret-token-value" not in created.data().decode("utf-8")
    assert made["config"] == {"domain": "example.okta.com", "secret_fields": ["api_token"]}
    got = api("GET", "/v1/connections/%s" % made["id"])
    assert "00secret-token-value" not in got.data().decode("utf-8")
    listed = api("GET", "/v1/collect-rules")
    assert "00secret-token-value" not in listed.data().decode("utf-8")
    assert listed.json_body()["items"][0]["config"]["secret_fields"] == ["api_token"]
    stored = svc.store.get("collect_rules", made["collect_rule_id"]).body["config"]
    assert stored["credentials"]["has_secret"] is True
    assert svc.store.reveal("collect_rules", made["collect_rule_id"]).body["config"][
        "credentials"] == {"api_token": "00secret-token-value"}

    transport.add(200, events)
    svc.tick(clock.advance(10))
    indexed = app.engine.events(INDEX)
    assert sorted(event["uuid"] for event in indexed) == ["uuid-1", "uuid-2"]
    assert all(event["_type"] == "okta:system" for event in indexed)
    # Billed is what the vendor sent. (The engine hands a date back in its own notation,
    # so the stored event is not measured.)
    assert _amount(app) == sum(source_bytes(event) for event in events)
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_1h"] == 2

    # Not due again until its interval has passed.
    polls = len(transport.requests)
    svc.tick(clock.advance(10))
    assert len(transport.requests) == polls
    transport.add(200, [okta_event(3, 59)])
    svc.tick(clock.advance(60))
    assert len(transport.requests) == polls + 1
    assert sorted(event["uuid"] for event in app.engine.events(INDEX)) == [
        "uuid-1", "uuid-2", "uuid-3"]


def test_cursor_is_saved_only_after_the_engine_accepted_the_events(
        app, api, svc, transport, clock, engine):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True)).json_body()
    connection_id = made["id"]
    events = [okta_event(1, 50), okta_event(2, 55)]
    transport.add(200, events)
    engine.down = True
    svc.tick(clock.advance(10))
    first_since = _since(transport.requests[0])

    # The engine refused: nothing indexed, nothing billed, the cursor has not moved.
    state = svc.state.get(connection_id)
    assert app.engine.events(INDEX) == [] and _amount(app) == 0
    assert "cursor" not in state
    assert len(state["pending"]["keys"]) == 1
    health = api("GET", "/v1/connections/%s/health" % connection_id).json_body()
    assert health["errors"]["last_error"]["kind"] == "engine"
    assert health["pending_objects"] == 1

    # While the engine is down the vendor is not asked again: the same events wait.
    for _ in range(3):
        svc.tick(clock.advance(120))
    assert len(transport.requests) == 1
    assert app.engine.events(INDEX) == [] and "cursor" not in svc.state.get(connection_id)

    # The engine is back: the waiting events are indexed once, then the cursor moves.
    engine.down = False
    transport.add(200, [])
    svc.tick(clock.advance(1000))
    indexed = app.engine.events(INDEX)
    assert sorted(event["uuid"] for event in indexed) == ["uuid-1", "uuid-2"]
    assert _amount(app) == sum(source_bytes(event) for event in events)
    assert _amount(app, "events_ingested") == 2
    state = svc.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"] is not None
    # The poll after recovery starts from the saved cursor, not from the beginning.
    assert len(transport.requests) == 2
    assert _since(transport.requests[1]) > first_since
    assert api("GET", "/v1/connections/%s/health" % connection_id).json_body()[
        "status"] == "healthy"


class ScriptedCollector(object):
    """A collector whose answers are scripted, to watch the cursor it is handed."""

    errors = ()

    def __init__(self, script):
        self.script = list(script)
        self.cursors = []

    def poll(self, cursor=None):
        self.cursors.append(cursor)
        answer = self.script.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _scripted(svc, script):
    collector = ScriptedCollector(script)
    svc.clients.collector_factory = lambda source_type, config: collector
    return collector


def test_cursor_handed_to_the_collector_follows_what_was_indexed(app, api, svc, clock, engine):
    collector = _scripted(svc, [
        ([], {"n": 0}),                                    # the check that create runs
        ([okta_event(1, 50)], {"n": 1}),
        ([okta_event(2, 55)], {"n": 2}),
        ([], {"n": 3}),
    ])
    made = api("POST", "/v1/connections", DRAFT).json_body()
    svc.tick(clock.advance(10))
    assert collector.cursors == [None, None]
    engine.down = True
    svc.tick(clock.advance(60))        # polled with {"n": 1}; the engine refuses event 2
    assert collector.cursors[-1] == {"n": 1}
    assert svc.state.get(made["id"])["cursor"] == {"value": {"n": 1}}
    engine.down = False
    svc.tick(clock.advance(600))       # indexes event 2, saves {"n": 2}, polls with it
    assert collector.cursors[-1] == {"n": 2}
    assert svc.state.get(made["id"])["cursor"] == {"value": {"n": 3}}
    assert sorted(event["uuid"] for event in app.engine.events(INDEX)) == ["uuid-1", "uuid-2"]


def test_throttling_delays_without_counting_as_a_failure(app, api, svc, clock):
    _scripted(svc, [([], None), RateLimited(429, "slow down", retry_after=120.0),
                    ([okta_event(1, 50)], {"n": 1})])
    made = api("POST", "/v1/connections", DRAFT).json_body()
    svc.tick(clock.advance(10))
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["throttled_24h"] == 1 and health["errors"]["consecutive"] == 0
    assert health["errors"]["last_error"]["kind"] == "throttled"
    svc.tick(clock.advance(60))        # still inside the wait the vendor asked for
    assert app.engine.events(INDEX) == []
    svc.tick(clock.advance(61))
    assert len(app.engine.events(INDEX)) == 1


def test_repeated_auth_failures_turn_the_connection_failing(app, api, svc, clock):
    _scripted(svc, [([], None)] + [AuthError(401, "invalid token")] * 3 + [([], {"n": 1})])
    made = api("POST", "/v1/connections", DRAFT).json_body()
    for wait in (10, 10, 20):          # the runner backs off 10 s, then 20 s
        svc.tick(clock.advance(wait))
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "failing"
    assert "rejected 3 times in a row" in health["reason"]
    assert "Rotate the credentials" in health["reason"]
    assert health["errors"]["auth_failures"] == 3 and health["api_errors_24h"] == 3
    svc.tick(clock.advance(40))
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "waiting" and health["errors"]["auth_failures"] == 0


@pytest.mark.parametrize("source_type", ["google:workspace", "google:alerts"])
def test_google_sources_connect_from_the_flow_and_name_what_is_missing(api, source_type):
    """Google needs a service-account key and an administrator to act as. The catalog
    asks for both, and a draft without them is told which field, with an example and
    where to find the value, in the first answer."""
    catalog = api("GET", "/v1/sources").json_body()["items"]
    entry = [item for item in catalog if item["id"] == source_type][0]
    pull = [method for method in entry["methods"] if method["method"] == "pull"][0]
    assert pull["available"] is True and pull["unavailable_reason"] is None
    fields = {field["name"]: field for field in pull["fields"]}
    assert fields["service_account_json"]["secret"] is True
    assert fields["service_account_json"]["required"] and fields["admin_email"]["required"]
    assert fields["admin_email"]["example"] and fields["admin_email"]["where"]
    assert set(pull["request"]["config"]) >= {"service_account_json", "admin_email"}

    tested = api("POST", "/v1/connections/test",
                 {"source_type": source_type, "method": "pull", "config": {}}).json_body()
    assert tested["ok"] is False
    config = tested["checks"][0]
    assert (config["id"], config["status"], config["cause"]) == (
        "config", "fail", "missing_field")
    assert set(config["fields"]) >= {"config.service_account_json", "config.admin_email"}
    assert "for example" in config["fix"] and "Where to find it:" in config["fix"]
    refused = api("POST", "/v1/connections", {"source_type": source_type, "method": "pull",
                                              "name": "x", "config": {}})
    assert refused.status == 422
    assert refused.json_body()["error"]["checks"][0]["cause"] == "missing_field"
