"""The HTTP push receiver and the Splunk HEC-compatible receiver."""

import gzip
import json

import pytest

from trailgrep.connections import receivers, source_bytes

INDEX = "custom-json"
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}


@pytest.fixture
def push(api):
    """A push connection: `(connection, token, url path)`."""
    created = api("POST", "/v1/connections", PUSH)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    return made, made["receiver"]["token"], "/v1/collect/http/%s" % made["receiver"]["id"]


def _bearer(token):
    return {"Authorization": "Bearer %s" % token}


def _post(api, path, token, body, **headers):
    return api("POST", path, body=body, headers=dict(_bearer(token), **headers))


def test_create_shows_the_token_once_with_sender_settings(api, svc, push):
    made, token, path = push
    receiver = made["receiver"]
    assert token.startswith("trailgrep_push_") and receiver["token_included"] is True
    assert receiver["url"] == "https://trailgrep.example.com" + path
    assert receiver["hec_url"] == "https://trailgrep.example.com/services/collector/event"
    senders = receiver["senders"]
    assert set(senders) == {"curl", "fluent_bit", "vector", "webhook", "splunk_hec"}
    assert token in senders["curl"]["text"] and path in senders["curl"]["text"]
    assert "Host             trailgrep.example.com" in senders["fluent_bit"]["text"]
    assert "Port             443" in senders["fluent_bit"]["text"]
    assert "tls              On" in senders["fluent_bit"]["text"]
    assert 'auth.token = "%s"' % token in senders["vector"]["text"]
    assert senders["webhook"]["headers"]["Authorization"] == "Bearer %s" % token
    assert made["waiting_for_first_event"] is True
    assert made["health"]["status"] == "waiting"

    # Afterwards the token is nowhere: not in a reply, not in the store.
    later = api("GET", "/v1/connections/%s" % made["id"])
    assert token not in later.data().decode("utf-8")
    assert later.json_body()["receiver"]["token_included"] is False
    assert later.json_body()["receiver"]["token_hint"] == token[-4:]
    rules = api("GET", "/v1/collect-rules")
    assert token not in rules.data().decode("utf-8") and "token_hash" not in rules.json_body()[
        "items"][0]
    stored = svc.store.reveal("collect_rules", made["collect_rule_id"]).body
    assert token not in json.dumps(stored)


def test_ndjson_is_stored_at_once_and_indexed_on_the_tick(app, api, svc, push, clock):
    made, token, path = push
    events = [{"timestamp": "2026-12-20T11:59:0%dZ" % number, "user": "alice",
               "message": "hello %d" % number} for number in range(3)]
    body = "\n".join(json.dumps(event) for event in events).encode("utf-8")
    sent = _post(api, path, token, body)
    assert sent.status == 200
    assert sent.json_body() == {"accepted": 3, "rejected": 0, "received": 3, "errors": [],
                                "connection_id": made["id"]}
    # "Waiting for the first event" flips when one arrives, before it is indexed.
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()[
        "waiting_for_first_event"] is False
    assert app.engine.events(INDEX) == []
    svc.tick(clock.advance(10))
    indexed = app.engine.events(INDEX)
    assert [event["message"] for event in sorted(indexed, key=lambda e: e["_time"])] == [
        "hello 0", "hello 1", "hello 2"]
    assert all(event["_type"] == "custom:json" for event in indexed)
    ingested = sum(row["amount"] for row in app.usage_log if row["metric"] == "bytes_ingested")
    assert ingested == sum(source_bytes(event) for event in events)
    collected = [row for row in app.usage_log if row["metric"] == "bytes_collected"]
    assert [row["amount"] for row in collected] == [len(body)]
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["pending_objects"] == 0


def test_object_array_gzip_and_the_token_header(app, api, svc, push, clock):
    made, token, path = push
    one = api("POST", path, {"timestamp": "2026-12-20T11:00:00Z", "n": 1},
              headers={"X-Trailgrep-Token": token})
    assert one.json_body()["accepted"] == 1
    many = api("POST", path, [{"timestamp": "2026-12-20T11:00:01Z", "n": 2},
                              {"timestamp": "2026-12-20T11:00:02Z", "n": 3}],
               headers=_bearer(token))
    assert many.json_body()["accepted"] == 2
    packed = gzip.compress(b'{"timestamp":"2026-12-20T11:00:03Z","n":4}\n')
    marked = _post(api, path, token, packed, **{"Content-Encoding": "gzip"})
    assert marked.json_body()["accepted"] == 1
    unmarked = _post(api, path, token, gzip.compress(
        b'{"timestamp":"2026-12-20T11:00:04Z","n":5}'))  # recognised by its first bytes
    assert unmarked.json_body()["accepted"] == 1
    svc.tick(clock.advance(10))
    assert sorted(event["n"] for event in app.engine.events(INDEX)) == [1, 2, 3, 4, 5]


def test_bad_items_are_rejected_one_by_one(api, push):
    _made, token, path = push
    mixed = _post(api, path, token, b'{"n":1}\nnot json\n[1,2]\n{}\n{"n":2}\n')
    assert mixed.status == 200
    body = mixed.json_body()
    assert (body["accepted"], body["rejected"], body["received"]) == (2, 3, 5)
    assert body["errors"] == [{"item": 2, "error": "not valid JSON"},
                              {"item": 3, "error": "not a JSON object"},
                              {"item": 4, "error": "an empty object"}]
    nothing = _post(api, path, token, b"not json at all")
    assert nothing.status == 400
    assert "No event was accepted" in nothing.json_body()["error"]["message"]
    empty = _post(api, path, token, b"  ")
    assert empty.status == 400 and "empty" in empty.json_body()["error"]["message"]


def test_push_refusals_say_what_to_do(api, push, monkeypatch):
    made, token, path = push
    missing = api("POST", path + "?token=" + token, {"n": 1})
    assert missing.status == 401
    assert "Authorization: Bearer" in missing.json_body()["error"]["message"]
    assert "Tokens in the URL are not accepted" in missing.json_body()["error"]["message"]
    wrong = _post(api, path, "trailgrep_push_wrong", b'{"n":1}')
    assert wrong.status == 403 and wrong.json_body()["error"]["code"] == "invalid_token"
    other = api("POST", "/v1/connections", dict(PUSH, name="Other")).json_body()
    crossed = _post(api, path, other["receiver"]["token"], b'{"n":1}')
    assert crossed.status == 403
    unknown = _post(api, "/v1/collect/http/cr_nothing", token, b'{"n":1}')
    assert unknown.status == 403

    encoded = _post(api, path, token, b'{"n":1}', **{"Content-Encoding": "br"})
    assert encoded.status == 415 and "gzip" in encoded.json_body()["error"]["message"]
    broken = _post(api, path, token, b"\x1f\x8bnot gzip", **{"Content-Encoding": "gzip"})
    assert broken.status == 400 and "does not decompress" in broken.json_body()["error"][
        "message"]
    cut = _post(api, path, token, gzip.compress(b'{"n":1}' * 50)[:-12])
    assert cut.status == 400 and "cut off" in cut.json_body()["error"]["message"]

    monkeypatch.setattr(receivers, "MAX_EVENTS", 2)
    many = _post(api, path, token, b'{"n":1}\n{"n":2}\n{"n":3}\n')
    assert many.status == 413 and "Send smaller batches" in many.json_body()["error"]["message"]
    monkeypatch.setattr(receivers, "MAX_EVENT_BYTES", 20)
    big = _post(api, path, token, b'{"n":1}\n{"text":"%s"}\n' % (b"x" * 40))
    assert big.json_body()["accepted"] == 1
    assert big.json_body()["errors"][0]["error"].startswith("larger than")
    monkeypatch.setattr("trailgrep.connections.push.MAX_BODY_BYTES", 64)
    huge = _post(api, path, token, gzip.compress(b'{"n":1}\n' * 100))
    assert huge.status == 413


def _line(number):
    return b'{"timestamp":"2026-12-20T11:00:%02dZ","n":%d}\n' % (number, number)


def test_a_gzip_body_of_several_members_stores_the_events_of_every_member(
        app, api, svc, push, clock):
    """Gzip members one after the other are one gzip stream (`cat a.gz b.gz`, and what a
    forwarder sends when it compresses each buffer by itself). Every member is read."""
    made, token, path = push
    two = gzip.compress(_line(1)) + gzip.compress(_line(2))
    assert receivers.decode_body(two, "gzip") == _line(1) + _line(2)
    assert receivers.decode_body(two) == _line(1) + _line(2)
    marked = _post(api, path, token, two, **{"Content-Encoding": "gzip"})
    assert marked.status == 200 and marked.json_body()["accepted"] == 2, marked.json_body()
    assert marked.json_body()["received"] == 2
    bare = _post(api, path, token, gzip.compress(_line(3)) + gzip.compress(_line(4)))
    assert bare.json_body()["accepted"] == 2                   # a file posted as it is
    # Three members, one of them empty, one holding half of a line and the next its end.
    three = gzip.compress(_line(5)[:20]) + gzip.compress(b"") + gzip.compress(
        _line(5)[20:] + _line(6))
    assert _post(api, path, token, three).json_body()["accepted"] == 2
    hec = api("POST", "/services/collector/event",
              body=gzip.compress(b'{"event": {"n": 7}}') + gzip.compress(b'{"event": {"n": 8}}'),
              headers={"Authorization": "Splunk %s" % token, "Content-Encoding": "gzip"})
    assert hec.status == 200, hec.json_body()
    svc.tick(clock.advance(10))
    assert sorted(event["n"] for event in app.engine.events(INDEX)) == [1, 2, 3, 4, 5, 6, 7, 8]

    # A second member that is cut off, or is not gzip: the request is refused whole, so
    # the sender repeats it and nothing is stored twice or in part.
    cut = _post(api, path, token, gzip.compress(_line(9)) + gzip.compress(_line(10))[:-9])
    assert cut.status == 400 and "cut off" in cut.json_body()["error"]["message"]
    odd = _post(api, path, token, gzip.compress(_line(9)) + b'{"n":10}\n')
    assert odd.status == 400 and "does not decompress" in odd.json_body()["error"]["message"]
    svc.tick(clock.advance(10))
    assert len(app.engine.events(INDEX)) == 8
    # The size limit counts all members together.
    with pytest.raises(receivers.PushRejected) as caught:
        receivers.decode_body(gzip.compress(b"x" * 600) + gzip.compress(b"y" * 600), limit=1000)
    assert caught.value.status == 413


def _splunk(token):
    return {"Authorization": "Splunk %s" % token}


def test_hec_event_raw_and_health(app, api, svc, push, clock):
    made, token, _path = push
    body = (b'{"event": {"timestamp": "2026-12-20T11:30:00Z", "action": "login"}, '
            b'"host": "web-1", "sourcetype": "app", "fields": {"env": "prod"}}'
            b'{"event": "plain text line", "time": 1797766200.5}\n'
            b'{"event": {"action": "logout"}, "time": "1797766260"}')
    sent = api("POST", "/services/collector/event", body=body, headers=_splunk(token))
    assert sent.status == 200 and sent.json_body() == {"text": "Success", "code": 0}
    alias = api("POST", "/services/collector", body=b'{"event": {"action": "alias"}}',
                headers=_splunk(token))
    assert alias.json_body() == {"text": "Success", "code": 0}
    raw = api("POST", "/services/collector/raw?host=web-2&sourcetype=syslog",
              body=b"first line\r\n\r\nsecond line\n", headers=_splunk(token))
    assert raw.status == 200 and raw.json_body() == {"text": "Success", "code": 0}
    health = api("GET", "/services/collector/health")
    assert health.status == 200 and health.json_body() == {"text": "HEC is healthy", "code": 17}

    svc.tick(clock.advance(10))
    events = app.engine.events(INDEX)
    by_action = {event.get("action"): event for event in events if event.get("action")}
    assert by_action["login"]["env"] == "prod"
    assert by_action["login"]["hec"] == {"host": "web-1", "sourcetype": "app"}
    assert by_action["login"]["_time"].startswith("2026-12-20T11:30:00")
    # HEC's own `time` becomes the event time when the event carries none.
    assert by_action["logout"]["_time"].startswith("2026-12-20T11:31:00")
    lines = sorted(event["message"] for event in events if "message" in event)
    assert lines == ["first line", "plain text line", "second line"]
    text = [event for event in events if event.get("message") == "plain text line"][0]
    assert text["_time"].startswith("2026-12-20T11:30:00.5")
    second = [event for event in events if event.get("message") == "second line"][0]
    assert second["hec"] == {"host": "web-2", "sourcetype": "syslog"}
    assert len(events) == 6


def test_hec_answers_in_its_own_words(api, push):
    _made, token, _path = push
    url = "/services/collector/event"

    def reply(body=b'{"event": {"a": 1}}', headers=None):
        answer = api("POST", url, body=body, headers=headers)
        return answer.status, answer.json_body()

    assert reply(headers={}) == (401, {"text": "Token is required", "code": 2})
    assert reply(headers={"Authorization": "Token abc"}) == (
        401, {"text": "Invalid authorization", "code": 3})
    assert reply(headers=_splunk("nope")) == (403, {"text": "Invalid token", "code": 4})
    assert reply(b"  ", _splunk(token)) == (400, {"text": "No data", "code": 5})
    assert reply(b'{"event": {"a": 1}}{"event": ', _splunk(token)) == (
        400, {"text": "Invalid data format", "code": 6, "invalid-event-number": 1})
    assert reply(b'{"host": "web-1"}', _splunk(token)) == (
        400, {"text": "Event field is required", "code": 12, "invalid-event-number": 0})
    assert reply(b'{"event": ""}', _splunk(token)) == (
        400, {"text": "Event field cannot be blank", "code": 13, "invalid-event-number": 0})
    # One bad event rejects the whole request, as Splunk does: nothing was stored.
    connection = api("GET", "/v1/connections").json_body()["items"][0]
    assert connection["waiting_for_first_event"] is True
    # Basic auth, which some HEC senders use: the password is the token.
    import base64
    basic = "Basic " + base64.b64encode(("x:%s" % token).encode()).decode()
    assert reply(headers={"Authorization": basic}) == (200, {"text": "Success", "code": 0})


def test_a_failing_store_refuses_the_request_instead_of_losing_events(api, svc, push):
    _made, token, path = push

    class Broken(object):
        def put(self, key, data):
            raise IOError("disk full")
    svc.clients._system_store = Broken()
    refused = _post(api, path, token, b'{"n":1}')
    assert refused.status == 503
    assert "Send the request again" in refused.json_body()["error"]["message"]
    hec = api("POST", "/services/collector/event", body=b'{"event": {"n": 1}}',
              headers=_splunk(token))
    assert (hec.status, hec.json_body()) == (503, {"text": "Server is busy", "code": 9})


def _retry_after(reply):
    found = [value for name, value in reply.headers if name.lower() == "retry-after"]
    assert len(found) <= 1
    return found[0] if found else None


def test_a_paused_connection_tells_the_sender_when_to_try_again(api, svc, push):
    """Paused by the monthly budget (which calls the service's `pause` as the system) or
    by a person: the JSON push and both HEC routes answer 503 with `Retry-After`, the
    same number of seconds the intake endpoints send."""
    from trailgrep.auth import Principal
    from trailgrep.intake import door
    assert receivers.RETRY_SECONDS == door.RETRY_SECONDS == 5
    made, token, path = push
    ok = _post(api, path, token, b'{"n":1}')
    assert ok.status == 200 and _retry_after(ok) is None

    svc.pause(made["id"], Principal.system())           # what the budget does
    refused = _post(api, path, token, b'{"n":1}')
    assert refused.status == 503 and refused.json_body()["error"]["code"] == "paused"
    assert _retry_after(refused) == "5"
    for hec_path, body in (("/services/collector/event", b'{"event": {"n": 1}}'),
                           ("/services/collector", b'{"event": {"n": 1}}'),
                           ("/services/collector/raw", b"one line\n")):
        refused = api("POST", hec_path, body=body, headers=_splunk(token))
        assert refused.status == 503, hec_path
        assert refused.json_body() == {"text": "Server is busy", "code": 9}
        assert _retry_after(refused) == "5", hec_path

    # An answer that says "this request is wrong" carries no wait.
    wrong = _post(api, path, "trailgrep_push_wrong", b'{"n":1}')
    assert wrong.status == 403 and _retry_after(wrong) is None
    bad = api("POST", "/services/collector/event", body=b'{"event": {"n": 1}}',
              headers=_splunk("trailgrep_push_wrong"))
    assert bad.status == 403 and _retry_after(bad) is None

    svc.resume(made["id"], Principal.system())           # the budget was raised
    again = _post(api, path, token, b'{"n":1}')
    assert again.status == 200 and _retry_after(again) is None


def test_storage_that_is_away_and_a_missing_service_also_say_when_to_try_again(
        api, app, svc, push):
    made, token, path = push

    class Broken(object):
        def put(self, key, data):
            raise IOError("disk full")

    svc.clients._system_store = Broken()
    refused = _post(api, path, token, b'{"n":1}')
    assert refused.status == 503 and _retry_after(refused) == "5"
    assert refused.json_body()["error"]["code"] == "storage_unavailable"
    hec = api("POST", "/services/collector/event", body=b'{"event": {"n": 1}}',
              headers=_splunk(token))
    assert hec.status == 503 and _retry_after(hec) == "5"
    assert receivers.PushRejected(503, "storage_unavailable", "x").retry_after == 5
    assert receivers.PushRejected(429, "slow_down", "x").retry_after == 5
    assert receivers.PushRejected(400, "invalid_request", "x").retry_after is None
    assert receivers.PushRejected(503, "paused", "x", retry_after=30).retry_after == 30
    # HEC without the connections service in this process.
    del app.services["connections"]
    away = api("POST", "/services/collector/event", body=b'{"event": {"n": 1}}',
               headers=_splunk(token))
    assert away.status == 503 and _retry_after(away) == "5"



def test_decode_body_of_very_many_gzip_members_costs_no_more_than_its_size():
    # zlib copies what follows a member each time one ends. Handed the whole body, a
    # request of tiny members would cost members times bytes; fed in slices it does not.
    import time

    member = gzip.compress(b"\n")
    body = member * 100000
    began = time.time()
    assert receivers.decode_body(body) == b"\n" * 100000
    assert time.time() - began < 5
    # The same answers as for one member: a cut-off end, bytes that are no member, and
    # the size limit, wherever in the body they fall.
    with pytest.raises(receivers.PushRejected) as cut:
        receivers.decode_body(body[:-3])
    assert cut.value.status == 400
    with pytest.raises(receivers.PushRejected) as rubbish:
        receivers.decode_body(member * 3 + b"not gzip")
    assert rubbish.value.status == 400
    with pytest.raises(receivers.PushRejected) as large:
        receivers.decode_body(body, limit=99999)
    assert large.value.status == 413
    # A member larger than one slice, and one that ends exactly on a slice boundary.
    data = bytes(range(256)) * 2000
    assert receivers.decode_body(gzip.compress(data) + member) == data + b"\n"
    filler = gzip.compress(b"x")
    edge = filler + b"".join([member] * ((receivers.INFLATE_SLICE - len(filler)) // len(member)))
    assert receivers.decode_body(edge + member) == b"x" + b"\n" * ((receivers.INFLATE_SLICE - len(filler)) // len(member) + 1)
