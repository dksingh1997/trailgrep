"""An event that can never be written is rejected by itself, at every door.

JSON may carry half of a surrogate pair as an escape (`"\\ud83d"`): what a sender
writes when it cut a text in the middle of an emoji, and what anybody who can get a
string into a log can send on purpose. The JSON reader takes it; UTF-8 cannot hold it,
so the event cannot be written to a buffer object, now or on any later try.

Such an event is left out, listed in the connection's rejected records and counted;
the other events of the request are stored and the sender is told. It is never a
reason to answer "send the request again", and it never stops a syslog listener: the
lines of every other sender behind it are stored.
"""

import json

import pytest

from intake_testlib import bearer, indexed, make_push, no_threads
from trailgrep.intake.service import IntakeService

GOOD = "the rest of the text"
CUT = "cut in the middle of an emoji \\ud83d"     # as the bytes of a JSON document
LISTENERS = "/v1/intake/listeners"


def texts(cut, count=3):
    """JSON string literals: the second one is the event in question."""
    made = ['"first"', '"%s"' % (CUT if cut else GOOD), '"third"']
    return made[1:2] if count == 1 else made


def http_push(receiver, token, cut, count=3):
    lines = ['{"n":%d,"text":%s}' % (number, text)
             for number, text in enumerate(texts(cut, count))]
    return ("/v1/collect/http/%s" % receiver, "\n".join(lines).encode("utf-8"),
            bearer(token))


def hec_event(receiver, token, cut, count=3):
    items = ['{"event":{"n":%d,"text":%s}}' % (number, text)
             for number, text in enumerate(texts(cut, count))]
    return ("/services/collector/event", "".join(items).encode("utf-8"),
            {"Authorization": "Splunk %s" % token})


def hec_raw(receiver, token, cut, count=3):
    _, body, _ = http_push(receiver, token, cut, count)
    return "/services/collector/raw", body, {"Authorization": "Splunk %s" % token}


def elastic(receiver, token, cut, count=3):
    lines = []
    for number, text in enumerate(texts(cut, count)):
        lines += ['{"index":{}}', '{"n":%d,"text":%s}' % (number, text)]
    return ("/v1/collect/elastic/%s/_bulk" % receiver,
            ("\n".join(lines) + "\n").encode("utf-8"), bearer(token))


def otlp(receiver, token, cut, count=3):
    records = ['{"attributes":[{"key":"n","value":{"intValue":"%d"}}],'
               '"body":{"stringValue":%s}}' % (number, text)
               for number, text in enumerate(texts(cut, count))]
    body = '{"resourceLogs":[{"scopeLogs":[{"logRecords":[%s]}]}]}' % ",".join(records)
    return ("/v1/collect/otlp/%s/v1/logs" % receiver, body.encode("utf-8"),
            dict(bearer(token), **{"Content-Type": "application/json"}))


DOORS = [http_push, hec_event, hec_raw, elastic, otlp]
NAMES = [door.__name__ for door in DOORS]


def numbers(app, svc, clock, index):
    found = []
    for event in indexed(app, svc, clock, index):
        number = event.get("n")
        if number is None:
            number = (event.get("attributes") or {}).get("n")
        found.append(int(number))
    return found


def rejects(api, connection):
    return api("GET", "/v1/connections/%s/rejects" % connection["id"]).json_body()


@pytest.mark.parametrize("door", DOORS, ids=NAMES)
def test_one_event_that_cannot_be_written_is_rejected_and_the_others_are_stored(
        app, api, svc, push, clock, door):
    connection, token, receiver = push
    url, body, headers = door(receiver, token, cut=True)
    answer = api("POST", url, body=body, headers=headers)
    assert answer.status == 200, answer.body[:300]
    assert "Retry-After" not in dict(answer.headers)
    said = answer.json_body()
    if door is http_push:
        assert (said["accepted"], said["rejected"], said["received"]) == (2, 1, 3)
        assert [error["item"] for error in said["errors"]] == [2]
        assert "cannot be written" in said["errors"][0]["error"]
    elif door is elastic:
        statuses = [item["index"]["status"] for item in said["items"]]
        assert statuses == [201, 400, 201] and said["errors"] is True
        assert "cannot be written" in said["items"][1]["index"]["error"]["reason"]
    elif door is otlp:
        assert said["partialSuccess"]["rejectedLogRecords"] == "1"
        assert "cannot be written" in said["partialSuccess"]["errorMessage"]
    assert numbers(app, svc, clock, connection["index"]) == [0, 2]
    kept = rejects(api, connection)
    assert kept["total"] == 1
    entry = kept["items"][0]
    assert (entry["reason"], entry["record"]) == ("record_not_writable", 2)
    # The text is kept as it can be written: the half pair as its escape.
    assert "\\ud83d" in entry["text"]
    seen = api("GET", "/v1/connections/%s" % connection["id"]).json_body()
    assert seen["rejects"]["count_24h"] == 1
    # The same request again is answered the same way: it is never "send it again".
    again = api("POST", url, body=body, headers=headers)
    assert again.status == 200


@pytest.mark.parametrize("door", DOORS, ids=NAMES)
def test_a_request_of_which_nothing_can_be_written_is_not_answered_send_again(
        app, api, svc, push, clock, door):
    connection, token, receiver = push
    url, body, headers = door(receiver, token, cut=True, count=1)
    answer = api("POST", url, body=body, headers=headers)
    said = answer.json_body()
    assert "Retry-After" not in dict(answer.headers)
    if door in (http_push, hec_event, hec_raw):
        assert answer.status == 400, answer.body[:300]
        if door is http_push:
            assert said["error"]["code"] == "invalid_request"
            assert "item 1" in said["error"]["message"]
        else:
            assert (said["code"], said["invalid-event-number"]) == (6, 0)
    elif door is elastic:
        assert answer.status == 200 and said["errors"] is True
        assert [item["index"]["status"] for item in said["items"]] == [400]
    else:
        assert answer.status == 200
        assert said["partialSuccess"]["rejectedLogRecords"] == "1"
    assert numbers(app, svc, clock, connection["index"]) == []
    assert rejects(api, connection)["total"] == 1


def test_the_same_batches_without_that_event_are_stored(app, api, svc, push, clock):
    connection, token, receiver = push
    for door in DOORS:
        url, body, headers = door(receiver, token, cut=False)
        assert api("POST", url, body=body, headers=headers).status == 200, door.__name__
    assert sorted(numbers(app, svc, clock, connection["index"])) == sorted(
        [0, 1, 2] * len(DOORS))
    assert rejects(api, connection)["total"] == 0


def test_storage_that_is_away_is_still_send_again_and_lists_no_reject_twice(
        app, api, svc, push, clock, monkeypatch):
    """The store refusing is the one reason to ask for the request again. The retry
    stores the two events once and lists the third one once."""
    connection, token, receiver = push
    url, body, headers = http_push(receiver, token, cut=True)
    add_pending = svc.state.add_pending

    def away(*args, **kwargs):
        raise OSError("database or disk is full")
    monkeypatch.setattr(svc.state, "add_pending", away)
    refused = api("POST", url, body=body, headers=headers)
    assert refused.status == 503 and dict(refused.headers).get("Retry-After")
    assert rejects(api, connection)["total"] == 0
    monkeypatch.setattr(svc.state, "add_pending", add_pending)
    assert api("POST", url, body=body, headers=headers).status == 200
    assert numbers(app, svc, clock, connection["index"]) == [0, 2]
    assert rejects(api, connection)["total"] == 1


def test_a_value_json_cannot_hold_is_left_out_by_the_step_every_door_ends_in(
        app, api, svc, push, clock):
    connection, _, receiver = push
    record = svc.store.find("connections", connection["id"])
    collect = svc.store.find("collect_rules", receiver)
    unwritable = []
    events = [{"n": 0}, {"n": 1, "tags": {"a", "b"}}, {"n": 2, "text": "\ud800"}, {"n": 3}]
    kept = svc.receivers.keep(record, collect, events, 64, "http", None, unwritable)
    assert (kept, unwritable) == (2, [1, 2])
    assert numbers(app, svc, clock, connection["index"]) == [0, 3]
    assert sorted(entry["record"] for entry in rejects(api, connection)["items"]) == [2, 3]


# -- a syslog listener ---------------------------------------------------------------------

BAD = b'{"user": "mallory", "note": "\\ud800"}'


def line(number):
    return ('{"user": "alice", "n": %d}' % (number,)).encode("ascii")


@pytest.mark.parametrize("place", [0, 2, 3, None],
                         ids=["first", "in the middle", "last", "control: good lines only"])
def test_one_line_that_cannot_be_written_does_not_stop_a_listener(app, api, layer, clock,
                                                                  svc, place):
    """One datagram, from anybody who reaches the port. The three lines of another
    sender are stored in their order, the one line is rejected and counted, and the
    listener goes on storing what comes after."""
    connection, _, receiver = make_push(api)     # custom:json: a line that is JSON is opened
    service = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    app.services["intake"] = service
    service.start()
    try:
        created = api("POST", LISTENERS, {"name": "edge", "protocol": "udp", "port": 5514,
                                          "receiver_id": receiver})
        assert created.status == 201, created.json_body()
        (live,) = service.listeners.running()
        lines = [line(number) for number in (1, 2, 3)]
        if place is not None:
            lines.insert(place, BAD)
        for sent in lines:
            clock.advance(1)
            live.datagram(sent, "203.0.113.66" if sent is BAD else "192.0.2.7")
        service.tick(clock.advance(5))

        url = "%s/%s" % (LISTENERS, created.json_body()["id"])
        seen = api("GET", url).json_body()
        counters = seen["counters"]
        bad = 0 if place is None else 1
        assert (counters["stored"], counters["buffered"]) == (3, 0), seen
        assert counters["dropped"].get("not_writable", 0) == bad
        assert counters["dropped_total"] == bad
        assert seen["status"] == "listening" and not seen["last_error"]
        stored = [event["n"] for event in indexed(app, svc, clock)
                  if event.get("user") == "alice"]
        assert stored == [1, 2, 3]
        kept = rejects(api, connection)
        assert kept["total"] == bad
        if bad:
            entry = kept["items"][0]
            assert (entry["reason"], entry["receiver"]) == ("record_not_writable", "syslog")
            assert "mallory" in entry["text"] and "\\ud800" in entry["text"]

        # The listener keeps draining: what arrives afterwards is stored as well.
        live.datagram(line(4), "192.0.2.7")
        live.datagram(BAD, "203.0.113.66")
        live.datagram(line(5), "192.0.2.7")
        service.tick(clock.advance(5))
        counters = api("GET", url).json_body()["counters"]
        assert (counters["stored"], counters["buffered"]) == (5, 0)
        assert counters["dropped"]["not_writable"] == bad + 1
        assert [event["n"] for event in indexed(app, svc, clock)
                if event.get("user") == "alice"] == [1, 2, 3, 4, 5]
    finally:
        service.stop()


def test_the_event_is_json_the_reader_takes_and_utf8_cannot_hold():
    read = json.loads('{"text":"%s"}' % CUT)
    with pytest.raises(UnicodeEncodeError):
        read["text"].encode("utf-8")
