"""After a token rotation the old token works until an event arrives with the new one.

`POST /v1/connections/{id}/rotate` hands out a new receiver token and keeps the old one
valid, so that the sender can be changed over without a gap. The old token stops when
the first events that arrived with the new token are stored. A request with the new
token that stores nothing ends nothing: the sender that still has the old token would
be answered 403 `invalid_token` from then on, an error senders do not repeat, while no
event has arrived with the new token.
"""

import json
import sqlite3

import pytest

from intake_testlib import bearer, indexed
from trailgrep.intake import door


def post(api, receiver, token, number):
    return api("POST", "/v1/collect/http/%s" % receiver,
               body=json.dumps({"n": number}).encode("utf-8"), headers=bearer(token))


def rotate(api, connection):
    answer = api("POST", "/v1/connections/%s/rotate" % connection["id"], {})
    assert answer.status == 200, answer.json_body()
    assert "until the first event arrives with the new one" in answer.json_body()["rotation"]
    return answer.json_body()["secret"]


def pending(svc, receiver):
    """Whether the receiver still has two tokens."""
    return bool(svc.store.find("collect_rules", receiver).body.get("next_token_hash"))


def elastic_first_question(api, svc, receiver, new, monkeypatch):
    """What Filebeat, Logstash and Fluent Bit's es output ask before they send."""
    assert api("GET", "/v1/collect/elastic/%s" % receiver, headers=bearer(new)).status == 200


def elastic_bulk_without_documents(api, svc, receiver, new, monkeypatch):
    answer = api("POST", "/v1/collect/elastic/%s/_bulk" % receiver, body=b"",
                 headers=bearer(new))
    assert answer.status == 400


def refused_request(api, svc, receiver, new, monkeypatch):
    answer = api("POST", "/v1/collect/http/%s" % receiver, body=b"", headers=bearer(new))
    assert answer.status == 400


def refused_hec_request(api, svc, receiver, new, monkeypatch):
    answer = api("POST", "/services/collector/event", body=b"{not json",
                 headers={"Authorization": "Splunk %s" % new})
    assert answer.status == 400


def request_that_could_not_be_stored(api, svc, receiver, new, monkeypatch):
    real = svc.state.add_pending
    failed = []

    def add_pending(connection_id, keys):
        if not failed:
            failed.append(keys)
            raise sqlite3.OperationalError("database or disk is full")
        return real(connection_id, keys)
    monkeypatch.setattr(svc.state, "add_pending", add_pending)
    answer = post(api, receiver, new, 99)
    assert answer.status == 503
    assert "none were accepted" in answer.json_body()["error"]["message"]


WITHOUT_EVENT = [elastic_first_question, elastic_bulk_without_documents, refused_request,
                 refused_hec_request, request_that_could_not_be_stored]


@pytest.mark.parametrize("request_with_new_token", WITHOUT_EVENT,
                         ids=[made.__name__ for made in WITHOUT_EVENT])
def test_the_old_token_works_until_an_event_arrives_with_the_new_one(
        app, api, svc, push, clock, monkeypatch, request_with_new_token):
    connection, old, receiver = push
    assert post(api, receiver, old, 0).status == 200
    new = rotate(api, connection)
    assert post(api, receiver, old, 1).status == 200         # both work, as promised

    request_with_new_token(api, svc, receiver, new, monkeypatch)
    stored = sorted(event["n"] for event in indexed(app, svc, clock, connection["index"]))
    assert stored == [0, 1]                 # no event has arrived with the new token

    answer = post(api, receiver, old, 2)
    assert answer.status == 200, answer.json_body()
    assert pending(svc, receiver) is True
    # And the rotation still ends as promised, with the first event of the new token.
    assert post(api, receiver, new, 3).status == 200
    assert post(api, receiver, old, 4).status == 403
    assert pending(svc, receiver) is False


def test_the_old_token_stops_once_an_event_arrived_with_the_new_one(app, api, svc, push,
                                                                   clock):
    connection, old, receiver = push
    new = rotate(api, connection)
    assert post(api, receiver, old, 0).status == 200
    assert post(api, receiver, new, 1).status == 200         # the first event with it
    assert post(api, receiver, old, 2).status == 403
    assert post(api, receiver, new, 3).status == 200
    assert sorted(event["n"] for event in indexed(app, svc, clock, connection["index"])) == [
        0, 1, 3]


def test_events_stored_without_a_token_do_not_end_the_old_token(app, api, svc, push):
    """A syslog listener stores for the same receiver and shows no token at all."""
    connection, old, receiver = push
    new = rotate(api, connection)
    service, found, collect = door.receiver(app, receiver)
    assert door.keep(service, found, collect, [{"n": 7}], 8) == 1
    assert pending(svc, receiver) is True
    assert post(api, receiver, old, 1).status == 200
    assert post(api, receiver, new, 2).status == 200


def test_a_second_rotation_during_the_request_does_not_end_the_old_token(
        app, api, svc, push, clock, monkeypatch):
    """The token is rotated again while a request with the first new token is being
    stored. That token is replaced; the newest one has delivered nothing, so the old
    token goes on working until an event arrives with the newest."""
    connection, old, receiver = push
    first = rotate(api, connection)
    real = svc.state.add_pending
    newest = []

    def add_pending(connection_id, keys):
        if not newest:
            newest.append(rotate(api, connection))
        return real(connection_id, keys)
    monkeypatch.setattr(svc.state, "add_pending", add_pending)

    assert post(api, receiver, first, 1).status == 200       # authorized before the change
    assert pending(svc, receiver) is True
    assert post(api, receiver, old, 2).status == 200
    assert post(api, receiver, first, 3).status == 403       # replaced by the rotation
    assert post(api, receiver, newest[0], 4).status == 200
    assert post(api, receiver, old, 5).status == 403
    assert sorted(event["n"] for event in indexed(app, svc, clock, connection["index"])) == [
        1, 2, 4]


def test_events_are_kept_when_the_old_token_cannot_be_ended(app, api, svc, push, clock,
                                                           monkeypatch):
    """The events are stored and the change of token cannot be written. The request is
    answered 200 (a 503 would make the sender store them twice); both tokens work until
    the next events arrive with the new one."""
    connection, old, receiver = push
    new = rotate(api, connection)
    real = svc.store.mutate
    failed = []

    def mutate(kind, ident, change, *args, **kwargs):
        if kind == "collect_rules" and not failed:
            failed.append(ident)
            raise sqlite3.OperationalError("database is locked")
        return real(kind, ident, change, *args, **kwargs)
    monkeypatch.setattr(svc.store, "mutate", mutate)

    assert post(api, receiver, new, 1).status == 200
    assert failed and pending(svc, receiver) is True
    assert post(api, receiver, old, 2).status == 200
    assert post(api, receiver, new, 3).status == 200
    assert post(api, receiver, old, 4).status == 403
    assert sorted(event["n"] for event in indexed(app, svc, clock, connection["index"])) == [
        1, 2, 3]
