"""Half a surrogate pair in a name is refused where the request body is read, and a name
that is stored with one all the same does not break the answers that show it.

A JSON request body may hold `"\\ud83d"`: half of a surrogate pair (what is left of an emoji
that was cut in the middle). Python reads it as a text that UTF-8 cannot hold. Saved with
an API key, a saved query, a dashboard, a case or a rule, it made the answer of the POST
itself, the list of the resource and the page of the audit log that holds the event answer
500 for everyone, after a restart too.

Now the body is refused with 400 before anything is stored, and the answer writer writes
such a text as its escape, so that what an earlier version stored is listed again. The
control saves the whole pair.
"""
import json

import pytest
from scope_world import whole_app
from server_testlib import PASSWORD, Client

from trailgrep.api import ApiError, Request, Response

HALF = "\ud83d"
WHOLE = "\ud83d\ude00"


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


def analyst(app, admin, name="ana@example.com"):
    made = admin.post("/v1/users", {"username": name, "password": PASSWORD, "roles": ["analyst"]})
    assert made.status == 201, made.data()
    client = Client(app)
    assert client.login(name).status == 200
    return client


def statuses(caller, paths):
    return [(path, caller.get(path).status) for path in paths]


PAGES = ["/v1/audit", "/v1/audit?limit=5", "/v1/api-keys", "/v1/saved-queries"]


def test_control_a_whole_pair_in_a_name_is_saved_and_listed(app, admin):
    ana = analyst(app, admin)
    assert ana.post("/v1/api-keys", {"name": "key " + WHOLE}).status == 201
    assert ana.post("/v1/saved-queries", {"name": "search " + WHOLE, "query": "*"}).status == 201
    assert "key \U0001f600" in json.dumps(ana.get("/v1/api-keys").json_body(), ensure_ascii=False)
    assert [status for _, status in statuses(admin, PAGES)] == [200] * 4
    assert [status for _, status in statuses(ana, PAGES[2:])] == [200] * 2


def test_an_api_key_name_with_half_a_pair_is_refused_and_nothing_is_stored(app, admin):
    ana = analyst(app, admin)
    before = len(json.dumps(ana.get("/v1/api-keys").json_body()))
    made = ana.post("/v1/api-keys", {"name": "key " + HALF})
    assert made.status == 400, made.json_body()
    assert "surrogate" in json.dumps(made.json_body())
    assert len(json.dumps(ana.get("/v1/api-keys").json_body())) == before
    assert [status for _, status in statuses(admin, PAGES)] == [200] * 4
    assert statuses(ana, ["/v1/api-keys"]) == [("/v1/api-keys", 200)]


def test_a_saved_query_name_with_half_a_pair_is_refused_and_the_lists_hold(app, admin):
    ana = analyst(app, admin)
    bo = analyst(app, admin, "bo@example.com")
    assert bo.post("/v1/saved-queries", {"name": "mine", "query": "*", "shared": True}).status == 201
    made = ana.post("/v1/saved-queries", {"name": "search " + HALF, "query": "*", "shared": True})
    assert made.status == 400, made.json_body()
    after = statuses(admin, ["/v1/saved-queries", "/v1/audit"]) + [
        ("bo: /v1/saved-queries", bo.get("/v1/saved-queries").status)]
    for number in range(3):
        assert bo.post("/v1/saved-queries", {"name": "later %d" % number, "query": "*"}).status == 201
    later = statuses(admin, ["/v1/audit?limit=2", "/v1/audit?limit=50"])
    assert [status for _, status in after + later] == [200] * 5, (after, later)


def test_a_body_with_half_a_pair_is_refused_each_time_it_is_read():
    for value in ({"name": "key " + HALF}, {"a": [{HALF: 1}]}, ["x", "low half \udc00"]):
        request = Request.build("POST", "/v1/api-keys", json_body=value)
        for _ in range(2):          # the parsed body is not kept for a second reader
            with pytest.raises(ApiError) as caught:
                request.json()
            assert caught.value.status == 400 and "surrogate" in str(caught.value.message)
    yaml_body = Request.build("POST", "/v1/rules", body=b'name: "rule \\ud83d"\n',
                              headers={"content-type": "application/yaml"})
    with pytest.raises(ApiError) as caught:
        yaml_body.json()
    assert caught.value.status == 400
    whole = Request.build("POST", "/v1/api-keys", json_body={"name": "key " + WHOLE, "path": "C:\\users"})
    assert whole.json() == {"name": "key \U0001f600", "path": "C:\\users"}


def test_an_answer_with_a_stored_half_pair_is_written_and_reads_as_the_same_text():
    """What an earlier version stored: the answer that lists it is valid JSON again."""
    value = {"items": [{"name": "key " + HALF, "note": "back\\slash " + HALF + " \u00e9 \U0001f600"}]}
    response = Response.json(value)
    assert json.loads(response.body.decode("utf-8")) == value
    assert Response.text("plain " + HALF).body == b"plain \\ud83d"
