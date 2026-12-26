"""GET /v1/query/context: the events around one event."""

import pytest
from queryapi_testlib import NOW, data, stamp


def ids(found):
    return [event["_id"] for event in found["events"]]


def around(api, query, principal=None):
    return api("GET", "/v1/query/context?" + query, principal=principal)


def test_the_window_around_an_event(api):
    response = around(api, "index=prod&event_id=prod-0060")
    assert response.status == 200
    found = data(response)
    assert sorted(found) == ["after", "anchor_id", "before", "end", "event", "events", "fields",
                             "index", "newer", "older", "position", "query", "start",
                             "truncated", "values"]
    assert found["anchor_id"] == "prod-0060" and found["index"] == "prod"
    assert found["event"]["_id"] == "prod-0060"
    # Five minutes each side of an event a minute apart: five older, five newer.
    assert ids(found) == ["prod-%04d" % number for number in range(55, 66)]      # newest first
    assert found["position"] == 5 and found["events"][5] == found["event"]
    assert (found["older"], found["newer"]) == (5, 5)
    assert (found["before"], found["after"]) == ("5m", "5m")
    assert found["truncated"] is False
    moment = NOW - 1 - 60 * 60
    assert found["start"] == stamp(moment - 300) and found["end"] == stamp(moment + 301)
    assert found["fields"] == [] and found["values"] == {} and found["query"] == "_index=prod"


def test_the_answer_has_the_shape_of_the_web_fixture(api, user):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock",
                        "GET_v1_query_context.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        fixture = json.load(handle)
    # As the web app asks: no index, and a caller who may search one index.
    found = data(around(api, "event_id=prod-0060&before=300s&after=300s"
                             "&fields=userIdentity.userName",
                        principal=user("pat", permissions=["query:run"], indexes=["prod"])))
    assert set(fixture) <= set(found)
    for name in fixture:
        assert type(found[name]) is type(fixture[name]), name
    assert found["fields"] == ["userIdentity.userName"]
    assert (found["before"], found["after"]) == ("300s", "300s")


def test_before_and_after_set_the_window(api):
    found = data(around(api, "index=prod&event_id=prod-0060&before=2m&after=60"))
    assert ids(found) == ["prod-0059", "prod-0060", "prod-0061", "prod-0062"]
    assert (found["older"], found["newer"], found["position"]) == (2, 1, 1)
    assert (found["before"], found["after"]) == ("2m", "60")           # as the caller wrote
    alone = data(around(api, "index=prod&event_id=prod-0060&before=0&after=0"))
    assert ids(alone) == ["prod-0060"] and alone["position"] == 0


def test_only_events_sharing_the_chosen_field_values(api):
    found = data(around(api, "index=prod&event_id=prod-0060&fields=userIdentity.userName"))
    assert found["fields"] == ["userIdentity.userName"]
    assert found["values"] == {"userIdentity.userName": ["alice"]}
    assert ids(found) == ["prod-0057", "prod-0060", "prod-0063"]         # every third is alice
    assert found["query"] == '_index=prod userIdentity.userName="alice"'
    both = data(around(api, "index=prod&event_id=prod-0060&before=1h&after=1h"
                            "&fields=userIdentity.userName,sourceIPAddress"))
    assert ids(both) == ["prod-%04d" % number for number in range(0, 120, 12)]
    assert {event["sourceIPAddress"] for event in both["events"]} == {"198.51.100.1"}
    assert both["position"] == 5


def test_without_an_index_every_readable_index_is_searched(api, app, user):
    app.engine.add("secret", [{"_time": stamp(NOW - 1 - 60 * 60 + 20), "_id": "elsewhere",
                               "_type": "test:other", "userIdentity": {"userName": "alice"}}])
    found = data(around(api, "event_id=prod-0060&fields=userIdentity.userName"))
    assert found["index"] == "prod"         # every event says which index it was read from
    assert found["event"]["_index"] == "prod"
    assert ids(found) == ["prod-0057", "elsewhere", "prod-0060", "prod-0063"]
    assert [event["_index"] for event in found["events"]] == ["prod", "secret", "prod", "prod"]
    assert found["query"] == 'userIdentity.userName="alice"'
    narrowed = data(around(api, "index=prod&event_id=prod-0060&fields=userIdentity.userName"))
    assert "elsewhere" not in ids(narrowed) and narrowed["index"] == "prod"
    assert around(api, "event_id=nope").status == 404
    assert data(around(api, "event_id=elsewhere"))["index"] == "secret"


def test_index_as_a_chosen_field_keeps_the_neighbours_to_the_events_index(api, app):
    app.engine.add("secret", [{"_time": stamp(NOW - 1 - 60 * 60 + 20), "_id": "elsewhere",
                               "_type": "test:other", "userIdentity": {"userName": "alice"}}])
    found = data(around(api, "event_id=prod-0060&fields=_index,userIdentity.userName"))
    assert ids(found) == ["prod-0057", "prod-0060", "prod-0063"]
    assert found["fields"] == ["_index", "userIdentity.userName"]
    assert found["values"] == {"_index": ["prod"], "userIdentity.userName": ["alice"]}
    # `_index` chooses the indexes; it is not a filter term.
    assert found["query"] == '_index=prod userIdentity.userName="alice"'
    only = data(around(api, "event_id=prod-0060&fields=_index&before=1m&after=1m"))
    assert ids(only) == ["prod-0059", "prod-0060", "prod-0061"] and only["query"] == "_index=prod"


def test_a_field_with_several_values_matches_any_of_them(api, app):
    app.engine.add("prod", [
        {"_time": stamp(NOW - 3000), "_id": "multi", "_type": "test:multi",
         "resources": [{"arn": "arn:aws:s3:::example-a"}, {"arn": "arn:aws:s3:::example-b"}]},
        {"_time": stamp(NOW - 3010), "_id": "has-b", "_type": "test:multi",
         "resources": [{"arn": "arn:aws:s3:::example-b"}]},
        {"_time": stamp(NOW - 3020), "_id": "has-c", "_type": "test:multi",
         "resources": [{"arn": "arn:aws:s3:::example-c"}]}])
    found = data(around(api, "index=prod&event_id=multi&fields=resources.arn"))
    assert ids(found) == ["multi", "has-b"]
    assert found["values"] == {"resources.arn": ["arn:aws:s3:::example-a",
                                                 "arn:aws:s3:::example-b"]}


def test_a_busy_window_is_cut_at_its_far_ends_never_around_the_event(api):
    found = data(around(api, "index=prod&event_id=prod-0060&before=30m&after=30m&limit=3"))
    assert found["truncated"] is True
    # Three newer; the older side's three are the event itself and its two neighbours.
    assert ids(found) == ["prod-0057", "prod-0058", "prod-0059", "prod-0060", "prod-0061",
                          "prod-0062"]
    assert found["position"] == 3 and (found["older"], found["newer"]) == (2, 3)


def test_the_newest_and_oldest_events_have_one_sided_windows(api):
    newest = data(around(api, "index=prod&event_id=prod-0000"))
    assert ids(newest)[0] == "prod-0000" and (newest["newer"], newest["older"]) == (0, 5)
    oldest = data(around(api, "index=prod&event_id=prod-0119"))
    assert ids(oldest)[-1] == "prod-0119" and (oldest["newer"], oldest["older"]) == (5, 0)


def test_context_costs_three_searches(api, app):
    before = len(app.engine.calls)
    around(api, "index=prod&event_id=prod-0060&fields=eventName")
    assert len(app.engine.calls) - before == 3


def test_an_event_id_with_odd_characters_is_matched_literally(api, app):
    app.engine.add("prod", [{"_time": stamp(NOW - 30), "_id": 'we"ird *id|x', "_type": "t:t"}])
    from urllib.parse import quote
    found = data(around(api, "index=prod&before=0&after=0&event_id=" + quote('we"ird *id|x')))
    assert ids(found) == ['we"ird *id|x']


@pytest.mark.parametrize("query, status, field", [
    ("index=prod", 400, "event_id"),
    ("index=prod&event_id=prod-0001&before=soon", 400, "before"),
    ("index=prod&event_id=prod-0001&after=-5", 400, "after"),
    ("index=prod&event_id=prod-0001&before=8d", 400, "before"),
    ("index=prod&event_id=prod-0001&limit=0", 400, "limit"),
    ("index=prod&event_id=prod-0001&fields=nosuchfield", 400, "fields"),
    ("index=prod&event_id=prod-0001&fields=a,b,c,d,e,f,g,h,i", 400, "fields"),
    ("index=pr%20od&event_id=prod-0001", 400, "index"),
])
def test_bad_context_requests(api, query, status, field):
    response = around(api, query)
    assert response.status == status
    assert data(response)["error"]["field"] == field


def test_an_unknown_event_is_404(api):
    response = around(api, "index=prod&event_id=nope")
    assert response.status == 404
    assert data(response)["error"]["code"] == "not_found"
    assert around(api, "index=secret&event_id=prod-0001").status == 404   # another index's id


def test_an_index_outside_the_scope_is_refused_before_any_search(api, app, user):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert around(api, "index=prod&event_id=prod-0001", principal=scoped).status == 200
    before = len(app.engine.calls)
    response = around(api, "index=secret&event_id=secret-0001", principal=scoped)
    assert response.status == 403
    assert data(response)["error"]["index"] == "secret"
    assert len(app.engine.calls) == before
