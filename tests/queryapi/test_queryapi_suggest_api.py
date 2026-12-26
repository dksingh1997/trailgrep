"""POST /v1/query/suggest: candidates, ranking, how many searches a request costs."""

import pytest
from queryapi_testlib import NOW, Clock, data, make_events, stamp

from trailgrep.api.testing import FakeApp, call
from trailgrep.engine import EngineError
from trailgrep.queryapi.suggest import (BOOKKEEPING_SEARCHES, VALUE_CANDIDATES, VALUE_MAX_SCAN,
                                     WIDE_CANDIDATES)


@pytest.fixture
def suggest(api, app):
    """`suggest(text)` -> the response body, with `calls`: engine searches it cost."""
    def ask(text, cursor=None, principal=None, **more):
        body = dict({"query": text, "start": "-3h"}, **more)
        if cursor is not None:
            body["cursor"] = cursor
        before = len(app.engine.calls)
        response = api("POST", "/v1/query/suggest", body, principal=principal)
        assert response.status == 200, data(response)
        found = data(response)
        found["calls"] = len(app.engine.calls) - before
        return found
    return ask


def texts(found):
    return [item["text"] for item in found["items"]]


def test_the_response_shape(suggest):
    found = suggest("ev")
    assert sorted(found) == ["calls", "context", "cursor", "items", "replace"]
    assert found["context"] == "field"
    assert found["cursor"] == {"kind": "field", "prefix": "ev", "field": None, "op": None,
                                "stage": None}
    assert found["replace"] == {"start": 0, "end": 2}
    assert found["items"] == [{"text": "eventName", "kind": "field",
                               "detail": "string, in 100% of events",
                               "insert": "eventName:", "replace": [0, 2]}]


# --------------------------------------------------------------------------- fields


def test_an_empty_box_offers_the_fields_most_filled_first(suggest):
    found = suggest("")
    names = texts(found)
    assert names[0] == "_type"
    assert set(names) == {"_type", "bytes", "eventName", "sourceIPAddress", "status",
                          "userIdentity.arn", "userIdentity.userName", "errorCode", "_index",
                          "_id", "_time"}
    assert names.index("errorCode") > names.index("status")     # in half of the events
    assert set(names[-3:]) == {"_index", "_id", "_time"}        # bookkeeping fields go last
    assert {item["kind"] for item in found["items"]} == {"field"}


def test_field_names_match_by_prefix_then_path_segment_then_substring(suggest):
    assert texts(suggest("user")) == ["userIdentity.arn", "userIdentity.userName"]
    assert texts(suggest("arn")) == ["userIdentity.arn"]                 # a path segment
    assert texts(suggest("Name")) == ["eventName", "userIdentity.userName"]      # inside a name
    assert texts(suggest("ADDR")) == ["sourceIPAddress"]                 # any letter case
    assert texts(suggest("s"))[:2] == ["sourceIPAddress", "status"]      # prefix before substring


def test_a_field_is_inserted_with_the_operator_that_suits_its_type(suggest):
    inserts = dict((item["text"], item["insert"]) for item in suggest("")["items"])
    assert inserts["eventName"] == "eventName:"
    assert inserts["status"] == "status="
    assert inserts["_type"] == "_type="


def test_choosing_a_field_before_an_operator_replaces_the_name_only(suggest):
    found = suggest("eventName=ConsoleLogin", cursor=5)
    assert found["replace"] == {"start": 0, "end": 9}
    assert found["items"][0]["insert"] == "eventName"


def test_keywords_are_offered_beside_fields_once_something_is_typed(suggest):
    found = suggest("eventName=ConsoleLogin an")
    assert ("and", "keyword") in [(item["text"], item["kind"]) for item in found["items"]]
    assert "and" not in texts(suggest("eventName=ConsoleLogin "))


def test_recently_used_fields_come_first(api, suggest, user):
    ann, ben = user("ann", "analyst"), user("ben", "analyst")
    assert texts(suggest("", principal=ann))[0] == "_type"
    api("POST", "/v1/query", {"query": "_index=prod sourceIPAddress=198.51.100.1 "
                                       "| stats count() by errorCode"}, principal=ann)
    assert texts(suggest("", principal=ann))[:2] == ["sourceIPAddress", "errorCode"]
    assert texts(suggest("", principal=ben))[0] == "_type"          # ann's history is hers
    # Inside a tier only: `status` starts with "s", so it still beats a substring match.
    api("POST", "/v1/query", {"query": "_index=prod userIdentity.userName=alice"},
        principal=ann)
    assert texts(suggest("s", principal=ann))[:2] == ["sourceIPAddress", "status"]
    assert texts(suggest("e", principal=ann))[:2] == ["errorCode", "eventName"]


def test_recent_fields_survive_a_restart(api, app, suggest, user):
    ann = user("ann", "analyst")
    api("POST", "/v1/query", {"query": "_index=prod errorCode=AccessDenied"}, principal=ann)
    app.services.pop("queryapi").stop()          # a new process: memory is gone
    assert texts(suggest("", principal=ann))[0] == "errorCode"


# --------------------------------------------------------------------------- operators


def test_operators_after_a_field_put_the_likely_one_first(suggest):
    text_field = suggest("eventName ")
    assert text_field["context"] == "operator"
    assert texts(text_field)[:3] == [":", "=", "!="]
    assert texts(suggest("status "))[:4] == ["=", "!=", ">", ">="]
    assert all(item["detail"] for item in text_field["items"])


def test_a_half_typed_operator_narrows_the_list(suggest):
    assert texts(suggest("eventName!")) == ["!="]


# --------------------------------------------------------------------------- values


def test_values_of_a_field_most_frequent_first_with_counts(suggest):
    found = suggest("_index=prod eventName=")
    assert found["context"] == "value"
    assert found["cursor"] == {"kind": "value", "prefix": "", "field": "eventName", "op": "=",
                                "stage": None}
    assert sorted(texts(found)) == ["AssumeRole", "ConsoleLogin", "CreateAccessKey", "GetObject",
                                    "PutObject"]
    assert {item["detail"] for item in found["items"]} == {"24 events"}
    assert {item["kind"] for item in found["items"]} == {"value"}
    status = suggest("_index=prod status=")
    assert [(item["text"], item["detail"]) for item in status["items"]] == [
        ("200", "108 events"), ("500", "12 events")]


def test_values_narrow_as_the_caller_types(suggest):
    assert texts(suggest("eventName=Con")) == ["ConsoleLogin"]
    assert texts(suggest("eventName:login")) == ["ConsoleLogin"]         # inside the value
    assert set(texts(suggest("eventName:object"))) == {"GetObject", "PutObject"}
    assert texts(suggest("status=5")) == ["500"]
    assert texts(suggest("userIdentity.userName=al")) == ["alice"]
    assert texts(suggest("eventName=zzz")) == []


def test_values_are_those_left_by_the_rest_of_the_filter(suggest):
    found = suggest("_index=prod status=500 eventName=")
    # Every tenth event has status 500; those are events 0, 10, 20 ... with two actions.
    assert sorted((item["text"], item["detail"]) for item in found["items"]) == [
        ("ConsoleLogin", "12 events")]
    after = suggest("_index=prod userIdentity.userName= status=500", cursor=34)
    assert after["cursor"]["field"] == "userIdentity.userName"
    assert sorted(texts(after)) == ["alice", "bob", "carol"]
    assert {item["detail"] for item in after["items"]} == {"4 events"}


def test_an_alternative_does_not_narrow_the_values(suggest):
    found = suggest("_index=prod status=500 or eventName=")
    assert len(found["items"]) == 5


def test_values_inside_a_group_and_inside_quotes(suggest):
    group = suggest("eventName:(ConsoleLogin Ass")
    assert texts(group) == ["AssumeRole"] and group["replace"] == {"start": 24, "end": 27}
    quoted = suggest('eventName="Con')
    assert quoted["items"][0]["insert"] == '"ConsoleLogin"'
    assert quoted["replace"] == {"start": 10, "end": 14}


def test_a_value_that_needs_quotes_is_inserted_quoted(suggest, app):
    app.engine.add("prod", [{"_time": stamp(NOW - 30), "_id": "ua-1", "_type": "web:access",
                             "userAgent": "Mozilla/5.0 (X11; Linux)"}])
    found = suggest("_index=prod userAgent=")
    assert found["items"] == [{"text": "Mozilla/5.0 (X11; Linux)", "kind": "value",
                               "detail": "1 event", "insert": '"Mozilla/5.0 (X11; Linux)"',
                               "replace": [22, 22]}]


def test_the_cursor_inside_a_value_replaces_the_whole_value(suggest):
    found = suggest("eventName=ConsoleLogin | stats count()", cursor=10)
    assert found["replace"] == {"start": 10, "end": 22}
    assert len(found["items"]) == 5


def test_index_names_come_from_the_engine_and_the_callers_scope(suggest, user):
    assert texts(suggest("_index=")) == ["prod", "secret"]
    assert suggest("_index=")["calls"] == 0
    assert texts(suggest("_index=se")) == ["secret"]
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert texts(suggest("_index=", principal=scoped)) == ["prod"]


def test_no_values_and_no_search_for_an_index_outside_the_scope(suggest, user):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    inside = suggest("_index=prod eventName=", principal=scoped)
    assert len(inside["items"]) == 5
    for text in ("_index=secret eventName=", "_index=secret ", "_index=secret ev",
                 "_index=secret eventName "):
        found = suggest(text, principal=scoped)
        assert found["calls"] == 0, text
        # `_index` itself is always offered; nothing read from the index is.
        assert [item["text"] for item in found["items"]
                if item["kind"] in ("field", "value") and item["text"] != "_index"] == [], text


def test_time_fields_and_unknown_fields_offer_no_values(suggest):
    assert suggest("_time=")["items"] == []
    assert suggest("_time=")["calls"] == 0
    assert suggest("nosuchfield=")["items"] == []


# --------------------------------------------------------------------------- stages


def test_stage_names_after_a_pipe_with_one_line_of_help(suggest):
    found = suggest("eventName=ConsoleLogin | ")
    assert found["context"] == "stage" and found["calls"] == 0
    assert texts(found)[:4] == ["stats", "count", "timechart", "top"]
    for item in found["items"]:
        assert item["kind"] == "stage" and item["detail"] and "\n" not in item["detail"]
    assert texts(suggest("x | st"))[0] == "stats"
    assert texts(suggest("x | wh")) == ["where"]
    assert texts(suggest("x | ti"))[0] == "timechart"
    assert suggest("x | st")["items"][0]["insert"] == "stats "


def test_aggregates_in_stats_and_spans_in_timechart(suggest):
    found = suggest("x | stats ")
    assert found["context"] == "aggregate"
    assert found["cursor"] == {"kind": "aggregate", "prefix": "", "field": None, "op": None,
                                "stage": "stats"}
    assert texts(found)[:3] == ["count", "dc", "sum"]
    assert texts(suggest("x | stats co")) == ["count", "countdistinct", "distinct_count"]
    assert suggest("x | stats co")["items"][0]["insert"] == "count()"
    assert suggest("x | stats su")["items"][0]["insert"] == "sum("
    chart = suggest("x | timechart ")
    assert texts(chart)[:2] == ["span=1m", "span=5m"]
    assert "count" in texts(chart)
    assert "span=1m" not in texts(suggest("x | timechart span=5m "))


def test_by_and_as_after_an_aggregate_then_fields_after_by(suggest):
    assert texts(suggest("x | stats count() ")) == ["by", "as"]
    found = suggest("_index=prod | stats count() by ev")
    assert found["context"] == "by"
    assert found["items"][0]["text"] == "eventName"
    assert found["items"][0]["insert"] == "eventName"            # no operator after `by`
    assert "eventName" in texts(suggest("x | stats count() by sourceIPAddress, "))


def test_functions_and_fields_in_where_and_eval(suggest):
    found = suggest("x | eval n = lo")
    assert texts(found)[:2] == ["lower", "floor"]
    assert found["items"][0] == {"text": "lower", "kind": "function",
                                 "detail": "lower(s): lower case", "insert": "lower(",
                                 "replace": [13, 15]}
    mixed = suggest("x | where sta")
    assert [(item["text"], item["kind"]) for item in mixed["items"]] == [
        ("status", "field"), ("startswith", "function")]
    empty = suggest("x | where ")
    kinds = [item["kind"] for item in empty["items"]]
    assert "field" in kinds and "function" in kinds
    assert kinds.index("field") < kinds.index("function")


def test_columns_of_the_table_made_so_far_are_offered_after_stats(suggest):
    found = suggest("_index=prod | stats count() as n by eventName | sort ")
    assert texts(found) == ["eventName", "n"] and found["calls"] == 0
    assert texts(suggest("_index=prod | stats count() by eventName | where c"))[0] == "count"
    assert texts(suggest("_index=prod | top 5 eventName | fields ")) == ["eventName", "count",
                                                                         "percent"]
    assert "sourceIPAddress" in texts(suggest("_index=prod | sort "))     # events: the fields


# --------------------------------------------------------------------------- cost, limits


SUGGEST_TEXTS = [
    "", "ev", "eventName ", "eventName=", "eventName=Con", "eventName=con", "eventName:Con",
    "eventName:login", "_index=logs eventName=", "_index=logs status=500 eventName=",
    "_index=logs userIdentity.userName:alice eventName=", "error eventName=Con",
    "userIdentity.arn=arn:aws", "sourceIPAddress=198.51", "status=", "status=5", "bytes>",
    "_index=", "x | ", "x | stats ", "x | stats count() by ", "x | where ", "x | where eventName=",
    "x | eval n = lo", "x | sort ", "eventName:(ConsoleLogin Ass", '"open quote',
    "x | stats count( | so", "((( ev", "x | bogus ", "user in {{ eventName=", "eventName=Console Lo",
    "not eventName=Con", "status=500 or eventName=Con", "_type=aws:cloudtrail eventName:ass",
]


def kinds_of(calls):
    """What each engine search did: read `rows`, built an `aggregation`, or only counted."""
    return ["aggregation" if body.get("aggs") else "rows" if body.get("size", 10) else "count"
            for _, body, _, _ in calls]


@pytest.fixture
def profiled(router):
    """`profiled("lean")` -> `(app, ask)`: an app whose one index, `logs`, has that
    profile, and `ask(text)`, which returns the suggestion response and what it cost."""
    made = []

    def build(profile):
        app = FakeApp(now=Clock())
        app.engine.create_index("logs", profile=profile)
        app.engine.add("logs", make_events(index_tag="logs"))
        made.append(app)
        real = app.query
        seen = []

        def spy(request, text, start=None, end=None, **options):
            result = real(request, text, start, end, **options)
            seen.append((text, options, result.meta))
            return result
        app.query = spy

        def ask(text, **more):
            searches, lookups, queries = len(app.engine.calls), len(app.engine.kind_calls), len(seen)
            response = call(app, router, "POST", "/v1/query/suggest",
                            dict({"query": text, "start": "-3h"}, **more))
            assert response.status == 200, data(response)
            return {"body": data(response), "queries": seen[queries:],
                    "searches": kinds_of(app.engine.calls[searches:]),
                    "lookups": len(app.engine.kind_calls) - lookups}
        return app, ask
    yield build
    for app in made:
        service = app.services.get("queryapi")
        if service is not None:
            service.stop()


@pytest.mark.parametrize("profile", ["full", "lean", "compact", "slim"])
def test_a_suggestion_costs_at_most_one_search_that_reads_rows_or_aggregates(profiled, profile):
    """The rule, on every index profile: one request makes at most one `app.query` call;
    in it at most one engine search reads rows or aggregates; the rest of what the
    executor does is bookkeeping, which is bounded: count-only searches and one lookup
    of field types. `meta.engine_queries` is their sum."""
    app, ask = profiled(profile)
    for text in SUGGEST_TEXTS:
        for attempt in ("cold", "warm"):       # the second time the catalogue is cached
            cost = ask(text)
            where = "%s, %r, %s: %s" % (profile, text, attempt, cost["searches"])
            assert len(cost["queries"]) <= 1, where
            heavy = [kind for kind in cost["searches"] if kind != "count"]
            assert len(heavy) <= 1, where
            assert cost["searches"].count("count") <= BOOKKEEPING_SEARCHES, where
            assert cost["lookups"] <= 1, where
            for _, _, meta in cost["queries"]:
                assert meta["engine_queries"] == len(cost["searches"]) + cost["lookups"], where
                assert meta["engine_queries"] <= 1 + BOOKKEEPING_SEARCHES + 1, where
            if heavy == ["rows"] and cost["queries"]:
                # A catalogue sample, or the row check of a value lookup: one bounded page.
                _, options, _ = cost["queries"][0]
                assert options.get("max_scan") == VALUE_MAX_SCAN or options["limit"] <= 1000, where


@pytest.mark.parametrize("profile, sent", [
    # Every field has its own tokens: "contains con" runs in the engine.
    ("full", "eventName:*con* | top %d eventName" % VALUE_CANDIDATES),
    # No tokens for each field: it would cost a list of the field's values first. The
    # lookup is not narrowed; more values are asked for and matched here.
    ("lean", "* | top %d eventName" % WIDE_CANDIDATES),
    ("compact", "* | top %d eventName" % WIDE_CANDIDATES),
    # The same on `slim`, where a source field has no value column either: the engine
    # cannot aggregate it, so the `top` is counted from one bounded page of rows.
    ("slim", "* | top %d eventName" % WIDE_CANDIDATES),
])
def test_what_was_typed_narrows_the_lookup_only_where_the_engine_can_do_it_alone(
        profiled, profile, sent):
    app, ask = profiled(profile)
    cost = ask("eventName=con")
    assert [text for text, _, _ in cost["queries"]] == [sent]
    assert [item["text"] for item in cost["body"]["items"]] == ["ConsoleLogin"]   # either way
    if profile == "slim":
        assert [kind for kind in cost["searches"] if kind != "count"] == ["rows"]
        assert cost["queries"][0][1].get("max_scan") == VALUE_MAX_SCAN
        return
    assert cost["searches"].count("aggregation") == 1
    # A prefix with punctuation is a prefix match on the value, which every profile can do.
    prefix = ask("userIdentity.arn=arn:aws")
    assert [text for text, _, _ in prefix["queries"]] == [
        "userIdentity.arn=arn:aws* | top %d userIdentity.arn" % VALUE_CANDIDATES]
    assert len(prefix["body"]["items"]) == 3


@pytest.mark.parametrize("profile, sent", [
    ("full", "_index=logs userIdentity.userName:alice | top 100 eventName"),
    # On `lean` a `field:word` term is not answered by the engine alone, so it is left
    # out: the values are the field's, not only those beside alice.
    ("lean", "_index=logs | top 100 eventName"),
])
def test_the_rest_of_the_filter_is_used_only_where_the_engine_can_do_it_alone(
        profiled, profile, sent):
    app, ask = profiled(profile)
    cost = ask("_index=logs userIdentity.userName:alice eventName=")
    assert [text for text, _, _ in cost["queries"]] == [sent]
    assert len(cost["body"]["items"]) == 5
    # `=` is an exact match on the value, which every profile answers.
    exact = ask("_index=logs status=500 eventName=")
    assert [text for text, _, _ in exact["queries"]] == [
        "_index=logs status=500 | top 100 eventName"]


def test_field_names_cost_one_search_then_none_while_the_catalogue_is_fresh(suggest, clock):
    assert suggest("ev")["calls"] == 1
    assert suggest("eventN")["calls"] == 0
    assert suggest("x | stats count() by ")["calls"] == 0
    clock.advance(61)
    assert suggest("ev")["calls"] == 1


def test_stage_and_function_names_never_search(suggest):
    for text in ("x | ", "x | st", "x | stats ", "x | stats count() ", "x | timechart "):
        assert suggest(text)["calls"] == 0, text


def test_limit_and_cursor_arguments(api, suggest):
    assert len(suggest("")["items"]) == 11
    assert len(suggest("", limit=3)["items"]) == 3
    assert len(suggest("x | eval n = ", limit=500)["items"]) == 50          # the maximum
    assert len(suggest("x | ", limit=500)["items"]) == 31          # every stage there is
    assert len(suggest("x | ")["items"]) == 20                     # the default
    assert suggest("ev", cursor=99)["cursor"]["prefix"] == "ev"   # past the end: the end
    for body in ({"query": "ev", "cursor": -1}, {"query": "ev", "cursor": "2"},
                 {"query": "ev", "limit": 0}, {"query": 5}, {"query": "ev", "start": "nope"}):
        assert api("POST", "/v1/query/suggest", body).status == 400, body


def test_a_missing_query_is_an_empty_box(api):
    found = data(api("POST", "/v1/query/suggest", {}))
    assert found["context"] == "field" and found["items"]


@pytest.mark.parametrize("text", [
    '"open quote', "'", "`", "((((", "))))", "| | |", "x | stats (((", "eventName=( | ",
    "x | where a = \"un", "{{ {{", "}} |", "let $a = ", "x | sort -", "a b c | | | stats",
    "eventName:(ConsoleLogin", "status>=", "=", "x | head abc ", "\x00", "x" * 5000,
])
def test_broken_text_is_answered_not_refused(api, text):
    for cursor in (None, 0, len(text) // 2):
        body = {"query": text, "start": "-1h"}
        if cursor is not None:
            body["cursor"] = cursor
        response = api("POST", "/v1/query/suggest", body)
        assert response.status == 200, (text[:40], cursor)
        assert isinstance(data(response)["items"], list)


def test_suggestions_still_come_when_the_engine_is_down(suggest, app, monkeypatch):
    def down(*args, **kwargs):
        raise EngineError("connection refused", status=None)

    monkeypatch.setattr(app.engine, "search", down)
    assert texts(suggest("x | st"))[0] == "stats"
    assert suggest("ev")["items"] == []
    assert suggest("eventName=")["items"] == []
    assert texts(suggest("x | where lo"))[0] == "lower"


def test_a_scoped_caller_gets_their_own_catalogue_not_a_cached_one(suggest, app, user, monkeypatch):
    """The catalogue cache is keyed by data scope. FakeApp applies no scope, so the scope
    is simulated: the scoped caller's sample holds one field only."""
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert "errorCode" in texts(suggest(""))                 # the system caller fills the cache
    real = app.query

    def narrow(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        result = real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)
        if getattr(request, "principal", None) is scoped and result.events is not None:
            result.events = [{"_time": event["_time"], "eventName": event["eventName"]}
                             for event in result.events]
        return result

    monkeypatch.setattr(app, "query", narrow)
    found = suggest("", principal=scoped)
    assert found["calls"] == 1
    assert set(texts(found)) == {"eventName", "_time", "_index"}


def test_the_answer_has_the_shape_of_the_web_fixture(suggest):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock",
                        "POST_v1_query_suggest.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    found = suggest(wanted["cursor"]["prefix"])       # what the fixture's caller had typed
    assert set(wanted) <= set(found)
    assert found["context"] == wanted["context"] == "field"
    assert found["cursor"] == wanted["cursor"]
    assert found["replace"] == wanted["replace"]
    assert set(wanted["items"][0]) <= set(found["items"][0])
    assert found["items"][0]["insert"] == wanted["items"][0]["insert"] == "eventName:"
