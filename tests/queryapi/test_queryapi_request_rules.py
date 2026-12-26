"""Rules every query endpoint shares: an empty query, the `index` field, a field the
endpoint does not take, relative times and `all`, and the hint for `sort -count()`."""

import pytest
from queryapi_testlib import NOW, body_text, data, stamp

from trailgrep.api.routes import query as query_routes
from trailgrep.queryapi import QueryApiError
from trailgrep.queryapi.timerange import is_all, resolve_range, resolve_time, rfc3339

RUN, VALIDATE, SUGGEST = "/v1/query", "/v1/query/validate", "/v1/query/suggest"
HISTOGRAM, EXPORT, JOBS = "/v1/query/histogram", "/v1/query/export", "/v1/query/jobs"
#: The six POST endpoints that take a query, with what each accepts.
ENDPOINTS = [
    (RUN, ["query", "index", "start", "end", "limit", "max_scan"]),
    (VALIDATE, ["query", "index", "start", "end"]),
    (SUGGEST, ["query", "cursor", "index", "start", "end", "limit"]),
    (HISTOGRAM, ["query", "index", "start", "end", "buckets", "span_seconds", "max_scan"]),
    (EXPORT, ["query", "index", "start", "end", "format", "fields", "columns", "limit",
              "max_scan", "raw_cells"]),
    (JOBS, ["query", "index", "start", "end", "limit", "max_scan"]),
]
RUNNERS = [RUN, HISTOGRAM, EXPORT, JOBS]


@pytest.fixture
def jobs(app):
    from trailgrep.queryapi import service
    return service.get(app).jobs


def job_events(api, jobs, response):
    """The events a job holds once it is done."""
    job = data(response)
    assert jobs.wait(job["job_id"])
    done = data(api("GET", "/v1/query/jobs/%s?limit=1000" % job["job_id"]))
    assert done["status"] == "done", done
    return done["result"]["events"]


def ids_from(api, jobs, url, body):
    """The `_id` of every event the endpoint returns for `body` (not for a histogram)."""
    response = api("POST", url, dict(body, format="jsonl") if url == EXPORT else body)
    assert response.status in (200, 202), data(response)
    if url == RUN:
        events = data(response)["events"]
    elif url == EXPORT:
        import json
        events = [json.loads(line) for line in body_text(response).splitlines()]
    else:
        events = job_events(api, jobs, response)
    return sorted(event["_id"] for event in events)


# --------------------------------------------------------------------------- an empty query


@pytest.mark.parametrize("text", ["", "   ", None, "*"])
def test_an_empty_query_is_every_event_in_the_time_range(api, jobs, text):
    body = {"start": "-5m", "end": "now"}
    if text is not None:
        body["query"] = text
    wanted = sorted(["prod-%04d" % n for n in range(5)] + ["secret-%04d" % n for n in range(5)])
    for url in (RUN, EXPORT, JOBS):
        assert ids_from(api, jobs, url, body) == wanted, url
    chart = data(api("POST", HISTOGRAM, body))
    assert chart["total"] == 10
    checked = data(api("POST", VALIDATE, body))
    assert checked["valid"] is True and checked["query"] == "*"
    assert checked["indexes"] == ["prod", "secret"]


def test_an_empty_query_keeps_the_time_range_and_limit_rules(api):
    assert len(data(api("POST", RUN, {"query": ""}))["events"]) == 100           # the default
    assert len(data(api("POST", RUN, {"query": "", "limit": 3}))["events"]) == 3
    for url in RUNNERS:
        refused = api("POST", url, {"query": "", "start": "now", "end": "-1h"})
        assert refused.status == 400 and data(refused)["error"]["field"] == "start", url
        field = "limit" if url != HISTOGRAM else "buckets"
        refused = api("POST", url, {"query": "", field: -1})
        assert refused.status == 400 and data(refused)["error"]["field"] == field, url


def test_an_empty_query_is_remembered_as_the_query_that_ran(api, user):
    ann = user("ann", "analyst")
    api("POST", RUN, {"query": "  "}, principal=ann)
    items = data(api("GET", "/v1/query/history", principal=ann))["items"]
    assert [item["query"] for item in items] == ["*"]


# --------------------------------------------------------------------------- unknown fields


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
def test_a_field_the_endpoint_does_not_take_is_refused_not_ignored(api, app, url, accepted):
    before = len(app.engine.calls)
    for name in ("indices", "from", "to", "earliest", "time_range", "Query", "filter", "size"):
        response = api("POST", url, {"query": "_index=prod", name: "prod"})
        assert response.status == 400, (url, name)
        error = data(response)["error"]
        assert error["code"] == "invalid_request" and error["field"] == name
        assert error["accepted"] == accepted
        # The message names the field and lists what the endpoint takes.
        assert "`%s`" % name in error["message"]
        assert ", ".join(accepted) in error["message"]
    assert len(app.engine.calls) == before                       # nothing was run
    assert app.store.count("query_jobs", {"record": "job"}) == 0


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
def test_every_field_an_endpoint_lists_is_one_it_takes(api, url, accepted):
    samples = {"query": "_index=prod", "index": None, "start": "-1h", "end": "now", "limit": 5,
               "max_scan": 1000, "cursor": 3, "buckets": 10, "span_seconds": 600,
               "format": "jsonl", "fields": ["eventName"], "columns": ["eventName"],
               "raw_cells": True}
    assert set(accepted) <= set(samples)
    for name in accepted:
        if name in ("index", "columns", "span_seconds"):
            continue                                  # sent on their own below
        response = api("POST", url, {"query": "_index=prod", name: samples[name]})
        assert response.status in (200, 202), (url, name, data(response))
    whole = dict((name, samples[name]) for name in accepted
                 if name not in ("index", "columns", "span_seconds"))
    assert api("POST", url, whole).status in (200, 202)


def test_a_field_one_endpoint_takes_is_not_taken_by_another(api):
    for url, body in [(RUN, {"query": "x", "format": "csv"}),
                      (RUN, {"query": "x", "cursor": 1}),
                      (VALIDATE, {"query": "x", "limit": 5}),
                      (SUGGEST, {"query": "x", "max_scan": 5}),
                      (HISTOGRAM, {"query": "x", "limit": 5}),
                      (HISTOGRAM, {"query": "x", "bars": 12}),
                      (EXPORT, {"query": "x", "buckets": 5}),
                      (JOBS, {"query": "x", "format": "csv"})]:
        response = api("POST", url, body)
        assert response.status == 400, (url, body)
        assert data(response)["error"]["field"] == sorted(set(body) - {"query"})[0]


# --------------------------------------------------------------------------- index


def test_index_in_the_body_means_what_index_in_the_query_means(api, jobs):
    in_text = {"query": "_index=secret ConsoleLogin", "start": "-1h"}
    in_body = {"query": "ConsoleLogin", "index": "secret", "start": "-1h"}
    for url in (RUN, EXPORT, JOBS):
        found = ids_from(api, jobs, url, in_body)
        assert found == ids_from(api, jobs, url, in_text) == ["secret-0000", "secret-0005"], url
    assert data(api("POST", HISTOGRAM, in_body))["buckets"] == \
        data(api("POST", HISTOGRAM, in_text))["buckets"]
    assert data(api("POST", HISTOGRAM, in_body))["total"] == 2
    checked = data(api("POST", VALIDATE, in_body))
    assert checked["query"] == "_index=secret ConsoleLogin" and checked["indexes"] == ["secret"]
    # The executor reports the indexes it read; the body's `index` shows there like any other.
    assert data(api("POST", RUN, in_body))["meta"]["indexes"] == ["secret"]
    assert data(api("POST", HISTOGRAM, in_body))["meta"]["indexes"] == ["secret"]


@pytest.mark.parametrize("index, wanted", [
    ("prod", 5), ("secret", 5), (["prod"], 5), (["prod", "secret"], 10), ("prod,secret", 10),
    ("prod, secret", 10), (["prod,secret"], 10), ("sec*", 5), ("*", 10), (["pr*", "secret"], 10),
    ("nomatch*", 0), (["prod", "prod"], 5),
])
def test_index_is_a_name_a_pattern_or_a_list_of_them(api, index, wanted):
    body = {"query": "", "index": index, "start": "-5m"}
    assert len(data(api("POST", RUN, dict(body, limit=1000)))["events"]) == wanted
    assert data(api("POST", HISTOGRAM, body))["total"] == wanted
    # `indexes` is read as `index`.
    renamed = {"query": "", "indexes": index, "start": "-5m", "limit": 1000}
    assert len(data(api("POST", RUN, renamed))["events"]) == wanted


def test_index_applies_to_a_query_with_stages_an_or_and_a_subquery(api):
    counted = data(api("POST", RUN, {"query": "| stats count() as n", "index": "secret"}))
    assert counted["rows"] == [[10]]
    either = data(api("POST", RUN, {"query": "eventName=ConsoleLogin or eventName=AssumeRole",
                                    "index": "secret", "limit": 1000}))
    assert len(either["events"]) == 4
    assert {event["_index"] for event in either["events"]} == {"secret"}
    nested = data(api("POST", RUN, {
        "query": "sourceIPAddress in {{ _index=prod status=500 | fields sourceIPAddress }} "
                 "| stats count() as n", "index": "secret"}))
    assert nested["rows"][0][0] > 0


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
def test_index_in_both_the_query_and_the_body_is_refused(api, app, url, accepted):
    before = len(app.engine.calls)
    for text in ("_index=prod ConsoleLogin", "@index=prod", "_index=(prod secret) x",
                 "ConsoleLogin _index=secret"):
        response = api("POST", url, {"query": text, "index": "prod"})
        assert response.status == 400, (url, text)
        error = data(response)["error"]
        assert error["code"] == "invalid_request" and error["field"] == "index"
        assert "one or the other" in error["message"]
    assert len(app.engine.calls) == before


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
@pytest.mark.parametrize("index", ["", [], [""], " , ", 7, True, {"name": "prod"}, ["prod", 7],
                                   "prod | stats count()", "a b", "_index=prod", "(prod)",
                                   ['prod" or "x'], "x" * 300])
def test_an_index_that_is_not_a_name_or_pattern_is_refused(api, app, url, accepted, index):
    before = len(app.engine.calls)
    response = api("POST", url, {"query": "ConsoleLogin", "index": index})
    assert response.status == 400, (url, index)
    assert data(response)["error"]["field"] == "index"
    assert len(app.engine.calls) == before


def test_index_and_indexes_together_are_refused_and_null_is_no_index(api):
    both = api("POST", RUN, {"query": "x", "index": "prod", "indexes": ["prod"]})
    assert both.status == 400 and data(both)["error"]["field"] == "indexes"
    found = data(api("POST", RUN, {"query": "", "index": None, "start": "-5m"}))
    assert len(found["events"]) == 10


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
def test_an_index_outside_the_callers_scope_is_refused_like_one_in_the_query(api, app, user,
                                                                            url, accepted):
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    before = len(app.engine.calls)
    for index in ("secret", ["prod", "secret"]):
        response = api("POST", url, {"query": "ConsoleLogin", "index": index}, principal=scoped)
        assert response.status == 403, (url, index)
        assert data(response)["error"]["index"] == "secret"
    if url != SUGGEST:      # a suggestion for such text offers nothing, and says nothing
        written = api("POST", url, {"query": "_index=secret ConsoleLogin"}, principal=scoped)
        assert written.status == 403 and data(written)["error"]["index"] == "secret"
    assert len(app.engine.calls) == before
    assert api("POST", url, {"query": "ConsoleLogin", "index": "prod"},
               principal=scoped).status in (200, 202)


def test_suggestions_come_from_the_index_in_the_body(api, app):
    app.engine.add("other", [{"_time": stamp(NOW - 30), "_id": "o-1", "_type": "test:other",
                              "colour": "red"}])

    def offered(body):
        response = api("POST", SUGGEST, dict(body, start="-3h"))
        assert response.status == 200, data(response)
        return [item["text"] for item in data(response)["items"]]

    assert "colour" in offered({"query": "", "index": "other"})
    assert "eventName" not in offered({"query": "", "index": "other"})
    assert "colour" not in offered({"query": "", "index": "prod"})
    assert offered({"query": "colour=", "index": "other"}) == ["red"]
    assert offered({"query": "colour=", "index": "prod"}) == []
    assert offered({"query": "_type=", "index": ["other", "secret"]}) == ["aws:cloudtrail",
                                                                         "test:other"]


# --------------------------------------------------------------------------- times


@pytest.mark.parametrize("written, seconds", [
    ("-30s", 30), ("-15m", 900), ("-24h", 86400), ("-7d", 7 * 86400), ("-2w", 14 * 86400),
    ("-1y", 365 * 86400), ("-20y", 20 * 365 * 86400), ("- 2 w", 14 * 86400), (" -1y ", 365 * 86400),
])
def test_relative_times_take_weeks_and_years(written, seconds):
    assert resolve_time(written, NOW, "start") == NOW - seconds
    assert resolve_range(written, "now", NOW) == (NOW - seconds, NOW)
    assert resolve_time("+" + written.strip().lstrip("- "), NOW, "end") == NOW + seconds


def test_all_is_a_start_with_no_lower_bound(api):
    for written in ("all", "ALL", " All "):
        assert is_all(written) and resolve_range(written, "now", NOW) == (None, NOW)
        assert resolve_range(written, None, NOW) == (None, None)
    assert not is_all("-1d") and not is_all(None) and not is_all(0)
    with pytest.raises(QueryApiError) as refused:
        resolve_range("-1d", "all", NOW)
    assert refused.value.details["field"] == "end" and "leave `end` out" in refused.value.message


@pytest.mark.parametrize("written", ["-2W", "-1Y", "-1.5h", "-3mo", "-1q", "2w", "-w", "week",
                                     "yesterday", "-1 year", "--1d"])
def test_a_time_that_is_not_one_is_refused_with_a_hint_that_is_true(written):
    with pytest.raises(QueryApiError) as refused:
        resolve_range(written, None, NOW)
    message = refused.value.message
    assert refused.value.details["field"] == "start" and repr(written) in message
    # Every form the hint offers is one that works.
    for example in ("2026-12-24T10:00:00Z", "-15m", "-24h", "-7d", "-2w", "-1y", "now", "all"):
        assert example in message
        assert resolve_range(example, None, NOW)[1] is None
    for unit in ("s", "m", "h", "d", "w", "y"):
        assert resolve_time("-3" + unit, NOW, "start") < NOW
    assert "s, m, h, d, w and y" in message
    # `all` is offered for `start` only.
    with pytest.raises(QueryApiError) as other:
        resolve_range(None, written, NOW)
    assert '"all"' not in other.value.message and "-2w" in other.value.message


def test_a_time_before_1970_is_refused_and_points_to_all():
    for written in ("-100y", "-99999999999y", "1960-01-01T00:00:00Z", -5):
        with pytest.raises(QueryApiError) as refused:
            resolve_range(written, None, NOW)
        assert "before 1970" in refused.value.message and '"all"' in refused.value.message
    # A year is 365 days, so 56 of them reach back to early 1971: still a time.
    assert rfc3339(resolve_time("-56y", NOW, "start")) == "1971-01-07T12:00:00Z"


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
@pytest.mark.parametrize("start", ["-2w", "-20y", "-1y", "all"])
def test_every_query_endpoint_takes_weeks_years_and_all(api, jobs, url, accepted, start):
    response = api("POST", url, {"query": "_index=prod", "start": start, "end": "now"})
    assert response.status in (200, 202), (url, start, data(response))
    if url == RUN:
        assert data(response)["meta"]["matched"] == 120
    elif url == HISTOGRAM:
        assert data(response)["total"] == 120
    elif url == EXPORT:
        assert len(body_text(response).splitlines()) == 121
    elif url == JOBS:
        assert len(job_events(api, jobs, response)) == 120


def test_all_reads_what_a_bounded_start_would_miss(api, app, jobs):
    app.engine.add("prod", [{"_time": stamp(NOW - 30 * 365 * 86400), "_id": "ancient",
                             "_type": "test:old"}])
    for start, wanted in (("-20y", 120), ("all", 121), (None, 121)):
        body = {"query": "_index=prod", "end": "now", "limit": 1000}
        if start is not None:
            body["start"] = start
        assert len(data(api("POST", RUN, body))["events"]) == wanted, start
        assert len(ids_from(api, jobs, EXPORT, body)) == wanted, start
        assert len(ids_from(api, jobs, JOBS, body)) == wanted, start
    # A job keeps the bounds it was given: `all` is no start at all.
    job = data(api("POST", JOBS, {"query": "_index=prod", "start": "all", "end": "now"}))
    assert job["start"] is None and job["end"] == stamp(NOW)
    fields = data(api("GET", "/v1/indexes/prod/fields?start=all&end=now"))
    assert fields["start"] is None and fields["sample"] == 121
    weeks = data(api("GET", "/v1/indexes/prod/fields?start=-2w"))
    assert fields["sample"] == 121 and weeks["start"] == stamp(NOW - 14 * 86400)


@pytest.mark.parametrize("url, accepted", ENDPOINTS)
def test_a_bad_time_is_refused_on_every_query_endpoint(api, url, accepted):
    for body, field in (({"query": "x", "start": "-2W"}, "start"),
                        ({"query": "x", "end": "all"}, "end"),
                        ({"query": "x", "start": "-100y"}, "start")):
        response = api("POST", url, body)
        assert response.status == 400, (url, body)
        assert data(response)["error"]["field"] == field


# --------------------------------------------------------------------------- sort -count()


@pytest.mark.parametrize("text, at", [
    ("x | stats count() by y | sort -count()", 36),
    ("x | stats count() by y | sort count()", 35),
    ("x | sort -avg(bytes)", 13),
    ("x | stats count() by y | SORT - count() | head 3", 37),
])
def test_a_function_call_after_sort_gets_a_hint_that_says_what_to_write(api, text, at):
    hint = ("sort takes a field or an alias, not a function call; write "
            "`stats count() as n by x | sort -n`")
    assert query_routes.SORT_HINT == hint
    for url in (RUN, HISTOGRAM, EXPORT, JOBS, VALIDATE):
        response = api("POST", url, {"query": text})
        assert response.status == 400, url
        error = data(response)["error"]
        assert error["code"] == "invalid_query" and error["position"] == at
        assert error["message"] == "%s (at character %d)" % (hint, at)
    assert data(api("POST", VALIDATE, {"query": text}))["valid"] is False


@pytest.mark.parametrize("text", [
    "x | sort -n | where f(", "x | stats count( | sort y", "x | sort", "eventName:(",
    "x | sort -n | eval a = (", "x | where (a > 1",
])
def test_other_parse_errors_keep_the_parsers_own_message(api, text):
    error = data(api("POST", RUN, {"query": text}))["error"]
    assert error["code"] == "invalid_query"
    assert "sort takes a field" not in error["message"]


def test_the_hint_is_right_the_query_it_shows_runs(api):
    found = data(api("POST", RUN, {
        "query": "_index=prod | stats count() as n by eventName | sort -n"}))
    assert found["columns"] == ["eventName", "n"] and len(found["rows"]) == 5
