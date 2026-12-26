"""The field catalogue: the numbers on a known sample, and the cache and its scope key."""

import pytest
from queryapi_testlib import NOW, make_events

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.queryapi import QueryApiError
from trailgrep.queryapi.fields import (BUILTIN_FIELDS, BUILTIN_ORDER, FieldCatalogue,
                                    build_catalogue, builtin_description, field_type, index_term,
                                    scope_key)


SAMPLE = [
    {"_time": "2026-12-24T11:59:59Z", "user": "alice", "status": 200, "tags": ["a", "b"],
     "ok": True, "nested": {"ip": "198.51.100.1"}},
    {"_time": "2026-12-24T11:59:58Z", "user": "alice", "status": 500, "tags": ["a", "a"],
     "ok": False},
    {"_time": "2026-12-24T11:59:57Z", "user": "bob", "status": "200", "nested": {"ip": "198.51.100.1"}},
    {"_time": "2026-12-24T11:59:56Z", "user": "carol", "status": 200, "empty": None},
]


def by_name(fields):
    return dict((item["name"], item) for item in fields)


def test_numbers_on_a_known_sample():
    fields = by_name(build_catalogue(SAMPLE))
    assert set(fields) == {"_time", "user", "status", "tags", "ok", "nested.ip"}

    user = fields["user"]
    assert (user["type"], user["count"], user["coverage"], user["distinct"]) == ("string", 4, 1.0, 3)
    assert sorted(user) == ["builtin", "count", "coverage", "description", "distinct",
                            "fill_rate", "name", "top", "type"]
    assert (user["builtin"], user["description"]) == (False, None)
    assert user["top"] == [{"value": "alice", "count": 2}, {"value": "bob", "count": 1},
                           {"value": "carol", "count": 1}]

    # 200 as a number and "200" as text are one value; the field holds both kinds.
    status = fields["status"]
    assert (status["type"], status["count"], status["distinct"]) == ("mixed", 4, 2)
    assert status["top"] == [{"value": 200, "count": 3}, {"value": 500, "count": 1}]

    # A value repeated inside one event counts once for that event.
    tags = fields["tags"]
    assert (tags["count"], tags["coverage"], tags["fill_rate"], tags["distinct"]) == (2, 0.5, 0.5, 2)
    assert tags["top"] == [{"value": "a", "count": 2}, {"value": "b", "count": 1}]

    assert fields["ok"]["type"] == "boolean"
    assert fields["ok"]["top"] == [{"value": False, "count": 1}, {"value": True, "count": 1}]
    assert fields["nested.ip"]["coverage"] == 0.5
    assert fields["_time"]["type"] == "timestamp" and fields["_time"]["distinct"] == 4


def test_order_is_most_filled_first_then_name():
    names = [item["name"] for item in build_catalogue(SAMPLE)]
    assert names == ["_time", "status", "user", "nested.ip", "ok", "tags"]


def test_builtin_fields_come_first_in_one_order_and_say_what_they_hold():
    assert BUILTIN_ORDER == ("_time", "_index", "_type", "_id", "_file", "_ingest_time")
    assert builtin_description("_index") == "the index the event was read from"
    assert builtin_description("eventName") is None
    assert all(text and not text.endswith(".") for _, text in BUILTIN_FIELDS)
    # Whatever order the event has them in, and however few events have them.
    events = [{"zeta": 1, "_id": "a", "_type": "t", "_index": "prod", "_ingest_time":
               "2026-12-24T12:00:00Z", "_time": "2026-12-24T11:00:00Z", "_file": "f"},
              {"zeta": 2, "alpha": 1}]
    fields = build_catalogue(events)
    assert [item["name"] for item in fields] == [
        "_time", "_index", "_type", "_id", "_file", "_ingest_time", "zeta", "alpha"]
    by = by_name(fields)
    assert by["_index"] == {"name": "_index", "type": "string", "count": 1, "coverage": 0.5,
                            "fill_rate": 0.5, "distinct": 1, "top": [{"value": "prod", "count": 1}],
                            "builtin": True, "description": "the index the event was read from"}
    assert all(by[name]["builtin"] and by[name]["description"] for name in BUILTIN_ORDER)
    assert (by["zeta"]["builtin"], by["zeta"]["description"]) == (False, None)


def test_top_is_limited_and_long_values_are_cut():
    events = [{"_time": "2026-12-24T11:00:00Z", "v": "x%02d" % (n % 15), "long": "y" * 300}
              for n in range(30)]
    fields = by_name(build_catalogue(events, top=5))
    assert len(fields["v"]["top"]) == 5 and fields["v"]["distinct"] == 15
    assert [item["value"] for item in fields["v"]["top"]] == ["x00", "x01", "x02", "x03", "x04"]
    cut = fields["long"]["top"][0]
    assert len(cut["value"]) == 256 and cut["truncated"] is True and cut["count"] == 30


def test_empty_sample_and_field_type():
    assert build_catalogue([]) == []
    assert field_type([1, 2.5]) == "number"
    assert field_type([True]) == "boolean"
    assert field_type(["a", 1]) == "mixed"
    assert field_type(["x"], "_ingest_time") == "timestamp"


def test_index_term_refuses_text_that_is_not_a_name():
    assert index_term("prod") == "_index=prod"
    assert index_term("_audit") == "_index=_audit"
    assert index_term(None) == "*"
    for bad in ["prod | count", "a or _index=secret", "", "x y", 7]:
        with pytest.raises(QueryApiError):
            index_term(bad)


@pytest.fixture
def system():
    return Principal.system()


def test_catalogue_reads_a_sample_through_app_query(app, system):
    catalogue = FieldCatalogue()
    found = catalogue.get(app, system, "prod", "-24h", "now", sample=50)
    assert (found.index, found.sample, found.events) == ("prod", 50, 50)
    assert (found.start, found.end) == (NOW - 86400, NOW)
    # The 50 newest events: numbers 0 to 49, so ConsoleLogin (every fifth) appears 10 times.
    name = found.field("eventName")
    assert name["count"] == 50 and name["distinct"] == 5
    assert name["top"][0] == {"value": "AssumeRole", "count": 10}
    assert found.field("errorCode")["coverage"] == 0.5
    assert found.field("userIdentity.userName")["distinct"] == 3
    assert found.field("nope") is None
    # Built-in fields lead, `_index` next to `_time`; then the most filled fields.
    assert found.names()[:4] == ["_time", "_index", "_type", "_id"]
    assert found.field("_index")["top"] == [{"value": "prod", "count": 50}]
    body = found.to_dict()
    assert sorted(body) == ["end", "fields", "generated_at", "index", "matched", "partial",
                            "sample", "sample_limit", "start"]
    assert (body["sample"], body["sample_limit"], body["matched"]) == (50, 50, 120)
    assert body["start"] == "2026-12-23T12:00:00Z" and body["end"] == "2026-12-24T12:00:00Z"


def test_the_catalogue_as_the_api_returns_it(app, system):
    found = FieldCatalogue().get(app, system, "prod", sample=50)
    shown = found.to_dict()
    names = [item["name"] for item in shown["fields"]]
    # `_index` is a field like any other: every event a query returns carries it. It
    # leads here because `_time`, which it stands next to, is left out by default.
    assert shown["fields"][0] == {"name": "_index", "type": "string", "count": 50,
                                  "coverage": 1.0, "fill_rate": 1.0, "distinct": 1,
                                  "top": [{"value": "prod", "count": 50}], "builtin": True,
                                  "description": "the index the event was read from"}
    # The fields ingest sets on every event are left out unless asked for.
    assert not set(names) & {"_id", "_file", "_ingest_time", "_time"}
    assert names[:2] == ["_index", "_type"] and "eventName" in names
    with_meta = [item["name"] for item in found.to_dict(meta=True)["fields"]]
    assert with_meta[:4] == ["_time", "_index", "_type", "_id"]
    # `top` trims the values; the catalogue itself keeps more than it shows by default.
    assert len(found.field("bytes")["top"]) == 25
    assert len(by_name(shown["fields"])["bytes"]["top"]) == 10
    assert len(by_name(found.to_dict(top=3)["fields"])["bytes"]["top"]) == 3
    assert by_name(found.to_dict(top=0)["fields"])["bytes"]["top"] == []
    assert len(found.field("bytes")["top"]) == 25            # the cached one is not cut
    # A catalogue over every index: `_index` says how the sample is spread over them.
    everything = FieldCatalogue().get(app, system, None, sample=200).to_dict()
    assert everything["index"] is None
    spread = everything["fields"][0]
    assert spread["name"] == "_index" and spread["distinct"] == 2
    assert spread["top"] == [{"value": "prod", "count": 120}, {"value": "secret", "count": 10}]


def test_catalogue_is_cached_for_a_short_time(app, system, clock):
    catalogue = FieldCatalogue(ttl=60)
    assert catalogue.peek(app, system, "prod", "-24h", "now") is None
    first, cached = catalogue.lookup(app, system, "prod", "-24h", "now")
    assert cached is False
    calls = len(app.engine.calls)
    again, cached = catalogue.lookup(app, system, "prod", "-24h", "now")
    assert cached is True and again is first and len(app.engine.calls) == calls
    assert catalogue.peek(app, system, "prod", "-24h", "now") is first

    # Another range, another sample size and another index are separate entries.
    assert catalogue.lookup(app, system, "prod", "-1h", "now")[1] is False
    assert catalogue.lookup(app, system, "prod", "-24h", "now", sample=10)[1] is False
    assert catalogue.lookup(app, system, "secret", "-24h", "now")[1] is False

    clock.advance(61)
    assert catalogue.peek(app, system, "prod", "-24h", "now") is None
    fresh, cached = catalogue.lookup(app, system, "prod", "-24h", "now")
    assert cached is False and fresh is not first


def test_refresh_and_invalidate(app, system):
    catalogue = FieldCatalogue()
    first = catalogue.get(app, system, "prod")
    assert catalogue.get(app, system, "prod", refresh=True) is not first
    catalogue.get(app, system, "secret")
    catalogue.invalidate("prod")
    assert catalogue.peek(app, system, "prod") is None
    assert catalogue.peek(app, system, "secret") is not None
    catalogue.invalidate()
    assert catalogue.peek(app, system, "secret") is None


def test_cache_never_grows_past_its_limit(app, system):
    catalogue = FieldCatalogue(max_entries=3)
    for sample in range(1, 8):
        catalogue.get(app, system, "prod", sample=sample)
    assert len(catalogue._cache) == 3
    assert catalogue.peek(app, system, "prod", sample=7) is not None


def test_callers_with_different_data_scope_do_not_share_a_cached_catalogue(app, user):
    wide = user("wide", permissions=["query:run"], indexes=["*"])
    narrow = user("narrow", permissions=["query:run"], indexes=["*"],
                  restriction_filter="userIdentity.userName=alice")
    twin = user("twin", "analyst")
    other_analyst = user("other", "analyst")
    assert scope_key(app, wide) != scope_key(app, narrow)
    assert scope_key(app, twin) == scope_key(app, other_analyst)

    catalogue = FieldCatalogue()
    catalogue.get(app, wide, "prod")
    assert catalogue.peek(app, narrow, "prod") is None
    catalogue.get(app, twin, "prod")
    assert catalogue.peek(app, other_analyst, "prod") is not None


def test_sample_size_is_checked(app, system):
    catalogue = FieldCatalogue()
    for bad in [0, -1, True, "10"]:
        with pytest.raises(QueryApiError):
            catalogue.get(app, system, "prod", sample=bad)
    assert catalogue.get(app, system, "prod", sample=10 ** 6).sample == 10000


def test_events_without_an_index_term_sample_every_index(system):
    app = FakeApp(now=lambda: NOW)
    app.engine.add("one", make_events(3, index_tag="one"))
    app.engine.add("two", [{"_time": "2026-12-24T11:00:00Z", "only_in_two": 1}])
    found = FieldCatalogue().get(app, system)
    assert found.index is None and found.events == 4
    assert found.field("only_in_two")["coverage"] == 0.25
