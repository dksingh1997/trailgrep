"""The `_all` builder gives what it gave before it was made faster.

`REFERENCE` below is the builder as it was: one call per value, `isinstance` for every
kind, a second pass for long values. The fast one in `trailgrep.core.flatten` must give the
same list, in the same order, for every event: the samples of every source type, and
events made to reach the corners (subclasses, tuples, objects, empty keys, bookkeeping
fields that hold objects, long tokens in ASCII and not).

The one difference that is meant: a timestamp the engine stores as a date is in the list
a second time, in the spelling the engine gives back. The tests take those entries out
before they compare, and check them on their own.
"""

import random

from trailgrep.core import chunk_long_tokens, flatten, has_long_value, rename_reserved
from trailgrep.core.flatten import (ALL_FIELD, NOT_IN_ALL, all_values, all_values_and_long,
                                 searchable_leaves, stored_date)
from trailgrep.sources import list_sources


# -- the builder as it was ---------------------------------------------------------------


def _walk(value, out):
    if isinstance(value, str):
        if value:
            out.append(value)
    elif isinstance(value, dict):
        for child in value.values():
            _walk(child, out)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _walk(child, out)
    elif value is None:
        return
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif isinstance(value, float):
        out.append(repr(value))
    elif isinstance(value, int):
        out.append(str(value))
    else:
        text = str(value)
        if text:
            out.append(text)


def _walk_top(event, out):
    for key, child in event.items():
        key = str(key)
        if key == ALL_FIELD:
            continue
        if key in NOT_IN_ALL:
            _walk_bookkeeping(child, out)
        elif key:
            _walk(child, out)
        else:
            _walk_unnamed(child, out)


def _walk_bookkeeping(value, out):
    if isinstance(value, dict):
        for child in value.values():
            _walk(child, out)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _walk_bookkeeping(child, out)


def _walk_unnamed(value, out):
    if isinstance(value, dict):
        _walk_top(value, out)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _walk_unnamed(child, out)


def reference_leaves(event):
    out = []
    _walk_top(event, out)
    return out


def reference_all_values(event):
    seen = {}
    for text in reference_leaves(event):
        if text not in seen:
            seen[text] = None
    out = list(seen)
    for text in out[:]:
        if len(text) > 50:
            for chunk in chunk_long_tokens(text):
                if chunk not in seen:
                    seen[chunk] = None
                    out.append(chunk)
    return out


def reference_rename(event):
    if not any(str(key).startswith("_") for key in event):
        return event
    out = {}
    for key, value in event.items():
        key = str(key)
        out["src" + key if key.startswith("_") else key] = value
    return out


# -- events ------------------------------------------------------------------------------


class Name(str):
    pass


class Count(int):
    pass


class Shape(object):
    def __str__(self):
        return "a shape"


class Blank(object):
    def __str__(self):
        return ""


CORNERS = [
    {},
    {"a": "x", "b": "x", "c": ["x", "y", ["z", {"d": "x"}]], "e": {"f": {"g": "deep"}}},
    {"n": 1, "f": 1.5, "whole": 2.0, "t": True, "no": False, "none": None, "big": 10 ** 30,
     "nan": float("nan"), "inf": float("-inf"), "zero": 0, "neg": -7},
    {"": "not a leaf", "a": {"": "a leaf of a"}},
    {"": {"x": "top again", "_time": "skipped", "_all": ["skipped"], "": {"y": "and again"}}},
    {"": [{"x": 1}, "skipped", [{"y": 2}]]},
    {"_time": "2026-12-20T10:00:00Z", "_id": "abc", "_file": "k", "_ingest_time": "t",
     "_long": ["a.b"], "_type": "aws:cloudtrail", "_all": ["old"]},
    {"_time": {"inner": "an ordinary field"}, "_id": [{"x": "kept"}, "dropped", ["dropped"]],
     "_file": ("dropped", {"y": "kept too"})},
    {1: "numbered key", None: "none key", Name("_all"): "skipped", Name("k"): Name("sub")},
    {"t": ("a", ("b", ["c"])), "s": Name("named"), "c": Count(5), "o": Shape(), "b": Blank(),
     "e": Name(""), "set": frozenset(["one"])},
    {"a": "", "b": [], "c": {}, "d": [None, "", [], {}], "e": {"f": None}},
    {"long": "a" * 300, "token": "b" * 201 + " " + "c" * 200 + "-" + "d" * 450,
     "mixed": "e" * 120 + "_" + "f" * 120},
    {"wide": "\u00e9" * 130, "wider": "\u6f22" * 90, "short": "\u6f22" * 50,
     "edge": "\u00e9" * 127, "ascii_edge": "g" * 254, "ascii_long": "h" * 255,
     "pair": "\U0001f600" * 64},
    {"a": {"b": "i" * 255}, "c": ["j" * 51, "k" * 200, "l" * 201]},
]


def random_event(rng, depth=0):
    def value(level):
        pick = rng.random()
        if pick < 0.35:
            return rng.choice(["", "x", "admin", "198.51.100.7", "2026-12-20T10:00:00Z",
                               "2026-12-20T15:30:00.000+05:30", "m" * rng.randrange(40, 320),
                               "\u00e9" * rng.randrange(40, 140), "a b c", "GetObject"])
        if pick < 0.5:
            return rng.choice([0, 1, -3, 2.5, 1e20, True, False, None, 7.0])
        if pick < 0.75 and level < 4:
            return [value(level + 1) for _ in range(rng.randrange(0, 4))]
        if level < 4:
            return random_event(rng, level + 1)
        return "leaf"
    keys = ["a", "b", "c", "user", "_time", "_id", "_all", "", "_type", "_long", "x.y"]
    return dict((rng.choice(keys) + str(rng.randrange(3)) if rng.random() < 0.6
                 else rng.choice(keys), value(depth)) for _ in range(rng.randrange(0, 7)))


def events():
    for event in CORNERS:
        yield event
    rng = random.Random(20261220)
    for _ in range(1500):
        yield random_event(rng)
    for source in list_sources():
        for sample in source.samples:
            if isinstance(sample, dict):
                event = dict(rename_reserved(sample))
                if source.normalize is not None:
                    event["ecs"] = source.normalize(sample)
                event["_type"] = source.id
                event["_time"] = "2026-12-20T10:00:00Z"
                yield event


def added_spellings(event):
    """The entries that are in `_all` only because a timestamp is stored in another
    spelling than it was written in."""
    leaves = reference_leaves(event)
    out = []
    for text in leaves:
        if len(text) <= 50:
            spelled = stored_date(text)
            if spelled is not None and spelled not in leaves and spelled not in out:
                out.append(spelled)
    return out


# -- tests -------------------------------------------------------------------------------


def test_all_values_is_what_it_was_for_every_event():
    count = 0
    for event in events():
        added = added_spellings(event)
        values = all_values(event)
        reference = reference_all_values(event)
        assert [text for text in values if text not in added] == reference, event
        assert sorted(text for text in values if text in added) == sorted(added), event
        assert len(values) == len(set(values))
        leaves = searchable_leaves(event)
        assert leaves[:len(leaves) - len(added)] == reference_leaves(event), event
        assert leaves[len(leaves) - len(added):] == added, event
        count += 1
    assert count > 1600


def test_the_long_value_answer_of_the_single_pass_is_the_one_of_the_second_pass():
    found = 0
    for event in events():
        values, long_value = all_values_and_long(event)
        assert values == all_values(event)
        assert long_value == has_long_value(values) == has_long_value(reference_all_values(event))
        found += 1 if long_value else 0
    assert found > 100


def test_rename_reserved_is_what_it_was():
    for event in events():
        renamed = rename_reserved(event)
        assert renamed == reference_rename(event)
        assert list(renamed) == list(reference_rename(event))
        assert (renamed is event) == (reference_rename(event) is event)


def test_a_written_out_event_gives_exactly_this_list():
    event = {
        "_time": "2026-12-20T10:00:00Z", "_type": "aws:cloudtrail", "_id": "0011223344556677",
        "_file": "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/a.json.gz",
        "_ingest_time": "2026-12-20T10:05:00.000Z",
        "eventTime": "2026-12-20T10:00:00Z", "eventName": "CreateAccessKey",
        "userIdentity": {"type": "IAMUser", "accountId": "111122223333", "userName": "alice"},
        "requestParameters": {"userName": "alice", "maxItems": 100, "force": False},
        "responseElements": {"accessKey": {"createDate": "Dec 20, 2026 10:00:00 AM",
                                           "status": "Active", "ratio": 0.5}},
        "resources": [{"ARN": "arn:aws:iam::111122223333:user/alice"}, None, []],
        "sessionStart": "2026-12-20T15:30:00.250+05:30",
        "token": "T" * 230,
    }
    assert all_values(event) == [
        "aws:cloudtrail", "2026-12-20T10:00:00Z", "CreateAccessKey", "IAMUser", "111122223333",
        "alice", "100", "false", "Dec 20, 2026 10:00:00 AM", "Active", "0.5",
        "arn:aws:iam::111122223333:user/alice", "2026-12-20T15:30:00.250+05:30", "T" * 230,
        "2026-12-20T10:00:00.25Z", "T" * 200, "T" * 30]
    assert flatten(event)["requestParameters.maxItems"] == [100]


def test_a_timestamp_is_also_in_all_the_way_the_engine_spells_it():
    def added(text):
        values = all_values({"when": text})
        assert values[0] == text
        return values[1:]

    assert added("2026-12-20T10:00:00Z") == []                    # already spelled that way
    assert added("2026-12-20T10:00:00.000Z") == ["2026-12-20T10:00:00Z"]
    assert added("2026-12-20T10:00:00.120Z") == ["2026-12-20T10:00:00.12Z"]
    assert added("2026-12-20T10:00:00.123456789Z") == []
    assert added("2026-12-20T15:30:00+05:30") == ["2026-12-20T10:00:00Z"]
    assert added("2026-12-19T23:00:00.5-11:00") == ["2026-12-20T10:00:00.5Z"]
    assert added("2026-12-20t10:00:00z") == ["2026-12-20T10:00:00Z"]
    assert added("2026-12-20 10:00:00Z") == ["2026-12-20T10:00:00Z"]
    assert added("2026-12-31T23:59:60Z") == ["2026-12-31T23:59:59.999999999Z"]
    # Text to the engine: no zone, no seconds, an offset without a colon, a date alone,
    # a day that does not exist.
    for text in ("2026-12-20T10:00:00", "2026-12-20T10:00Z", "2026-12-20T10:00:00+0530",
                 "2026-12-20", "2026-02-30T10:00:00Z", "2026-13-01T10:00:00.0Z",
                 "2026-12-20T25:00:00.0Z", "2026-12-20T10:00:00+24:00"):
        assert added(text) == [] and stored_date(text) is None, text
    # Written twice or already there: stored once.
    assert all_values({"a": "2026-12-20T10:00:00.0Z", "b": "2026-12-20T10:00:00Z",
                       "c": ["2026-12-20T10:00:00.00Z"]}) == [
        "2026-12-20T10:00:00.0Z", "2026-12-20T10:00:00Z", "2026-12-20T10:00:00.00Z"]
    # The bookkeeping fields are not searched by a bare term, in either spelling.
    assert all_values({"_time": "2026-12-20T10:00:00.000Z", "_ingest_time":
                       "2026-12-20T10:00:00.000Z", "x": "y"}) == ["y"]


def test_stored_date_wraps_a_year_the_engine_cannot_hold():
    # Nanoseconds in a signed 64-bit number cover 1677-09-21 .. 2262-04-11.
    assert stored_date("2262-04-11T23:47:16.854775807Z") == "2262-04-11T23:47:16.854775807Z"
    assert stored_date("1677-09-21T00:12:43.145224192Z") == "1677-09-21T00:12:43.145224192Z"
    wrapped = stored_date("0001-01-01T00:00:00Z")
    assert wrapped is not None and wrapped != "0001-01-01T00:00:00Z" and wrapped[:2] == "17"
    assert all_values({"zero": "0001-01-01T00:00:00Z"}) == ["0001-01-01T00:00:00Z", wrapped]
