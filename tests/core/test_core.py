from datetime import datetime, timezone

import pytest

from trailgrep.core import (
    TimeError,
    all_values,
    chunk_long_tokens,
    event_id,
    flatten,
    leaf_to_str,
    parse_duration,
    parse_time,
    rename_reserved,
    searchable_leaves,
    to_rfc3339,
    token_patterns,
    tokenize,
)


@pytest.mark.parametrize("text,expected", [
    ("deploy_bot", ["deploy", "bot"]),
    ("185.220.101.4", ["185", "220", "101", "4"]),
    ("aws-cli/2.0.1 Python/3.11", ["aws", "cli", "2", "0", "1", "python", "3", "11"]),
    ("foo123bar", ["foo123bar"]),
    ("CamelCase x@y.com", ["camelcase", "x", "y", "com"]),
    ("CAFÉ Ünïcode", ["café", "ünïcode"]),
    ("日本語テスト", ["日本語テスト"]),
    ("", []),
    ("--- ::: ///", []),
])
def test_tokenize_matches_engine_rules(text, expected):
    assert tokenize(text) == expected


def test_tokenize_drops_tokens_of_255_bytes_or_more():
    """As the engines do: they keep a token of 254 bytes and drop one of 255. A token
    that only the row check kept would be one that no index holds."""
    assert tokenize("a " + "Z" * 254 + " b") == ["a", "z" * 254, "b"]
    assert tokenize("a " + "Z" * 255 + " b") == ["a", "b"]
    assert tokenize("a " + "Z" * 256 + " b") == ["a", "b"]
    # Bytes are counted, not characters.
    assert tokenize("é" * 127) == ["é" * 127]                # 254 bytes
    assert tokenize("é" * 126 + "zz") == ["é" * 126 + "zz"]  # 254 bytes
    assert tokenize("é" * 127 + "z") == []                   # 255 bytes
    assert tokenize("é" * 128) == []                         # 256 bytes


def test_token_patterns_keep_wildcards():
    assert token_patterns("prod-*") == ["prod", "*"]
    assert token_patterns("Get*") == ["get*"]
    assert token_patterns("*.amazonaws.com") == ["*", "amazonaws", "com"]
    assert token_patterns("a?c_d*") == ["a?c", "d*"]


def test_chunk_long_tokens():
    assert chunk_long_tokens("short tokens only") == []
    chunks = chunk_long_tokens("x " + "A" * 450 + " y")
    assert chunks == ["A" * 200, "A" * 200, "A" * 50]
    assert all(len(c.encode("utf-8")) <= 200 for c in chunk_long_tokens("é" * 300))


def test_flatten_nested_arrays_and_dotted_keys():
    event = {
        "a": {"b": 1, "c": None, "d": {}, "e": []},
        "k.dotted": {"n": 5},
        "r": [{"t": "x"}, {"t": "y", "u": [1, 2]}],
        "flag": True,
        "_all": ["ignored"],
    }
    assert flatten(event) == {
        "a.b": [1],
        "k.dotted.n": [5],
        "r.t": ["x", "y"],
        "r.u": [1, 2],
        "flag": [True],
    }


def test_leaf_to_str():
    assert leaf_to_str(True) == "true"
    assert leaf_to_str(False) == "false"
    assert leaf_to_str(403) == "403"
    assert leaf_to_str(3.5) == "3.5"
    assert leaf_to_str("x") == "x"


def test_all_values_skips_bookkeeping_and_chunks_long_tokens():
    event = {"_time": "2026-12-20T10:00:00.000Z", "_type": "okta:system", "_id": "abc",
             "_file": "s3://b/k", "user": "alice", "n": 7, "blob": "B" * 300}
    values = all_values(event)
    assert values[:4] == ["okta:system", "alice", "7", "B" * 300]
    assert values[4:] == ["B" * 200, "B" * 100]
    assert searchable_leaves(event) == ["okta:system", "alice", "7", "B" * 300]


def test_rename_reserved():
    assert rename_reserved({"_foo": 1, "bar": 2}) == {"src_foo": 1, "bar": 2}
    same = {"bar": 2}
    assert rename_reserved(same) is same


def test_parse_duration():
    assert parse_duration("5m") == 300
    assert parse_duration("1h") == 3600
    assert parse_duration("30 s") == 30
    assert parse_duration("250ms") == 0.25
    with pytest.raises(TimeError):
        parse_duration("soon")


def test_parse_duration_has_a_longest_duration():
    """The longest is what a timedelta holds. A longer one is a TimeError on every
    Python, whatever the length of its number: 3.11 and later raise a ValueError of
    their own for a number of more than 4,300 digits."""
    assert parse_duration("999999999d") == 999999999 * 86400
    assert parse_duration("86399999913600000ms") == 999999999 * 86400
    assert parse_duration("0" * 6000 + "5m") == 300        # zeros in front do not count
    assert parse_duration("0" * 6000 + "s") == 0
    for text in ("1000000000d", "86400000000000000ms", "9" * 18 + "ms",
                 "1" + "0" * 400 + "s", "1" + "0" * 5000 + "y"):
        with pytest.raises(TimeError) as caught:
            parse_duration(text)
        assert type(caught.value) is TimeError
        assert "is too long: the longest is 999999999 days" in str(caught.value)
        assert len(str(caught.value)) < 100


def test_parse_time_forms():
    now = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    assert parse_time("now", now) == now
    assert parse_time("-15m", now) == datetime(2026, 12, 20, 9, 45, tzinfo=timezone.utc)
    assert parse_time("2026-12-20T10:00:01Z") == datetime(2026, 12, 20, 10, 0, 1, tzinfo=timezone.utc)
    assert parse_time("2026-12-20T15:30:01.250+05:30") == datetime(
        2026, 12, 20, 10, 0, 1, 250000, tzinfo=timezone.utc)
    assert parse_time(1797760801) == datetime(2026, 12, 20, 10, 0, 1, tzinfo=timezone.utc)
    assert parse_time(1797760801000) == datetime(2026, 12, 20, 10, 0, 1, tzinfo=timezone.utc)
    assert parse_time("1797760801") == datetime(2026, 12, 20, 10, 0, 1, tzinfo=timezone.utc)
    with pytest.raises(TimeError):
        parse_time("yesterday-ish")


def test_to_rfc3339():
    value = datetime(2026, 12, 20, 10, 0, 1, 123456, tzinfo=timezone.utc)
    assert to_rfc3339(value) == "2026-12-20T10:00:01.123Z"
    assert to_rfc3339(value, "s") == "2026-12-20T10:00:01Z"


def test_event_id_is_stable_and_distinct():
    assert event_id("s3://b/k.json.gz", 0) == event_id("s3://b/k.json.gz", 0)
    assert event_id("s3://b/k.json.gz", 0) != event_id("s3://b/k.json.gz", 1)
    assert len(event_id("x", 0)) == 16


def test_searchable_leaves_matches_the_path_walk_on_random_events():
    import random

    from trailgrep.core.flatten import NOT_IN_ALL, iter_leaves, leaf_to_str, searchable_leaves

    rng = random.Random(7)
    keys = ["a", "b", "_time", "_id", "_all", "_file", "", "x.y", "ecs", "_ingest_time"]

    def value(depth):
        roll = rng.random()
        if depth > 3 or roll < 0.45:
            return rng.choice(["v", "", "Mixed Case", 0, 7, -1.5, 2.0, True, False, None])
        if roll < 0.75:
            return {rng.choice(keys): value(depth + 1) for _ in range(rng.randint(0, 4))}
        return [value(depth + 1) for _ in range(rng.randint(0, 3))]

    for _ in range(3000):
        event = {rng.choice(keys): value(0) for _ in range(rng.randint(0, 6))}
        expected = []
        for path, leaf in iter_leaves(event):
            if path in NOT_IN_ALL:
                continue
            text = leaf_to_str(leaf)
            if text:
                expected.append(text)
        assert searchable_leaves(event) == expected, event


def test_all_values_stores_each_distinct_value_once_in_first_seen_order():
    from trailgrep.core.flatten import all_values

    event = {"a": "x", "b": ["x", "y"], "ecs": {"c": "y", "d": "z"}, "_time": "t"}
    assert all_values(event) == ["x", "y", "z"]
