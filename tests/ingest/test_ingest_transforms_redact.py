"""The `redact` and `hash` steps, and the options added to the first steps."""

import hashlib
import hmac
import json

import pytest

from trailgrep.enrich.redact import BUILT_IN, luhn_ok
from trailgrep.ingest.transforms import TIME_FIELD, TransformError, apply_steps, compile_steps

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
KEY = "0123456789abcdef0123456789abcdef"


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


def token(text, key=KEY):
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


# -- redact whole fields ---------------------------------------------------------------


def test_redact_masks_whole_fields():
    step = {"type": "redact", "fields": ["password", "user.token", "absent", "n"]}
    assert run(step, {"password": "hunter2", "user": {"token": "abc", "name": "alice"}, "n": 42}) \
        == {"password": "[REDACTED]", "user": {"token": "[REDACTED]", "name": "alice"},
            "n": "[REDACTED]"}
    # Lists and objects keep their shape; null stays null.
    assert run({"type": "redact", "fields": ["a"], "mask": "***"},
               {"a": {"b": ["x", {"c": "y"}, None, 5], "d": True}}) == {
        "a": {"b": ["***", {"c": "***"}, None, "***"], "d": "***"}}
    assert run(step, {"password": None}) == {"password": None}
    assert run({"type": "redact", "fields": ["a"], "mask": ""}, {"a": "secret"}) == {"a": ""}


def test_redact_can_keep_the_last_characters():
    step = {"type": "redact", "fields": ["card"], "mask": "****", "keep_last": 4}
    assert run(step, {"card": "4111111111111111"}) == {"card": "****1111"}
    # Never more than half of a short value.
    assert run(step, {"card": "123456"}) == {"card": "****456"}
    assert run(step, {"card": "12"}) == {"card": "****2"}
    assert run(step, {"card": "1"}) == {"card": "****"}
    assert run(step, {"card": ""}) == {"card": "****"}


def test_redact_remove_deletes_the_field():
    step = {"type": "redact", "fields": ["password", "user.token"], "mode": "remove"}
    assert run(step, {"password": "x", "user": {"token": "t", "name": "alice"}, "kept": 1}) == {
        "user": {"name": "alice"}, "kept": 1}
    assert run(step, {}) == {}


def test_redact_hmac_gives_a_stable_keyed_token():
    step = {"type": "redact", "fields": ["user", "ip"], "mode": "hmac", "key": KEY}
    out = run(step, {"user": "alice@example.com", "ip": "198.51.100.7"})
    assert out == {"user": token("alice@example.com"), "ip": token("198.51.100.7")}
    assert len(out["user"]) == 64
    # The same value gives the same token every time, so it still groups and joins.
    assert run(step, {"user": "alice@example.com"})["user"] == out["user"]
    # Another key gives another token; the token is not the plain SHA-256 of the value.
    other = run(dict(step, key="another-key-of-enough-length"), {"user": "alice@example.com"})
    assert other["user"] != out["user"]
    assert out["user"] != hashlib.sha256(b"alice@example.com").hexdigest()
    # Numbers are tokenized by their text; lists item by item.
    assert run(step, {"user": 42})["user"] == token("42")
    assert run(step, {"user": ["a", "b"]})["user"] == [token("a"), token("b")]


def test_redact_hmac_length_prefix_and_key_from_the_environment(monkeypatch):
    monkeypatch.setenv("TRAILGREP_TEST_REDACT_KEY", KEY)
    step = {"type": "redact", "fields": ["user"], "mode": "hmac",
            "key_env": "TRAILGREP_TEST_REDACT_KEY", "length": 16, "prefix": "u_"}
    assert run(step, {"user": "alice"}) == {"user": "u_" + token("alice")[:16]}
    monkeypatch.delenv("TRAILGREP_TEST_REDACT_KEY")
    with pytest.raises(TransformError, match="TRAILGREP_TEST_REDACT_KEY is not set"):
        compile_steps([step])


# -- redact by pattern -----------------------------------------------------------------


def test_redact_a_custom_pattern_in_listed_fields():
    step = {"type": "redact", "fields": ["message"], "pattern": r"session=\w+"}
    assert run(step, {"message": "GET /a session=abc123 ok", "other": "session=zzz"}) == {
        "message": "GET /a [REDACTED] ok", "other": "session=zzz"}
    # With a capture group only the group is replaced.
    grouped = {"type": "redact", "fields": ["message"], "pattern": r"session=(\w+)"}
    assert run(grouped, {"message": "GET /a session=abc123 ok"}) == {
        "message": "GET /a session=[REDACTED] ok"}
    removed = dict(grouped, mode="remove")
    assert run(removed, {"message": "session=abc123;x"}) == {"message": "session=;x"}
    keyed = dict(grouped, mode="hmac", key=KEY, length=16)
    assert run(keyed, {"message": "session=abc123"}) == {
        "message": "session=" + token("abc123")[:16]}
    # Several patterns run in order.
    several = {"type": "redact", "fields": ["message"], "pattern": [r"a+", r"b+"], "mask": "#"}
    assert run(several, {"message": "aaXbbbYab"}) == {"message": "#X#Y##"}


def test_redact_a_pattern_everywhere():
    step = {"type": "redact", "patterns": ["email"]}
    event = {"message": "login by alice@example.com from 198.51.100.7",
             "nested": {"list": ["bob@example.org", 5, {"deep": "x carol@example.net y"}]},
             "count": 3, "_raw": "alice@example.com", "flag": True, "none": None}
    assert run(step, event) == {
        "message": "login by [REDACTED] from 198.51.100.7",
        "nested": {"list": ["[REDACTED]", 5, {"deep": "x [REDACTED] y"}]},
        "count": 3, "_raw": "alice@example.com", "flag": True, "none": None}
    assert run(dict(step, fields="*"), {"a": "x@example.com"}) == {"a": "[REDACTED]"}


@pytest.mark.parametrize("name,text,expected", [
    ("email", "to Alice.O'Neil+x@mail.example.com.", "to Alice.O'[R]."),
    ("email", "not an address: a@b or @example.com", "not an address: a@b or @example.com"),
    ("ipv4", "from 198.51.100.7:443 to 203.0.113.250", "from [R]:443 to [R]"),
    ("ipv4", "version 1.2.3.4.5 and 999.1.1.1", "version 1.2.3.4.5 and 999.1.1.1"),
    ("credit_card", "card 4111 1111 1111 1111 ok", "card [R] ok"),
    ("credit_card", "card 4111-1111-1111-1111.", "card [R]."),
    ("credit_card", "order 4111111111111112 is not a card", "order 4111111111111112 is not a card"),
    ("credit_card", "id 12345678", "id 12345678"),
    ("us_ssn", "ssn 078-05-1120 on file", "ssn [R] on file"),
    ("us_ssn", "phone 555-078-05-1120", "phone 555-078-05-1120"),
    ("aws_access_key", "key AKIAIOSFODNN7EXAMPLE used", "key [R] used"),
    ("aws_access_key", "key XAKIAIOSFODNN7EXAMPLE", "key XAKIAIOSFODNN7EXAMPLE"),
    ("jwt", "auth eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl end", "auth [R] end"),
    ("bearer_token", "Authorization: Bearer abcDEF123456._-~+/= next",
     "Authorization: Bearer [R] next"),
    ("bearer_token", "the bearer of news", "the bearer of news"),
    ("password", 'user=alice password=hunter2&x=1', "user=alice password=[R]&x=1"),
    ("password", 'api_key: "s3cr3t", next', 'api_key: "[R]", next'),
    ("password", "PWD = abc;", "PWD = [R];"),
])
def test_built_in_patterns(name, text, expected):
    step = {"type": "redact", "fields": ["m"], "patterns": [name], "mask": "[R]"}
    assert run(step, {"m": text}) == {"m": expected}


def test_every_built_in_pattern_is_covered_and_luhn_is_right():
    covered = {"email", "ipv4", "credit_card", "us_ssn", "aws_access_key", "jwt", "bearer_token",
               "password"}
    assert set(BUILT_IN) == covered
    assert luhn_ok("4111111111111111") and luhn_ok("4111 1111 1111 1111")
    assert not luhn_ok("4111111111111112")
    assert not luhn_ok("4242") and not luhn_ok("1" * 20) and not luhn_ok("")


@pytest.mark.parametrize("event", [
    {}, {"m": None}, {"m": 5}, {"m": []}, {"m": {}}, {"m": [None, 1, {"a": None}]},
    {"m": "\x00\ud800"}, {"m": "x" * 100000}, {"m": {"a": {"b": {"c": ["alice@example.com"]}}}},
])
def test_redact_never_raises_on_odd_event_data(event):
    for step in ({"type": "redact", "fields": ["m"]},
                 {"type": "redact", "fields": ["m", "m.a.b"], "mode": "remove"},
                 {"type": "redact", "fields": ["m"], "mode": "hmac", "key": KEY},
                 {"type": "redact", "patterns": list(BUILT_IN)},
                 {"type": "redact", "fields": ["m"], "pattern": "(a)|(b)"}):
        run(step, json.loads(json.dumps(event)) if "\ud800" not in str(event) else dict(event))


def test_redact_time_per_event_stays_small_on_text_that_looks_like_a_card_number():
    import time
    step = compile_steps([{"type": "redact", "patterns": list(BUILT_IN)}])
    event = {"m": "1 " * 20000 + "x@" * 2000 + "eyJ" * 3000}
    started = time.perf_counter()
    apply_steps(step, event, METADATA)
    assert time.perf_counter() - started < 2.0


@pytest.mark.parametrize("piece", [
    "a", "a.", "a@", "a@a.", "a@a", "@", "@a.", ".", "1", "1.", "1 ", "1-", "1.1.1.", "eyJ",
    "eyJa.", "eyJa.b.", "a-", "_", "AKIA", "AKIAIOSFODNN7EXAMPL", "bearer ", "Bearer a ",
    "password=", "pwd ", "secret:", "api_key = ", "4111 ", "078-05-", "é", "'", "+",
])
def test_every_built_in_pattern_takes_time_in_proportion_to_the_text(piece):
    # Events are written by whoever is being logged. Each of these pieces, repeated,
    # was chosen to make a pattern start over from every position; the email and token
    # patterns once took time that grew with the square of the length.
    import time
    step = compile_steps([{"type": "redact", "patterns": list(BUILT_IN)}])
    short = {"m": piece * (50000 // len(piece))}
    long = {"m": piece * (400000 // len(piece))}
    started = time.perf_counter()
    apply_steps(step, short, METADATA)
    first = time.perf_counter() - started
    started = time.perf_counter()
    apply_steps(step, long, METADATA)
    second = time.perf_counter() - started
    # Eight times the text: linear is 8 times the time, quadratic 64. Allow 24 and a
    # floor for timer noise on short runs.
    assert second < max(24 * first, 0.25), (first, second)
    assert second < 3.0


@pytest.mark.parametrize("text,found", [
    ("alice@example.com", ["alice@example.com"]),
    ("<alice@example.com>, bob.o+x@mail.example.org.", ["alice@example.com",
                                                       "bob.o+x@mail.example.org"]),
    ("a@b", []), ("@example.com", []), ("alice@", []), ("alice@.com", []),
    ("alice@example..com", []), ("alice@-example.com", ["alice@-example.com"]),
    # The last label must be two letters or more.
    ("alice@example.c", []), ("alice@example.c0m", []), ("a@b.co@d.ef", ["a@b.co"]),
    ("alice@example.co.uk.", ["alice@example.co.uk"]),
    ("x" * 300 + "@example.com", ["x" * 256 + "@example.com"]),
    ("", []), ("@", []), ("@@@@", []), ("a@@b.c", []),
])
def test_the_email_scanner(text, found):
    from trailgrep.enrich.redact import find_emails
    spans = find_emails(text)
    assert all(0 <= start < end <= len(text) for start, end in spans)
    assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))
    assert [text[start:end] for start, end in spans] == found


@pytest.mark.parametrize("spec,message", [
    ({"type": "redact"}, "give 'fields' to redact whole values"),
    ({"type": "redact", "fields": "*"}, "give 'fields' to redact whole values"),
    ({"type": "redact", "fields": []}, "'fields' must be"),
    ({"type": "redact", "fields": ["a"], "mode": "encrypt"}, "'mode' must be one of"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac"}, "mode hmac needs a secret"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": "short"}, "at least 16 bytes"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": KEY, "key_env": "X"}, "not both"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": 12345678901234567890},
     "mode hmac needs a secret"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": KEY, "length": 8}, "'length'"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": KEY, "length": 65}, "'length'"),
    ({"type": "redact", "fields": ["a"], "key": KEY}, "'key' is only used with mode hmac"),
    ({"type": "redact", "fields": ["a"], "mode": "remove", "mask": "x"},
     "'mask' is only used with mode mask"),
    ({"type": "redact", "fields": ["a"], "mode": "hmac", "key": KEY, "keep_last": 2},
     "'keep_last' is only used with mode mask"),
    ({"type": "redact", "fields": ["a"], "keep_last": -1}, "'keep_last'"),
    ({"type": "redact", "fields": ["a"], "pattern": "("}, "'pattern'"),
    ({"type": "redact", "fields": ["a"], "pattern": 5}, "'pattern'"),
    ({"type": "redact", "fields": ["a"], "pattern": ["ok", 5]}, "'pattern'"),
    ({"type": "redact", "patterns": ["phone"]}, "unknown pattern 'phone'"),
    ({"type": "redact", "patterns": "email", "fields": ["a..b"]}, "invalid field name"),
    ({"type": "redact", "fields": ["a"], "replacement": "x"}, "unknown option 'replacement'"),
])
def test_redact_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(redact\): .*" + message):
        compile_steps([spec])


def test_the_hmac_key_never_appears_in_an_error():
    with pytest.raises(TransformError) as caught:
        compile_steps([{"type": "redact", "fields": ["a"], "mode": "hmac", "key": "tooshort-key"}])
    assert "tooshort-key" not in str(caught.value)


# -- hash ------------------------------------------------------------------------------


def test_hash_replaces_fields_by_their_digest():
    step = {"type": "hash", "fields": ["a", "b.c", "absent"]}
    assert run(step, {"a": "hello", "b": {"c": 42}}) == {
        "a": hashlib.sha256(b"hello").hexdigest(), "b": {"c": hashlib.sha256(b"42").hexdigest()}}
    assert run(dict(step, algorithm="md5"), {"a": "hello"}) == {
        "a": hashlib.md5(b"hello").hexdigest()}
    assert run(dict(step, algorithm="sha1", salt="s:"), {"a": "hello"}) == {
        "a": hashlib.sha1(b"s:hello").hexdigest()}
    assert run(dict(step, algorithm="sha512"), {"a": ["x", None, "y"]}) == {
        "a": [hashlib.sha512(b"x").hexdigest(), None, hashlib.sha512(b"y").hexdigest()]}
    # Objects and nulls are left alone.
    assert run(step, {"a": {"k": 1}, "b": {"c": None}}) == {"a": {"k": 1}, "b": {"c": None}}


def test_hash_of_several_fields_into_a_target():
    step = {"type": "hash", "fields": ["host", "pid", "message"], "target": "fingerprint"}
    out = run(step, {"host": "web-1", "pid": 77, "message": "started"})
    assert out["fingerprint"] == hashlib.sha256("web-1\x1f77\x1fstarted".encode()).hexdigest()
    assert out["host"] == "web-1" and out["pid"] == 77
    # The separator keeps ("ab", "c") apart from ("a", "bc"); a missing field is empty.
    one = run(step, {"host": "ab", "pid": "c"})["fingerprint"]
    two = run(step, {"host": "a", "pid": "bc"})["fingerprint"]
    assert one != two
    assert "fingerprint" not in run(step, {"other": 1})
    # Objects hash by a stable text, whatever the key order.
    assert run(step, {"host": {"b": 1, "a": 2}})["fingerprint"] == \
        run(step, {"host": {"a": 2, "b": 1}})["fingerprint"]


@pytest.mark.parametrize("spec,message", [
    ({"type": "hash"}, "'fields' must be"),
    ({"type": "hash", "fields": ["a"], "algorithm": "crc32"}, "'algorithm' must be one of"),
    ({"type": "hash", "fields": ["a"], "target": "_id"}, "reserved"),
    ({"type": "hash", "fields": ["_time"]}, "reserved"),
    ({"type": "hash", "fields": ["a"], "salt": 5}, "'salt' must be text"),
    ({"type": "hash", "fields": ["a"], "key": "x"}, "unknown option 'key'"),
])
def test_hash_refuses_bad_options(spec, message):
    with pytest.raises(TransformError, match=r"step 1 \(hash\): .*" + message):
        compile_steps([spec])


# -- options added to the first steps --------------------------------------------------


def test_add_metadata_can_include_only_some_values():
    assert run({"type": "add_metadata", "include": ["index", "key"]}, {"a": 1}) == {
        "a": 1, "metadata": {"index": "main", "key": "logs/a.json.gz"}}
    assert run({"type": "add_metadata", "field": "src", "include": "rule"}, {}) == {
        "src": {"rule": "Test rule"}}
    for include in ([], ["bucket"], 5, ["index", "nope"]):
        with pytest.raises(TransformError, match=r"step 1 \(add_metadata\): 'include' must list"):
            compile_steps([{"type": "add_metadata", "include": include}])


def test_extract_timestamp_with_a_format_and_a_time_zone():
    step = {"type": "extract_timestamp", "fields": ["when"], "format": "%d/%b/%Y:%H:%M:%S %z"}
    assert run(step, {"when": "20/Dec/2026:10:00:00 +0000"})[TIME_FIELD] == \
        "2026-12-20T10:00:00.000Z"
    assert run(step, {"when": "20/Dec/2026:12:00:00 +0200"})[TIME_FIELD] == \
        "2026-12-20T10:00:00.000Z"
    local = {"type": "extract_timestamp", "fields": ["when"], "format": "%Y-%m-%d %H:%M:%S",
             "timezone": "+05:30"}
    assert run(local, {"when": "2026-12-20 15:30:00"})[TIME_FIELD] == "2026-12-20T10:00:00.000Z"
    # What does not match the format leaves the event's time alone.
    for value in ("yesterday", "", None, 5, [], {"a": 1}):
        assert TIME_FIELD not in run(local, {"when": value})


def test_extract_timestamp_refuses_a_bad_time_zone():
    with pytest.raises(TransformError, match=r"step 1 \(extract_timestamp\)"):
        compile_steps([{"type": "extract_timestamp", "fields": ["when"], "timezone": "Mars/Base"}])


def test_parse_json_fields_everywhere():
    step = {"type": "parse_json_fields", "fields": "*"}
    event = {"a": '{"x": 1}', "b": {"c": "[1, 2]", "d": "plain", "e": '{"broken"'},
             "n": 5, "_raw": '{"kept": "as text"}', "list": ['{"x": 1}']}
    assert run(step, event) == {
        "a": {"x": 1}, "b": {"c": [1, 2], "d": "plain", "e": '{"broken"'},
        "n": 5, "_raw": '{"kept": "as text"}', "list": ['{"x": 1}']}
    assert run(step, {}) == {}


def test_unroll_array_into_another_field_with_the_position():
    step = {"type": "unroll_array", "field": "Records", "target": "record", "index_field": "n"}
    assert run(step, {"owner": "111122223333", "Records": [{"a": 1}, {"a": 2}]}) == [
        {"owner": "111122223333", "record": {"a": 1}, "n": 0},
        {"owner": "111122223333", "record": {"a": 2}, "n": 1}]
    assert run(step, {"Records": []}) == {"Records": []}
    assert run(step, {"Records": "text"}) == {"Records": "text"}
    for option in ("target", "index_field"):
        with pytest.raises(TransformError, match=r"step 1 \(unroll_array\): .*reserved"):
            compile_steps([dict(step, **{option: "_id"})])
