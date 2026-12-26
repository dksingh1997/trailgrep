"""The short ways a search for a word or a phrase takes.

A bare word, an address and a quoted phrase all reach the chunk engine as one
`match_phrase` on `_all`. Three things make that common query cheaper, and each is
checked here against the plain way it replaces:

- `search._quick_phrase`: a phrase is looked for in an entry of ASCII characters with a
  pattern, without making the tokens of the entry;
- `search._Clause.takes`: a long value of ASCII characters without a run of more than
  200 letters and digits gives `_all` nothing but itself, so `all_values` is not asked;
- `search._alone`: a query that is one clause on `_all` and nothing else is answered by
  the rows whose values took the clause, without asking the matcher again.
"""

import json
import random

import pytest

from trailgrep.core.flatten import all_values
from trailgrep.engine import open_engine
from trailgrep.engine.chunk import search as chunk_search
from trailgrep.engine.fake import FakeEngine, compile_query

PHRASES = ["not authorized to perform", "not", "to perform", "Authorized", "9", "x 9",
           "perform not", "to2", "a b c d e", "7 7"]
WORDS = ["not", "authorized", "to", "perform", "Not", "PERFORM", "x", "9", "to2", "7",
         "notauthorized", "performs", "a", "b", "c", "d", "e", "A" * 254, "b" * 255,
         "c" * 300, "Z9" * 40]
GAPS = [" ", "  ", "-", "_", ".", ": ", "/", "\n", "\t", "", "(", "'s ", "__"]


def _slow(clause, text):
    """What the query's own matcher says about one entry: the tokens are made."""
    return bool(compile_query(clause)(chunk_search._Entry((text,))))


def _texts(seed, count, phrase):
    """Texts of words and gaps; in half of them the words of the phrase in a row, in
    some case, with gaps that keep them apart or (an empty one) run them together."""
    rng = random.Random(seed)
    for _ in range(count):
        parts = [rng.choice(GAPS[:9]) if rng.random() < 0.3 else ""]
        for _ in range(rng.randint(0, 6)):
            if rng.random() < 0.25:
                for word in phrase.split():
                    parts.append(rng.choice([word, word.upper(), word.capitalize()]))
                    parts.append(rng.choice(GAPS))
            else:
                parts.append(rng.choice(WORDS))
                parts.append(rng.choice(GAPS))
        yield "".join(parts)


@pytest.mark.parametrize("phrase", PHRASES)
def test_the_pattern_says_what_the_tokens_say(phrase):
    clause = {"match_phrase": {"_all": phrase}}
    quick = chunk_search._quick_phrase(clause)
    assert quick is not None
    seen = set()
    for text in _texts(len(phrase), 4000, phrase):
        assert text.isascii()
        want = _slow(clause, text)
        assert quick(text) is want, (phrase, text)
        seen.add(want)
    assert seen == {True, False}, phrase


def test_the_pattern_at_the_edges_of_a_token():
    clause = {"match_phrase": {"_all": "not authorized"}}
    quick = chunk_search._quick_phrase(clause)
    cases = {
        "not authorized": True,
        "NOT_AUTHORIZED": True,                 # an underscore is no part of a token
        "is not  authorized.": True,
        "not\nauthorized": True,
        "knot authorized": False,
        "not authorizedly": False,
        "notauthorized": False,
        "not 1 authorized": False,
        "not " + "z" * 300 + " authorized": False,    # a dropped token keeps its place
        "knot authorized, then not authorized": True,  # a find that is refused is passed
        "": False,
    }
    for text, want in cases.items():
        assert _slow(clause, text) is want, text
        assert quick(text) is want, text


def test_no_pattern_for_what_it_cannot_say():
    quick = chunk_search._quick_phrase
    assert quick({"match_phrase": {"_all": {"query": "to perform"}}}) is not None
    assert quick({"term": {"_all": "perform"}}) is None
    assert quick({"wildcard": {"_all": {"value": "perf*"}}}) is None
    assert quick({"terms": {"_all": ["perform"]}}) is None
    assert quick({"match_phrase": {"_all": "caf\u00e9 open"}}) is None    # outside ASCII
    assert quick({"match_phrase": {"_all": "\u0130stanbul"}}) is None     # lower case adds a mark
    assert quick({"match_phrase": {"_all": "x " + "y" * 255}}) is None    # a dropped token
    assert quick({"match_phrase": {"_all": "..."}}) is None               # no token
    # A letter outside ASCII that is an ASCII letter in lower case: the phrase is ASCII.
    kelvin = quick({"match_phrase": {"_all": "\u212aelvin"}})
    assert kelvin is not None and kelvin("0 Kelvin") and not kelvin("kelvins")


def _clauses(body):
    found = chunk_search._all_clauses(body)
    assert found is not None and len(found) == 1
    plain = chunk_search._all_clauses(body)[0]
    plain.quick = None
    return found[0], plain


VALUES = [
    "not authorized to perform",
    "User: arn:aws:sts::123456789012:assumed-role/role/i-0123456789abcdef0 is not authorized "
    "to perform: ec2:DescribeInstances on resource: arn:aws:ec2:us-east-1:123456789012:"
    "instance/* because no identity-based policy allows the action, with some more words",
    "You are not authorized to perform this operation. Encoded authorization failure "
    "message: " + "-".join(["Ab3dE9_x" * 4] * 40),
    "not authorized to perform " + "q" * 200,           # a run of exactly 200: itself only
    "not authorized to perform " + "q" * 201,           # one more: `_all` has it in parts
    "q" * 450 + " not authorized to perform",
    "x" * 250,
    "perform " * 40,
    "2026-12-20T12:00:11+02:00",                        # also there as 2026-12-20T10:00:11Z
    "2026-12-20T10:00:11Z",
    "not authorized to perform \u2014 d\u00e9j\u00e0 vu " * 12,
    "\u212aelvin not authorized to perform",
    "",
]
BODIES = [
    {"match_phrase": {"_all": "not authorized to perform"}},
    {"match_phrase": {"_all": "perform"}},
    {"match_phrase": {"_all": "q" * 200}},
    {"match_phrase": {"_all": "q" * 50}},
    {"match_phrase": {"_all": "x" * 50}},
    {"match_phrase": {"_all": "2026-12-20T10:00:11Z"}},
    {"match_phrase": {"_all": "20t10 00 11z"}},
    {"match_phrase": {"_all": "kelvin not"}},
    {"term": {"_all": "perform"}},
]


@pytest.mark.parametrize("number", range(len(BODIES)))
def test_a_value_is_taken_as_before(number):
    """With and without the pattern, and with and without the question to
    `all_values`, a value gives the same entries or none."""
    quick, plain = _clauses(BODIES[number])
    answers = set()
    for text in VALUES:
        for value in (True, False):
            want = None
            entries = tuple(all_values({"v": text})) if value else (text,)
            if plain.matcher(chunk_search._Entry(entries)):
                want = entries
            assert plain.takes(text, value) == want, (text[:60], value)
            assert quick.takes(text, value) == want, (text[:60], value)
            assert quick.takes(text, value) == want          # and from what it kept
            answers.add(want is not None)
    assert answers == {True, False}, BODIES[number]


def test_long_text_without_a_long_run_gives_itself():
    """What `takes` relies on when it does not ask `all_values` about long text."""
    rng = random.Random(11)
    alone = more = 0
    for _ in range(3000):
        parts = []
        for _ in range(rng.randint(1, 5)):
            parts.append(rng.choice("abZ09") * rng.choice([1, 40, 199, 200, 201, 260, 400, 401]))
            parts.append(rng.choice([" ", "_", "-", ". ", ""]))
        text = "".join(parts)
        if len(text) <= 200:
            continue
        clause, _ = _clauses({"match_phrase": {"_all": "a"}})
        clause.quick = lambda entry: True            # every entry it is asked of is taken
        clause.matcher = lambda doc: True
        given = tuple(all_values({"v": text}))
        assert clause.takes(text, True) == given, text[:80]
        if given == (text,):
            alone += 1
        else:
            more += 1
    assert alone > 100 and more > 100


ONE = {"match_phrase": {"_all": "not authorized"}}
FIELD = {"term": {"eventName": "getobject"}}
ALONE = [
    ONE,
    {"term": {"_all": "perform"}},
    {"wildcard": {"_all": {"value": "perf*"}}},
    {"bool": {"filter": [ONE]}},
    {"bool": {"must": ONE}},
    {"bool": {"must": [{"match_all": {}}], "filter": [ONE]}},
    {"bool": {"filter": [{"bool": {"must": [ONE, {"match_all": {}}]}}, {"match_all": {}}]}},
]
NOT_ALONE = [
    {"match_all": {}},
    {"terms": {"_all": ["perform", "denied"]}},      # a choice of words names no needle
    FIELD,
    {"bool": {"filter": [ONE, FIELD]}},
    {"bool": {"must": [ONE, {"match_phrase": {"_all": "to perform"}}]}},
    {"bool": {"must_not": [ONE]}},
    {"bool": {"should": [ONE]}},
    {"bool": {"should": [ONE], "minimum_should_match": 1}},
    {"bool": {"filter": [ONE], "must_not": [FIELD]}},
    {"bool": {"filter": [ONE, {"range": {"_time": {"gte": "2026-12-20T10:00:00Z"}}}]}},
    {"bool": {"filter": [ONE, {"exists": {"field": "eventName"}}]}},
    {"bool": {"filter": [ONE, {"match_all": {"boost": 2}}]}},
    {"range": {"_all": {"gte": "a"}}},
    {"bool": {"filter": "nothing"}},
]


def test_which_queries_are_one_clause():
    for query in ALONE:
        memo = chunk_search._Memo(lambda doc: True, query)
        assert memo.alone is True, query
    for query in NOT_ALONE:
        memo = chunk_search._Memo(lambda doc: True, query)
        assert memo.alone is False, query
    assert chunk_search._Memo(lambda doc: True).alone is False


# ------------------------------------------------------------------ the engine's answers

INDEX = "quick"
#: The same events without the few that carry an `_all` of their own (such a chunk is
#: read by row) and without those of a shape of their own.
PLAIN = "plain"
ENCODED = "-".join(["Ab3dE9_x" * 4 + str(part) for part in range(34)])


def _events():
    out = []
    names = ["ConsoleLogin", "GetObject", "PutObject", "RunInstances"]
    for number in range(300):
        kind = number % 10
        if kind == 0:
            message = ("You are not authorized to perform this operation. Encoded "
                       "authorization failure message: %s%d" % (ENCODED, number))
        elif kind == 1:
            message = ("User: arn:aws:sts::%012d:assumed-role/role/i-%017x is not authorized "
                       "to perform: ec2:DescribeInstances on resource: arn:aws:ec2:us-east-1:"
                       "%012d:instance/* because no identity-based policy allows the action "
                       "and no other statement says so" % (number, number, number))
        elif kind == 2:
            message = "NOT_AUTHORIZED_TO_PERFORM_%d" % number
        elif kind == 3:
            message = "request %d was notauthorized to perform" % number
        elif kind == 4:
            message = "not %s authorized to perform %d" % ("z" * 300, number)
        elif kind == 5:
            message = "caller %d is not authorized to performing" % number
        elif kind == 6:
            message = "Not  Authorized\tTo\nPerform (%d)" % number
        elif kind == 7:
            message = "nothing to see in request %d" % number
        elif kind == 8:
            message = "%s not authorized to perform %d" % ("Q7" * 130, number)
        else:
            message = "d\u00e9j\u00e0 vu: not authorized to perform, request %d" % number
        event = {
            "eventName": names[number % 4],
            "n": number,
            "message": message,
            "_time": "2026-12-20T10:%02d:%02d.000Z" % (number // 60 % 60, number % 60),
            "_type": "aws:cloudtrail",
            "_id": "q-%04d" % number,
            "_file": "logs/part-%d.json" % (number % 2),
            "_ingest_time": "2026-12-24T08:00:00Z",
        }
        if kind == 7:
            event["notes"] = ["first note", "then: not authorized to perform, %d" % number]
            event["first"], event["second"] = "not authorized", "to perform"
        if number % 37 == 0:
            event["only%d" % number] = {"deep": {"er": "not authorized to perform here"}}
        if number % 41 == 0:
            event["_all"] = ["this event says: not authorized to perform"]
        out.append(event)
    return out


EVENTS = _events()
PLAIN_EVENTS = [event for event in EVENTS if "_all" not in event and event["n"] % 37]
PHRASE = {"match_phrase": {"_all": "not authorized to perform"}}
QUERIES = [
    PHRASE,
    {"match_phrase": {"_all": "Not Authorized"}},
    {"match_phrase": {"_all": "authorized to perform"}},
    {"match_phrase": {"_all": {"query": "to perform"}}},
    {"match_phrase": {"_all": "perform"}},
    {"match_phrase": {"_all": "encoded authorization failure message"}},
    {"match_phrase": {"_all": "z" * 200}},
    {"match_phrase": {"_all": "z" * 100 + " authorized"}},
    {"match_phrase": {"_all": "ab3de9 xab3de9"}},
    {"match_phrase": {"_all": "vu not authorized"}},
    {"match_phrase": {"_all": "request 7"}},
    {"match_phrase": {"_all": "here"}},
    {"term": {"_all": "perform"}},
    {"wildcard": {"_all": {"value": "author*"}}},
    {"terms": {"_all": ["performing", "encoded"]}},
    {"bool": {"filter": [PHRASE]}},
    {"bool": {"must": [{"match_all": {}}], "filter": PHRASE}},
    {"bool": {"filter": [{"bool": {"must": [{"match_phrase": {"_all": "to perform"}}]}},
                         {"match_all": {}}]}},
    {"bool": {"filter": [PHRASE, {"range": {"_time": {"gte": "2026-12-20T10:01:30Z",
                                                      "lt": "2026-12-20T10:03:10Z"}}}]}},
    {"bool": {"filter": [PHRASE, {"term": {"eventName": "getobject"}}]}},
    {"bool": {"must": [{"match_phrase": {"_all": "not authorized"}},
                       {"match_phrase": {"_all": "to perform"}}]}},
    {"bool": {"must": [{"match_all": {}}], "must_not": [PHRASE]}},
    {"bool": {"should": [PHRASE, {"match_phrase": {"_all": "nothing to see"}}],
              "minimum_should_match": 1}},
]
SHAPES = [
    {"size": 1000, "track_total_hits": True},
    {"size": 7, "track_total_hits": True, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
    {"size": 0, "aggs": {"names": {"terms": {"field": "eventName", "size": 5}}}},
]


def _load(engine, name, events, step=71):
    engine.create_index(name)
    for start in range(0, len(events), step):
        engine.ingest(name, events[start:start + step])


@pytest.fixture(scope="module", params=["compact", "reference"])
def engines(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("quick"))
    options = {"chunk_rows": 64, "scan_workers": 0}
    if request.param == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", root, **options)
    fake = FakeEngine()
    for engine in (chunk, fake):
        _load(engine, INDEX, EVENTS)
        _load(engine, PLAIN, PLAIN_EVENTS)
    fanned = open_engine("chunk", root, scan_workers=2, scan_min_rows=0, **dict(
        (key, value) for key, value in options.items() if key != "scan_workers"))
    yield chunk, fanned, fake, request.param
    fanned.close()


def _hits(found):
    return sorted(json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"])


def _differences(fake, chunk, body, name):
    want, got = fake.search([name], body), chunk.search([name], body)
    out = []
    if want["hits"]["total"] != got["hits"]["total"]:
        out.append("total %r, the fake says %r" % (got["hits"]["total"], want["hits"]["total"]))
    if want.get("aggregations") != got.get("aggregations"):
        out.append("aggregations %r, the fake says %r"
                   % (got.get("aggregations"), want.get("aggregations")))
    if "sort" in body:
        if [hit["_source"] for hit in want["hits"]["hits"]] != \
                [hit["_source"] for hit in got["hits"]["hits"]]:
            out.append("another page")
    elif body.get("size", 0) >= 1000 and _hits(want) != _hits(got):
        out.append("other hits")
    return out


@pytest.mark.parametrize("number", range(len(QUERIES)))
def test_the_answers_are_the_reference_engines(engines, number):
    chunk, fanned, fake, _ = engines
    for shape in SHAPES:
        body = dict(shape, query=QUERIES[number])
        for name in (PLAIN, INDEX):
            assert not _differences(fake, chunk, body, name), (name, body)
            assert not _differences(fake, fanned, body, name), (name, body)


def test_the_queries_find_what_they_are_meant_to(engines):
    _, _, fake, _ = engines
    found = [fake.search([INDEX], {"query": query, "size": 0, "track_total_hits": True})
             ["hits"]["total"]["value"] for query in QUERIES]
    assert all(0 < count < len(EVENTS) for at, count in enumerate(found) if at != 7), found
    # The phrase is in six kinds of message of ten and in the notes of a seventh; not
    # where the words run together, end otherwise or have a long token between them.
    assert found[0] == 215 and found[0] < found[2] < found[3] == found[4]
    assert found[0] < found[1] <= found[3]
    # One of the thirty events of a kind says less in an `_all` of its own.
    assert found[5] == 29 and found[6] == 29
    # A token that is dropped for its length keeps its place in the text, and `_all`
    # has it in parts that are entries of their own: no phrase reaches across it.
    assert found[7] == 0
    assert found[15] == found[0] and found[16] == found[0] and found[20] == found[0]
    assert found[18] < found[0] and found[19] < found[0]
    assert found[21] == len(EVENTS) - found[0]


def test_one_clause_is_answered_without_the_matcher(engines, monkeypatch):
    """A phrase alone: no column is asked, and the only entries that are cut into
    tokens are those of values with letters outside ASCII or with a run of more than
    200 letters and digits, which `_all` holds in parts."""
    chunk, _, fake, formats = engines
    if formats != "compact":
        pytest.skip("the reference format has no columns to ask")
    body = {"query": PHRASE, "size": 0, "track_total_hits": True}
    want = fake.search([PLAIN], body)["hits"]["total"]["value"]
    asked = []

    def refuse(*args, **kwargs):
        raise AssertionError("the columns were asked")

    def counted(text, tokens=chunk_search._tokens):
        asked.append(text)
        return tokens(text)

    monkeypatch.setattr(chunk_search, "_by_column", refuse)
    monkeypatch.setattr(chunk_search, "_tokens", counted)
    got = chunk.search([PLAIN], body)["hits"]["total"]["value"]
    monkeypatch.undo()
    assert got == want and want > 150
    asked = [text for text in asked if text != PHRASE["match_phrase"]["_all"]]
    assert asked and all(not text.isascii() or "z" * 100 in text or "Q7" * 30 in text
                         for text in asked), [text[:40] for text in asked[:5]]
