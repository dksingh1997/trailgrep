"""A word that holds `İ` (U+0130) is found by its own text.

Lower casing `İ` gives `i` and a combining dot above, and the dot is not a letter. An
engine splits a text into tokens first and lower cases each token after, so `İstanbul`
is one token with the dot inside it. The filter that is sent to the engine has to name
that token. Written in lower case it is read as the two tokens `i` and `stanbul`, which
no event holds, so the event was never found: not by the word, not by a phrase, and not
by `field="İstanbul"` with the whole value.
"""

import calendar

import pytest

from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import compile_engine_filter, execute, parse

START = calendar.timegm((2026, 12, 20, 0, 0, 0))
EVENTS = [
    {"_time": "2026-12-20T09:00:00.000Z", "n": 1, "city": "\u0130stanbul",
     "msg": "login from \u0130zmir office"},
    {"_time": "2026-12-20T09:01:00.000Z", "n": 2, "city": "Istanbul",
     "msg": "login from Izmir office"},
    {"_time": "2026-12-20T09:02:00.000Z", "n": 3, "city": "Ankara", "msg": "D\u0130YARBAKIR"},
]

CASES = [
    ('city="\u0130stanbul"', [1]),           # the whole value
    ("city=\u0130stanbul", [1]),
    ("\u0130stanbul", [1]),                  # the word, in any field
    ('"\u0130stanbul"', [1]),
    ("city:\u0130stanbul", [1]),
    ('"from \u0130zmir office"', [1]),       # inside a phrase
    ("msg:\u0130zmir", [1]),
    ("d\u0130yarbakir", [3]),                # in the middle of a word, typed in lower case
    ('msg="D\u0130YARBAKIR"', [3]),
    ("city=Istanbul", [2]),                  # the plain letter is another word
    ("istanbul", [2]),
]


def engines(tmp_path):
    fake = FakeEngine()
    fake.create_index("places")
    fake.add("places", [dict(event) for event in EVENTS])
    chunk = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, chunk_rows=2)
    chunk.create_index("places")
    assert chunk.ingest("places", [dict(event) for event in EVENTS]) == {"ingested": 3,
                                                                         "rejected": 0}
    return [("fake", fake), ("chunk", chunk)]


@pytest.mark.parametrize("text,want", CASES)
def test_a_word_with_a_dotted_capital_i_is_found(tmp_path, text, want):
    for name, engine in engines(tmp_path):
        result = execute(parse("_index=places " + text), engine, START, START + 86400)
        assert sorted(event["n"] for event in result.events) == want, (name, text)


def test_the_phrase_sent_to_the_engine_is_read_as_one_token():
    """The token is written with the letter itself. The engine lower cases it."""
    assert compile_engine_filter(parse("\u0130stanbul").filter).es_query == {
        "match_phrase": {"_all": "\u0130stanbul"}}
    assert compile_engine_filter(parse('"from \u0130zmir"').filter).es_query == {
        "match_phrase": {"_all": "from \u0130zmir"}}
    # Every other word is sent in lower case, as before.
    assert compile_engine_filter(parse("Istanbul").filter).es_query == {
        "match_phrase": {"_all": "istanbul"}}
