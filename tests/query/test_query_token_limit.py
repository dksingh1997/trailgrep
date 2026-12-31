"""A run of letters and digits of 255 bytes or more is no token: for the row check as
for every engine.

Every engine keeps a token of 254 bytes and drops one of 255: Quickwit's `default`
tokenizer (measured on 0.9.3), the stand-in engine, and the chunk engine with either
reader. The row check kept the one of 255 bytes, so it knew a token that no index holds.
`msg:x*` is answered from the tokens of the field and is exact, so nothing checks it
afterwards: the event whose `msg` is one token of 255 bytes was not returned, though
the row check said that it matched. The row check now drops that token as the engines
do, and both give the same events at 254, 255 and 256 bytes.
"""

import calendar

import pytest

from trailgrep.engine.chunk import native
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import QueryError, execute, parse
from trailgrep.query.predicate import compile_predicate

START = calendar.timegm((2026, 12, 20, 0, 0, 0))
WIDE = "\u00e9"  # two bytes

EVENTS = [
    {"_time": "2026-12-20T09:00:00.000Z", "n": 1, "msg": "x" * 254},
    {"_time": "2026-12-20T09:01:00.000Z", "n": 2, "msg": "x" * 255},
    {"_time": "2026-12-20T09:02:00.000Z", "n": 3, "msg": "x" * 256},
    {"_time": "2026-12-20T09:03:00.000Z", "n": 4, "msg": "xy short"},
    {"_time": "2026-12-20T09:04:00.000Z", "n": 5, "msg": "head %s tail" % ("x" * 255)},
    {"_time": "2026-12-20T09:05:00.000Z", "n": 6, "msg": WIDE * 126 + "xx"},  # 254 bytes
    {"_time": "2026-12-20T09:06:00.000Z", "n": 7, "msg": WIDE * 127 + "x"},   # 255 bytes
    {"_time": "2026-12-20T09:07:00.000Z", "n": 8, "msg": "other"},
]

#: A query on the field and the events it finds: in a field only whole tokens count, and
#: the token of 255 bytes is none. The row check and every engine give these events.
FIELD_CASES = [
    ("msg:x*", [1, 4]),
    ("msg:xxxx*", [1]),
    ("msg:" + "x" * 254, [1]),
    ("msg:" + WIDE + "*", [6]),
    ("msg:tail", [5]),
    ("msg=x*", [1, 2, 3, 4]),                # the whole value, however long it is
    ('msg="%s"' % ("x" * 255), [2]),
]
#: Without a field name the engine also finds the 200-byte pieces that ingest writes for
#: a token of more than 200 bytes, so the start of a long token finds its event, at 255
#: bytes as at 256. The row check does not know the pieces (it never did, for any long
#: token): the last column is what it finds, with the token of 255 bytes left out like
#: the one of 256.
BARE_CASES = [
    ("x*", [1, 2, 3, 4, 5], [1, 4]),
    ("xxxx*", [1, 2, 3, 5], [1]),
    (WIDE + "*", [6, 7], [6]),
    ("x" * 200, [1, 2, 3, 5], []),
]

READERS = ["fake", "python", "reference", "native"]


def engine_for(reader, tmp_path, monkeypatch):
    if reader == "fake":
        engine = FakeEngine()
        engine.create_index("blobs")
        engine.add("blobs", [dict(event) for event in EVENTS])
        return engine
    if reader == "native":
        monkeypatch.delenv(native.MODE_VARIABLE, raising=False)
        if not native.available():
            pytest.skip("the native chunk reader is not built (run native/build.sh)")
        monkeypatch.setenv(native.MODE_VARIABLE, "require")
    else:
        monkeypatch.setenv(native.MODE_VARIABLE, "off")
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, chunk_rows=3,
                         reference=reader == "reference")
    engine.create_index("blobs")
    assert engine.ingest("blobs", [dict(event) for event in EVENTS]) == {
        "ingested": len(EVENTS), "rejected": 0}
    return engine


@pytest.mark.parametrize("reader", READERS)
def test_the_row_check_and_the_engine_find_the_same_events_at_the_limit(reader, tmp_path,
                                                                         monkeypatch):
    engine = engine_for(reader, tmp_path, monkeypatch)
    for text, want, rows in [case + (case[1],) for case in FIELD_CASES] + BARE_CASES:
        by_rows = [event["n"] for event in EVENTS if compile_predicate(parse(text).filter)(event)]
        result = execute(parse("_index=blobs " + text), engine, START, START + 86400)
        found = sorted(event["n"] for event in result.events)
        assert by_rows == rows, (text, "the row check")
        assert found == want, (text, reader)


@pytest.mark.parametrize("size", [255, 256, 300])
def test_a_term_whose_only_token_is_that_long_is_refused(size):
    """It names no token, in a field or without one. `=` compares the whole value."""
    for text in ("msg:" + "x" * size, "x" * size, "msg:" + WIDE * (size // 2) + "x" * (size % 2)):
        with pytest.raises(QueryError):
            compile_predicate(parse(text).filter)
    assert compile_predicate(parse("msg:" + "x" * 254).filter)(EVENTS[0])
