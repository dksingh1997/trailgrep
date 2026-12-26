"""Segments whose token index is cut into slices (`engine/chunk/tokenindex.py`): of such an
index in a bucket a search reads the slices its words are in and not the whole index.

What a search returns is checked against `FakeEngine`; what it costs, on the count of
requests and bytes, with the stand-ins for a bucket of test_chunk_bucket.py. The slices
are made small here, so that an index of a few hundred events has many: the usual size
cuts an index of some hundred thousand keys.

The other chunk suites run through the same code when `TRAILGREP_CHUNK_SLICE_KEYS=64` is
set."""

import os
import sys

import pytest

from trailgrep.engine import EngineError
from trailgrep.engine.chunk import maintain, remote, search, tokenindex
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.chunk.prune import first_of, need_of, tokens_of
from trailgrep.engine.fake import FakeEngine, plan_search

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_chunk_bucket import (BY_WHO, COLD_READ, COUNT, Lake,  # noqa: E402,F401
                               bodies_for, cached_chunks, clean_environment, events_of,
                               filled, lake, no_footers_object, spent)
from test_chunk_engine import (TRICKY_CALLS, TRICKY_EVENTS, TRICKY_QUERIES,  # noqa: E402
                               TRICKY_ROWS, compare, compare_many, load, phrase, term)

#: Enough of the end of a test segment for its footer and the end of its token index, and
#: too little for the index itself.
TAIL = 1200


@pytest.fixture(autouse=True)
def small_slices(monkeypatch):
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 64)
    # What is counted here is how the segments themselves are read.
    no_footers_object(monkeypatch)


def one_word(word):
    return {"query": term("note", word), "size": 5, "track_total_hits": True}


def ids(found):
    return [hit["_source"]["_id"] for hit in found["hits"]["hits"]]


def parts_of(engine):
    """The parts in the cache of an engine, by segment: `{segment: [part, ...]}`."""
    found = {}
    for folder, _, names in os.walk(engine.bucket.cache.directory):
        kept = sorted(name for name in names if name != "lock" and not name.endswith(".lock"))
        if kept:
            found[os.path.basename(folder)] = kept
    return found


def kinds_of(engine):
    """The kinds of parts in the cache: `c` chunks, `t` slices, `tix`, `tixd`, `footer`."""
    return sorted(set(name.rstrip("0123456789") for names in parts_of(engine).values()
                      for name in names))


def settings_bytes(lake):
    """The size of the settings of the one index and of its commit record: what a
    reader new to it reads once."""
    (key,) = lake.keys("/index.json")
    (record,) = [name for name in lake.keys() if "/commit." in name]
    return len(lake.read(key)) + len(lake.read(record))


def slices_asked(engine, body):
    """Per live segment of `t`, the slices of its token index a search of `body` reads."""
    need = need_of(plan_search(body).query)
    hashes = [engine.formats.token_hash(token) for token in tokens_of(need)]
    assert hashes, "the query names no token"
    return [segment.token_index().slices(hashes) for segment in engine._folder("t").live()]


def three_segments(lake):
    """`(fake, writer, stored)`: 480 events in three segments of sixteen chunks, each with
    a token index of sixteen slices."""
    fake, writer = filled(lake, events_of(480), (160, 160, 160))
    stored = writer.storage("t")
    assert (stored["chunk_count"], stored["segments"]) == (48, 3)
    for segment in writer._folder("t").live():
        index = segment.token_index()
        assert isinstance(index, tokenindex.SlicedIndex) and index.slice_count == 16
        assert segment._tix_end == 8 * 16 + 24
        footer = segment.size - 24 - sum(segment._tix)
        assert footer + 24 + segment._tix_end < TAIL < segment.size - segment._tix[0]
    return fake, writer, stored


# --------------------------------------------------------------------------- what is read


def test_a_search_for_one_word_reads_one_slice_of_each_token_index(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # Per segment its end, which holds the footer and the end of the token index, and
    # the one slice the word is in; then one chunk of the 48. A reader that is new to
    # the index reads its settings once as well.
    assert cost["lists"] == 1 and cost["gets"] == 3 * 2 + 1 + COLD_READ
    assert cached_chunks(reader) == ["c12"]
    assert kinds_of(reader) == ["c", "footer", "t", "tixd"]
    for names in parts_of(reader).values():
        assert len([name for name in names if name[0] == "t" and name[1:].isdigit()]) == 1
    slices = sum(length for asked in slices_asked(writer, one_word("only123"))
                 for _, _, length in asked)
    assert cost["bytes_read"] == 3 * TAIL + slices + writer._folder("t").live()[0].chunks[
        12].length + settings_bytes(lake)
    assert slices < stored["token_index"] / 8, "three slices of 48"

    # The same word again reads nothing; another word, the slices it is in.
    _, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert (cost["lists"], cost["gets"]) == (1, 0)
    asked = slices_asked(writer, one_word("only301"))
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only301")))
    assert ids(found) == ["e00301"]
    new = sum(1 for names, wanted in zip(parts_of(writer), asked) for _ in wanted)
    assert 1 <= cost["gets"] <= new + 1
    # A word that is in no event: a slice a segment, and no chunk.
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("nowhere")))
    assert found["hits"]["total"]["value"] == 0 and cost["gets"] <= 3
    assert cached_chunks(reader) == ["c12", "c14"]
    # Another engine of the same machine finds all of that in the cache.
    again = lake.engine(cache_dir=reader.bucket.cache.directory.rsplit(os.sep, 1)[0])
    assert again.bucket.cache.directory == reader.bucket.cache.directory
    found, cost = spent(again, lambda: again.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == COLD_READ
    assert cost["bytes_read"] == settings_bytes(lake), \
        "the settings and the commit record, and nothing of a segment"


def test_the_end_of_an_index_is_fetched_when_it_did_not_come_with_the_footer(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    # So little of the end of a segment that it holds neither the footer nor what says
    # where the slices are.
    monkeypatch.setattr(remote, "TAIL_BYTES", 256)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    # Per segment: its end, the footer, the end of the token index, one slice.
    assert cost["gets"] == 3 * 4 + 1 + COLD_READ
    assert kinds_of(reader) == ["c", "footer", "t", "tixd"]
    # The footers are read whole; of the token indexes, less than half.
    assert cost["bytes_read"] < stored["token_index"] / 2 + stored["footers"]


def test_a_search_for_several_words_asks_for_the_longest_first(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    # Every slice in a request of its own, so that the requests show what was asked.
    monkeypatch.setattr(remote, "RUN_GAP", 0)
    monkeypatch.setattr(remote, "REQUEST_BYTES", 0)
    body = {"query": phrase("note", "only77 shared words"), "size": 5,
            "track_total_hits": True}
    need = need_of(plan_search(body).query)
    assert tokens_of(need) == ["only77", "shared", "words"]
    assert first_of(need) == ("tok", "only77")
    asked = slices_asked(writer, body)
    assert all(len(slices) == 3 for slices in asked), "the words lie in different slices"

    # Every segment is asked for the slice `only77` is in. The one that holds the word
    # is then asked for the two other words, and the two others for nothing more.
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert ids(found) == ["e00077"] and not compare(fake, reader, body)
    assert cost["gets"] == 3 + 3 + 2 + 1 + COLD_READ
    slices = sorted(len([name for name in names if name[0] == "t" and name[1:].isdigit()])
                    for names in parts_of(reader).values())
    assert slices == [1, 1, 3] and kinds_of(reader) == ["c", "footer", "t", "tixd"]

    # A word that is in no segment: one slice of each, and no chunk.
    absent = dict(body, query=phrase("note", "only77777 shared words"))
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], absent))
    assert ids(found) == [] and cost["gets"] == 3 + 3 + COLD_READ
    assert kinds_of(reader) == ["footer", "t", "tixd"]

    # A common word first: every segment holds it and is asked for the two others,
    # which lie in neighbouring slices and come in one request.
    monkeypatch.setattr(search, "first_of", lambda need: ("tok", "shared"))
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert ids(found) == ["e00077"] and cost["gets"] == 3 + 3 + 3 + 1 + COLD_READ
    slices = sorted(len([name for name in names if name[0] == "t" and name[1:].isdigit()])
                    for names in parts_of(reader).values())
    assert slices == [3, 3, 3]


def test_words_in_several_slices(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    # Either word: neither can be left for later, and both are asked for at once.
    body = {"query": {"bool": {"should": [term("note", "only77"), term("note", "only78")],
                               "minimum_should_match": 1}},
            "size": 5, "track_total_hits": True}
    assert first_of(need_of(plan_search(body).query)) == need_of(plan_search(body).query)
    asked = slices_asked(writer, body)
    assert all(len(slices) >= 2 for slices in asked), "the words lie in different slices"

    # A request is taken to cost a megabyte: the whole index of a few kilobytes is less
    # than two requests for slices.
    monkeypatch.setattr(remote, "RUN_GAP", 0)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert not compare(fake, reader, body)
    assert cost["gets"] == 3 * 2 + 1 + COLD_READ
    assert kinds_of(reader) == ["c", "footer", "tix", "tixd"]
    # All of every index is at hand now, and no slice is asked of the bucket again.
    _, cost = spent(reader, lambda: reader.search(["t"], one_word("only300")))
    assert cost["gets"] == 1 and kinds_of(reader) == ["c", "footer", "tix", "tixd"]

    # With requests that cost nothing every slice is fetched by itself.
    monkeypatch.setattr(remote, "REQUEST_BYTES", 0)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert not compare(fake, reader, body)
    assert cost["gets"] == 3 + sum(len(slices) for slices in asked) + 1 + COLD_READ
    assert kinds_of(reader) == ["c", "footer", "t", "tixd"]
    assert cost["bytes_read"] < 3 * TAIL + stored["token_index"] / 2

    # Slices that lie close together come in one request, as chunks do.
    monkeypatch.setattr(remote, "RUN_GAP", 64 << 10)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], body))
    assert not compare(fake, reader, body)
    assert cost["gets"] == 3 * 2 + 1 + COLD_READ
    assert kinds_of(reader) == ["c", "footer", "t", "tixd"]
    assert sum(1 for names in parts_of(reader).values() for name in names
               if name[0] == "t" and name[1:].isdigit()) == sum(len(each) for each in asked)


def test_a_query_without_a_word_reads_no_token_index(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], COUNT))
    assert found["hits"]["total"]["value"] == 480 and cost["gets"] == 3 + COLD_READ
    assert kinds_of(reader) == ["footer", "tixd"]


def test_a_small_segment_is_still_read_whole_with_one_request(lake):
    fake, writer = filled(lake, events_of(160))
    assert isinstance(writer._folder("t").live()[0].token_index(), tokenindex.SlicedIndex)
    reader = lake.engine()
    found, cost = spent(reader, lambda: reader.search(["t"], one_word("only7")))
    assert ids(found) == ["e00007"]
    assert (cost["lists"], cost["gets"]) == (1, 1 + COLD_READ), \
        "the end that was read held everything"
    assert kinds_of(reader) == ["c", "footer", "tix"]


def test_a_reader_without_a_cache(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine(cache_bytes=0)
    for word, event in (("only123", "e00123"), ("only400", "e00400"), ("only123", "e00123")):
        found, cost = spent(reader, lambda: reader.search(["t"], one_word(word)))
        assert ids(found) == [event] and cost["gets"] >= 1
    assert not compare(fake, reader, BY_WHO)
    assert parts_of(reader) == {}


# --------------------------------------------------------------------------- answers


def test_sliced_indexes_give_the_answers_of_the_reference(lake, monkeypatch):
    # These segments hold a few events each: slices of a handful of keys, and a read of
    # the end of a segment that is shorter than its token index.
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 4)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", TRICKY_EVENTS)
    writer = lake.engine(chunk_rows=TRICKY_ROWS)
    writer.create_index("t")
    load(writer, "t", TRICKY_EVENTS, TRICKY_CALLS)
    assert any(segment._tix_end for segment in writer._folder("t").live())
    compare_many(fake, writer, bodies_for(TRICKY_QUERIES[::2]))
    monkeypatch.setattr(remote, "TAIL_BYTES", 300)
    reader = lake.engine(chunk_rows=TRICKY_ROWS)
    compare_many(fake, reader, bodies_for(TRICKY_QUERIES))
    assert "t" in kinds_of(reader), "slices were read by themselves"
    assert reader.storage("t") == writer.storage("t")


def test_segments_written_before_there_were_slices(lake, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 10)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 5)
    events = events_of(480)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)
    old = lake.engine()
    old.create_index("t")
    load(old, "t", events[:320], (160, 160))
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 64)
    new = lake.engine()
    load(new, "t", events[320:], (160,))
    ends = [segment._tix_end for segment in new._folder("t").live()]
    assert sorted(ends) == [0, 0, 8 * 16 + 24], "two segments as before, and one with slices"

    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    for word, event in (("only5", "e00005"), ("only200", "e00200"), ("only400", "e00400")):
        found = reader.search(["t"], one_word(word))
        assert ids(found) == [event]
    # An index that is not cut is read whole, one that is cut by its slices.
    kept = sorted(tuple(sorted(set(name.rstrip("0123456789") for name in names) - {"c"}))
                  for names in parts_of(reader).values())
    assert kept == [("footer", "t", "tixd"), ("footer", "tix"), ("footer", "tix")]
    compare_many(fake, reader, [COUNT, BY_WHO, one_word("shared")])

    # Merged, they are one segment whose index is cut the way a new one is.
    monkeypatch.setattr(remote, "TAIL_BYTES", 256 << 10)
    merger = lake.engine()
    assert merger.compact("t") >= 1
    merged, = merger._folder("t").live()
    index = merged.token_index()
    assert isinstance(index, tokenindex.SlicedIndex) and merged._tix_end
    assert bytes(merged.token_index_bytes()) == tokenindex.merge(
        [bytes(segment.token_index_bytes()) for segment in new._folder("t").segments()[:3]])
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    after = lake.engine()
    compare_many(fake, after, [COUNT, BY_WHO, one_word("shared"), one_word("only77"),
                               one_word("only333"), one_word("only479")])
    assert "t" in kinds_of(after)


def test_a_forced_merge_cuts_the_index_of_a_large_segment_from_before(lake, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 10)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 5)
    monkeypatch.setattr(maintain, "MAX_SEGMENT_CHUNKS", 64)   # 48 chunks are a large segment
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)
    fake, old = filled(lake, events_of(480), (160, 160, 160))
    assert old.compact("t") == 1
    assert old.compact("t") == 0, "a writer that cuts no index leaves it as it is"
    before, = old._folder("t").live()
    assert len(before.chunks) == 48 and maintain.tier(before) == -1
    assert not before.token_index_end
    index = bytes(before.token_index_bytes())
    chunks = [(info.uid, info.rows, bytes(before.chunk_bytes(ordinal)))
              for ordinal, info in enumerate(before.chunks)]

    # A large segment is never merged with another one. A forced merge writes it again
    # with the index it would get now, and copies its chunks.
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 64)
    merger = lake.engine()
    assert merger.compact("t") == 1
    after, = merger._folder("t").live()
    assert after.id != before.id and after.replaces == [before.id]
    assert after.opstamp == before.opstamp
    assert after.token_index_end == 8 * after.token_index().slice_count + 24
    assert bytes(after.token_index_bytes()) == tokenindex.merge([index])
    assert [(info.uid, info.rows, bytes(after.chunk_bytes(ordinal)))
            for ordinal, info in enumerate(after.chunks)] == chunks
    assert merger.compact("t") == 0, "and once is enough"

    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    compare_many(fake, reader, [COUNT, BY_WHO, one_word("shared"), one_word("only77"),
                                one_word("only479")])
    assert "t" in kinds_of(reader), "slices were read by themselves"


def test_a_forced_merge_cuts_a_lone_small_segment_and_leaves_a_short_index(lake, monkeypatch):
    monkeypatch.setattr(maintain, "CHUNK_ROWS", 10)
    monkeypatch.setattr(maintain, "SMALL_CHUNK", 5)
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)
    fake, old = filled(lake, events_of(160))
    before, = old._folder("t").live()
    assert maintain.tier(before) >= 0 and not before.token_index_end

    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 1 << 15)
    assert lake.engine().compact("t") == 0, "an index this short is not cut"
    same, = lake.engine()._folder("t").live()
    assert same.id == before.id

    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 64)
    merger = lake.engine()
    assert merger.compact("t") == 1
    after, = merger._folder("t").live()
    assert after.token_index_end and after.replaces == [before.id]
    assert merger.compact("t") == 0
    compare_many(fake, lake.engine(), [COUNT, BY_WHO, one_word("only77")])


def test_deleting_by_a_word_reads_the_slices_of_the_word(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    other = lake.engine()
    _, cost = spent(other, lambda: other.delete_matching("t", 'note:"only200"'))
    fake.delete_matching("t", 'note:"only200"')
    fake.mature("t")
    assert "tix" in kinds_of(other), "the segment that is written again was read whole"
    whole = [names for names in parts_of(other).values() if "tix" in names]
    assert len(whole) <= 2, "the segment the event was in, and the one that replaces it"
    reader = lake.engine()
    compare_many(fake, reader, [COUNT, BY_WHO, one_word("only200"), one_word("only201")])
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 479


# --------------------------------------------------------------------------- damage


def damaged(lake, key, at):
    data = bytearray(lake.read(key))
    data[at] ^= 0x41
    lake.write(key, bytes(data))


def test_damage_in_a_slice_is_refused_for_the_words_in_it(lake, monkeypatch):
    fake, writer = filled(lake, events_of(160))
    key, = lake.segments()
    segment, = writer._folder("t").live()
    body = one_word("only123")
    (number, offset, length), = slices_asked(writer, body)[0][:1]
    elsewhere = next(word for word in ("only%d" % n for n in range(160))
                     if slices_asked(writer, one_word(word))[0][0][0] != number)
    damaged(lake, key, segment._tix[0] + offset + length // 2)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    for _ in range(2):                               # and again: nothing bad was kept
        with pytest.raises(EngineError) as caught:
            reader.search(["t"], body)
        assert "token index" in str(caught.value) and "slice %d" % number in str(caught.value)
    found = reader.search(["t"], one_word(elsewhere))
    assert found["hits"]["total"]["value"] == 1, "the other slices still answer"
    with pytest.raises(EngineError):
        reader.delete_matching("t", 'note:"only123"')
    # Read whole (the end that is read holds all of this segment), it is refused as a
    # token index that is not cut is.
    monkeypatch.setattr(remote, "TAIL_BYTES", 256 << 10)
    with pytest.raises(EngineError) as caught:
        lake.engine().search(["t"], one_word(elsewhere))
    assert "token index" in str(caught.value) and "damaged" in str(caught.value)


def test_damage_in_the_end_of_a_sliced_index_is_refused(lake, monkeypatch):
    fake, writer = filled(lake, events_of(160))
    key, = lake.segments()
    segment, = writer._folder("t").live()
    damaged(lake, key, sum(segment._tix) - segment._tix_end // 2)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    for _ in range(2):
        with pytest.raises(EngineError) as caught:
            reader.search(["t"], one_word("only123"))
        assert "token index" in str(caught.value) and "cannot be read" in str(caught.value)
    assert reader.search(["t"], COUNT)["hits"]["total"]["value"] == 160, "no word, no index"


def test_a_damaged_copy_in_the_cache_is_fetched_again(lake, monkeypatch):
    fake, writer, stored = three_segments(lake)
    monkeypatch.setattr(remote, "TAIL_BYTES", TAIL)
    reader = lake.engine()
    assert ids(reader.search(["t"], one_word("only123"))) == ["e00123"]
    folder = reader.bucket.cache.directory
    spoiled = 0
    for where, _, names in os.walk(folder):
        for name in names:
            if name == "tixd" or (name[0] == "t" and name[1:].isdigit()):
                path = os.path.join(where, name)
                with open(path, "r+b") as handle:
                    handle.seek(os.path.getsize(path) // 2)
                    byte = handle.read(1)
                    handle.seek(-1, 1)
                    handle.write(bytes([byte[0] ^ 0x08]))
                spoiled += 1
    assert spoiled == 6
    # Another process of the machine: it has the cache and nothing in memory.
    again = lake.engine(cache_dir=folder.rsplit(os.sep, 1)[0])
    found, cost = spent(again, lambda: again.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"]
    assert cost["gets"] == 6 + COLD_READ, "three ends and three slices, read again"
    found, cost = spent(again, lambda: again.search(["t"], one_word("only123")))
    assert ids(found) == ["e00123"] and cost["gets"] == 0


# --------------------------------------------------------------------------- a folder


def test_a_folder_reads_sliced_indexes_too(tmp_path):
    events = events_of(480)
    fake = FakeEngine()
    fake.create_index("t")
    fake.ingest("t", events)
    engine = ChunkEngine(str(tmp_path / "chunks"), chunk_rows=10, scan_workers=0)
    engine.create_index("t")
    load(engine, "t", events, (160, 160, 160))
    segments = engine._folder("t").live()
    assert all(isinstance(segment.token_index(), tokenindex.SlicedIndex)
               and segment._tix_end for segment in segments)
    bodies = [COUNT, BY_WHO, one_word("only123"), one_word("shared"), one_word("nowhere"),
              {"query": {"bool": {"must": [term("note", "only77"), term("who", "user0")]}},
               "size": 5, "track_total_hits": True}]
    compare_many(fake, engine, bodies)
    engine.delete_matching("t", 'note:"only200"')
    fake.delete_matching("t", 'note:"only200"')
    fake.mature("t")
    compare_many(fake, engine, bodies + [one_word("only200")])

    # Damage in a slice: the words in it are refused, the others found.
    again = ChunkEngine(str(tmp_path / "chunks"), chunk_rows=10, scan_workers=0)
    segment = again._folder("t").live()[0]
    word = "only%d" % (segment.chunks[0].rows and 3)
    hashes = [again.formats.token_hash(token)
              for token in tokens_of(need_of(plan_search(one_word(word)).query))]
    (number, offset, length), = segment.token_index().slices(hashes)[:1]
    with open(segment.path, "r+b") as handle:
        handle.seek(segment._tix[0] + offset + length // 2)
        byte = handle.read(1)
        handle.seek(-1, 1)
        handle.write(bytes([byte[0] ^ 0x41]))
    fresh = ChunkEngine(str(tmp_path / "chunks"), chunk_rows=10, scan_workers=0)
    with pytest.raises(EngineError) as caught:
        fresh.search(["t"], one_word(word))
    assert "slice %d" % number in str(caught.value)
    assert fresh.search(["t"], COUNT)["hits"]["total"]["value"] == 479
