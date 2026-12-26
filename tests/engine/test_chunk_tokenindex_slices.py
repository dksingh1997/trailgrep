"""The token index of the chunk engine when it is cut into slices: every lookup against a
plain dict-of-sets model, `merge` and `remap` against `build` byte for byte, reading an index
of which only the end is at hand, and what happens to damaged data.

test_chunk_tokenindex.py is about the one file a slice is; this is about the cut."""

import mmap
import os
import random
import struct
import sys
import zlib

import pytest

from trailgrep.engine.chunk import tokenindex
from trailgrep.engine.chunk.tokenindex import (
    MAX_HASH,
    SlicedIndex,
    TokenIndex,
    build,
    end_bytes,
    merge,
    open_index,
    open_parts,
    remap,
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_chunk_tokenindex import chunks_of, model_of, remapped  # noqa: E402

HEAD_BYTES = 8
TAIL_BYTES = 24


def cut_at(monkeypatch, pairs):
    """From here on an index of more than four times `pairs` pairs is cut into slices."""
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", pairs)


def pairs_of(chunks):
    return sum(len(set(hashes)) for hashes in chunks)


def slices_for(pairs, most):
    """How many slices an index of `pairs` pairs is cut into; 1 for one that is not cut."""
    return 1 if pairs <= 4 * most else 1 << ((pairs - 1) // most).bit_length()


def layout(data):
    """`(slice bits, [(offset, length, crc)])` of an index that is cut, from its bytes."""
    bits = data[5]
    count = 1 << bits
    listed = struct.unpack_from("<%dI" % (2 * count), data, len(data) - TAIL_BYTES - 8 * count)
    places, at = [], HEAD_BYTES
    for length, crc in zip(listed[0::2], listed[1::2]):
        places.append((at, length, crc))
        at += length
    return bits, places


def assert_sliced(data, chunks, rnd):
    """Every key of the model is found with its exact bitmap, and nothing else is found."""
    model = model_of(chunks)
    index = open_index(data)
    assert isinstance(index, SlicedIndex)
    index.verify()
    lookup = index.lookup
    wrong = [key for key, bitmap in model.items() if lookup(key) != bitmap]
    assert not wrong, "wrong bitmap for %d keys, first %r" % (len(wrong), wrong[:3])
    width = 32 - index.slice_bits
    probes = {0, 1, MAX_HASH - 1, MAX_HASH}
    probes.update(rnd.getrandbits(32) for _ in range(300))
    for key in rnd.sample(sorted(model), min(len(model), 300)):
        # A neighbour, the same key in the next slice, and the same low bits elsewhere.
        probes.update((max(0, key - 1), min(MAX_HASH, key + 1), key ^ 0x80000000,
                       key ^ (1 << width), key ^ (1 << (width - 1)), key ^ 0x10000))
    ghosts = [key for key in probes if lookup(key) != model.get(key, 0)]
    assert not ghosts, "wrong answer for %r" % ghosts[:3]

    single = sum(1 for bitmap in model.values() if not bitmap & (bitmap - 1))
    stats = index.stats()
    assert (index.chunk_count, index.key_count) == (len(chunks), len(model))
    assert stats["chunks"] == len(chunks) and stats["keys"] == len(model)
    assert stats["single_chunk_keys"] == single
    assert stats["shared_keys"] == len(model) - single
    assert stats["bytes"] == len(data)
    assert stats["header_bytes"] + stats["single_bytes"] + stats["shared_bytes"] == len(data)
    assert stats["slices"] == index.slice_count == 1 << index.slice_bits
    assert all(isinstance(value, int) for value in stats.values())
    return index


# --------------------------------------------------------------------------- answers


@pytest.mark.parametrize("chunk_count, keys, most", [
    (1, 3000, 64), (2, 3000, 100), (7, 5000, 64), (64, 6000, 200), (65, 6000, 200),
    (255, 5000, 300), (300, 8000, 64), (3061, 9000, 512)])
def test_lookup_agrees_with_a_model(monkeypatch, chunk_count, keys, most):
    cut_at(monkeypatch, most)
    rnd = random.Random(chunk_count * 31 + most)
    chunks = chunks_of(rnd, chunk_count, keys)
    data = build(chunks)
    index = assert_sliced(data, chunks, rnd)
    assert index.slice_count == slices_for(pairs_of(chunks), most)
    assert end_bytes(data) == 8 * index.slice_count + TAIL_BYTES


def test_a_small_index_is_not_cut_and_has_the_bytes_it_always_had(monkeypatch):
    rnd = random.Random(2)
    keys = rnd.sample(range(1 << 32), 401)
    cut_at(monkeypatch, 0)
    never = [build([keys[:400]]), build([keys]), build(chunks_of(random.Random(3), 9, 3000))]
    cut_at(monkeypatch, 100)
    small = build([keys[:400]])                     # four times 100 pairs: still one file
    assert small == never[0] and end_bytes(small) == 0
    assert isinstance(open_index(small), TokenIndex)
    larger = build([keys])                          # one pair more: eight slices
    assert larger != never[1] and open_index(larger).slice_count == 8
    assert end_bytes(larger) == 8 * 8 + TAIL_BYTES
    # With the usual size an index of a few thousand keys is far from being cut.
    cut_at(monkeypatch, tokenindex.DEFAULT_SLICE_PAIRS)
    assert build(chunks_of(random.Random(3), 9, 3000)) == never[2]
    assert build([]) == struct.pack("<4sBB", b"TGTI", 1, 0) + build([])[6:]
    assert end_bytes(b"") == 0 and end_bytes(build([])) == 0


def test_the_usual_slices_are_some_tens_of_kilobytes(monkeypatch):
    rnd = random.Random(4)
    chunks = chunks_of(rnd, 40, 400000, few=0.05, many=0.002, every=0.0005)
    cut_at(monkeypatch, 0)
    whole = build(chunks)
    cut_at(monkeypatch, tokenindex.DEFAULT_SLICE_PAIRS)
    data = build(chunks)
    index = assert_sliced(data, chunks, rnd)
    assert index.slice_count == slices_for(pairs_of(chunks), 1 << 15) == 16
    lengths = [length for _, length, _ in layout(data)[1]]
    assert 60000 < min(lengths) and max(lengths) < 100000, (min(lengths), max(lengths))
    # Cutting costs next to nothing: a header a slice and the directory.
    assert len(data) < len(whole) * 1.005
    third = 13
    parts = [chunks[:third], chunks[third:2 * third], chunks[2 * third:]]
    assert merge([build(part) for part in parts]) == data
    mapping = [ordinal // 2 for ordinal in range(40)]
    assert remap(data, mapping, 20) == build(remapped(chunks, mapping, 20))


def test_slices_of_a_few_keys_each(monkeypatch):
    # 4,096 slices of about fifty pairs: a key of a slice has 20 bits.
    cut_at(monkeypatch, 64)
    rnd = random.Random(5)
    chunks = chunks_of(rnd, 40, 150000, few=0.05, many=0.002, every=0.0005)
    data = build(chunks)
    index = assert_sliced(data, chunks, rnd)
    assert index.slice_count == 4096
    assert merge([build(chunks[:11]), build(chunks[11:])]) == data


def test_no_more_slices_than_the_format_names(monkeypatch):
    cut_at(monkeypatch, 64)
    monkeypatch.setattr(tokenindex, "_MAX_SLICE_BITS", 5)
    rnd = random.Random(6)
    chunks = chunks_of(rnd, 9, 20000)
    data = build(chunks)
    index = assert_sliced(data, chunks, rnd)
    assert index.slice_count == 32
    with pytest.raises(ValueError, match="named by up to 5 bits"):
        TokenIndex(build([]), 6, 0)


def test_hashes_that_are_not_spread_evenly(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(7)
    for low, high in ((0, 1 << 12), (MAX_HASH - 5000, MAX_HASH + 1), (1 << 31, (1 << 31) + 900),
                      ((1 << 27) - 400, (1 << 27) + 400)):
        keys = list(range(low, high))
        chunks = [set() for _ in range(5)]
        for key in keys:
            for home in rnd.sample(range(5), rnd.choice((1, 1, 1, 2, 5))):
                chunks[home].add(key)
        data = build(chunks)
        index = assert_sliced(data, chunks, rnd)
        held = [length for _, length, _ in layout(data)[1] if length]
        assert len(held) <= 2 < index.slice_count, "the keys lie in one slice, or two"
        # A hash in a slice without keys is answered without reading anything.
        elsewhere = (low + (1 << 30)) & MAX_HASH
        assert index.lookup(elsewhere) == 0 and index.slices([elsewhere]) == []


def test_the_two_ends_of_the_hash_range(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(8)
    chunks = chunks_of(rnd, 3, 2000)
    chunks[0].update((0, MAX_HASH))
    chunks[2].update((MAX_HASH, 1 << 31, (1 << 31) - 1))
    index = assert_sliced(build(chunks), chunks, rnd)
    assert index.lookup(0) == 0b001 and index.lookup(MAX_HASH) == 0b101
    for bad in (-1, MAX_HASH + 1, 1.0, "7", None):
        with pytest.raises(ValueError, match="a token hash is an int"):
            index.lookup(bad)


def test_lookups_through_a_view(tmp_path, monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(9)
    chunks = chunks_of(rnd, 70, 4000)
    data = build(chunks)
    path = tmp_path / "index.bin"
    path.write_bytes(data)
    with open(path, "rb") as handle:
        mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        views = [memoryview(mapped), mapped, bytearray(data), memoryview(data),
                 memoryview(b"front" + data + b"back")[5:5 + len(data)],
                 memoryview(data).cast("b")]
        for view in views:
            assert_sliced(view, chunks, rnd)
        assert merge([views[0], bytearray(data)]) == build(chunks + chunks)
        assert remap(views[0], list(range(70)), 70) == data
    finally:
        view = None
        del views[:]
        mapped.close()


def test_a_slice_is_a_token_index_of_shorter_keys(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(10)
    chunks = chunks_of(rnd, 7, 3000)
    model = model_of(chunks)
    data = build(chunks)
    bits, places = layout(data)
    with pytest.raises(ValueError, match="not a token index"):
        TokenIndex(data)
    with pytest.raises(ValueError, match="not a token index that is cut into slices"):
        SlicedIndex(build([{1, 2}]) + bytes(40))
    seen = 0
    for number, (offset, length, crc) in enumerate(places):
        part = data[offset:offset + length]
        assert zlib.crc32(part) == crc
        if not length:
            continue
        # Not an index by itself, and not the slice of another number of bits.
        with pytest.raises(ValueError, match="do not fit together"):
            TokenIndex(part)
        with pytest.raises(ValueError, match="do not fit together"):
            TokenIndex(part, bits - 1, number >> 1)
        opened = TokenIndex(part, bits, number)
        opened.verify()
        mine = dict((key, bitmap) for key, bitmap in model.items()
                    if key >> (32 - bits) == number)
        assert opened.key_count == len(mine)
        assert all(opened.lookup(key) == bitmap for key, bitmap in mine.items())
        # A hash of another slice is not in this one, whatever its other bits are.
        other = next(iter(mine)) ^ (1 << (32 - bits))
        assert opened.lookup(other) == 0
        seen += len(mine)
    assert seen == len(model)


# --------------------------------------------------------------------------- merge and remap


@pytest.mark.parametrize("chunk_count, most", [(2, 64), (7, 200), (64, 64), (65, 300),
                                               (300, 100)])
def test_merge_and_remap_give_the_bytes_of_build(monkeypatch, chunk_count, most):
    rnd = random.Random(chunk_count + most)
    chunks = chunks_of(rnd, chunk_count, 6000)
    half = chunk_count // 2
    cut_at(monkeypatch, 0)
    uncut = [build(chunks[:half]), build(chunks[half:])]
    cut_at(monkeypatch, 3 * most)
    coarse = [build(chunks[:half]), build(chunks[half:])]
    cut_at(monkeypatch, most)
    data = build(chunks)
    assert_sliced(data, chunks, rnd)
    fine = [build(chunks[:half]), build(chunks[half:])]
    # What is merged may be cut or not, and cut at any size: the result is cut as a new
    # index is cut now.
    for left, right in ((fine[0], fine[1]), (uncut[0], uncut[1]), (coarse[0], fine[1]),
                        (uncut[0], coarse[1])):
        assert merge([left, right]) == data
    assert merge([data]) == data
    assert remap(data, list(range(chunk_count)), chunk_count) == data
    # Chunks united, dropped and moved.
    united = [ordinal // 2 for ordinal in range(chunk_count)]
    count = (chunk_count + 1) // 2
    assert remap(data, united, count) == build(remapped(chunks, united, count))
    dropped = [-1 if ordinal % 3 == 0 else ordinal for ordinal in range(chunk_count)]
    assert remap(data, dropped, chunk_count) == build(remapped(chunks, dropped, chunk_count))
    shuffled = list(range(chunk_count))
    rnd.shuffle(shuffled)
    moved = remap(data, shuffled, chunk_count)
    assert moved == build(remapped(chunks, shuffled, chunk_count))
    assert_sliced(moved, remapped(chunks, shuffled, chunk_count), rnd)
    # An index that shrinks below the size that is cut is one file again.
    few = [0 if ordinal == 0 else -1 for ordinal in range(chunk_count)]
    small = remap(data, few, 1)
    assert small == build([chunks[0]])
    assert isinstance(open_index(small), TokenIndex) == (len(chunks[0]) <= 4 * most)


def test_the_same_sets_give_the_same_bytes(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(11)
    chunks = chunks_of(rnd, 5, 3000)
    data = build(chunks)
    for _ in range(4):
        again = []
        for hashes in chunks:
            items = list(hashes) + rnd.sample(sorted(hashes), len(hashes) // 3)
            rnd.shuffle(items)
            again.append(items)
        assert build(again) == data
    assert build(iter(chunks)) == data


# --------------------------------------------------------------------------- reading in parts


class Fetches(object):
    """What `open_parts` is given to fetch slices with: it reads `data` and keeps count."""

    def __init__(self, data):
        self.data = data
        self.calls = []
        self.spoiled = set()        # slices whose kept copy is damaged: right when `fresh`

    def __call__(self, number, offset, length, fresh):
        self.calls.append((number, offset, length, fresh))
        part = self.data[offset:offset + length]
        if number in self.spoiled and not fresh:
            part = bytes([part[0] ^ 0x10]) + part[1:]
        return part


def in_parts(data, fetch=None):
    fetch = Fetches(data) if fetch is None else fetch
    size = end_bytes(data)
    assert size
    return open_parts(data[len(data) - size:], len(data), fetch), fetch


def test_a_lookup_reads_the_one_slice_its_hash_is_in(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(12)
    chunks = chunks_of(rnd, 7, 3000)
    model = model_of(chunks)
    data = build(chunks)
    bits, places = layout(data)
    index, fetch = in_parts(data)
    assert (index.chunk_count, index.key_count) == (7, len(model))
    assert fetch.calls == [], "opening reads nothing"
    keys = rnd.sample(sorted(model), 40)
    for key in keys:
        before = len(fetch.calls)
        assert index.lookup(key) == model[key]
        number = key >> (32 - bits)
        asked = fetch.calls[before:]
        assert asked in ([], [(number,) + places[number][:2] + (False,)])
    numbers = sorted(set(key >> (32 - bits) for key in keys))
    assert sorted(call[0] for call in fetch.calls) == numbers, "each slice was read once"
    assert index.slices(keys) == [(number,) + places[number][:2] for number in numbers]
    assert index.slices([]) == [] and index.slices(keys + keys) == index.slices(keys)
    # Everything else: the same answers as the index that is all at hand.
    whole = open_index(data)
    probes = sorted(model)[::7] + [rnd.getrandbits(32) for _ in range(500)]
    assert [index.lookup(key) for key in probes] == [whole.lookup(key) for key in probes]
    index.verify()
    assert merge([data]) == data
    assert index.stats()["slices"] == 1 << bits and "single_bytes" not in index.stats()


def test_a_slice_that_is_not_what_the_directory_says_is_fetched_again_then_refused(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(13)
    chunks = chunks_of(rnd, 4, 2500)
    model = model_of(chunks)
    data = build(chunks)
    bits, places = layout(data)
    key = sorted(model)[len(model) // 2]
    number = key >> (32 - bits)

    # The copy that was kept is damaged: the slice is asked for again, fresh.
    index, fetch = in_parts(data)
    fetch.spoiled.add(number)
    assert index.lookup(key) == model[key]
    assert [call[3] for call in fetch.calls] == [False, True]

    # The index itself is damaged there: no answer.
    at = places[number][0] + places[number][1] // 2
    damaged = data[:at] + bytes([data[at] ^ 0x04]) + data[at + 1:]
    index, fetch = in_parts(damaged)
    with pytest.raises(ValueError, match="slice %d does not match its checksum" % number):
        index.lookup(key)
    assert [call[3] for call in fetch.calls] == [False, True]
    other = next(each for each in sorted(model) if each >> (32 - bits) != number)
    assert index.lookup(other) == model[other], "the other slices still answer"
    with pytest.raises(ValueError, match="does not match its checksum"):
        index.verify()

    # A fetch that gives fewer bytes, or the bytes of another slice.
    short = Fetches(data)
    index, _ = in_parts(data, lambda number, offset, length, fresh: short(
        number, offset, length - 1, fresh))
    with pytest.raises(ValueError, match="does not match its checksum"):
        index.lookup(key)
    neighbour = next(each for each in range(1 << bits) if each != number and places[each][1])
    index, _ = in_parts(data, lambda number, offset, length, fresh: data[
        places[neighbour][0]:places[neighbour][0] + places[neighbour][1]])
    with pytest.raises(ValueError, match="does not match its checksum"):
        index.lookup(key)


def test_the_end_of_an_index_has_to_be_all_there(monkeypatch):
    cut_at(monkeypatch, 64)
    chunks = chunks_of(random.Random(14), 3, 2000)
    data = build(chunks)
    size = end_bytes(data)
    end = data[len(data) - size:]
    fetch = Fetches(data)
    open_parts(end, len(data), fetch)
    for bad_end, bad_size, message in (
            (end[1:], len(data), "the end of a token index of"),
            (b"\0" + end, len(data), "the end of a token index of"),
            (end[-10:], len(data), "truncated"),
            (b"", len(data), "truncated"),
            (end, len(data) - 1, "truncated"),
            (end, len(data) + 1, "too long"),
            (end, size - 1, "truncated")):
        with pytest.raises(ValueError, match=message):
            open_parts(bad_end, bad_size, fetch)
    with pytest.raises(ValueError, match="needs a way to fetch"):
        SlicedIndex(None, end, len(data))
    for at in range(size):
        damaged = bytearray(end)
        damaged[at] ^= 0x20
        with pytest.raises(ValueError):
            open_parts(bytes(damaged), len(data), fetch)
    assert fetch.calls == []


def test_slices_read_in_parts_are_kept_up_to_a_number_of_bytes(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(15)
    chunks = chunks_of(rnd, 4, 3000)
    model = model_of(chunks)
    data = build(chunks)
    bits, places = layout(data)
    longest = max(length for _, length, _ in places)
    monkeypatch.setattr(tokenindex, "_RECENT", tokenindex._Recent(3 * longest))
    index, fetch = in_parts(data)
    keys = sorted(model)
    for key in keys:
        assert index.lookup(key) == model[key]
    held = tokenindex._RECENT
    assert 3 <= len(held._held) and held._bytes <= 3 * longest
    assert held._bytes == sum(size for _, size in held._held.values())
    # The keys came in order: every slice was read once, though only a few were kept.
    assert len(fetch.calls) == len([1 for _, length, _ in places if length])
    # A slice that is not kept any more is read again, and two indexes do not mix.
    assert index.lookup(keys[0]) == model[keys[0]]
    assert len(fetch.calls) == len([1 for _, length, _ in places if length]) + 1
    other_chunks = chunks_of(rnd, 4, 3000)
    other, _ = in_parts(build(other_chunks))
    for key in keys[:50]:
        assert other.lookup(key) == model_of(other_chunks).get(key, 0)
        assert index.lookup(key) == model[key]


def test_an_index_that_is_all_at_hand_keeps_a_few_slices_open(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(16)
    chunks = chunks_of(rnd, 4, 6000)
    model = model_of(chunks)
    index = open_index(build(chunks))
    assert index.slice_count > 4 * tokenindex._OPEN_SLICES
    for key, bitmap in model.items():
        assert index.lookup(key) == bitmap
        assert len(index._open) <= tokenindex._OPEN_SLICES


# --------------------------------------------------------------------------- damage


def test_truncated_data_is_refused(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(17)
    data = build(chunks_of(rnd, 5, 3000))
    cuts = set(range(60)) | {rnd.randrange(len(data)) for _ in range(300)}
    cuts.update(range(len(data) - 60, len(data)))
    for cut in sorted(cuts):
        with pytest.raises(ValueError):
            open_index(data[:cut])
        with pytest.raises(ValueError):
            SlicedIndex(data[:cut])
    for extra in (b"\0", b"more bytes"):
        with pytest.raises(ValueError):
            open_index(data + extra)
    for broken in (data[:-1], data + b"\0", data[4:]):
        with pytest.raises(ValueError):
            merge([data, broken])
        with pytest.raises(ValueError):
            remap(broken, [0] * 5, 1)


def test_every_damaged_byte_is_noticed(monkeypatch):
    cut_at(monkeypatch, 64)
    rnd = random.Random(18)
    chunks = chunks_of(rnd, 6, 1500, few=0.4)
    model = model_of(chunks)
    data = build(chunks)
    bits, places = layout(data)
    by_slice = {}
    for key in sorted(model):
        by_slice.setdefault(key >> (32 - bits), []).append(key)
    first = places[0][0]
    last = places[-1][0] + places[-1][1]            # where the directory starts
    spots = set(range(first)) | set(range(last, len(data)))
    spots.update(rnd.randrange(first, last) for _ in range(500))
    refused_at_once = noticed_by_lookup = 0
    for at in sorted(spots):
        damaged = bytearray(data)
        damaged[at] ^= rnd.choice((1, 2, 4, 8, 16, 32, 64, 128, 255))
        damaged = bytes(damaged)
        try:
            index = open_index(damaged)
        except ValueError:
            refused_at_once += 1
            assert not first <= at < last, "damage in a slice is found when the slice is read"
            continue
        assert first <= at < last
        with pytest.raises(ValueError, match="checksum"):
            index.verify()
        with pytest.raises(ValueError, match="checksum"):
            merge([data, damaged])
        with pytest.raises(ValueError, match="checksum"):
            remap(damaged, list(range(6)), 6)
        number = next(number for number, (offset, length, _) in enumerate(places)
                      if offset <= at < offset + length)
        for key in by_slice[number][:3]:
            with pytest.raises(ValueError, match="slice %d does not match" % number):
                index.lookup(key)
            noticed_by_lookup += 1
        # The slices that are whole answer as they did.
        for other in rnd.sample(sorted(by_slice), 5):
            if other != number:
                key = by_slice[other][0]
                assert index.lookup(key) == model[key]
    assert refused_at_once == first + len(data) - last and noticed_by_lookup > 1000


def test_slices_that_do_not_fit_the_index_are_refused(monkeypatch):
    # Such a file is not made by damage but by a writer with a bug: checksums that are
    # right, and content that contradicts itself.
    cut_at(monkeypatch, 64)
    rnd = random.Random(19)
    chunks = chunks_of(rnd, 6, 1500)
    data = build(chunks)
    bits, places = layout(data)
    count = 1 << bits

    def sealed(parts, keys=None, chunk_count=6, slice_bits=bits):
        directory = b"".join(struct.pack("<II", len(part), zlib.crc32(part)) for part in parts)
        if keys is None:
            keys = open_index(data).key_count
        tail = struct.pack("<QIHBB4s", keys, zlib.crc32(directory), chunk_count, slice_bits, 1,
                           b"TGTS")
        return b"".join([struct.pack("<4sBBH", b"TGTS", 1, slice_bits, 0)] + list(parts)
                        + [directory, tail, zlib.crc32(tail).to_bytes(4, "little")])

    parts = [data[offset:offset + length] for offset, length, _ in places]
    assert sealed(parts) == data
    held = [number for number in range(count) if parts[number]]
    one, two = held[0], held[1]
    key_of = dict((key >> (32 - bits), key) for key in model_of(chunks))

    swapped = list(parts)
    swapped[one], swapped[two] = parts[two], parts[one]
    index = open_index(sealed(swapped))             # each slice is whole, and in a wrong place
    assert index.lookup(key_of[one]) == 0 and index.lookup(key_of[two]) == 0

    index = open_index(sealed(parts, chunk_count=7))
    with pytest.raises(ValueError, match="another chunk count"):
        index.lookup(key_of[one])
    index = open_index(sealed(parts, keys=5))
    with pytest.raises(ValueError, match="hold .* keys and the index says 5"):
        index.verify()
    other = build(chunks_of(rnd, 6, 3000))
    foreign = list(parts)
    foreign[one] = other[layout(other)[1][0][0]:][:layout(other)[1][0][1]]
    assert layout(other)[0] != bits
    index = open_index(sealed(foreign))
    with pytest.raises(ValueError, match="do not fit together"):
        index.lookup(key_of[one])
    for slice_bits in (0, 17, 200):
        with pytest.raises(ValueError, match="cannot be cut into"):
            open_index(sealed(parts, slice_bits=slice_bits))
    with pytest.raises(ValueError, match="first bytes and its last do not fit"):
        open_index(data[:5] + bytes([bits ^ 1]) + data[6:])
    with pytest.raises(ValueError, match="version 2 is not supported"):
        tail = bytearray(data[-TAIL_BYTES:])
        tail[15] = 2
        tail[20:] = zlib.crc32(bytes(tail[:20])).to_bytes(4, "little")
        open_index(data[:-TAIL_BYTES] + bytes(tail))


# --------------------------------------------------------------------------- the setting


def test_the_size_of_a_slice_is_a_setting(monkeypatch):
    def read(text):
        if text is None:
            monkeypatch.delenv(tokenindex.SLICE_VARIABLE, raising=False)
        else:
            monkeypatch.setenv(tokenindex.SLICE_VARIABLE, text)
        return tokenindex._slice_pairs()

    assert tokenindex.SLICE_VARIABLE == "TRAILGREP_CHUNK_SLICE_KEYS"
    assert read(None) == read("") == read(" ") == tokenindex.DEFAULT_SLICE_PAIRS == 32768
    assert read("5000") == 5000 and read(" 100000 ") == 100000
    assert read("0") == 0 and read("-3") == 0, "0: no index is cut into slices"
    assert read("10") == 64 and read("99999999999") == 1 << 22
    assert read("many") == read("1e4") == 32768
