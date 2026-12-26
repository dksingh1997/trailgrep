"""The token index of the chunk engine: every lookup against a plain dict-of-sets model,
`merge` and `remap` against `build` of the same sets byte for byte, the limits, what happens
to damaged data, and how many bytes a key costs.

These tests are about one file: an index that is not cut into slices. An index that is cut
is made of such files, and `test_chunk_tokenindex_slices.py` is about it."""

import mmap
import random
import struct
import time
import zlib
from array import array

import pytest

from trailgrep.engine.chunk import tokenindex
from trailgrep.engine.chunk.tokenindex import (
    MAX_CHUNKS,
    MAX_HASH,
    TokenIndex,
    build,
    hashes_of,
    merge,
    remap,
    token_hash,
)

HEADER_BYTES = 40
CHUNK_COUNTS = [1, 2, 7, 255, 256, 300]


@pytest.fixture(autouse=True)
def not_cut_into_slices(monkeypatch):
    """Every index of this module is one file, however many keys it has."""
    monkeypatch.setattr(tokenindex, "SLICE_PAIRS", 0)

# What changes with the chunk count: up to 64 chunks a shared key may hold a bitmap; from 257
# an ordinal is wider than a byte; from 3,061 the size of a set takes two bytes.
LAYOUT_COUNTS = [1, 2, 7, 64, 65, 255, 256, 300, 3061]


def chunks_of(rnd, chunk_count, keys, few=0.15, many=0.02, every=0.02):
    """Random chunk sets: most keys in one chunk, some in a few chunks, some in many chunks
    (which the index writes as a bitmap, not a list), some in every chunk."""
    chunks = [set() for _ in range(chunk_count)]
    for _ in range(keys if chunk_count else 0):
        key = rnd.getrandbits(32)
        roll = rnd.random()
        if roll < every:
            homes = range(chunk_count)
        elif roll < every + many:
            homes = rnd.sample(range(chunk_count), rnd.randint(chunk_count // 3, chunk_count))
        elif roll < every + many + few:
            homes = rnd.sample(range(chunk_count), min(chunk_count, rnd.randint(2, 5)))
        else:
            homes = (rnd.randrange(chunk_count),)
        for home in homes:
            chunks[home].add(key)
    return chunks


def model_of(chunks):
    """hash -> bitmap of the chunks that hold it, computed the slow and obvious way."""
    model = {}
    for ordinal, hashes in enumerate(chunks):
        for key in set(hashes):
            model[key] = model.get(key, 0) | (1 << ordinal)
    return model


def assert_index(data, chunks, rnd):
    """Every key of the model is found with its exact bitmap, and nothing else is found."""
    model = model_of(chunks)
    index = TokenIndex(data)
    index.verify()
    lookup = index.lookup
    wrong = [key for key, bitmap in model.items() if lookup(key) != bitmap]
    assert not wrong, "wrong bitmap for %d keys, first %r" % (len(wrong), wrong[:3])
    probes = {0, 1, MAX_HASH - 1, MAX_HASH}
    probes.update(rnd.getrandbits(32) for _ in range(300))
    for key in rnd.sample(sorted(model), min(len(model), 300)):
        probes.update((max(0, key - 1), min(MAX_HASH, key + 1), key ^ 0x80000000, key ^ 0x10000))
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
    assert all(isinstance(value, int) for value in stats.values())
    return index


def remapped(chunks, mapping, chunk_count):
    out = [set() for _ in range(chunk_count)]
    for old, new in enumerate(mapping):
        if new >= 0:
            out[new] |= chunks[old]
    return out


def with_header(data, **changes):
    """`data` with header fields replaced and the header checksum made right again."""
    names = ("magic", "version", "flags", "chunks", "singles", "shared", "low1", "shift1",
             "width1", "low2", "shift2", "width2", "zero", "members", "body_crc")
    layout = struct.Struct("<4sBBHIIBBBBBBHQI")
    fields = dict(zip(names, layout.unpack_from(data)))
    fields.update(changes)
    head = layout.pack(*(fields[name] for name in names))
    return head + zlib.crc32(head).to_bytes(4, "little") + bytes(data[HEADER_BYTES:])


# --------------------------------------------------------------------------- hashes


def test_token_hash_is_the_unsigned_crc32_of_the_utf8_bytes():
    assert token_hash("hello") == 0x3610A686
    assert token_hash("") == 0
    assert token_hash("zürich") == zlib.crc32("zürich".encode("utf-8"))
    # A CRC-32 with the top bit set stays positive.
    assert token_hash("a") == 0xE8B7BE43
    tokens = ["alice", "bob", "alice", "arn", "123456789012", "ünï", "half\ud83d"]
    assert hashes_of(tokens) == {token_hash(token) for token in tokens}
    assert len(hashes_of(tokens)) == 6
    assert hashes_of(iter([])) == set()
    # Half a surrogate pair is not UTF-8; it still has a hash, of the bytes it would be.
    assert token_hash("\ud83d") == zlib.crc32(b"\xed\xa0\xbd")


# --------------------------------------------------------------------------- build and lookup


@pytest.mark.parametrize("chunk_count", CHUNK_COUNTS)
@pytest.mark.parametrize("seed", range(8))
def test_lookup_agrees_with_a_model(chunk_count, seed):
    rnd = random.Random(1000 * seed + chunk_count)
    for keys in (0, 1, 2, 3, 40, 700, 6000):
        chunks = chunks_of(rnd, chunk_count, keys)
        if keys > 1:
            # The two ends of the hash range: in one chunk, or in a few, or in all.
            for edge in (0, MAX_HASH):
                for home in rnd.sample(range(chunk_count), rnd.choice((1, min(chunk_count, 2)))):
                    chunks[home].add(edge)
        if chunk_count > 2 and seed % 2:
            chunks[rnd.randrange(chunk_count)] = set()
            chunks[-1] = set()
        assert_index(build(chunks), chunks, rnd)


def test_an_index_with_no_keys():
    for chunks in ([], [set()], [set(), set(), set()], [[] for _ in range(300)]):
        data = build(chunks)
        index = assert_index(data, chunks, random.Random(1))
        assert len(data) == HEADER_BYTES and index.key_count == 0
        assert index.lookup(0) == 0 and index.lookup(MAX_HASH) == 0
    assert TokenIndex(build([])).chunk_count == 0


def test_the_bytes_of_two_small_indexes():
    # The file format, byte by byte. Two chunks: 1 and 2**31 are in chunk 0 only, 5 in chunk 1
    # only, 2 in both.
    assert build([{1, 2, 0x80000000}, {2, 5}]).hex() == "".join((
        "54475449", "01", "01", "0200",     # magic, version, shared values are bitmaps, 2 chunks
        "03000000", "01000000",             # 3 single-chunk keys, 1 shared key
        "1f0101", "200001",                 # per map: low bits, block shift, table entry bytes
        "0000", "0000000000000000",         # reserved, set members
        "352997b9", "60704d86",             # CRC-32 of the body, CRC-32 of the header so far
        "0000",                             # single-chunk keys: nothing off the even spread
        "d0",                               # buckets in unary: 110 (keys 1, 5), 10 (2**31)
        "010000800200000000000000",         # the low 31 bits of 1, 5 and 2**31, packed
        "02",                               # their chunks, one bit each: 0, 1, 0
        "0000", "80", "02000000",           # the shared key 2, as one whole 32-bit key
        "03",                               # its bitmap: chunks 0 and 1
    ))
    # 65 chunks, too many for a bitmap per key: 7 is in the first and the last chunk, 8 in
    # every chunk, 9 in the last only.
    assert build([{7, 8}] + [{8}] * 63 + [{7, 8, 9}]).hex() == "".join((
        "54475449", "01", "00", "4100", "01000000", "02000000", "200001", "200001",
        "0000", "0200000000000000",         # two set members in all
        "08ab8d4e", "ccffc741",
        "0000", "80", "09000000", "40",     # the key 9, and its chunk 64 in 7 bits
        "0000", "c0", "0700000008000000",   # the shared keys 7 and 8
        "0200",                             # their set sizes: two members, and 0 for "every"
        "00",                               # members before the first key
        "0020",                             # the members 0 and 64, 7 bits each
    ))


def test_the_two_ends_of_the_hash_range():
    rnd = random.Random(2)
    for chunks in ([{0}], [{MAX_HASH}], [{0, MAX_HASH}], [{0}, {MAX_HASH}],
                   [{0, MAX_HASH}, set(), {0}, {MAX_HASH, 7}],
                   [{0, 1, 2, MAX_HASH - 1, MAX_HASH} for _ in range(70)]):
        assert_index(build(chunks), chunks, rnd)


def test_keys_in_every_chunk_and_keys_in_one():
    rnd = random.Random(3)
    for chunk_count in (2, 13, 64, 65, 300):
        everywhere = {rnd.getrandbits(32) for _ in range(40)}
        chunks = [set(everywhere) | {rnd.getrandbits(32) for _ in range(30)}
                  for _ in range(chunk_count)]
        index = assert_index(build(chunks), chunks, rnd)
        full = (1 << chunk_count) - 1
        assert all(index.lookup(key) == full for key in everywhere)
        # Only shared keys: no single-chunk map at all.
        only = [set(everywhere) for _ in range(chunk_count)]
        assert assert_index(build(only), only, rnd).stats()["single_chunk_keys"] == 0


@pytest.mark.parametrize("keys", [1, 2, 3, 4, 5, 8, 9, 31, 33, 127, 129, 1023, 1025, 4097,
                                  16385, 70000])
def test_every_size_of_map(keys):
    # The number of low bits stored per key follows the key count; this walks through them
    # for both maps, with ordinals of several widths, and with bitmaps and listed sets.
    rnd = random.Random(keys)
    for chunk_count in (1, 3, 40, 70) if keys < 10000 else (1, 70):
        single = [{rnd.getrandbits(32) for _ in range(keys // chunk_count + 1)}
                  for _ in range(chunk_count)]
        assert_index(build(single), single, rnd)
        if chunk_count > 1:
            shared = chunks_of(rnd, chunk_count, keys, few=1.0, every=0.0)
            assert_index(build(shared), shared, rnd)


def test_hashes_that_are_not_spread_evenly():
    # A CRC-32 is spread evenly; the index must still be exact when its input is not.
    rnd = random.Random(4)
    cases = [
        [set(range(first, 30000, 9)) for first in range(9)],                 # consecutive
        [{rnd.getrandbits(14) for _ in range(3000)} for _ in range(12)],      # one small range
        [{(side << 31) + rnd.getrandbits(12) for side in (0, 1) for _ in range(900)}
         for _ in range(5)],                                                  # two clusters
        [set(range(first << 16, 1 << 32, 7 << 16)) for first in range(7)],    # low bits zero
        [{MAX_HASH - key for key in range(first, 5000, 3)} for first in range(3)],
    ]
    # A crowd inside evenly spread keys: one bucket that holds many keys.
    crowd = chunks_of(rnd, 6, 5000)
    crowd[2].update(0x40000000 + key for key in range(600))
    crowd[4].update(0x40000000 + key for key in range(0, 600, 2))
    cases.append(crowd)
    for chunks in cases:
        data = build(chunks)
        assert_index(data, chunks, rnd)
        half = len(chunks) // 2
        assert merge([build(chunks[:half]), build(chunks[half:])]) == data
        assert remap(data, list(range(len(chunks))), len(chunks)) == data


@pytest.mark.parametrize("chunk_count, keys", [(40, 300000), (255, 200000), (1, 120000)])
def test_a_few_hundred_thousand_keys(chunk_count, keys):
    rnd = random.Random(chunk_count)
    chunks = chunks_of(rnd, chunk_count, keys, few=0.05, many=0.002, every=0.0005)
    data = build(chunks)
    assert_index(data, chunks, rnd)
    third = chunk_count // 3
    parts = [chunks[:third], chunks[third:2 * third], chunks[2 * third:]]
    assert merge([build(part) for part in parts]) == data
    mapping = [ordinal // 2 for ordinal in range(chunk_count)]
    united = remapped(chunks, mapping, (chunk_count + 1) // 2)
    assert remap(data, mapping, len(united)) == build(united)


def test_a_sparse_index_at_the_chunk_limit():
    rnd = random.Random(5)
    chunks = [set() for _ in range(MAX_CHUNKS)]
    for _ in range(4000):
        chunks[rnd.randrange(MAX_CHUNKS)].add(rnd.getrandbits(32))
    for _ in range(300):
        key = rnd.getrandbits(32)
        for home in rnd.sample(range(MAX_CHUNKS), rnd.choice((2, 2, 3, 9, 300))):
            chunks[home].add(key)
    for home in (0, 1, MAX_CHUNKS - 2, MAX_CHUNKS - 1):
        chunks[home].update((0, MAX_HASH))
    for hashes in chunks:
        hashes.add(424242)                                  # one key in every chunk
    for hashes in chunks[1::7]:
        hashes.add(777)                                     # enough chunks for a bitmap
    for hashes in chunks[2::17]:
        hashes.add(1717)                                    # the longest kind of list
    data = build(chunks)
    index = assert_index(data, chunks, rnd)
    assert index.chunk_count == MAX_CHUNKS
    assert index.lookup(424242) == (1 << MAX_CHUNKS) - 1
    assert index.lookup(0) == 0b11 | (0b11 << (MAX_CHUNKS - 2))
    assert index.lookup(777) == sum(1 << home for home in range(1, MAX_CHUNKS, 7))
    # 16 bits a member: a bitmap of all chunks is 4,096 members, and 777 is in 9,362 chunks.
    assert index.stats()["set_members"] > 4096 + 3855

    cut = 30000
    assert merge([build(chunks[:cut]), build(chunks[cut:])]) == data
    mapping = [-1 if ordinal % 3 == 0 else ordinal // 3 for ordinal in range(MAX_CHUNKS)]
    fewer = remapped(chunks, mapping, 21845)
    assert remap(data, mapping, 21845) == build(fewer)
    assert_index(build(fewer), fewer, rnd)


def test_the_same_sets_give_the_same_bytes():
    rnd = random.Random(6)
    for chunk_count in (1, 5, 70):
        chunks = chunks_of(rnd, chunk_count, 3000)
        data = build(chunks)
        shapes = [list, tuple, iter, set, frozenset, lambda items: array("I", items),
                  lambda items: array("Q", items), lambda items: (key for key in items)]
        for _ in range(6):
            again = []
            for hashes in chunks:
                items = list(hashes) + rnd.sample(sorted(hashes), len(hashes) // 3)
                rnd.shuffle(items)                          # another order, and duplicates
                again.append(rnd.choice(shapes)(items))
            assert build(again) == data
        assert build(tuple(chunks)) == data
        assert build(iter(chunks)) == data
        assert build([sorted(hashes, reverse=True) for hashes in chunks]) == data
        assert build(chunks) == data


def test_lookup_is_fast():
    rnd = random.Random(7)
    chunks = chunks_of(rnd, 40, 200000, few=0.05, every=0.001)
    index = TokenIndex(build(chunks))
    keys = rnd.sample(sorted(model_of(chunks)), 10000) + [rnd.getrandbits(32)
                                                          for _ in range(10000)]
    best = None
    for _ in range(3):
        start = time.perf_counter()
        for key in keys:
            index.lookup(key)
        took = (time.perf_counter() - start) / len(keys)
        best = took if best is None else min(best, took)
    # About 3 microseconds on a laptop; the bound leaves room for a slow, busy machine.
    assert best < 50e-6, "a warm lookup took %.1f microseconds" % (best * 1e6)


# --------------------------------------------------------------------------- views


def test_lookups_through_a_memoryview(tmp_path):
    rnd = random.Random(8)
    for chunk_count in (1, 9, 70, 300):
        chunks = chunks_of(rnd, chunk_count, 4000)
        data = build(chunks)
        path = tmp_path / ("index-%d.bin" % chunk_count)
        path.write_bytes(data)
        with open(path, "rb") as handle:
            mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            views = [memoryview(mapped), mapped, bytearray(data), memoryview(data),
                     memoryview(b"front" + data + b"back")[5:5 + len(data)],
                     memoryview(array("B", data)), memoryview(data).cast("b")]
            for view in views:
                assert_index(view, chunks, rnd)
            assert merge([views[0], bytearray(data)]) == build(chunks + chunks)
            assert remap(views[0], list(range(chunk_count)), chunk_count) == data
        finally:
            view = None
            del views[:]
            mapped.close()


def test_opening_reads_the_header_only_and_keeps_a_view():
    rnd = random.Random(9)
    chunks = chunks_of(rnd, 9, 5000)
    buffer = bytearray(build(chunks))
    index = TokenIndex(memoryview(buffer))
    index.verify()
    key = next(iter(chunks[4]))
    assert index.lookup(key) == model_of(chunks)[key]
    # The index is a view, not a copy: damage done to the buffer afterwards is seen.
    buffer[len(buffer) // 2] ^= 0xFF
    with pytest.raises(ValueError, match="checksum"):
        index.verify()
    # And opening does not read the body: a damaged body opens, and only `verify` says so.
    damaged = TokenIndex(bytes(buffer))
    assert damaged.key_count == index.key_count
    with pytest.raises(ValueError, match="checksum"):
        damaged.verify()


# --------------------------------------------------------------------------- merge


@pytest.mark.parametrize("chunk_count", LAYOUT_COUNTS)
@pytest.mark.parametrize("seed", range(5))
def test_merge_is_build_of_the_chunks_one_after_the_other(chunk_count, seed):
    rnd = random.Random(77 * seed + chunk_count)
    keys = rnd.choice((0, 3, 500, 5000))
    chunks = chunks_of(rnd, chunk_count, keys if chunk_count < 1000 else keys // 10, few=0.3)
    whole = build(chunks)
    # Up to five parts; a cut may repeat, which makes a part with no chunks at all.
    cuts = sorted(rnd.randrange(chunk_count + 1) for _ in range(rnd.randint(1, 4)))
    parts = [chunks[first:last] for first, last in zip([0] + cuts, cuts + [chunk_count])]
    assert merge([build(part) for part in parts]) == whole
    assert merge([whole]) == whole
    assert merge(tuple(build([hashes]) for hashes in chunks)) == whole


def test_merge_unites_the_chunks_of_a_key():
    # 5 is alone in each input and shared afterwards; 6 is shared in one input and alone in
    # the other; 7 is shared in both; 8 and 9 stay alone.
    left = [{5, 6, 8}, {6, 7}, {7}]
    right = [{5, 6, 7}, {7, 9}]
    data = merge([build(left), build(right)])
    assert data == build(left + right)
    index = TokenIndex(data)
    assert [index.lookup(key) for key in (5, 6, 7, 8, 9, 10)] == [
        0b01001, 0b01011, 0b11110, 0b00001, 0b10000, 0]


def test_merging_merged_indexes():
    rnd = random.Random(10)
    for sizes in ((1, 1, 1, 1), (3, 60, 2, 9), (200, 30, 40, 30), (64, 1, 190, 1)):
        groups = [chunks_of(rnd, size, 1500, few=0.3) for size in sizes]
        shared = {rnd.getrandbits(32) for _ in range(50)}
        for group in groups:
            group[rnd.randrange(len(group))].update(shared)
        whole = build([hashes for group in groups for hashes in group])
        a, b, c, d = (build(group) for group in groups)
        assert merge([a, b, c, d]) == whole
        assert merge([merge([a, b]), merge([c, d])]) == whole
        assert merge([a, merge([b, merge([c, d])])]) == whole
        assert merge([merge([merge([a, b]), c]), d]) == whole
        assert_index(whole, [hashes for group in groups for hashes in group], rnd)


def test_merge_with_inputs_without_chunks_or_without_keys():
    rnd = random.Random(11)
    nothing = build([])
    assert merge([]) == nothing
    assert merge([nothing]) == nothing and merge([nothing, nothing, nothing]) == nothing
    chunks = chunks_of(rnd, 5, 800)
    data = build(chunks)
    assert merge([nothing, data, nothing]) == data
    # Chunks without keys still count: they move the ordinals of what follows.
    empty = build([set(), set(), set()])
    assert merge([empty, data]) == build([set(), set(), set()] + chunks)
    assert merge([data, empty]) == build(chunks + [set(), set(), set()])
    assert merge([empty, empty]) == build([set()] * 6)
    assert merge([empty, nothing, data, empty, data]) == build(
        [set()] * 3 + chunks + [set()] * 3 + chunks)


# --------------------------------------------------------------------------- remap


def drop_some(rnd, count):
    mapping, kept = [], 0
    for _ in range(count):
        if rnd.random() < 0.4:
            mapping.append(-1)
        else:
            mapping.append(kept)
            kept += 1
    return mapping, kept


def permutation(rnd, count):
    mapping = list(range(count))
    rnd.shuffle(mapping)
    return mapping, count


def anything(rnd, count):
    size = rnd.randint(1, count + 3)
    return [rnd.choice((-1, rnd.randrange(size), rnd.randrange(size))) for _ in range(count)], size


MAPPINGS = {
    "identity": lambda rnd, count: (list(range(count)), count),
    "drop some": drop_some,
    "drop all": lambda rnd, count: ([-1] * count, rnd.choice((0, 1, 4))),
    "unite all into one": lambda rnd, count: ([0] * count, 1),
    "unite pairs": lambda rnd, count: ([old // 2 for old in range(count)], (count + 1) // 2),
    "a permutation": permutation,
    "reversed": lambda rnd, count: (list(range(count - 1, -1, -1)), count),
    "a larger count": lambda rnd, count: (list(range(count)), count + rnd.choice((1, 60, 250))),
    "moved up": lambda rnd, count: ([old + 3 for old in range(count)], count + 70),
    "spread out": lambda rnd, count: ([old * 5 for old in range(count)], count * 5),
    "anything": anything,
}


@pytest.mark.parametrize("chunk_count", LAYOUT_COUNTS)
@pytest.mark.parametrize("kind", sorted(MAPPINGS))
def test_remap_is_build_of_the_remapped_sets(kind, chunk_count):
    for seed in range(3):
        rnd = random.Random("%s %d %d" % (kind, chunk_count, seed))
        keys = rnd.choice((0, 4, 600, 4000))
        chunks = chunks_of(rnd, chunk_count, keys if chunk_count < 1000 else keys // 10, few=0.3)
        chunks[rnd.randrange(chunk_count)].update((0, MAX_HASH))
        mapping, count = MAPPINGS[kind](rnd, chunk_count)
        expected = remapped(chunks, mapping, count)
        data = remap(build(chunks), mapping, count)
        assert data == build(expected), (kind, chunk_count, seed)
        assert_index(data, expected, rnd)


def test_remap_examples():
    chunks = [{1, 2, 3}, {3, 4}, {4, 5, 1}, {6}]
    data = build(chunks)
    # Chunk 1 deleted: 3 and 4 are left in one chunk each, and the ordinals close up.
    index = TokenIndex(remap(data, [0, -1, 1, 2], 3))
    assert [index.lookup(key) for key in range(1, 7)] == [0b011, 0b001, 0b001, 0b010, 0b010,
                                                          0b100]
    # Chunks 0 and 2 compacted into one: 1 is in a single chunk now.
    index = TokenIndex(remap(data, [0, 1, 0, 2], 3))
    assert [index.lookup(key) for key in range(1, 7)] == [0b001, 0b001, 0b011, 0b011, 0b001,
                                                          0b100]
    assert index.stats()["shared_keys"] == 2
    # A key whose chunks are all dropped is gone, and an unused ordinal is an empty chunk.
    index = TokenIndex(remap(data, [-1, -1, 4, -1], 6))
    assert (index.chunk_count, index.key_count) == (6, 3)
    assert [index.lookup(key) for key in range(1, 7)] == [16, 0, 0, 16, 16, 0]
    assert remap(data, [-1] * 4, 0) == build([])
    assert remap(build([]), [], 0) == build([]) and remap(build([]), [], 2) == build([[], []])
    assert remap(data, (0, 1, 2, 3), 4) == data


def test_remap_there_and_back_and_merge_as_a_remap():
    rnd = random.Random(12)
    for chunk_count in (2, 40, 300):
        chunks = chunks_of(rnd, chunk_count, 3000, few=0.3)
        data = build(chunks)
        mapping, _ = permutation(rnd, chunk_count)
        back = [mapping.index(new) for new in range(chunk_count)]
        assert remap(remap(data, mapping, chunk_count), back, chunk_count) == data
        # Merging is remapping every input to its place and uniting the results.
        cut = chunk_count // 2
        first = remap(build(chunks[:cut]), list(range(cut)), chunk_count)
        assert first == build(chunks[:cut] + [set()] * (chunk_count - cut))
        assert merge([build(chunks[:cut]), build(chunks[cut:])]) == data


# --------------------------------------------------------------------------- limits


def test_at_most_65535_chunks():
    assert MAX_CHUNKS == 65535 and MAX_HASH == 2 ** 32 - 1
    assert TokenIndex(build([set()] * MAX_CHUNKS)).chunk_count == MAX_CHUNKS
    with pytest.raises(ValueError, match="at most 65535 chunks, not 65536"):
        build([set()] * (MAX_CHUNKS + 1))
    most = build([{1}] + [set()] * 39999)
    with pytest.raises(ValueError, match="at most 65535 chunks, not 80000"):
        merge([most, most])
    assert TokenIndex(merge([most, build([{1}] * 25535)])).chunk_count == MAX_CHUNKS
    with pytest.raises(ValueError, match="at most 65535 chunks"):
        remap(build([{1}]), [0], MAX_CHUNKS + 1)
    assert TokenIndex(remap(build([{1}]), [MAX_CHUNKS - 1], MAX_CHUNKS)).lookup(1) == (
        1 << (MAX_CHUNKS - 1))


@pytest.mark.parametrize("bad", [-1, 2 ** 32, 2 ** 40, -2 ** 31, 1.5, 3.0, "7", None, (1, 2)])
def test_a_hash_outside_32_bits_is_refused(bad):
    with pytest.raises(ValueError, match="chunk 1: a token hash is an int from 0 to 4294967295"):
        build([{1, 2}, [5, bad, 6]])
    index = TokenIndex(build([{1, 2}]))
    with pytest.raises(ValueError, match="a token hash is an int from 0 to 4294967295"):
        index.lookup(bad)


def test_a_mapping_that_does_not_fit_is_refused():
    data = build([{1}, {2}, {3}])
    with pytest.raises(ValueError, match="the mapping has 2 entries and the index has 3 chunks"):
        remap(data, [0, 1], 2)
    with pytest.raises(ValueError, match="has 4 entries"):
        remap(data, [0, 1, 2, 3], 4)
    for mapping in ([0, 1, 3], [0, -2, 1], [0, 1, 1.0], [0, None, 1], [0, "1", 2]):
        with pytest.raises(ValueError, match="chunk [12] is mapped to"):
            remap(data, mapping, 3)
    for count in (-1, 2.0, None):
        with pytest.raises(ValueError, match="the chunk count is an int"):
            remap(data, [0, 1, 1], count)


# --------------------------------------------------------------------------- damaged data


def small_and_large(rnd):
    yield build(chunks_of(rnd, 1, 60))
    yield build(chunks_of(rnd, 5, 3000))                    # a shared key holds a bitmap
    yield build(chunks_of(rnd, 90, 3000, few=0.4))          # a shared key holds a set


def test_truncated_data_is_refused():
    rnd = random.Random(13)
    for data in small_and_large(rnd):
        cuts = set(range(HEADER_BYTES + 40)) | {rnd.randrange(len(data)) for _ in range(300)}
        cuts.add(len(data) - 1)
        for cut in sorted(cuts):
            with pytest.raises(ValueError, match="truncated"):
                TokenIndex(data[:cut])
        for extra in (b"\0", b"more bytes"):
            with pytest.raises(ValueError, match="too long"):
                TokenIndex(data + extra)
        for broken in (data[:-1], data + b"\0", b""):
            with pytest.raises(ValueError):
                merge([data, broken])
            with pytest.raises(ValueError):
                remap(broken, [0], 1)


def test_a_damaged_header_is_refused():
    rnd = random.Random(14)
    for data in small_and_large(rnd):
        for at in range(HEADER_BYTES):
            for flip in (0x01, 0x80, 0xFF):
                damaged = bytearray(data)
                damaged[at] ^= flip
                with pytest.raises(ValueError):
                    TokenIndex(bytes(damaged))
        with pytest.raises(ValueError, match="not a token index"):
            TokenIndex(b"TGTX" + data[4:])
        with pytest.raises(ValueError, match="not a token index"):
            TokenIndex(bytes(len(data)))
        with pytest.raises(ValueError, match="version 2 is not supported"):
            TokenIndex(with_header(data, version=2))
        with pytest.raises(ValueError, match="header does not match its checksum"):
            TokenIndex(data[:8] + bytes([data[8] ^ 1]) + data[9:])
        assert TokenIndex(with_header(data)).key_count == TokenIndex(data).key_count


def test_header_fields_that_contradict_each_other_are_refused():
    rnd = random.Random(15)
    plain, bitmaps, sets = small_and_large(rnd)
    assert TokenIndex(bitmaps).stats()["shared_bitmap_bytes"]
    assert TokenIndex(sets).stats()["set_members"]
    cases = [
        with_header(plain, chunks=0),               # keys, but no chunk to hold them
        with_header(plain, low1=33),
        with_header(plain, shift1=31),
        with_header(plain, width1=0),
        with_header(plain, width1=6),
        with_header(plain, zero=1),
        with_header(plain, flags=2),
        with_header(plain, flags=1),                # bitmaps, but no shared key
        with_header(plain, singles=0),              # map parameters without keys
        with_header(plain, members=3),              # set members, but no shared key
        with_header(bitmaps, chunks=1),             # shared keys need two chunks
        with_header(bitmaps, members=1),            # bitmaps have no listed members
        with_header(sets, flags=1),                 # 90 chunks do not fit a 64-bit bitmap
    ]
    for damaged in cases:
        with pytest.raises(ValueError, match="do not fit together"):
            TokenIndex(damaged)
    # Fields that fit together but give another length than the data has.
    for damaged in (with_header(plain, singles=61), with_header(bitmaps, shared=7),
                    with_header(bitmaps, flags=0), with_header(sets, members=5),
                    with_header(sets, chunks=300), with_header(bitmaps, chunks=6)):
        with pytest.raises(ValueError, match="truncated|too long"):
            TokenIndex(damaged)


def test_a_damaged_body_never_gives_another_error_than_valueerror():
    rnd = random.Random(16)
    answers = refusals = 0
    for chunks in (chunks_of(rnd, 1, 400), chunks_of(rnd, 6, 2500, few=0.4),
                   chunks_of(rnd, 80, 2500, few=0.4), chunks_of(rnd, 300, 2500, few=0.4)):
        data = build(chunks)
        keys = sorted(model_of(chunks))
        probes = rnd.sample(keys, 120) + [rnd.getrandbits(32) for _ in range(40)]
        for _ in range(250):
            damaged = bytearray(data)
            for _ in range(rnd.choice((1, 1, 2, 6))):
                at = rnd.randrange(HEADER_BYTES, len(damaged))
                damaged[at] ^= rnd.choice((1, 2, 4, 8, 16, 32, 64, 128, 255))
            damaged = bytes(damaged)
            index = TokenIndex(damaged)             # opening reads the header only
            with pytest.raises(ValueError, match="does not match its checksum"):
                index.verify()
            for key in probes:
                try:
                    assert index.lookup(key) >= 0
                    answers += 1
                except ValueError as error:
                    assert "corrupt" in str(error)
                    refusals += 1
            with pytest.raises(ValueError, match="checksum"):
                merge([data, damaged])
            with pytest.raises(ValueError, match="checksum"):
                remap(damaged, list(range(len(chunks))), len(chunks))
    # Most damage goes unnoticed by a lookup (it is `verify` that finds it); some is caught.
    assert answers > 100000 and refusals > 20, (answers, refusals)


def resealed(data, at, value):
    """`data` with one body byte replaced and both checksums made right again."""
    body = bytearray(data[HEADER_BYTES:])
    body[at - HEADER_BYTES] = value
    return with_header(bytes(data[:HEADER_BYTES]) + bytes(body), body_crc=zlib.crc32(body))


def test_content_that_contradicts_itself_is_refused_even_with_good_checksums():
    # Such a file is not made by damage but by a writer with a bug; nothing may trust it.
    chunks = [set() for _ in range(90)]
    chunks[5].add(300)
    chunks[89].add(400)
    for home in (3, 50):
        chunks[home].add(100)
    for home in (1, 2, 3):
        chunks[home].add(200)
    data = build(chunks)
    stats = TokenIndex(data).stats()
    assert (stats["single_chunk_keys"], stats["shared_keys"], stats["set_members"]) == (2, 2, 5)
    ordinals_at = HEADER_BYTES + stats["single_bytes"] - stats["single_ordinal_bytes"]
    sizes_at = len(data) - (stats["shared_set_size_bytes"] + stats["shared_member_count_bytes"]
                            + stats["shared_member_bytes"])
    members_at = len(data) - stats["shared_member_bytes"]
    assert list(data[sizes_at:sizes_at + 2]) == [2, 3]
    cases = [
        (resealed(data, ordinals_at, 0x7F), 300, "names a chunk the index does not have"),
        (resealed(data, members_at, 0x7F), 100, "names a chunk the index does not have"),
        (resealed(data, sizes_at, 1), 100, "a set has a size it cannot have"),
        (resealed(data, sizes_at + 1, 14), 200, "a set has a size it cannot have"),
    ]
    for damaged, key, message in cases:
        index = TokenIndex(damaged)
        index.verify()
        with pytest.raises(ValueError, match=message):
            index.lookup(key)
        with pytest.raises(ValueError, match="token index is corrupt"):
            merge([data, damaged])
        with pytest.raises(ValueError, match="token index is corrupt"):
            remap(damaged, list(range(90)), 90)


# --------------------------------------------------------------------------- size


def distinct_keys(rnd, count):
    keys = set()
    while len(keys) < count:
        keys.add(rnd.getrandbits(32))
    return sorted(keys)


def test_bytes_per_single_chunk_key():
    # 300,000 keys, each in one of 40 chunks. 2**19 buckets, so 13 low bits a key (487,500
    # bytes); bucket sizes in unary, one bit per key and per bucket (103,036); the block
    # table, 4,097 entries of 2 bytes (8,194); a 6-bit ordinal per key (225,000); the header.
    keys = distinct_keys(random.Random(2026), 300000)
    chunks = [set(keys[first::40]) for first in range(40)]
    data = build(chunks)
    stats = TokenIndex(data).stats()
    assert (stats["single_chunk_keys"], stats["shared_keys"]) == (300000, 0)
    assert stats["single_low_bytes"] == 487500
    assert stats["single_bucket_bytes"] == 103036
    assert stats["single_block_table_bytes"] == 8194
    assert stats["single_ordinal_bytes"] == 225000
    assert len(data) == 823770
    assert 2.74 < len(data) / 300000 < 2.75             # the target was 3.25
    assert_index(data, chunks, random.Random(1))
    # 270,000 keys would leave half of those buckets empty: 14 low bits (472,500 bytes) and
    # 2**18 buckets (66,518 and 4,098) are smaller than 13 bits and 2**19 buckets.
    stats = TokenIndex(build([keys[:270000]])).stats()
    assert stats["single_low_bytes"] == 472500 and stats["single_bucket_bytes"] == 66518
    assert stats["bytes"] == 40 + 472500 + 66518 + 4098


def test_size_targets():
    rnd = random.Random(17)
    # The smallest index the 3.25-byte target is for, with the widest one-byte ordinal.
    keys = distinct_keys(rnd, 200000)
    data = build([keys[first::255] for first in range(255)])
    assert len(data) / 200000 < 3.1
    # One chunk: no ordinals at all, and a block table that is small for few keys.
    for count, most in ((100000, 2.2), (30000, 2.45), (10000, 2.65), (1000, 3.1), (100, 3.9)):
        data = build([distinct_keys(rnd, count)])
        assert len(data) / count < most, (count, len(data) / count)
    # More chunks cost bits in the ordinal only.
    for chunk_count, most in ((2, 2.13), (16, 2.5), (256, 3.0), (300, 3.13), (MAX_CHUNKS, 4.0)):
        keys = distinct_keys(rnd, 300000)
        chunks = [[] for _ in range(chunk_count)]
        for at, key in enumerate(keys):
            chunks[at % chunk_count].append(key)
        data = build(chunks)
        assert len(data) / 300000 < most, (chunk_count, len(data) / 300000)


def test_shared_keys_are_stored_compactly():
    rnd = random.Random(18)

    def shared_key(chunk_count, keys, homes):
        """(bytes per shared key, bytes of bitmaps, set members) when every key is shared."""
        chunks = [set() for _ in range(chunk_count)]
        for key in distinct_keys(rnd, keys):
            for home in homes(chunk_count):
                chunks[home].add(key)
        stats = TokenIndex(build(chunks)).stats()
        assert stats["shared_keys"] == keys and stats["single_chunk_keys"] == 0
        return stats["shared_bytes"] / keys, stats["shared_bitmap_bytes"], stats["set_members"]

    def some(members):
        return lambda chunk_count: rnd.sample(range(chunk_count), members)

    def two_or_more(chunk_count):
        return rnd.sample(range(chunk_count), rnd.randint(2, chunk_count))

    # 20,000 keys cost about 2.5 bytes each for the key itself; the rest is the set.
    # Few chunks: a bitmap per key, 13 bits here, which is less than a list with its size.
    size, bitmaps, members = shared_key(13, 20000, some(2))
    assert (bitmaps, members) == (32500, 0) and size < 4.2
    size, bitmaps, members = shared_key(13, 20000, two_or_more)
    assert (bitmaps, members) == (32500, 0) and size < 4.2
    # Up to 64 chunks whichever is smaller: lists of two 6-bit ordinals, or 64-bit bitmaps.
    size, bitmaps, members = shared_key(64, 20000, some(2))
    assert (bitmaps, members) == (0, 40000) and size < 5.1
    size, bitmaps, members = shared_key(64, 5000, two_or_more)
    assert (bitmaps, members) == (40000, 0) and size < 10.8
    # Many chunks: a size byte and 9 bits per chunk of the set.
    size, bitmaps, members = shared_key(300, 20000, some(2))
    assert (bitmaps, members) == (0, 40000) and size < 5.8
    size, bitmaps, members = shared_key(300, 20000, some(5))
    assert (bitmaps, members) == (0, 100000) and size < 9.2
    # A set of 34 chunks or more is a bitmap of the 300 chunks, cut into 34 members.
    assert shared_key(300, 1000, some(33))[2] == 33000
    assert shared_key(300, 1000, some(34))[2] == 34000
    assert shared_key(300, 1000, some(150))[2] == 34000
    assert shared_key(300, 1000, some(299))[2] == 34000
    # A key in every chunk has no members at all.
    size, bitmaps, members = shared_key(300, 3000, range)
    assert (bitmaps, members) == (0, 0) and size < 3.9
    size, bitmaps, members = shared_key(MAX_CHUNKS, 2000, some(2))
    assert members == 4000 and size < 9.0
