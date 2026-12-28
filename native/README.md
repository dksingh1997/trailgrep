# The native core of the chunk engine

`trailgrep-core` is a Rust library that reads and writes the chunks of the built-in
`chunk` engine. It reads the bytes `trailgrep.engine.chunk.codec.encode_chunk` writes,
in format versions 1 and 2, and it writes version 2 chunks as that function does. The
Python reader and writer (`codec.decode_chunk`, `codec.encode_chunk`) stay in the tree
as the reference: the native reader is held to the answers of the Python one, value
for value and type for type, by `tests/engine/test_chunk_native.py`, and the native
writer to the chunks of the Python one by `tests/engine/test_chunk_native_write.py`.

Python stays above it. `src/trailgrep/engine/chunk/native.py` loads the library with
`ctypes` (there is no compiled extension module) and wraps a chunk in `NativeChunk`,
which has the interface of `codec.Chunk`: `count`, `streams`, `opened()`, `row`,
`rows`, `find`, `top_keys`, `loose_rows`, `fields`, `top_values`, `holders`, `leaves`
and `stamps`.

Two more answers have no counterpart in the Python reader, and the search asks for them
when the chunk it holds has them (`search._View.grouped` and `times`):

* `keys(paths)` says for every row which of the distinct combinations of leaves of
  some fields it has. A search then asks its matcher once for each combination, and an
  aggregation makes one document for each, in place of once per row.
* `times(path)` gives a field of timestamps written like `2026-12-20T10:00:00.123Z` as
  nanoseconds.

Both answer None for a chunk the Python reader took over and for a library that was
built before they were added, and the search then reads `leaves` as before. They are
held to `leaves` and to `fake._nanos` by `tests/engine/test_chunk_native_keys.py`,
which also holds a search to the same answers with them and without.

## Building

    native/build.sh              # native/target/release/libtrailgrep_core.dylib (or .so)
    native/build.sh --test       # the unit tests of the crate first
    native/build.sh --install    # also copy the library to src/trailgrep/_native/

The script uses the toolchain in `.tooling/rust` when the project has one, else `cargo`
from `PATH` (Rust 1.70 or later, edition 2021), and a C compiler for the bundled xz.
The crates in `Cargo.lock` come from crates.io the first time; after that
`native/build.sh --offline` builds without a network. It passes
`--remap-path-prefix` so that no folder of the building machine ends up in the
library. Plain `cargo build --release` in `native/` gives the same code without that.

`native.py` looks for `libtrailgrep_core.dylib` or `libtrailgrep_core.so`

1. at the path in `TRAILGREP_NATIVE_LIB`, and when that is set nowhere else;
2. in `src/trailgrep/_native/` (the folder `_native` of the installed package);
3. in `native/target/release/` of a source checkout.

`TRAILGREP_CHUNK_NATIVE` says whether it is used: `auto` (the default: when it can be
loaded), `off`, or `require` (an error when it cannot be loaded). A library whose
`tg_abi_version()` is not the number `native.py` expects counts as absent.
`TRAILGREP_CHUNK_NATIVE_WRITE=off` keeps the library for reading and writes chunks
with the Python writer; `trailgrep engine show` says which code does each.

## The writer

`native.encode_chunk(rows, effort, deflate_only=, deflate_within=, threads=, texts=)`
gives the chunk `codec.encode_chunk` gives for the same rows and arguments, or None
when the rows are left to the Python writer. `store.Formats.encode` is the one caller.

Python hands the rows of a chunk over as one JSON text without spaces, and with it
the constants of the Python writer (`codec._KIN`, `_INLINE`, `_BUNDLE`, `_FIXED_ROWS`
and the others), so that `codec.py` stays the one place where they are set.

The text of a row is taken when the engine takes the event. `rows.prepare` makes it
(`Prepared.text`) right after the walk that found nothing in the row that JSON does
not have, the writer of a segment keeps the texts of its rows (`texts=`), and the text
of a chunk is those, joined. So the library writes an event as it was when the engine
took it, which is also what its words in the word index were taken from. The Python
writer reads the rows when the chunk is cut. A caller that changes a list or a dict
inside an event after handing it over, as a generator can between two events, has
the later value stored by the Python writer, or gets its `TypeError` when the later
value is no JSON; with the library the event is stored as it was handed over. Before
the text was taken that early, the library read the later value too, and `json.dumps`
could make two keys of a dict into one: `{"1": "keep"}` that was given a key `1`
was stored as `{"1": "overwrite"}`. An event that is no JSON when it is handed over
is refused by both writers. Rows that are written again (a merge, a deletion) were
read from chunks, and their text is made when they are handed to the library.

The library takes the literals of the leaves and of the keys out of that text
as they stand, and then does what the Python writer does, step for step: the shape of
each row and the tables, the groups of values, the form of each group (text, one
value, a dictionary, numbers, strings of one shape, a group that follows from another
one), which groups share a stream, and the compression of each stream. Where the
Python writer weighs two forms by what zlib makes of them, the library asks zlib the
same question, and where the Python writer reads a packed group back before it trusts
it, the library reads it back with its own reader.

What it writes is meant to be the chunk the Python writer writes, and how far that
holds was compared, not proven:

* With the same zlib on both sides, the tests hold the two to the same chunk on the
  events they have (the same bytes, or the same directory and the same bytes in every
  stream once unpacked), and the benchmark harness holds every chunk of its ingests to
  the same SHA-256. No chunk is known that the two write differently. Where the
  library cannot do what the Python writer does, it declines the chunk (below) and
  does not write it another way.
* With another zlib (a library that bundles its own, as the one of the Docker image
  does) the bytes were the same on the events that were tried. Nothing promises that:
  another zlib may weigh two forms of a group differently. The tests then hold the
  two to the same rows only, and the harness records whether the bytes were the same.
* A chunk of either writer is read by both readers as the rows that went in. That is
  what lets machines with and without the library write to one index, and it does
  not depend on the bytes being the same.

A large chunk is written on several threads: the form of each group is chosen on
one of them, and each stream is compressed on one. The pieces are put together in
their order, so the bytes do not depend on the number of threads.
`TRAILGREP_CHUNK_WRITE_THREADS` is `auto` or a number from 1 to 64. `auto` is as many
as the process may use and at most `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` (4, from 1 to
64). A chunk with fewer bytes than `TRAILGREP_CHUNK_WRITE_THREAD_BYTES` (262144, which
is 256 KiB; 0 for every chunk) to pack or to compress is written on one thread. The
64 is fixed in the code.

A worker process of an ingest node is given the processors the node may use divided
by the workers of the node, at most `TRAILGREP_CHUNK_WRITE_THREADS_AUTO`
(`ingestnode.writer_threads`). What the node may use is what it is bound to and no
more than the CPU quota of its container (`ingestnode.usable_processors`, which reads
`cpu.max` of control groups version 2 and `cpu.cfs_quota_us` of version 1): in a
container that may use four of ten processors, `os.cpu_count()` says ten. The node
gives shares only while `TRAILGREP_CHUNK_WRITE_THREADS` is not set. Set to a number,
or to the word `auto`, it is what every worker takes, and with `auto` that is what a
process on its own takes: together more threads than processors.

The library leaves the rows to the Python writer when

* the row of an event holds something JSON does not have: a tuple, a key that is no
  `str`, a subclass of `str`, `int`, `list` or `dict`, in the event or in an `_all` of
  its own. `rows.prepare` says so for every event (`Prepared.plain`) and the chunk
  such a row is in is not offered to the library. The Python writer stores what it
  stored before, or raises what it raised;
* the text of the rows cannot be made (on Python 3.9, rows nested deeper than about a
  thousand containers; the library itself writes rows of any depth up to the 100,000
  of the Python writer, without a stack as deep as the rows);
* an object in the text has one key twice. Rows of Python dicts with keys of `str`
  have none; the library looks all the same, once for each shape of row, because
  both readers would keep the last of the two;
* timestamps of a group are followed by text that holds a character outside ASCII
  which is neither a letter nor a surrogate. A group of timestamps that all end in
  the same short text (`2026-12-20 10:00:00 UTC`) is packed as numbers and that text.
  The Python writer finds the text with a pattern whose `\d` means the digits of
  every script; the library does not carry that table, so it does not judge such a
  group at all. Letters and surrogates it reads as the pattern does;
* the chunk would be longer than 2 GiB less one byte, which is the most the library
  hands back in one answer (the binding refuses a longer one as well);
* the text is 4 GiB or more, a row is nested deeper than 100,000, or a constant of
  the Python writer or a number of threads is none the library takes;
* the library says anything but that it wrote the chunk, or cannot be loaded any
  more.

Where the library writes chunks it makes the keys of the word index as well, for the
values of a chunk that are all ASCII and hold no NUL (`tokens.rs`, one call when the
chunk is cut). They are the keys `rows._add_all_tokens` makes: the tests compare the
two value by value and chunk by chunk. Every other value goes through the Python
tokenizer, and so does every value where chunks are written by Python
(`TRAILGREP_CHUNK_NATIVE_WRITE=off`, no library, a library from before it made
keys). When the library cannot be asked at the cut, Python makes the keys of that
chunk from the values that were set aside.

Two differences were known and are gone. A numeral outside ASCII after the seconds
of a timestamp made the library keep the group as text where the Python writer packed
numbers, and so did a surrogate there, which a review found. The library now packs the
second as the Python writer does and declines the first.

## Testing

    native/build.sh --test
    PYTHONPATH=src:. python3 -m pytest tests/engine/test_chunk_native.py -o addopts="" -q

The Rust tests cover the parts that need no chunk: integers, dates, the text of
floats, JSON scanning, decompression. Everything else is tested from Python against
the Python reader, on the events of the other codec tests, on random events, on
damaged chunks, and on real data when `TRAILGREP_TEST_CORPUS` names a folder with
`sample-cloudtrail.jsonl`, `sample-k8s.jsonl`, `sample-zeek-dns.jsonl` or segment files
(`*.tgs`, there, in `TRAILGREP_TEST_SEGMENTS`, or in `size/v2-flaws/trailgrep-bench`
below it). The Python tests are skipped when the library is not built. In CI the
job `native` runs `native/build.sh --test` and then the engine and query tests, which
find the library where the build put it; the other unit tests run without it.

## The source

| module | what it holds |
| --- | --- |
| `ffi.rs` | the C ABI: pointers in, buffers out, panics caught |
| `chunk.rs` | a chunk: magic, version, checksum, the head, what is decoded lazily |
| `directory.rs` | the directory of either format version |
| `streams.rs`, `lzma.rs` | the streams and their decompression (stored, zlib, raw deflate, raw LZMA2) |
| `layout.rs` | shapes (the skeleton of a row), tables, the cells of a group |
| `nodes.rs` | the storage forms of a group of values (`t c d p h n e m`) |
| `rows.rs` | rows: by ordinal as JSON text, all of them by column |
| `find.rs`, `search.rs` | `find` and `holders`; needles, lines, leaves that hold a needle |
| `leaves.rs` | `leaves`, `stamps`, `top_values`, `top_keys`, `fields`, `loose_rows` |
| `spell.rs`, `ints.rs` | number forms: integers, decimals as `repr` writes them, timestamps |
| `json.rs` | JSON as bytes: a scanner, a parser for directories, escapes |
| `error.rs` | the two ways to fail, the limits, the output buffer |
| `write.rs` | the writer: rows split into shapes and leaves, the plan of a chunk, its streams, directory and bytes; the threads |
| `pack.rs` | the storage form of one group of values, as the writer chooses it, and groups that follow from other groups |
| `deflate.rs` | zlib as the writer uses it: the size a text deflates to, raw deflate at a level |
| `tokens.rs` | the keys of the word index for values that are all ASCII: tokens, the pair keys of short numbers, their CRC-32 |

`unsafe` is in `ffi.rs` (pointers to slices and back), in `lzma.rs` (the calls into
liblzma) and in `deflate.rs` (the calls into zlib); every other module is compiled
with `#![deny(unsafe_code)]`. The threads of the writer are scoped threads of the
standard library and need none.

A value never becomes a Rust `String`: it is the bytes of its JSON literal from the
chunk to Python, so a lone surrogate, a huge integer, `-0.0` or `NaN` arrive as they
were written.

## The C ABI (version 1)

Every function that can fail returns a status and fills a `TgBuf { ptr, len, cap }`
that the caller gives back with `tg_buf_free`:

| status | meaning | the buffer |
| --- | --- | --- |
| 0 | an answer | the answer |
| 1 | not a chunk, or a damaged one (`ValueError` in Python) | the message |
| 2 | a chunk this reader leaves to the Python reader | why |
| 3 | the reader failed (a panic, caught) | a message |

    uint32_t tg_abi_version(void);
    uint64_t tg_panic_count(void);
    int32_t  tg_open(const uint8_t *data, size_t len, Handle **handle,
                     uint64_t *count, uint32_t *streams, TgBuf *err);
    void     tg_close(Handle *handle);
    void     tg_buf_free(TgBuf *buf);
    int32_t  tg_opened(const Handle *h, TgBuf *out);
    int32_t  tg_rows(const Handle *h, const uint8_t *ordinals, size_t count, TgBuf *out);
    int32_t  tg_all_rows(const Handle *h, TgBuf *out);
    int32_t  tg_find(const Handle *h, const uint8_t *needle, size_t len, TgBuf *out);
    int32_t  tg_group_hits(const Handle *h, const uint8_t *needle, size_t len, TgBuf *out);
    int32_t  tg_holders(const Handle *h, const uint8_t *needles, size_t len, TgBuf *out);
    int32_t  tg_leaves(const Handle *h, const uint8_t *path, size_t len, TgBuf *out);
    int32_t  tg_stamps(const Handle *h, const uint8_t *path, size_t len, TgBuf *out);
    int32_t  tg_keys(const Handle *h, const uint8_t *paths, size_t len, TgBuf *out);
    int32_t  tg_times(const Handle *h, const uint8_t *path, size_t len, TgBuf *out);
    int32_t  tg_top_values(const Handle *h, const uint8_t *name, size_t len, int32_t named,
                           TgBuf *out);
    int32_t  tg_top_keys(const Handle *h, TgBuf *out);
    int32_t  tg_fields(const Handle *h, TgBuf *out);
    int32_t  tg_loose_rows(const Handle *h, TgBuf *out);
    int32_t  tg_spell(const uint8_t *form, size_t len, const uint8_t *numbers, size_t count,
                      TgBuf *out);
    int32_t  tg_unpack(uint32_t method, uint32_t parameter, const uint8_t *data, size_t len,
                       uint64_t raw, TgBuf *out);
    int32_t  tg_encode(const uint8_t *rows, size_t len, const double *options, size_t count,
                       TgBuf *out);
    int32_t  tg_zlib_version(TgBuf *out);
    int32_t  tg_ascii_hashes(const uint8_t *values, size_t len, TgBuf *out);

The bytes given to `tg_open` must stay where they are, unchanged, until `tg_close`
(`native.py` keeps an immutable `bytes` on the chunk). A handle has a lock in it:
calls on one chunk wait for each other, calls on different chunks run side by side.
`tg_spell` and `tg_unpack` exist for the tests of number spelling and decompression.
`tg_keys` and `tg_times` were added without a new version number: `native.py` looks
them up by name and does without them in a library that lacks them. So were
`tg_encode` and `tg_zlib_version`: with a library that lacks them chunks are written
by the Python writer. And so was `tg_ascii_hashes`: with a library that lacks it the
Python tokenizer makes every key of the word index.

`tg_encode` takes the JSON text of a list of rows and 20 numbers: whether the effort
is `dense`, whether only deflate is used, the share within which deflate is taken,
the deflate level, then `_INLINE`, `_BUNDLE`, `_KIN`, `_KIN_BYTES`, `_KIN_LINES`,
`_TABLE_ROWS`, `_LOOSE_DEPTH`, `_FIXED_ROWS`, `_FIXED_BITS`, `_FIXED_SHAPES`,
`_RANDOM_SHARE`, `_SMALL_DICT` and `_PROBE` of `codec.py`, the threads (0: the
library chooses), the most threads it chooses and the bytes from which it takes more
than one. The buffer is the chunk, of at most 2^31 - 1 bytes. Status 2 means the rows
are left to the Python writer, and that is also the answer to a call with another
count of numbers or with a length that is none, before anything is read. It needs no handle and holds no lock: any number of chunks are written
side by side. `tg_zlib_version` gives the version of the zlib the library was built
with, which the tests compare with Python's.

`tg_ascii_hashes` takes values that are all ASCII, with a NUL between two of them,
and gives the keys of the word index for them: the CRC-32 of every run of letters
and digits in lower case that is at most 254 bytes long, and of `a.b` for two
neighbouring runs of one to three digits within one value. Each key comes once, as a
little-endian `u32`, in no order. A byte outside ASCII is an error. It needs no
handle and holds no lock.

One call does the work of one method and one buffer carries the answer:

* row ordinals (`tg_find`, `tg_loose_rows`, `tg_opened`, the argument of `tg_rows`):
  32-bit numbers, little-endian;
* `tg_rows`: the text of one JSON list of rows; `tg_fields`, `tg_top_keys`: of a JSON
  list of strings. Python reads it with `json.loads` (after `surrogatepass`);
* `tg_all_rows`: every row by column. `u32 tables | u32 placed | u32 rows kept whole`;
  for each table `u32 rows | u32 leaf positions | u32 length of the steps`, the steps
  (a JSON list of `[0, leaf position]`, `[1, [keys of an object]]`, `[2, width of a
  list]`, innermost containers first), the ordinal of each row (only when `placed` is
  1) and for each leaf position `u32 listed` and a block of lists as below; then the
  ordinals of the rows kept whole and the text of a JSON list of them. `native.py`
  puts the rows together from the columns the way `codec` does;
* `tg_leaves`: a block of lists, `u32 lists | u32 leaves | u32 distinct | u32 flags |
  u32 text length`, then the length of each list (left out with flag 1: every list
  has one leaf), then for each leaf the number of its literal (left out with flag 2:
  they count up from 0), then the JSON list of the distinct literals;
* `tg_top_values`: `u32 nested | u32 other | u32 lists`, the rows of each, a block of
  lists;
* `tg_stamps`: `u32 0`, or `u32 1 | u32 text length | i64 low | i64 high | the JSON
  list of the two timestamps | an i64 for every row`;
* `tg_keys`: `u32 rows | u32 keys | u32 text length | for every row the u32 number of
  its key | the JSON list of the keys`, a key being a list with, for each path, the
  list of the leaves of a row. The keys are numbered as the rows first have them. Its
  argument is `u32 count | u32 length of each | the paths`;
* `tg_times`: `u32 0`, or `u32 1 | an i64 of nanoseconds for every row`, when every
  row has one leaf under the path and each is a timestamp in the one form
  `"YYYY-MM-DD(T|t| )hh:mm:ss[.digits](Z|z)"` that fits 64 bits. Any other field,
  and any other way to write a time, is `u32 0`: the caller reads the leaves;
* `tg_holders`: `u32 groups | u32 text length | the JSON list of [keys, leaves] of each
  group | a u32 row for every leaf`. Its argument is `u32 count | u32 length of each |
  the needles`.

## Dependencies

| crate | licence | for |
| --- | --- | --- |
| `memchr` | Unlicense OR MIT | searching bytes |
| `crc32fast` (with `cfg-if`) | MIT OR Apache-2.0 | the checksum of a chunk |
| `flate2` (with `libz-sys`, `libc`) | MIT OR Apache-2.0 | reading zlib and raw deflate, through the zlib of the system |
| `libz-sys` | MIT OR Apache-2.0 | writing: zlib called as Python calls it (level, raw deflate, memory level 9). It links the zlib of the system, or builds the one it bundles (Zlib licence) where the system has no headers for it |
| `liblzma-sys` (with `libc`) | MIT OR Apache-2.0 | raw LZMA2; it builds the xz it bundles (0BSD) into the library |

At build time `cc`, `pkg-config`, `vcpkg`, `shlex`, `jobserver` and `find-msvc-tools`
(all MIT OR Apache-2.0) are used by the two `-sys` crates. `Cargo.lock` also names
`getrandom` (MIT OR Apache-2.0), which `jobserver` uses on Windows, and `r-efi` (MIT
OR Apache-2.0 OR LGPL-2.1-or-later), which `getrandom` uses on UEFI; neither is
built on macOS or Linux.
The finished library links only libraries of the system (`otool -L`: `libz`,
`libiconv`, `libSystem`).

## Limits

The library hands a chunk to the Python reader (`native.py` then reads it with
`codec.decode_chunk` from the same bytes, for good, and the answers are that
reader's) when

* a shape is nested deeper than 200 containers and rows are asked for: rows asked
  for by ordinal cross as JSON text, and `json.loads` reads nested text recursively;
* the chunk has more than 2**24 rows, an answer would be 2 GiB or more, or a stream
  decompresses to 4 GiB or more;
* reading it would keep more decoded than its size allows: 64 values and 1 KiB of
  text written out from packed forms for every byte of the chunk, never less than
  2**22 values and 64 MiB, never more than 2**28 values and 2 GiB. A column can
  claim any number of values without a byte to show for them (one value for every
  row, numbers that count up), so the claim is held against the size. Eight
  thousand rows of five hundred leaves fit in the least; a very large and very
  repetitive chunk can go over and is then read by the Python reader;
* a row that is kept whole has one key twice in one object (the Python reader keeps
  the last; no writer makes such a row);
* a path or a name that is no `str` is asked for.

On chunks the writer made the two readers agree on everything, including the order
in which streams are decompressed. On damaged bytes both refuse to open whatever the
Python reader refuses to open, and nothing but `ValueError` comes out. Where the bytes
are damaged and still pass the checksum, the native reader is the stricter one:

* it checks a whole column when it first reads it: every line must be exactly one
  scalar literal and there must be as many lines as the directory says, where the
  Python reader only trips over the lines it uses;
* a slice that reaches outside its stream is an error, where Python slices short;
* the number of values the directory gives for a group is checked against the cells
  of that group before the group is used, where the Python reader takes the number
  at its word (a group of one repeated value whose count was changed to two
  thousand million makes that reader build a list of that length; here it is
  refused or declined before anything of that size is allocated);
* numbers that do not fit 64 bits, a mask of fixed-shape strings or a timestamp
  spelling with a quote, a backslash or a control character in it, a path key that is
  no string, a size that is a float: errors at the point where they are read;
* a directory nested deeper than 64 lists or a node deeper than 32 is refused.

In the other direction, rows that are kept whole are walked without recursion, so a
damaged one that is nested thousands deep is searched here and refused there.

Speed. Searching (`find`, `holders`), `leaves`, `stamps` and rows by ordinal are
done in the library and only the answer crosses. `rows()` of every row is bounded by
Python and takes what the Python reader takes: the library decodes every column in a
few milliseconds, and the rest is making the objects of the rows, which Python does
for either reader (most of that time is the cyclic garbage collector looking at the
new containers). Rows by ordinal come as JSON text and share no value objects; all
rows share them as the rows of the Python reader do.
