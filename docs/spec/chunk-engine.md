# Spec: the chunk engine

Status: v0, 25 Dec 2026; the footers object, the default of 256 chunks in a segment,
`trailgrep engine compact`, the commit record of an index (section 4.8), the identity
of an index, `trailgrep engine repair`, the receipts of segments and the settings
written on a condition are of 26 Dec 2026. Depends on `event-model.md`,
`query-language.md` and `detections.md`. The code is `src/trailgrep/engine/chunk/`; the
provider name is `chunk`.

This engine is the default since 26 Dec 2026: a deployment that names no engine uses it
(`DEFAULT_PROVIDER` in `engine/registry.py`), with its index in the folder `chunks` of
the data directory. It is listed first wherever the engines are listed; Quickwit is the
second, kept for now as the reference the benchmarks compare this engine with and as a
stand-in for a deployment that wants a separate search service. The address of a
service (`http://...`) with no engine named is refused with an error, since this engine
keeps a folder or a bucket and would never ask the service. It is the default because
it needs nothing beside Trailgrep itself, not because it has the longest record:
sections 7 and 9 say what it costs and what has not been run. The files under `deploy/`
that start the server still run Quickwit and name it with `TRAILGREP_ENGINE=quickwit`;
writing them for this engine is a follow-up that is not done. The node units and the
cluster Compose file are for this engine already.

## 1. The goal and the answer

The goal: answer every query a security team runs, exactly, from an index that is 10 to
15% of the raw logs, which is what the closest competitor publishes for its own index
(about 150 GB per TB of raw logs).

The answer: yes for the logs that make up most of a security lake, with limits that
section 9 lists. Measured on public datasets on one laptop (section 7):

| Data set | Events | Raw logs | Index | Index as a share of raw |
|---|---|---|---|---|
| CloudTrail (flaws.cloud) | 1,939,207 | 2.39 GB | 226.7 MB | 9.5% |
| Kubernetes audit | 94,287 | 92.8 MB | 4.1 MB | 4.5% |
| Zeek DNS (MACCDC 2012) | 427,935 | 62.1 MB | 6.7 MB | 10.9% |
| Zeek HTTP (MACCDC 2012) | 2,048,442 | 1.38 GB | 47.2 MB | 3.4% |

The same CloudTrail logs are 24.1% of raw in the smallest Quickwit profile (`slim`) and
35.6% in the default one (`lean`). The gzip files those logs are delivered in are 10.5%
of raw, so the chunk engine's whole searchable index is smaller than the compressed
source.

The table was measured when a stream was deflated within 5% of LZMA2. With 30%, the
default since 27 December 2026 (`TRAILGREP_CHUNK_DEFLATE_WITHIN`), samples of the first
three sets are 0.7% to 3.9% larger and are searched in 13% to 38% less time
(`bench/results/chunk-search-grouping.md`).

What it costs: a search over a whole data set takes 0.1 s to 1.3 s with 8 worker
processes where Quickwit takes milliseconds, and ingest takes 1.6 times the CPU. The
index is a folder of files or the same files as objects in a bucket (section 4.7). One
server plans a search; its own worker processes read the chunks, or the search nodes of
`docs/spec/cluster.md`.
The numbers are in section 7 and the limits in section 9.

## 2. What a security team asks

The design starts from the queries, not from the index. These are the shapes that the
built-in rules, the dashboards, the use-case pages and the query log of the showcase
deployment are made of:

| Shape | Example | What it needs from storage |
|---|---|---|
| Find a rare value | `203.0.113.80`, an access key id, a request id, a hash, a user name | Get to the few blocks that hold the value without reading the rest |
| Open one event | `_id=19d514d20d55cb4c` | The same, for one event |
| Filter on fields | `eventName=ConsoleLogin errorCode=AccessDenied` | Skip blocks that cannot match; check the rest by column |
| Phrase | `"not authorized to perform"` | Every word narrows the blocks; the order of the words is checked on the rows |
| Prefix and wildcard | `eventName=Delete*`, `*.amazonaws.com` | The literal pieces narrow the rows; the pattern is checked on the values |
| Newest matches | any filter, sorted by time, first 100 | Read blocks newest first and stop when the page is full |
| Count and group | `... \| stats count() by eventName`, `top`, `dc(...)` | The values of a few fields for every matching event |
| Chart over time | `... \| timechart span=1h count()` | The time of every matching event |
| Page through results | `search_after` | One stable number per event, also across merges and deletions |
| Rule windows | `window: 24h`, evaluated every minute | Not the index at all: see section 6 |
| Delete and expire | a deletion request, retention in days | Remove events for good and keep the rest searchable |

Two observations decide the design.

1. Almost every interactive query is a filter that few events match, or an aggregation
   over one or two fields. Neither needs to know *which* event holds a word before it
   reads anything. It is enough to know which block of a few thousand events can hold
   it, because reading a block and checking its rows exactly is cheap.
2. The queries that run all day, every minute, are detection rules. If those are
   answered while events are ingested, the index only has to serve people.

## 3. Where a search engine spends its bytes

A Lucene-style index, such as Quickwit's, keeps for every event: the event itself in
a document store, an entry per token per event in the inverted index (with positions
when phrases must work), and a column of every field for sorting and aggregations.
Measured on the full CloudTrail dataset, Quickwit 0.9.3, as a share of the raw bytes:

| Index profile | What it leaves out | Index size |
|---|---|---|
| `full` | Nothing | 57.6% |
| `lean` (default) | Per-field tokens and positions outside `_all` | 35.6% |
| `compact` | Also the columns of fields that are not declared | 27.8% |
| `slim` | Also the value columns of everything but the normalized `ecs.*` fields | 24.1% |

Each step gives up something the engine can answer on its own, and the last one is
still 1.6 times the target. The document store alone is about a tenth of raw, so the target cannot be
reached by trimming postings: the index has to be a different shape.

## 4. The design

```text
 index folder     <root>/<prefix><name>/
                    index.json                 settings: profile, retention, delete tasks, identity
                                               (in a bucket, 25 bytes that say "deleted" after a deletion)
                    <time>-<random>.tgs        one segment, never changed after it is written
                    added.<segment>.<size>.<identity>   the receipt of a segment of new events
                    voided.<identity>          the names of the void receipts that were put away
                    commit.<number>-<identity> which segments are part of the index (section 4.8)
                    footers.<n>-<crc32>.tgf    in a bucket only: a copy of the footers of the segments

 segment          chunk 0 | chunk 1 | ... | token index | footer | trailer
                    chunk         about 8,000 events, stored once, compressed by column
                    token index   hash of a token -> the chunks of this segment that hold it
                    footer        per chunk: rows, first and last time, _type counts, uid
```

### 4.1 Chunks: the events, stored once

A chunk is cut at 8,000 events or 12 MB of text; a merge joins chunks of under 4,000
events until they hold 8,000 or more, so a chunk holds under 12,000. It holds each
event exactly as a search returns it, without `_all` (which repeats every value and is
worked out again when a query reads it). `rows.py` keeps the few things that cannot be worked out again under
keys that start with U+0000, which no search sees.

`codec.py` writes a chunk by column, not by event:

- Events with the same keys and nesting form a table; an event with a shape of its own
  is kept as one JSON line.
- All values at one key path form a group, stored as whatever is smallest: a constant,
  a dictionary, numbers and timestamps as integers with deltas, a value that follows
  from another group (the `ecs.*` copy of a source field costs almost nothing), or text.
- Hex strings and base64 tokens are packed at 4 and 6 bits per character, which is all
  the information they hold.
- The columns are compressed apart (format version 2). A small head says where every
  group is; the groups lie in streams of about 64 KB that are decompressed one by one,
  when a search first needs them. A field filter decompresses the head and the stream
  of its field. A search for a word decompresses the streams that hold text and not
  the skeletons of the tables. Only a row needs everything.
- Small groups share a stream, and a field and its normalized copy lie in the same
  one, so that they still compress as one. A stream is deflated when that is at most
  30% larger than what LZMA2 gives (`TRAILGREP_CHUNK_DEFLATE_WITHIN`; 5% until 27
  December 2026), which reads several times faster, and is LZMA2 otherwise.
- One checksum covers the whole chunk and is checked when the chunk is opened.

Chunks of format version 1, which is one LZMA2 stream for the whole chunk, are still
read; a merge that rewrites such a chunk writes version 2. Section 7 has what the
change cost in size and gave in time.

Every chunk is read back and compared with its rows before it is written. A second,
simpler format (`reference.py`: JSON lines and zlib) can be selected with
`TRAILGREP_CHUNK_REFERENCE=1`; every test runs on both.

An event's `_id` is not stored when it can be worked out. Ingest gives the event at
place `n` of an object the `_id` `sha1(object key + "#" + n)`, sixteen random characters
that no compressor can shorten. The row keeps `n`, which costs nothing in a column that
counts up, and the `_id` is computed when the event is read. The token index still holds
a key for the `_id`, so opening one event stays a lookup. An `_id` that does not follow
from the place (another shape, events that arrive out of order, a writer that starts in
the middle of an object) is stored as it came.

### 4.2 The token index: token to chunks, not token to events

For every chunk the index holds the set of keys of its events:

- every token of every value, cut the way Quickwit's `default` tokenizer cuts them
- a pair key for two neighbouring numbers of up to three digits, which makes
  `10.0.4.17` selective although `10` and `0` are in every chunk
- a key for the whole value of `_id` and of `_file`
- a key for every field that holds a long value (`_long`), which the query compiler asks
  for before it trusts a column

A key is stored as its 32-bit hash. `tokenindex.py` keeps the sorted hashes of a segment
in Elias-Fano coding and, per hash, the chunks that hold it. A token that is in many
chunks of a segment is stored once. No positions, no frequencies, no per-event entries:
that is where the size goes down. Two tokens with the same hash make the index say
"maybe" for a chunk that holds only one of them; the chunk is read and the rows decide,
so the answer stays exact.

A large index is cut into slices, so that a search of a segment in a bucket fetches the
slice a hash is in and not the whole index. The first bits of a hash name its slice. A
slice is an index of its own over the other bits, with its own checksum, and holds at
most 32,768 pairs of a key and a chunk (`TRAILGREP_CHUNK_SLICE_KEYS`), which is 29 to
64 KB on the CloudTrail set and 51 KB in the middle. After the slices comes a directory
of their lengths and checksums, 8 bytes a slice, which a reader gets with the footer.
An index of up to four slices' worth of pairs is not cut and is the same bytes as
before there were slices.
Cutting costs nothing in size: the index of 23.9 GB of CloudTrail went from 315.0 MB
in one piece per segment to 314.3 MB in slices, because a slice stores shorter keys.

### 4.3 Zone maps

The footer keeps, per chunk, the number of rows, the smallest and largest `_time` and
the `_type` values with their counts. A time range and a `_type` filter drop chunks
without reading them, and a count over a time range that covers a whole chunk is taken
from the footer.

### 4.4 One number per event

A new chunk gets a permanent `uid` when its first segment is written. The ordering
prefix (`segment.new_chunk_uid`) contains 49 bits of microseconds since 1 January
2026 and 63 random bits. Each process advances this number on every draw.
`segment.identify_chunks` appends the 100 bits of the original segment ID. This
keeps independent writers' chunks distinct even when the clock and random draw
repeat. Within a segment, consecutive chunks always get increasing prefixes.
The older 62-bit and 112-bit numbers stay unchanged and sort before new ones.
Event `n` of the chunk is `uid << 20 | n`. That number is the tiebreak of a sorted
search (`_shard_doc`) and what
`search_after` resumes from. When a chunk is written again (a deletion took rows out of
it, or a merge made one chunk of several small ones) its rows keep the numbers they had:
the chunk lists the `uid`s its rows came from and every row keeps its place. A paged
search therefore returns every event once across merges and deletions, and aggregations
read events in the order they came in, which makes a sum of fractions and the spelling
of a bucket key the same before and after a merge.

### 4.5 Reading

```text
 body -> plan            the same checks and matchers as the in-memory engine of the tests
      -> need            what an event must hold to match: tokens, pair keys, a _type, a time range
      -> chunks          per segment: time range, then token index, then _type lists
      -> rows            in each chunk: the rows that hold the needles (Chunk.find)
      -> exact check     the query itself, on those rows
      -> answer          hits, total, aggregations
```

The need is only ever a necessary condition, and the last step is the query's own
matcher, the one the reference engine uses. A chunk or a row that the need lets through
by mistake is rejected by the matcher; nothing the need drops could have matched. That
is the whole correctness argument, and the tests in section 8 check it form by form.

The chunk reader exists twice. `codec.py` is the Python reader and the reference. The
library in `native/` (Rust, loaded by `native.py` with `ctypes`) reads the same bytes
and gives a chunk with the same interface; `store.Formats.decode` is the one place
that chooses between them, by `TRAILGREP_CHUNK_NATIVE` (`auto`, `off`, `require`), so
nothing above it knows which one read a chunk. Everything else in this section is the
same Python code with either: the plan, the need, the token index and the exact check.
A chunk the library declines (a shape nested deeper than 200 containers, more than
16,777,216 rows, an answer of 2 GiB or more) is read by the Python reader.

There are four ways to read a chunk, chosen per query and per chunk:

1. **By column.** The matcher runs on a document that holds only the fields it asks
   for, once per distinct combination of their values; the answer is reused for every
   row with the same values. Aggregations read their fields the same way, and the page
   of hits is picked from the `_time` column, so only the rows that are returned are
   built. A matcher that asks for something a column cannot give (the fields below a
   name, the long values) is refused and falls to reading rows, so the answer cannot
   differ. A filter that reads fields only is asked of every row by column before any
   needle is looked for: that opens the streams of its fields and no other. The times
   of the rows, which a sorted page and a date histogram need, are read from the whole
   numbers the codec keeps a column of timestamps as (`Chunk.stamps`); no timestamp
   is spelled out and read again for it.

   One clause that no column can answer as written is in many queries. A string of
   255 bytes or more is in no value column of Quickwit, so the query
   compiler writes a prefix, a pattern or a text comparison on a field as "the column
   says so, or the event holds a long value in this field" (a `term` on `_long`), and
   checks the events afterwards. Read as written, that sends every row of every chunk
   to the row path. So the clause is settled before the query is asked (`_Memos` in
   `search.py`), in one of three ways.

   In a chunk whose token index has no key for the field, the clause is false for
   every event: the index holds a key for every field that has a long value in some
   event of the chunk, and chunk selection already relies on it. The query is asked
   there by column, with "nothing" in place of the clause.

   In a chunk with the key, the columns say which rows hold a long value in the field
   (`_long_rows`). An event that lists its long values itself is taken at its word,
   as the reference engine takes it; ingest writes that list into an event that has
   one. For any other row the strings at the field and below it are measured. The
   rows are then grouped by which of the asked fields they are long in, and each
   group is asked the query by column with "everything" or "nothing" in place of each
   clause.

   A row that is not kept by column, or whose list holds something other than plain
   values, is built and asked the query as written. So is a whole chunk when such
   rows are more than half of it, when the query asks about more than three fields
   this way, or when it asks about a name that only an event's own list could hold
   (an empty name, `None`, one that starts with a bracket). Section 7 has what this
   gave: a pattern with a leading wildcard went from 45 s to 1.1 s on the
   CloudTrail set.
2. **By value.** A bare word, phrase or address is a clause on the text of the whole
   event, which is true when one entry of that text satisfies it; nearly every entry
   is a value of the event. So the clause is asked of the values that hold its words,
   once per distinct value. A row with a value that takes the clause is true for it. A
   row that holds the words in no value that takes it is false for it, except where
   something other than a value could: a copy of a value with its letters folded to
   ASCII, a key the engine is not sure is searched, a row that is not kept by column,
   and, for a clause of digits only, a timestamp in the spelling the engine stores,
   which the row does not keep. Only those rows are read. The rest of the query (other
   fields, `not`, `or`) is then answered by column, with the entries that took the
   clauses standing in for the text of the event.

   Three things keep the common case short. A phrase is looked for in a value of
   ASCII characters with a pattern: its tokens in a row, with characters that are
   neither letters nor digits between and around them. For such text that says
   exactly what comparing token lists says, and the tokens of the value are not made.
   A long value of ASCII characters without a run of more than 200 letters and digits
   gives the text of the event nothing but itself, so it is not put through the code
   that cuts long tokens. And when the query is one such clause and nothing else,
   which is what a bare word, an address and a quoted phrase are, the rows whose
   values took the clause are the answer: the matcher is not asked again, and the
   needles are looked for row by row only in a chunk where some row has to be read.
3. **By row.** The rows the needles leave are built and checked one by one. This is
   what every other way falls back to, and what the simple chunk format always does.
4. **Fanned out.** A search that must read every chunk (an exact count of a broad
   match, an aggregation over everything) hands the chunks to worker processes
   (`fanout.py`, `TRAILGREP_CHUNK_SCAN_WORKERS`), which return counts, the small objects
   the aggregations read, and the keys of the rows that can be on the page. When those
   rows are in four or more chunks, which happens when events did not arrive in the
   order of their times, the workers read the rows too (`Fan.page`). With chunk format
   1 that took a word search on the CloudTrail set from 4.3 s to 1.6 s.

A search that does not ask for an exact total stops when the page is full and reports
the total as a lower bound (`relation: gte`), as Quickwit does. It reads its chunks
newest first (oldest first for a page in rising order) and stops at the first chunk
that cannot add to the page. A chunk gives the page only the rows that lie after the
place the page starts and not beyond its last document; the others are not built. The
first chunks are read by the asking process. When the page is still open after as many
chunks as the workers are not asked for (four), which happens when a chunk holds few
matches or when the times of the chunks overlap, the worker processes read the next
chunks, four for each worker at a time (`_batch`), and the search stops between two
batches as it would between two chunks. That is the search behind every page but the
first of a long walk: the query layer asks for an exact total on its first page only.

Aggregations are not run over one document per event. The events a search aggregates
are kept as the distinct documents among them (two events that agree in every field
the aggregations read are one document) and the number of events of each, and
`weighted.py` computes the answer from those: a count over 1.9 million events with
700 distinct names is a loop over 700. It does so only where the result is the
reference engine's to the last digit: terms, date histograms, distinct counts, `min`,
`max`, and `sum`, `avg` and `stats` of whole numbers. A sum of fractions depends on
the order of its terms and a percentile reads every value, so those are run over the
events as before.

### 4.6 Writing

- **Ingest.** One `ingest` call writes one or more segments under temporary names and
  renames them into place. Events can be searched when the call returns. Any number of
  processes may write to one index at once; a backfill parses and writes in worker
  processes. A call that fails says how many of its events are settled: its
  `EngineError` has `accepted`, the number of events from the first that are stored
  or rejected for good, and `rejected`, how many of those were rejected. Events the
  call took after its last segment are not written on the way out, so a caller that
  sends the events after the first `accepted` again has every event stored once.
- **The chunk writer exists twice**, as the reader does (section 4.5).
  `codec.encode_chunk` is the Python writer and the reference. The library in
  `native/` is handed the rows of a chunk as JSON text and writes the chunk the
  Python writer writes: it makes every choice of that writer in the same order, and
  asks zlib the same questions where two forms of a group are weighed.
  `store.Formats.encode` is the one place that chooses between them. It takes the
  library where the library reads chunks, unless `TRAILGREP_CHUNK_NATIVE_WRITE` is
  `off`, and the Python writer for a chunk with a row that holds something JSON does
  not have (a tuple, a key that is no text, a subclass of `str`, in the event or in an
  `_all` of its own; `rows.Prepared.plain` says so for each event) and for rows the
  library declines: an object with one key twice, timestamps followed by a character
  outside ASCII that is no letter, a chunk of 2 GiB or more, a library that does not
  answer. The JSON text of a row is taken when the event is prepared
  (`rows.Prepared.text`), so the library writes an event as it was when the engine
  took it, whatever its giver does to it before the chunk is cut; the Python writer
  reads the row at the cut, and stores or refuses what it finds then. A large chunk
  is written on up to four threads (`TRAILGREP_CHUNK_WRITE_THREADS`, and
  `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` for the four), a chunk with less than 256 KiB
  to pack or to compress on one (`TRAILGREP_CHUNK_WRITE_THREAD_BYTES`), and its bytes
  do not depend on their number. Where the library writes chunks it also makes the
  keys of the token index for the values of a chunk that are all ASCII and hold no
  NUL, in one call when the chunk is cut (`native.ascii_hashes`); the Python
  tokenizer makes the keys of every other value, makes the same keys, and makes all
  of them where Python writes the chunks or the library does not answer. The row of
  an event, the token index built from the keys and the segment file are made by the
  same Python code with either.
- **The identity of an index.** Every creation of an index has an identity (`uid` in
  `index.json`), and each segment names in its footer the index it was written for. A
  segment that names another index is not read: it is what a deleted index of the
  same name left, or what a writer that outlived that index wrote. Whoever holds the
  lock removes it. After it wrote, an `ingest` call looks at the index again. When
  the index was deleted meanwhile, or deleted and created again, the call removes
  its segments and fails with status 409: "the events of this call are not in it.
  Send them again." The look is tried three times; when the store does not answer,
  the call does not fail for it, because the events are stored. The call removes
  no segment that a stored commit record names or says is removed
  (`IndexFolder.discard`). When it could not take back what it wrote, it fails with
  status 503 and says that it does not know (`EngineError.unknown`), and `resolve`
  is asked before the events are sent again. In a folder the records are read and
  the segments removed with the lock held (`IndexFolder.take_back`), and a segment
  that is not there counts as taken back only when the folder holds no commit
  record. In a bucket a request can be carried out after its sender gave up, so
  nothing is deleted while the index may be there (`IndexBucket.take_back`): that
  it is gone is taken from the mark of a deleted index under the name of the
  settings, or from the settings of another index. When nothing has that name, the
  mark is written under the lease with `put_if_absent`: done, the index is gone;
  refused, it is there and the call does not know. A store without conditional
  writes leaves no mark: there the lease, the commit records and a look at the
  segment are all there is. A deletion of
  events and a change of the retention period check the identity with the lock
  held: one that waited while the index was deleted and created again fails with
  status 409 and changes nothing in the new index. A deletion of the index that
  waited that way leaves the new index alone. An index from before there were
  identities has none, its segments name none, and it is read as before.
- **Merges.** Small segments are merged with others of their size: a segment is in a
  tier by its events (under an eighth of a chunk, under one chunk, under eight, under
  64, and from there up to half of the most a segment may hold), and when eight
  segments of one tier have gathered (`TRAILGREP_CHUNK_MERGE_AT`, 2 to 64) they are
  merged, small chunks into full ones and their token indexes into one without reading
  the events of chunks that stay as they are. What comes out is about a tier higher, so
  an event is written again once per tier and not once for every few `ingest` calls.
  That matters in a bucket, where every byte of a merged segment is sent: a move of
  585,205 events in batches of about 2,000 sent 6.4 times the size of the index when
  every small segment was merged into one growing segment, and 2.7 times with tiers.
  A merged segment holds at most 256 chunks (`TRAILGREP_CHUNK_SEGMENT_CHUNKS`, 2 to
  4096; with 2 nothing is merged). The default was 64 until 26 Dec 2026. A segment of
  fewer than half that many chunks counts as small, so the segments an index wrote
  with 64 are merged into larger ones as events come in. Section 7 has what 256 gave.
- **A tidy that fails.** `ingest` tidies the index after it stored its events: the
  merge above, the removal of replaced segments, the commit record and, in a bucket,
  the footers object (`ChunkEngine._tidy`). The events are stored by then, so nothing
  the tidy fails with comes out of the call (`ChunkEngine._maintain`): the call
  answers with what it stored. It used to raise whatever was not an `EngineError`
  (a disk without room for the merged segment, a chunk that cannot be read, a merge
  that ran out of memory), every caller took the call for failed and sent its events
  again, and they were stored twice. Such a round is counted
  (`trailgrep_writer_maintenance_failures_total`) and written to the log once for
  each kind of failure, with the frames it came from and without anything that looks
  like a credential, and once more when a round has done what was due again. The
  next round, after the next events or at the regular retention call, tries again. A
  round the engine gives up by itself (`EngineError`: other writers kept changing the
  segments, a store did not answer, the lease was taken) is neither counted nor said,
  as before. A call that is interrupted while it tidies (Ctrl-C) raises, and its
  error says that every event is settled (`accepted`).
- **Merging on request.** `ChunkEngine.compact` merges whatever the tier, and goes on
  until nothing is left to merge. It also writes again a segment whose token index is
  in one piece where a new one would be cut into slices; the chunks are copied as they
  are. It then names every segment of new events in a commit record (section 4.8)
  and, in a bucket, writes the footers object (section 4.7). The command is
  `trailgrep engine compact`, for every index of the deployment or for those named
  with `--index`. It talks to the engine and not to the server, prints the merges, the
  segments and the bytes of each index before and after, and ends with status 1 when
  an index could not be merged. Searches and ingest go on while it runs. It is how the
  segments an index wrote with the default of 64 chunks, or before the token index was
  cut into slices, are written again at once. An engine that keeps no segments of its
  own (Quickwit) refuses the command.
- **Deletion and retention.** A deletion request rewrites the chunks that hold matching
  events without them, before the call returns. Retention drops chunks that are wholly
  older than the cutoff from the footer alone and rewrites the one at the edge. Nothing
  is marked as deleted and kept: a removed event is gone from the files. A deletion
  writes its task into `index.json` before the first event goes, with
  `"state": "started"`, and takes the state away when it is done. A deletion or a
  retention run is one commit record (section 4.8), however many segments it
  touches (`maintain.remove_rows`): every segment that loses events is written again
  first, one record then puts the new segments in the place of the old ones, and
  only then are the old ones removed. A search beside it sees the index before the
  deletion or after it, never a part of it. A deletion that fails before its record
  has taken nothing out, and what it had written is removed. One that stops after
  its record has taken everything out, and whoever rewrites the index next removes
  what is left of the old segments. Either way `delete_tasks` reports the task with
  `"state": "started"` until the same deletion is run again. Until 26 Dec 2026 a
  deletion wrote a record for every segment, and one that stopped had taken some
  events out and not others. Retention removes events by the period as it is when
  they go: the period is read with the lock held.
- **Readers** see a whole segment or none, and take no lock. A segment that replaces
  others names them, and it counts from the commit record that names it (section
  4.8): from then on a reader leaves the replaced ones out. Merges, deletions,
  retention and the deletion of an index take the index's lock; `ingest` takes none.
- **Damage is refused, not read.** The footer, every chunk and the token index carry a
  checksum. A changed bit in the token index would otherwise leave chunks out of a
  search without a word; the segment is refused with an error that names the file.
  Of an index that is cut into slices the directory is checked when the index is
  opened and a slice when it is first read, so damage in a slice is refused by the
  searches that read that slice.

### 4.7 In object storage

With an address such as `s3://bucket/prefix`, `gs://bucket/prefix` or
`az://container/prefix` the index is in a bucket (`remote.py`). The objects are the files
of the folder under the same names: `<prefix>/<index>/index.json`,
`<prefix>/<index>/<segment>.tgs`, `<prefix>/<index>/added.<segment>.<size>.<identity>`,
`<prefix>/<index>/voided.<identity>`
and `<prefix>/<index>/commit.<number>-<identity>`. A folder copied
into a bucket is an index there, and a bucket copied to a disk is a folder index. The
copy has to hold the commit record: an index that goes by records and has none is not
read (section 4.8). Nothing but the engine has to run: there is no metadata service
beside the bucket. Two kinds of object are in a bucket only, and
neither is part of the index: the lease `<index>/rewrite.lease.<generation>` and the
footers object `<index>/footers.<count>-<crc32>.tgf`, both below.

- **What a search asks.** One listing of the index, which says which segments exist.
  For the segments it has not seen, their footers: the footers object in one request
  when that is less to read than their ends, and for each segment the object does not
  list the last 256 KiB (`TRAILGREP_CHUNK_TAIL_BYTES`) in one ranged request. The
  footer is in that end, the directory of the slices of its token index, and a small
  segment whole.
  Then, of the token index of each segment in the time range, the slices its tokens
  are in, side by side, and the chunks the token index and the time range leave.
  Slices and chunks that lie next to each other come in one request (a gap of up to
  64 KiB is read over, `TRAILGREP_CHUNK_RUN_GAP_BYTES`; a request is at most 16 MiB,
  `TRAILGREP_CHUNK_RUN_BYTES`), 16 requests at a time
  (`TRAILGREP_CHUNK_FETCH_THREADS`). A search
  that counts or aggregates knows its chunks before it starts and fetches them side by
  side before the scan; a search for a page reads ahead 1, 2, 4, 8, then 16 chunks,
  because it may stop early. One event by its `_id` on an empty cache therefore costs
  5 requests and one for each segment: two listings (the index names, the index),
  `index.json`, the footers object, one slice of the token index of each segment, and
  the chunk. An index with a commit record costs a reader that is new to it one
  request more, for the record. It is asked for side by side with `index.json`, so it
  adds no round trip (section 4.8). The figures of section 7 were measured before
  there were records.
- **The footers object.** A reader with an empty cache would ask for the end of every
  segment, one request each. The footers are therefore kept once more, in one object
  for each index: for every live segment that is larger than the end a reader asks
  for, its name, its size, its footer, compressed as it is in the segment, and the end
  of its token index, which is the directory of the slices; and the names of the segments a
  merge replaced that are still in the bucket (`remote.pack_footers`; a magic, counts
  and lengths, and a checksum over all of it). It lists the oldest 1,024 such segments
  (`TRAILGREP_CHUNK_FOOTERS_SEGMENTS`; 0 writes and reads no such object), so that what
  a writer sends again and a reader fetches in one piece stays bounded. Its name is
  `footers.<count>-<crc32 of the names, 8 hex digits>.tgf`: it changes when the
  segments it lists or names as replaced do, so the listing of the index says whether
  the object is the one a reader has and whether a writer has to write it again.

  It is a copy and never what decides. The listing says which segments are stored, and
  the commit record which of them are part of the index (section 4.8). A segment is
  never changed, so what the object says of a segment is true for as long as the
  segment is listed. A segment it does
  not name, or names with another size, is read by its end as before, and so is every
  segment when the object is gone or damaged. No segment is changed by it: delete the
  object and searches give the same answers with more requests.

  A reader fetches it (`Bucket.install_footers`) when it lacks the footers of two or
  more segments and the object is less to read than their ends, with a request
  counted as 1 MiB (`TRAILGREP_CHUNK_REQUEST_BYTES`). It puts the footers into its
  cache, keeps the object there too, and does not open the segments the object names
  as replaced: they hold nothing a search reads. A writer writes it with the lock of
  the index held (`IndexBucket.write_footers`): while events are ingested at most
  once in 60 seconds (`TRAILGREP_CHUNK_FOOTERS_SECONDS`, by the time the bucket gives
  for the object, so that several machines together keep to it), and at once after a
  forced merge, a deletion and retention. The object it replaces is deleted. A
  failure to write it is no error; the next call tries again. An index of which the
  object would say something about fewer than two segments has none, an index in a
  folder has none, and an engine whose cache is turned off neither reads nor writes
  it.
- **The settings of a reader.** The numbers above were fixed in the code until 26 Dec
  2026 and are read from the environment when a process starts (`remote.SETTINGS`):
  `TRAILGREP_CHUNK_TAIL_BYTES` (256 KiB, from 64 bytes to 64 MiB),
  `TRAILGREP_CHUNK_RUN_GAP_BYTES` (64 KiB, 0 to 64 MiB), `TRAILGREP_CHUNK_RUN_BYTES`
  (16 MiB, 64 KiB to 1 GiB), `TRAILGREP_CHUNK_FETCH_THREADS` (16, 1 to 256),
  `TRAILGREP_CHUNK_REQUEST_BYTES` (1 MiB, 0 to 1 GiB),
  `TRAILGREP_CHUNK_FOOTERS_SECONDS` (60, 0 to 86,400) and
  `TRAILGREP_CHUNK_FOOTERS_SEGMENTS` (1,024, 0 to 65,535). A value that is no number
  or no size leaves the default, and one outside its range is moved to the nearest
  end.
- **Connections to the store.** Every request to a bucket opened a connection and
  closed it until 28 Dec 2026. A process now keeps a connection after an answer whose
  body was read to its end and uses it for the next request to that host
  (`trailgrep.aws.pool`, the transport of the S3 client, which Google Cloud Storage
  uses too, and of the Azure client): up to `TRAILGREP_BUCKET_IDLE_CONNECTIONS` (16, 0
  to 256; 0 keeps none) for `TRAILGREP_BUCKET_IDLE_SECONDS` (4, 0.1 to 300), and no
  connection older than `TRAILGREP_BUCKET_CONNECTION_SECONDS` (300, 1 to 86,400), all
  read at each request. A kept connection is looked at before it is used; a request that
  fails on one before an answer is sent once more when it is a `GET` or a `HEAD` and
  is left to the client's own attempts when it is a write. `docs/spec/cluster.md` has
  the row of the failure table. On Linux the system is asked, after each request on a
  kept connection, to acknowledge what arrives next at once (`TCP_QUICKACK`): a
  connection that has gone back and forth holds its acknowledgements back, and a store
  that writes the head of an answer and a short body apart then waits 40 ms for one
  (`bench/results/bucket-connections.md`). It is asked once more when the head of the
  answer has arrived, on a new connection too, which sends an acknowledgement that is
  held back all the same.
- **Retries of a request to the store.** The attempts of the clients of a bucket and
  the waits between them were constants until 28 Dec 2026: five attempts, with waits of
  at most 0.5, 1, 2 and 4 seconds. They are read from the environment when a client is
  made (`trailgrep.aws.retries`, used by the S3 client and by the Azure client):
  `TRAILGREP_BUCKET_ATTEMPTS` (5, 1 to 20), `TRAILGREP_BUCKET_RETRY_SECONDS` (0.5, 0.01
  to 60; the longest wait before the second attempt, doubled for each one after),
  `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` (20, 0.01 to 600; the longest single wait, and
  the most that is taken from a `Retry-After`), `TRAILGREP_BUCKET_REQUEST_SECONDS` (60,
  1 to 3,600; the socket timeout of one attempt) and `TRAILGREP_BUCKET_BODY_RESUMES`
  (3, 0 to 20; how often the rest of a body that broke off is asked for). A wait is
  drawn between half of its longest and the whole. What a client is given when it is
  made (`max_attempts`, `timeout`, `retries`) comes before the environment. A
  `Retry-After` that is not a number of seconds is not followed; before, `nan` was
  taken for the longest wait.
- **Which slices.** A search that needs all of several tokens asks every segment for
  one of them first: the longest, which is taken to be in the fewest chunks
  (`prune.first_of`). Only a segment that holds it is asked for the others. A search
  for an identifier of five tokens therefore reads one slice of a segment that does
  not hold it, and not five. Tokens of which any one is enough are asked for together.
  The whole index is fetched in one request instead when that is less than the slices
  with a request counted as a megabyte, and always when it is not cut: one written
  before there were slices, until `ChunkEngine.compact` writes its segment again.
- **The cache.** What was read is kept on local disk by part: the footers object,
  footer, token index (whole, or the slices that were read), chunk. A part is stored
  with a checksum and
  refused when it does not match, then read again from the bucket. The cache is
  trimmed by last use when it passes its limit
  (`TRAILGREP_CHUNK_CACHE_BYTES`, 8 GiB), and so that its disk keeps room
  (`TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES`, 256 MiB): a part that would take the disk
  under that is kept after older parts have made room, and not kept when they cannot.
  A writer that lacks room for a batch asks the cache for it (`Cache.release`). It
  holds nothing that is not in the bucket: it can be deleted at any time. The engine refuses a cache folder that another user
  can write to, since what is in it is trusted after the checksum.
  Parts are removed for the limit or for room only by a process that keeps parts in
  the folder itself (`Cache._mine`): one whose cache is off (a limit of 0) shares the
  folder with those that have it on and removes none of theirs, and no process
  removes parts from a folder it would refuse to write to.
- **One query, one look.** The query layer makes several calls for one query: the index
  names, the settings, the kinds of the fields, a search to see what can be counted and
  the search. `Engine.snapshot`, an optional method of the contract, lets the engine
  answer them from one listing; the settings are read again only when the listing shows
  another tag for them. A query on a filled cache then makes two requests: the listing
  of the index names and the listing of the index.
- **Writing.** A segment is one PUT. The writer puts what it wrote into its own cache.
  Events can be searched from any machine when `ingest` returns: a segment of new
  events is part of the index as soon as it is stored, and the commit record names it
  later (section 4.8).
- **Merges and other machines.** A merged segment is part of the index from the commit
  record that names it. A segment that the merge replaced stays in the bucket
  for a grace period (`TRAILGREP_CHUNK_GRACE_SECONDS`, 300), so that a search another
  machine began before the merge can read it. Readers leave it out as they do in a
  folder. The next `ingest` or the regular retention call deletes it when the period is
  over. A search that finds an object gone lists the index again and runs again, up to
  four times. With the period at 0 and merges that never pause, a search can lose all
  four: one did in 202 runs of
  `test_threads_ingest_delete_and_merge_while_another_searches` on 26 December 2026
  (Python reader; it was the run with nine test jobs at once, and the 200 repeats
  after it passed). A deletion of events does not wait: a commit record takes the
  segments that held them out of the index, and they are deleted before the call
  returns. It is one record for the whole deletion (section 4.6), so a search on
  another machine sees all of it or none of it, and one that was reading a segment
  that went is run again once and reads by the new record
  (`test_a_search_beside_a_deletion_is_run_again_once_and_answers`). For the record
  a deletion costs one listing, one write and one delete, once and not for every
  segment, and it costs one delete for each old segment. Until 26 Dec 2026 a
  deletion wrote a record and removed a segment for every segment it rewrote, and a
  search beside a deletion over many segments could lose all four attempts: that
  happened in 5 of 6 runs of the concurrency test with the bucket layout and the
  default grace period, and in 0 of 12 after the change. Exactly the segments that
  were taken out are deleted, a replaced one before the one that replaced it. What a
  segment says it replaced is not deleted with it: a rewrite that was never
  committed names segments that are part of the index.
- **Who may rewrite.** Merges and deletions take a lock: a file lock among the
  processes of one machine, and between machines a lease (`objstore/lease.py`): an
  object `rewrite.lease.<generation>` that names the owner and when it expires. It is
  taken with a write that only succeeds when no such object exists (`If-None-Match: *`
  on Amazon S3 and Azure, a generation precondition on Google Cloud Storage, a hard
  link in a folder), so of the machines that try in the same moment one gets it. It
  lasts 90 seconds and its holder writes it again every 30 from a thread of its own;
  a holder whose lease ran out, or was taken, writes and deletes nothing more. A
  released lease object stays until the next one is made. Any number of machines may
  ingest, merge and search. The lease keeps two writers from working at once, and it
  compares times written by different machines: their clocks have to agree to within
  five seconds. It is not what keeps the index right. A holder that was paused for
  longer than its lease can still write a segment after another machine took the
  lease; the commit record is what keeps that segment out of the index (section
  4.8).
  A store that cannot make the conditional write (a plugin store without the method)
  is used with a pause and a look back, for the lease and for the commit record,
  which is a check and not a guarantee.

What it does not do: it does not read part of a chunk. And the footers object is a help
to readers, not a manifest:

- It does not say which segments are part of the index. Every search still lists the
  index, and the listing and the commit record decide.
- It saves the request for the end of a segment, not the one for a slice of its token
  index: a search that names a word still sends, on an empty cache, one request for
  each segment in its time range.
- It lists the oldest 1,024 segments of an index that are larger than 256 KiB. A
  segment beyond those, a smaller one, and one written since the object was are read
  by their ends, one request each.
- It is written only by a machine that may write to the bucket and gets the lock of
  the index. A deployment whose machines all have read-only credentials has none, or
  an old one.
- There is none for an index in a folder, where a footer is read from the file.

### 4.8 The commit record

One object says which segments are part of an index: `commit.<number>-<identity>`,
twelve digits and the `uid` of the index (`commit.000000000007-5f3a9c0d2b7e4a18`), next
to the segments, in a folder and in a bucket (`commit.py`). Of the records that are
stored, the one with the largest number that names this index by its `uid` counts. A
record that a deleted index of the same name left is passed over, whatever its number,
and by its name alone: an index that is deleted and created again has another `uid`,
so its records have other names. A record written before 26 Dec 2026 has the number
alone (`commit.000000000007`) and is read as before; the next one written for that
index has the new kind of name. A record names every segment that is part
of the index, with its size in bytes, and the segments that are no longer part of it
and may still be stored (`removed`). Its bytes are `TGCOMMIT1` and a newline, then
JSON compressed with zlib: the number, the `uid` of the index, the segments, the
removed ones, the time and the writer. Packed with made-up segment names and sizes it
took about 17 bytes a segment: 17 KB for 1,000 segments and 170 KB for 10,000.

- **What it decides.** A segment that replaces others, which a merge, a deletion or
  retention writes, is part of the index only when the newest record names it. Until
  then nobody but its writer reads it, and the segments it would replace are read. A
  segment the record lists as removed is not read. A segment of new events replaces
  nothing: `ingest` writes it without the lock, and it is part of the index from the
  moment its receipt is stored (below).
- **Receipts.** The writer exclusively reserves
  `added.<segment>.<size in bytes>.<identity>` with `TGPENDING1` and a newline
  before the segment appears. A bucket reads the reservation tag and publishes
  with a conditional PUT of an empty body. A folder synchronizes the reservation
  to disk before renaming the segment, then truncates the marker under a lock on
  that inode. A committed receipt or record naming a missing or resized segment
  makes the index damaged. The next record names the segment and retires its
  receipt. This costs two small PUTs and a GET per segment in a conditional bucket,
  followed by a delete. Stores without conditional replacement keep the older
  protocol of exclusively creating the receipt after uploading the data.
- **Pending and cancelled uploads.** Readers can identify both by receipt length
  in the listing and exclude them from the committed snapshot without a partial
  result. Listings with pending markers are refreshed for the next independent
  search. Recovery can replace a pending marker with `TGVOID1` and a newline
  under the same condition as publication. Cleanup cancels reservations older
  than an hour and checks again before deleting abandoned data.
- **Missing receipts.** An older writer can stop between writing a segment and
  creating its receipt. A published segment can also lose its receipt. The listing
  does not say which. Such a segment is kept for
  `TRAILGREP_CHUNK_UNACKED_SECONDS`: 604,800 (seven days) when the variable is not
  set or is no number, from 3,600 to 315,360,000, read when the process starts.
  `ChunkEngine.repair` counts the ones written more than 120 seconds ago
  (`store.UNACKED_AFTER`; a younger one is being written) and takes them into the
  index or removes them when it is told to (below). A search omits them and warns
  when the gap persists through the read (section 9). Before 26 Dec 2026 such a segment was removed
  after an hour like the others, and nothing could bring its events back.
- **A receipt whose request fails.** `ingest` then writes a void receipt (`TGVOID1`
  and a newline) under the same name, with the same kind of write, so that only one
  of the two can be stored. Another machine may have committed the segment and
  deleted its receipt meanwhile. `IndexBucket._committed` checks the current
  generation. It accepts a segment of the expected size with a receipt or a
  matching commit entry, a segment the record lists as removed, or one named in
  a committed replacement. A missing segment with no such evidence leaves the
  outcome unknown. When a void receipt rules out a late acknowledgment and the
  stored segment was never committed, the call fails,
  its events are not part of the index, and the receipt that arrives late is
  refused. When the record cannot be read, or neither request got an answer, the
  call fails and says that it does not know (`EngineError.unknown`, below). A void
  receipt is the proof of the cancellation and is never dropped. One that is older
  than a segment without a receipt is kept (`store.VOID_SECONDS`), and whose segment
  is gone, is put away: its name is added to `voided.<identity>`, lines of names that
  are only ever added to, and the receipt is removed after that
  (`IndexFolder._put_away`, `IndexBucket._recorded`). `acknowledged` asks the
  receipt first and that record second, so the answer has no age at which it
  changes. A name is 54 bytes, 61 at most; no look at the index reads the record.
  Until 30 Dec 2026 the void receipt was removed after seven days and whoever asked
  later was told that it cannot be told. Before 26 Dec 2026 a void receipt that
  was stored always meant that the call had failed: a caller that sent the events
  again, as the error told it to, had them twice when a merge had taken the receipt
  in between.
- **Who writes it.** Whoever holds the lock of the index, which in a bucket is the
  lease of section 4.7: a merge, a deletion, retention, `ChunkEngine.compact`,
  `ChunkEngine.repair`, and an `ingest` call that finds the lock free and names the
  segments of new events (`IndexFolder.commit`); `create_index` writes the first one
  (`IndexFolder.start`). The record gets the number after the
  one its writer started from and is stored with a write that succeeds only when no
  object has that name: `If-None-Match: *` on Amazon S3 and Azure,
  `x-goog-if-generation-match: 0` on Google Cloud Storage, a hard link in a folder.
  The records before it are then deleted, the oldest first, so that the numbers that
  are stored have no gap. A step of a merge, a deletion or retention that changes the
  index costs one listing, one write of the record and one delete of the record
  before it, beside the segments.
- **A writer that was overtaken.** A writer whose lock or lease ended without it
  noticing finds its number taken. Its operation fails with status 409: "the index
  NAME was rewritten by another writer while this one was rewriting it: the lock or
  the lease of this one ended before it was done. Nothing of this rewrite is part of
  the index. Run it again: it starts from the index as it is now." The segments it
  wrote are removed.
- **An upload that arrives late.** The request that stores a merged segment can get no
  answer and be carried out later. No record names that segment, so it is not read,
  and whoever holds the lock removes it once it is an hour old
  (`store.STALE_SECONDS`). Before there were records such a segment replaced what it
  named: events that had been deleted since came back, and events were stored twice.
- **A record whose answer is lost.** When the write of the record gets no answer, the
  writer reads what is stored under that name. When it is its own record, the
  operation is done. When nothing is there, the operation fails with "it cannot be
  told whether the commit record NAME of the index NAME was stored (...). Run the
  operation again." What the writer wrote stays, because the record may still arrive
  and name it. A store that cannot make the conditional write is treated the same
  way: its plain write of the record used to fail the operation without that look,
  and the writer then removed a merge whose record was stored or arrived later.
- **Segments of new events.** The next record names them: at the next merge, deletion
  or retention run, at `ChunkEngine.compact`, or when an `ingest` call finds the lock
  free and the oldest such segment is old enough (`IndexFolder.seal`). How old is
  `TRAILGREP_CHUNK_SEAL_SECONDS`, from 0 to 86,400, read when the process starts.
  When it is not set, or is no number, an index in a folder and one in a bucket each
  have their own: 0 in a folder (`store.FOLDER_SEAL_SECONDS`), where the record is
  one small file and the `ingest` call that stored the events writes it when it
  finds the lock free, and 60 in a bucket (`store.DEFAULT_SEAL_SECONDS`), where
  writing it takes the lease of the index and three requests. In a folder on one
  laptop, 300 `ingest` calls of 10 events took 8.19 ms a call without the record
  and 9.03 ms with it, and 60 calls of 2,000 events 52.21 ms and 53.57 ms. Until a
  record names a segment of new events, its receipt says that it has to be there.
  In an index without receipts its loss cannot be told from its never having been
  written (section 9).
- **When `ingest` cannot tell.** After its segments and receipts are written,
  `ingest` looks whether the index is still the one they were written for. When it
  was deleted, or deleted and created again, the call fails with status 409 and its
  segments are removed. When the store does not answer that look, it is made again
  for `TRAILGREP_CHUNK_CHECK_SECONDS` (8 when not set, at most 600), with pauses
  that double from 0.05 to 1 second. After that the call fails with status 503 and
  `EngineError.unknown` set: the events are part of the index unless it was deleted
  meanwhile. `accepted` on that error counts only the events that are settled, so a
  caller that sends the others again stores them a second time when they were in
  the index. Before, the call answered `ingested`, which was wrong for an index
  that had just been created again.
- **Asking again.** An error with `unknown` set carries `pending`: a dict of plain
  values that says what was not known (`kind`: `index` for the look at the index,
  `receipt` for a receipt without an answer), the index and its `uid`, the segments,
  and `accepted` and `rejected`, which count every event the call had taken when it
  failed. `ChunkEngine.resolve(name, pending)` finds out later: True, the events
  are part of the index; False, they are not and will not be; None, it still cannot
  be told. For `index` it checks the generation and requires publication evidence
  for every segment. A different generation means False. A missing index means
  False once what the call wrote is taken back (`take_back`), and None while any of
  it is left. A segment whose write could not see what became of it (`unseen` in
  `pending`: a rename or a request that failed in an index without receipts, and
  no look after it) means False only on a proof that it never was stored
  (`IndexFolder.unwritten`): its temporary file is still in the folder, or the
  commit record its writer knew before it wrote (`record` in `pending`) is still
  the newest, which is asked by name (`_crossed`). That it is not there is no
  proof: a segment that was merged and emptied since is not there either.
  For `receipt` it tries to cancel a pending reservation and reads the record
  (`IndexBucket.acknowledged`). A live committed replacement can prove publication
  even after several merges have removed the original segment and its direct
  replacement. Recovery checks the original segment ID in each surviving chunk
  number or its recorded origins (section 4.4). Older numbers carry no such ID.
  If the last relevant row and the earlier records are gone, the outcome can
  remain unknown. The callers of `ingest` ask before they
  send anything again (`ingest.runner`, `sysindex.writer`): the runner for
  `TRAILGREP_INGEST_RESOLVE_SECONDS`, 300 when not set, from 0 to 86,400, with
  pauses that double from 0.2 to 5 seconds. Before 26 Dec 2026 they sent the batch
  again at once, and every event of it was stored twice when the first had arrived.
- **A damaged index.** A segment the record or a receipt names has to be stored, with
  the size it gives. When one is not, every search and count of the index fails, and
  so do merges, deletions and retention: "the index NAME is damaged: N of its
  segments are in its commit record or have a receipt and are not stored (ids). A
  search would answer without their events, so it is not run. Put the segments back,
  or go on without them: trailgrep engine repair --index NAME". An index that goes
  by records and has none,
  because the record was deleted or not copied, fails the same way: "its commit
  record is not stored. Without it nothing says which segments are part of the
  index, so a search is not run." So does one whose record cannot be read. `ingest`
  into such an index still works. The index is looked at twice before it is called
  damaged, since a listing can be older than the record. Before there were records
  a search answered with the segments that were left and called its count exact.
- **Going on without them.** `ChunkEngine.repair`, which is `trailgrep engine repair
  --index NAME`, writes a record of the segments that are stored and returns
  `{"index", "lost_segments", "record_rewritten", "unacknowledged",
  "unacknowledged_action"}`. The events of a lost segment are
  gone from the index. What a lost segment had replaced is not taken back into the
  index, even where it is still stored: the record does not say which segment
  replaced which. An index that lost nothing is not changed. When the record itself
  is gone or cannot be read, `repair` stops with status 409 and changes nothing:
  what is stored does not say which merges and deletions were completed, and a
  merged segment whose upload arrived late looks like one that is part of the
  index. The record is to be put back from a copy. With `without_record=True`
  (`--without-record`) the segments that are stored are taken by what they say of
  each other and a record of that is written, which can bring back events that were
  deleted and can have the events of an unfinished merge there twice.
  `unacknowledged` lists the segments with neither a receipt nor a void one
  (`{"segment", "events", "bytes"}` each). With `unacknowledged="adopt"`
  (`--unacknowledged adopt`), recovery stages filtered replacements for segments
  affected by deletion requests or retention, then publishes the survivors in
  one commit. `excluded_events` reports how many events were excluded when the
  count is nonzero. Incomplete deletion history blocks adoption. With `"drop"`
  the segments are removed. With neither option they stay as they are.
  Taking them in is right for a segment that lost its receipt. It
  stores events twice for a segment whose writer was stopped and whose caller sent
  the events again: nothing in the bucket tells the two apart.
- **The settings.** `index.json` is the one object of an index that is written again.
  Whoever changes it holds the lock, reads it with its etag, and writes it with a
  write that is done only on the object with that etag: `If-Match` on Amazon S3 and
  Azure, the generation of the object (`x-goog-if-generation-match`) on Google Cloud
  Storage, a lock of the store in a folder that is read as a bucket
  (`objstore.put_if_match`). The first settings of an index are written only when
  none are there. A request that the store carries out late, after its sender gave
  up and someone else changed the settings, is therefore refused by the store. A
  writer whose settings were changed since it read them gets status 409: "the
  settings of the index NAME were changed by another writer after this one read
  them, so this change was not written. Run it again". A store that cannot write on
  a condition is written to without one. In a folder the lock and the rename of a
  file are enough: nothing arrives late there.
- **Deleting an index in a bucket.** No request deletes `index.json`. A request to
  delete carries no condition a store honours everywhere, so one that got no answer
  and was carried out later took the settings of whatever index had the name by
  then: the index made again was gone, with its events still stored. `delete_index`
  therefore writes over the settings, with the conditional write above, 25 bytes
  that say the index is deleted (`TGGONE1`, a newline, 16 random hex digits, a
  newline; `remote.gone_mark`), and then deletes every other object under the
  prefix. A late copy of that request is refused, because the object is another one
  by then. An `index.json` of 25 bytes is no index: listings pass it over, reading
  it answers 404, and `create_index` writes the new settings over it with a write
  that is done only on that mark, so of two creations one wins. The mark stays
  until the name is used again. A deletion whose index is another one by now marks
  and removes nothing. On a store that cannot write on a condition the settings
  are deleted as before.
- **A new index and an old one.** Bucket cleanup waits for the lease and checks
  the settings again. Before deleting objects from an interrupted creation, a
  conditional write reserves the name so delayed settings cannot claim it.
  `create_index` writes the first record, which names
  no segment, before it writes the settings, and the settings say `"commits": 2`: the
  index goes by records and by receipts. With `TRAILGREP_CHUNK_RECEIPTS=0`, read when
  the process starts, a new index gets `"commits": 1` and no receipts, as indexes
  were made before. An index keeps what it was created with. An
  index that goes by records therefore always has one. An index made before 26 Dec
  2026 has no record and no such entry. It is read by what its segments say of each
  other (`replaces`), as before, until a record is first written for it: by its next
  merge, deletion or retention run, by `ChunkEngine.compact`, or when its segments
  are next named as those of new events are. From then on it is read by its newest
  record. Nothing has to be migrated.
- **What a reader pays.** A reader that is new to an index fetches the record with
  one request, side by side with `index.json`, so it adds no round trip. After that
  the record is read again only when a listing shows a newer one. A reader that
  keeps its listing (`TRAILGREP_CHUNK_LIST_SECONDS`) asks before each search, with
  two small requests side by side, whether the record of that listing is still
  stored and the next number is not. It asks by the names of the records, which
  carry the identity of the index: for an index that was deleted and created again
  the record of the listing is gone, whatever the numbers of the new one's, and the
  reader lists again. Before the names carried it, the first record of the new index
  had the name of the old one's, and the reader went on reading the deleted index
  from its cache. For an index from before there were records it
  lists the records instead, with one request. What a deletion, a retention run or a
  merge on another machine took out is therefore seen at once, and only new events
  are seen up to that many seconds late.

## 5. What each query costs

| Shape | Chunks read | Rows built |
|---|---|---|
| Rare value, one event by `_id` | Those the token index names: usually one or a few | Those that hold the needle |
| Field filter with few matches | Those that hold all its tokens | None to match; the page to answer |
| Field filter with many matches, newest 100 | Newest first, until the page is full | The page |
| Exact count of a field filter | Those that hold its tokens | None |
| Count over a time range | Only the chunks the range cuts through; the rest from the footer | None |
| Group by, distinct count, timechart over everything | All in the range, by column, in worker processes | None |
| Common word, phrase or address in `_all`, exact count | All that hold the tokens | Only the rows no single value settles; each distinct value that holds the words is tokenized once |
| A number of one or two tokens in `_all` (`443`) | All that hold it | Every row that holds the digits in no value that takes it: the slow case |
| Prefix or wildcard on a field | Those that hold the literal pieces | None when a column answers |
| Negation alone (`not errorCode:*`) | All in the range, by column | None |

## 6. The six windows

The competitor answers detection rules from a tree of pre-aggregated nodes of 1, 5, 15,
60, 360 and 1,440 minutes and reports that tree as 0.01 to 0.05% of raw. The question was
whether building the same tree gets the index to 10 to 15%.

Not by itself: the tree is detection state, not index. A rule's window of 24 hours is
answered from at most 18 nodes instead of 1,440 minute buckets, and none of that is
search index. What the tree changes is what the index is for. Rules are matched against
events while they are ingested (`detect/stream.py`) and their windows are read from the
tree (`detect/rollup.py`), so the queries that run every minute never touch the index.
The index then serves people and scheduled reports, and a coarse index (token to chunk)
is enough for that. That is how the two fit together: the tree makes the small index
affordable; the chunk engine makes it small.

Trailgrep's tree, as built:

- Six node sizes: 1, 5, 15, 60, 360 and 1,440 minutes, aligned to the Unix epoch in UTC.
  Only the 1-minute buckets are state; larger nodes are derived and dropped when a late
  event changes a minute inside them.
- A window is covered with the fewest nodes: at most 34 at its edges plus one per whole
  day. Measured: a 24-hour window in 0.55 ms from 18 nodes against 49.5 ms from 1,440
  minute buckets; a 30-day window in 3.9 ms from 47 nodes against 1,503 ms.
- The minute buckets and the ids of the events counted in them are written to
  `detect.db` and restored at start when they are at most 30 minutes old.
- Its size depends on the rules, not on the logs: one bucket per rule, group and minute
  that had a match, each with up to five sample events. A synthetic worst case (500
  rules that all match) stored 32.8 MB, of which the sample events were 83%. That is
  far more than the competitor's figure, because it keeps samples, and it is the number
  to bring down next.

Details: `docs/spec/detections.md`, section 2.

## 7. Measurements

Machine: one laptop, 14 cores, 48 GB, local SSD, macOS; Python 3.9 standard library only;
8 ingest worker processes. Every ingest and every timing ran on a quiet machine. Raw
bytes are the uncompressed source records. The figures are those of chunk format
version 2 and the code of 25 December 2026. "Format 1" is the same measurement earlier
that day, before the columns of a chunk were compressed apart. The figures with the
index in a bucket are those of 26 December 2026, with the footers object. Unless a
table says otherwise, an index was written with at most 64 chunks in a segment, the
default until 26 December 2026; "The footers object and the number of segments" below
has what 256 gave.

### Index size

| Data set | Events | Raw | Bytes an event | Index | Events | Word index | Chunks |
|---|---|---|---|---|---|---|---|
| CloudTrail (flaws.cloud) | 1,939,207 | 2.39 GB | 1232 | **9.5%** | 8.2% | 1.3% | 221 |
| Kubernetes audit | 94,287 | 92.8 MB | 984 | **4.5%** | 3.0% | 1.5% | 13 |
| Zeek DNS (MACCDC 2012) | 427,935 | 62.1 MB | 145 | **10.9%** | 7.4% | 3.5% | 54 |
| Zeek HTTP (MACCDC 2012) | 2,048,442 | 1.38 GB | 673 | **3.4%** | 2.5% | 0.9% | 257 |

The index is every byte in the index folder after merges: the events, the word index
and the footers. For comparison on the CloudTrail set: Quickwit's profiles are 57.6%
(`full`), 35.6% (`lean`), 27.8% (`compact`) and 24.1% (`slim`), and the gzip files the
set is delivered in are 10.5%. Format 1 gave 9.3%, 4.3%, 10.9% and 3.3% on the
four sets: compressing the columns apart moved the size by at most 0.2 points.
Chunks of 16,000 and 32,000 events gave the same size to within 0.05 points on 300,000
CloudTrail events with format 1, so the chunk size is not a way to a smaller index.

### Ingest

| Data set | MB a second | CPU seconds per GB |
|---|---|---|
| CloudTrail (flaws.cloud) | 13.7 | 190.4 |
| Kubernetes audit | 4.5 | 231.1 |
| Zeek DNS (MACCDC 2012) | 1.1 | 917.6 |
| Zeek HTTP (MACCDC 2012) | 2.9 | 344.6 |

CPU seconds are those of the worker processes and the merge. Quickwit's `lean` profile
took 118.3 CPU seconds per GB and ran at 40.3 MB a second on the CloudTrail set, so
the chunk engine costs about 1.6 times the CPU and is a third as fast there. The cost
is per event more than per byte: 0.13 to 0.23 ms of CPU an event on every set,
which is why the short records of Zeek DNS cost the most per GB. The Kubernetes set
and the two Zeek sets are one file each, read by one worker. Format 1 took 199.2 CPU
seconds per GB on the CloudTrail set.

### Queries

The CloudTrail index (1,939,207 events, 221 chunks, 5 segments), every search over the
whole time range of the set, with an exact total. Best of two runs in one process and
of three with 8 scan workers. Quickwit 0.9.3 with the `lean` profile holds the same
events on the same laptop, warm, best of three; it was measured once, with format 1.

| Search | Events matched | One process | 8 workers | Format 1: one process, 8 workers | Quickwit, `lean` |
|---|---|---|---|---|---|
| A word, newest 100: `CreateKeyPair` | 4,500 | 4.1 s | 895 ms | 7.8 s, 1.6 s | 62 ms |
| An address, newest 100: `5.205.62.253` | 1,321,919 | 8.6 s | 1.3 s | 12 s, 1.8 s | 46 ms |
| Two fields, newest 100: `eventName=RunInstances userIdentity.userName=backup` | 640,767 | 3.5 s | 700 ms | 9.1 s, 1.5 s | 53 ms |
| A common word, newest 100: `AccessDenied` | 120,988 | 2.5 s | 635 ms | 6.2 s, 1.1 s | 40 ms |
| A phrase, newest 100: `"not authorized to perform"` | 435,426 | 6.0 s | 1.2 s | 19 s, 3.0 s | 41 ms |
| Count of a filter: `errorCode=AccessDenied \| stats count()` | 120,988 | 892 ms | 132 ms | 4.9 s, 657 ms | 5.7 ms |
| Top 10 values of a filter: `errorCode=AccessDenied \| stats count() by eventName` | 120,988 | 1.9 s | 298 ms | 6.9 s, 994 ms | 9.9 ms |
| Count of everything: `\| stats count()` | 1,939,207 | 0.6 ms | 0.5 ms | 0.7 ms, 0.6 ms | 3.8 ms |
| Top 10 values, all events: `\| stats count() by eventName` | 1,939,207 | 2.4 s | 450 ms | 8.6 s, 2.1 s | 10 ms |
| Distinct count, all events: `\| stats dc(sourceIPAddress) by eventSource` | 1,939,207 | 3.4 s | 612 ms | 11 s, 3.0 s | 8.2 ms |
| Events per day, all events: `\| timechart span=1d count()` | 1,939,207 | 4.0 s | 673 ms | 9.6 s, 1.6 s | 7.6 ms |
| A prefix, newest 100: `eventName=Delete*` | 194 | 1.8 s | 308 ms | 5.6 s, 961 ms | 19 ms |
| One event by its `_id` | 1 | 23 ms | 22 ms | 54 ms, 50 ms | 4.1 ms |
| A word found in two events: `403` | 2 | 84 ms | 85 ms | 149 ms, 143 ms | 4.5 ms |

What the table says:

- Every count is the one Quickwit gives. The two engines agree on all fourteen.
- A search that has to look into every chunk costs 4 to 39 ms per chunk in one
  process, so 0.9 s to 8.6 s for the 221 chunks of this set, and 0.1 s to 1.3 s with
  8 workers. Quickwit answers the same searches in 5.7 ms to 62 ms from an index that
  is 3.8 times larger. That is the trade the engine makes.
- Against format 1 the same searches are 1.4 to 5.0 times faster with 8 workers
  and 1.4 to 5.5 times in one process. The count of a filter, which reads one
  column of every chunk, gained the most; the search for an address, which reads
  most of the text of every chunk, the least.
- A search the word index can narrow is fast: an `_id`, or a word that is in few
  chunks, in 22 ms to 85 ms.
- A count of everything is read from the segment footers: under a millisecond.
- The time range narrows a search to the chunks whose events are in it. This set is
  a poor test of that: 421,560 of its events are on one day. A search over that day
  took 0.4 s to 0.7 s with 8 workers.
- The slowest search measured is a single digit that is in every event (`1`): 21 s
  in one process, 3.5 s with 8 workers. A year (`2019`, 1,555,710 events) took 11 s
  and 1.6 s. With format 1 they took 27.8 s and 4.1 s, and 14.8 s and 2.4 s.

### Patterns on one field

The same index, the newest 100 events. "Before" is the code that the table above was
measured with, in which a pattern with a leading wildcard read every row (section
4.5, item 1). Best of three runs with 8 workers and one run in one process; one run
before.

| Search | Events matched | One process | 8 workers | Before, 8 workers |
|---|---|---|---|---|
| `userAgent=Boto3*` | 1,561,172 | 1.6 s | 624 ms | 728 ms |
| `userAgent=*Boto3*` | 1,625,629 | 4.1 s | 1.1 s | 45 s |
| `eventName=*Instances` | 1,347,349 | 4.4 s | 1.0 s | 48 s |
| `errorMessage=*authorized*`, first 100 events | Not counted | 17 s | 2.6 s | 35 s |

`userAgent` and `eventName` hold no long value in this set: no chunk has the key, and
every chunk is answered by column. `errorMessage` holds one in every chunk. Its rows
are told apart by column, and the query layer then checks the events it is given, so
one page does not say how many events match (section 9).

A count under the same pattern, `errorMessage=*authorized* | stats count()`, makes the
query layer read every event the engine lets through, page after page: 110 s with 8
workers for 434,488 events. It took 456 s while every page after the first was
read by one process (section 4.5).

Four of the fourteen searches were run again on the code with these changes, with 8
workers: the word search 908 ms, the count of a filter 122 ms,
the top values of all events 442 ms, the phrase 1.2 s. Each is within 8% of the table.

### With the index in a bucket

The same index copied into a stand-in for S3 (`bench/harness/s3_standin.py`) on the
same laptop, which adds 15 ms and a transfer rate of 100 MB a second to every request;
8 scan workers. "Empty cache" is a search with the cache folder removed and nothing
kept in memory. "Filled cache" is the best of three searches after it. The index has
its footers object (section 4.7), 46,364 bytes for the 5 segments.

| Search | Empty cache | Read on an empty cache | Filled cache |
|---|---|---|---|
| A word, newest 100: `CreateKeyPair` | 1.3 s | 23 requests, 195.2 MB | 929 ms |
| An IP address, newest 100: the busiest source address of the set | 1.8 s | 40 requests, 204.7 MB | 1.4 s |
| Two fields, newest 100: `eventName=RunInstances userIdentity.userName=backup` | 1.2 s | 28 requests, 196.0 MB | 780 ms |
| A common word, newest 100: `AccessDenied` | 1.1 s | 33 requests, 152.7 MB | 690 ms |
| A phrase, newest 100: `"not authorized to perform"` | 1.7 s | 33 requests, 196.5 MB | 1.2 s |
| Count of a filter: `errorCode=AccessDenied \| stats count()` | 576 ms | 33 requests, 152.7 MB | 182 ms |
| Top 10 values of a filter: `errorCode=AccessDenied \| stats count() by eventName` | 790 ms | 38 requests, 152.9 MB | 353 ms |
| Count of everything: `\| stats count()` | 113 ms | 4 requests, 50 KB | 47 ms |
| Top 10 values, all events: `\| stats count() by eventName` | 953 ms | 23 requests, 195.8 MB | 498 ms |
| Distinct count, all events: `\| stats dc(sourceIPAddress) by eventSource` | 1.1 s | 23 requests, 195.8 MB | 682 ms |
| Events per day, all events: `\| timechart span=1d count()` | 1.1 s | 18 requests, 195.6 MB | 724 ms |
| A prefix, newest 100: `eventName=Delete*` | 778 ms | 23 requests, 195.8 MB | 366 ms |
| One event by its `_id` | 191 ms | 10 requests, 1.3 MB | 81 ms |
| A word found in two events: `403` | 286 ms | 11 requests, 2.4 MB | 137 ms |

- On a filled cache each search made two listings and no read, and took 34 to
  80 ms longer than with the index in a folder. With the listings kept for five
  seconds (`TRAILGREP_CHUNK_LIST_SECONDS=5`) the search for one event took 22 ms
  and the count of everything 0.2 ms. That was before a kept listing was checked
  against the commit record. The check is two small requests side by side for each
  search (section 4.8), and the searches were not timed again with it.
- On an empty cache a search that reads every chunk downloads the chunks (195.8 MB in
  23 requests for the top values of all events) and takes 0.4 s to 0.5 s longer than
  on a filled one. A search for one event downloads 1.3 MB in 10 requests: two
  listings, `index.json`, the footers object, one slice of each of the five token
  indexes and the chunk that holds the event.
- The same searches on the same index before the footers object, one day earlier:
  each read the last 256 KiB of each of the 5 segments, which is 4 GETs and 1.26 MB
  more than now. The search for one event made 14 requests for 2.57 MB and took
  204 ms, where it now makes 10 for 1.31 MB and takes 191 ms. The count of
  everything made 8 requests (6 GETs) for 1.31 MB and took 121 ms, where it now
  makes 4 (2 GETs) for 0.05 MB and takes 113 ms. With 5 segments the times of
  the two runs are within what one run differs from the next: on an empty cache 7
  of the 14 searches took longer than the day before, by up to 51 ms, and 7 took
  less, by up to 154 ms.
- The same searches on the same index with each token index in one piece, which is
  how they were measured first: the search for one event downloaded the five token
  indexes, 33.4 MB, and took 353 ms; a search that reads every chunk downloaded
  228.0 MB. The address search is seven tokens, and every segment holds the first
  one asked for, so every segment is asked for the others: it made 27 requests with
  the indexes in one piece and 44 with slices, and makes 40 now.
- Without the added delay the filled cache cost 10 to 29 ms over the folder. In
  one process, an empty cache gave 1.3 s to 8.1 s for the searches that read every
  chunk.
- Ingest of the whole set straight into the bucket, measured on 25 December and not
  again: 12.7 MB a second, 206.8 CPU seconds per GB, 1,239 PUTs and 2,913 listings,
  and 576.2 MB sent for an index of 226.0 MB, which is 2.5 times its size, because
  a merge sends events again.

### The footers object and the number of segments

One event by its `_id` on an empty cache, before the footers object and with it, on
indexes of the same events written with other numbers of chunks in a segment
(`bench/harness/sizing.py`; 8 worker processes). 2.4 GB is the CloudTrail set, 1,939,207
events; 24 GB is ten copies of it, 19,392,070 events. "Bucket with latency" is the
stand-in that adds 15 ms to every request and sends 100 MB a second. The searches with
the object ran twice, with the same requests both times, and the time is the lower of
the two; the searches before it ran once.

| Index | Most chunks in a segment | Segments | Requests | MB fetched | Bucket with latency | Footers object |
|---|---|---|---|---|---|---|
| 24 GB | 64 | 52 | 108, now 57 | 17.1, now 3.9 | 415 ms, now 292 ms | 351,514 bytes |
| 24 GB | 256 | 11 | 26, now 16 | 4.0, now 1.3 | 219 ms, now 205 ms | 197,757 bytes |
| 2.4 GB | 2, nothing is merged | 136 | 216, now 141 | 48.0, now 24.0 | 1.08 s, now 872 ms | 160,267 bytes |
| 2.4 GB | 8 | 34 | 72, now 39 | 11.1, now 2.3 | 342 ms, now 235 ms | 79,218 bytes |
| 2.4 GB | 32 | 13 | 30, now 18 | 4.6, now 1.2 | 219 ms, now 177 ms | 50,852 bytes |
| 2.4 GB | 64 | 5 | 14, now 10 | 2.2, now 0.9 | 195 ms, now 168 ms | 33,145 bytes |
| 2.4 GB | 256 | 2 | 8, now 7 | 1.2, now 0.7 | 188 ms, now 162 ms | 25,911 bytes |

- The requests are 5 and one for each segment, where they were 4 and two for each:
  one request for the footers object stands for the ends of all segments. In the 52
  segments, 13.6 of the 17.1 MB were those ends.
- With 2 chunks in a segment the object lists 135 of the 136 segments: the last one
  is smaller than 256 KiB and comes whole in one request. 96 of the 136 token
  indexes are too small to be cut into slices and are still read whole, which is
  most of the 24.0 MB.
- With 11 segments and fewer, the times before and with the object are as close as
  two runs of one search: the two runs with the object took 205 and 212 ms for the
  11 segments, and 292 and 295 ms for the 52.
- An identifier of five tokens that is in one event: 140 requests, 18.7 MB and
  475 ms before in the 52 segments, 89 requests, 5.4 MB and 330 ms now; 50
  requests, 5.1 MB and 269 ms before in the 11 segments, 40 requests, 2.4 MB and
  240 ms now.
- A search that reads many chunks gains little. A word in 0.2% of the events, which
  is in 2,028 of the 2,434 chunks of the 24 GB index, sent 413 requests before and
  362 now in the 52 segments, and 293 and 283 in the 11. It fetches about 13 MB
  less of 1,533 MB in the 52 segments, and its times did not change by more than
  one run differs from the next.
- With a filled cache nothing changed: one event took 30 to 36 ms in the 24 GB
  index before the object and with it.
- Writing the object took 0.04 seconds for the 52 segments and changed no segment.
- 256 chunks in a segment against 64, both with the object, on the 24 GB index: 16
  requests against 57, 1.3 MB against 3.9 MB, 205 ms against 292 ms. That is why
  256 is the default. It is paid for when writing: while segments were merged each
  byte of the index was written 2 to 3 times instead of once, and merging the 24 GB
  index again from 64 to 256 took 80 seconds and wrote its 2.2 GB once more.
  Segments of more than 256 chunks were not measured.
- A small ingest job pays for the worker processes of a node, which are one for
  each processor since 26 December 2026: `trailgrep node ingest` on 6 small files
  took 2.3 s with 14 worker processes and 0.5 s with `--workers 1`.

No request went to a cloud provider. The stand-in answers from a local disk with the
same delay for every request, so these are not the timings of a real bucket. All of
it is one laptop and one data set.

The records of all of the above are `bench/results/chunk-engine.json`,
`bench/results/chunk-engine-bucket.json` and, for the last subsection,
`bench/results/chunk-engine-sizing.json` (`footers_object`).

### The native reader

Every figure above this subsection was measured with the Python reader. On 26
December 2026 the reader was written again in Rust (section 4.5) and both were timed
on the same laptop with nothing else running. The record is
`bench/results/chunk-engine-native.json`.

One chunk of 8,000 events, 12 chunks of each index, best of three passes,
milliseconds for the Python reader and for the native one:

| What is asked of the chunk | CloudTrail | Kubernetes audit | Zeek DNS | Zeek HTTP |
|---|---|---|---|---|
| A word that no event holds | 11.2 and 4.5 | 11.8 and 6.6 | 2.5 and 1.7 | 6.9 and 4.5 |
| A word that most events hold | 10.1 and 4.6 | 12.6 and 6.6 | 3.6 and 1.9 | 8.9 and 4.6 |
| A word that 2% hold, and those events | 25.9 and 8.0 | 21.8 and 8.4 | 10.9 and 2.7 | 12.8 and 5.0 |
| The values that hold a word | 9.7 and 4.5 | 12.1 and 6.7 | 3.5 and 2.4 | 8.5 and 5.1 |
| The values of one field | 2.9 and 1.7 | 13.0 and 7.2 | 2.7 and 1.3 | 2.3 and 1.8 |
| 10 events | 17.7 and 5.3 | 18.4 and 7.0 | 10.6 and 2.6 | 14.5 and 4.7 |
| Every event | 98.7 and 81.2 | 67.5 and 62.5 | 42.7 and 35.7 | 58.3 and 53.0 |

Building every event gains least: most of that time is Python making the objects of
the events, which it does for either reader.

The library runs without the interpreter lock. Threads of one process that each open
a chunk, find a common word and build 50 events got through this many chunks a
second:

| Threads | CloudTrail, Python | CloudTrail, native | Zeek DNS, Python | Zeek DNS, native |
|---|---|---|---|---|
| 1 | 92 | 211 | 78 | 323 |
| 2 | 103 | 417 | 82 | 656 |
| 4 | 122 | 830 | 85 | 1,208 |
| 8 | 115 | 1,517 | 83 | 1,882 |

Whole searches on the CloudTrail index (221 chunks) gave the same answers with both
readers and took this long, best of three:

| Search | Python, one process | Native, one process | Python, 8 workers | Native, 8 workers |
|---|---|---|---|---|
| `CreateKeyPair` | 3,692 ms | 1,252 ms | 876 ms | 374 ms |
| The busiest IP address | 7,292 ms | 1,919 ms | 1,311 ms | 554 ms |
| `eventName=RunInstances userIdentity.userName=backup` | 2,751 ms | 2,036 ms | 705 ms | 524 ms |
| `AccessDenied` | 2,398 ms | 948 ms | 613 ms | 318 ms |
| `"not authorized to perform"` | 5,671 ms | 3,436 ms | 1,189 ms | 806 ms |
| `errorCode=AccessDenied \| stats count()` | 904 ms | 662 ms | 128 ms | 108 ms |
| `errorCode=AccessDenied \| stats count() by eventName` | 2,014 ms | 1,264 ms | 296 ms | 221 ms |
| `\| stats count() by eventName` | 2,428 ms | 1,583 ms | 444 ms | 354 ms |
| `\| stats dc(sourceIPAddress) by eventSource` | 3,439 ms | 2,392 ms | 615 ms | 495 ms |
| `\| timechart span=1d count()` | 4,131 ms | 2,654 ms | 675 ms | 507 ms |
| `eventName=Delete*` | 1,646 ms | 816 ms | 301 ms | 167 ms |
| One event by its `_id` | 23 ms | 20 ms | 23 ms | 21 ms |
| `403` | 86 ms | 27 ms | 88 ms | 28 ms |

A search gains less than a chunk does, and gains nothing from threads, because the
exact check, the aggregation and the page are Python after the chunk is read. Eight
searches run in turn by the threads of one process for 20 seconds:

| Threads | Worker processes | Searches a second, Python | Native | Median search, Python | Native |
|---|---|---|---|---|---|
| 1 | 0 | 0.39 | 0.69 | 2.4 s | 1.3 s |
| 4 | 0 | 0.31 | 0.66 | 13.5 s | 5.7 s |
| 8 | 0 | 0.40 | 0.70 | 17.4 s | 11.3 s |
| 4 | 8 | 1.94 | 3.31 | 2.3 s | 1.3 s |

A thread that needs the interpreter for a moment every 5 ms was served 30 ms late
at the 95th percentile with the Python reader and 56 ms late with the native one, at
8 threads without worker processes: the searches hold the interpreter either way.

### The native writer

Every ingest figure above this subsection was measured with the Python writer. On
27 December 2026 the writer was written again in Rust (section 4.6). The figures here
were taken on 28 December 2026 with `bench/harness/chunk_writer.py`: one process
ingested the events of a set into a new index in a local folder, in batches of 8,000,
with each writer three times in turns; the fastest ingest of each is shown, in
seconds, on the laptop and in a container of the image with four CPUs. The events are
those the pipeline hands to the engine. The record is
`bench/results/chunk-writer-native.json`, with a write-up next to it.

| Set, events | Laptop: Python | Library, one thread | Up to four | Container: Python | Library, one thread | Up to four |
|---|---|---|---|---|---|---|
| CloudTrail (flaws.cloud), 40,000 | 4.05 | 3.12 | 3.01 | 3.19 | 2.15 | 2.08 |
| Kubernetes audit, 40,000 | 5.19 | 3.83 | 3.13 | 4.35 | 3.07 | 2.35 |
| Zeek DNS (MACCDC 2012), 40,000 | 3.79 | 2.50 | 2.30 | 2.84 | 1.93 | 1.62 |
| CloudTrail, generated, 40,000 | 6.83 | 4.41 | 3.82 | 5.51 | 3.52 | 2.72 |
| Okta system log, generated, 23,478 | 4.67 | 3.40 | 2.96 | 3.74 | 2.51 | 2.11 |
| GitHub audit log, generated, 33,994 | 3.35 | 2.67 | 2.17 | 2.63 | 2.00 | 1.59 |

The three indexes of a set gave the same answers, held the same chunks byte for byte
and the same number of bytes of token index. The writer alone, with the text of the
rows counted in, took 1.6 to 2.2 times less time on one thread and 2.1 to 2.9 times
less on up to four (1.6 to 2.0 and 2.0 to 3.5 in the container); it was 45% to 65%
of an ingest and is 29% to 38%. The process used 23% to 36% less CPU time with the
library on one thread.
Most of what is left of an ingest is `rows.prepare`, which is Python.

## 8. How it is tested

| What | Where | How |
|---|---|---|
| Every query form gives the reference engine's answer | `tests/engine/test_chunk_engine.py` | About 1,900 cases over tricky events (Unicode case folding, huge numbers, long values, dotted keys, dates in every spelling), both chunk formats, compared with the in-memory engine: totals, hits, aggregations, sort values |
| Rows, token index, segments, store, merges | `tests/engine/test_chunk_parts.py`, `test_chunk_tokenindex.py`, `test_chunk_codec.py` | Round trips, damaged files, limits, a fuzz of damaged directories |
| The token index in slices | `tests/engine/test_chunk_tokenindex_slices.py`, `test_chunk_slices.py` | Lookups against a model for eight shapes of index; `merge` and `remap` of cut and uncut inputs give the bytes of `build`; every damaged byte is noticed; the requests and bytes of a search for one word, for several, and for none; segments from before slices searched, merged and written again; damaged slices and damaged cache copies. Every chunk suite also runs with slices of 64 pairs, read whole and slice by slice |
| The two chunk format versions | `tests/engine/test_chunk_codec_streams.py` | Which streams each kind of read opens; chunks written by version 1 read back row for row; more than 256 groups; damage under a checksum that still matches |
| The times of rows from stored numbers | `tests/engine/test_chunk_times.py` | Twenty spellings of timestamps (fractions of one to nine digits, time zones, before 1970, beyond 64 bits, mixed, missing), in both format versions and with one and three tables: the times `_nanos` reads from the strings, or None as before |
| The short ways of a word or a phrase | `tests/engine/test_chunk_quick.py` | The pattern against the token lists on 40,000 made-up texts and at the edges of a token; values with runs of 200 and 201 letters, timestamps and letters outside ASCII taken with and without the short ways; which queries count as one clause; 23 bodies against the reference engine, in one process and with workers |
| A pattern on a field beside long values | `tests/engine/test_chunk_long.py` | 320 events with long values in two fields of some chunks, and 256 that list their long values in odd ways (an empty list, lists of lists and of objects, a string, values of exactly 255 bytes in one-byte and three-byte characters); 16 bodies, nine query forms on thirteen names and six query texts against the reference engine, in one process and with workers, both chunk formats; the rows that were built: none, except where an event's own list is not one of plain values |
| Aggregations from counts | `tests/engine/test_chunk_weighted.py` | Thirteen aggregation bodies over documents with huge numbers, two spellings of one instant and lists, against the reference over one document per event, as text; what the counts decline; the bucket limit; the engine's answers in one process and with workers |
| The three read paths agree | `tests/engine/test_chunk_fanout.py` | The same bodies in one process, with workers, and against the reference engine |
| A long walk through the pages of a search | `tests/engine/test_chunk_scroll.py` | 3,000 events in chunks whose times overlap, some at one millisecond; six bodies walked to the end in pages of 7, 60 and 500, newest and oldest first, in one process, with workers and on the reference engine: the same pages, every event once; the rows a page builds; four query texts with a filter that the query layer checks itself |
| Ids that are not stored | `tests/engine/test_chunk_ids.py` | Lookups, patterns, deletions and merges with and without stored ids |
| Clauses on `_all` answered from values | `tests/engine/test_chunk_values.py` | 39 bodies over events made to sit between "a value takes it" and "the row must be read" (two spellings of a timestamp, tokens of 320 characters, letters outside ASCII, an `_all` of the event's own, keys the engine is not sure of), and a count of the rows that were read |
| The same on real events | scratch differential run | 660 clauses made from the values of 9,000 CloudTrail, Kubernetes audit and Zeek DNS events: 0 differences |
| Paging across merges and deletions | `tests/engine/test_chunk_engine.py` | Every event exactly once, in time order, while the index changes between pages |
| Random filters from the query compiler | scratch differential run | 4,152 compiled filters with sorted pages and aggregations: 0 differences, in each format and with workers |
| The engine contract, live | the tests marked `integration` with `TRAILGREP_ENGINE=chunk` | The same suite Quickwit passes |
| The native reader against the Python one | `tests/engine/test_chunk_native.py` | Both are given the same bytes and asked the same things in the same order: every method of a chunk, on the events of the other codec tests, on random events, in both format versions and both efforts. The values, their types and their order must be the same, and so must the streams each has unpacked. Damaged chunks are read by both: nothing but an error about the chunk may come out, and what the Python reader refuses to open the library refuses too. Skipped when the library is not built |
| The same on real indexes | scratch differential run | Every method on every chunk of the four measured indexes: 544 chunks, 4,509,871 events, 59,504 comparisons, 0 differences |
| The native writer against the Python one | `tests/engine/test_chunk_native_write.py` | Both are given the same rows and arguments: the events of the other codec tests, 60 sets of random events, rows as the engine prepares them, both efforts, each compression setting, 26 values of the writer's constants, one thread and several, eight threads that write at once. The rows must come back through both readers. With the same zlib on both sides the chunk must be the one the Python writer made: the same bytes, or the same directory and the same bytes in every stream once unpacked. Rows with a value JSON does not have and rows `json.dumps` does not take go to the Python writer, and store or raise what they did before; `rows.prepare` is checked to say which rows those are. The two settings, a library without a writer, and an index ingested under each writer, which holds the same events |
| The same on real events | scratch differential run | 28 chunks of 8,000 events from six sets and the 786 encodings of the test events: the same bytes from both writers, on macOS (zlib 1.2.12 on both sides) and in a Linux container (zlib 1.2.13 in Python, the zlib the library bundles in the library) |
| The switch between the readers | `tests/engine/test_chunk_native_seam.py`, `tests/cli/test_cli_engine.py` | `off`, `auto` and `require` with and without a library; a value that is none of them; one index searched under both readers, in one process and with worker processes; an index ingested and merged under each; what `trailgrep engine show` says |
| Every chunk suite under each reader | the suites above with `TRAILGREP_CHUNK_NATIVE=off` and `=require` | The same cases, once with each reader |
| The index in a bucket | `tests/engine/test_chunk_bucket.py` | Three stand-ins without a network: a folder behind the local store, the in-memory S3 and the in-memory Azure Blob service of the store tests, which check every signature. Answers against the reference engine; the count of requests and bytes of a search; the cache wiped, damaged and over its limit; two engines on one bucket as two machines; merges under a search; the lease; damaged objects |
| The footers object | `tests/engine/test_chunk_footers.py` | The object read back as it was written, refused when damaged, and what its name says; the requests and bytes of a search on an empty cache with it; a cache that dropped the footers and a cache that keeps nothing; a segment the object does not list, an object that lists other segments, an object that is gone or damaged: the segments are read as before and the answers are the same; the object is fetched only when that is less to read; while events come in it is written once a minute, by the time of the bucket, so that a second machine holds back; a deletion and retention write it at once; a merge into one segment takes it away; replaced segments are named and not opened; an index in a folder has none |
| The sizes and the settings of a reader | `tests/engine/test_chunk_sizes.py` | New processes started with and without the variables: the defaults (8,000 events, 256 chunks, a merge at 8, the seven settings of the bucket path), values out of range brought into range, values that are no number left out; an index written with other sizes gives the same answers; with two chunks in a segment nothing is merged |
| Merging on request | `tests/cli/test_cli_engine.py` | `trailgrep engine compact` on an index of five segments: one segment after it, the same events, the table and the JSON; `--index`; the refusal for an engine that merges by itself and for `--api-url` |
| The commit record, the identity of an index and writes that fail | `tests/engine/test_chunk_faults.py` | An index made again under the same name; segments and records an earlier index left; a write that fails halfway and what it says is settled; a merge whose upload arrives late, after a deletion and after a second merge; a writer whose lease ended before it committed; a record whose answer was lost; an index that lost a segment, a segment of another size, a record that is gone or cannot be read; an index from before there were records; how soon a segment of new events is named, in a folder and in a bucket; a deletion that is one record whatever it touches, one that fails before its record and one that stops after it, and a search beside a deletion; a deletion, a change of the period and a deletion of the index that waited while the index was made again; chunk numbers made in one microsecond and a search read in pages over them; a settings write that arrives late and one made from settings that were changed since; `repair` on an index whose record is gone, refused and told to go on; an `ingest` that cannot look at the index, which says that it does not know; a segment lost before a record names it, in a bucket and in a folder whose lock was held; an upload of new events that arrives late; a receipt that is not stored, one that is stored and not answered, and one nobody can tell of; a kept listing of an index that was deleted and created again; the names of records and receipts; a request to delete an index that arrives late, the mark a deleted index leaves, an index made again over the mark and a creation that arrives late; a receipt that a seal or a merge took before its answer came; an outcome that was not known and is asked about again, for a receipt and for the look at the index; a segment with neither a receipt nor a void one, which `repair` counts, takes in or removes, a young one it leaves alone, and how long one is kept; an upload that failed, which is marked and removed after an hour |
| A tidy that fails after the events are stored | `tests/engine/test_chunk_ingest_after_publish.py`, `tests/cluster/test_cluster_ingest_after_publish.py` | A merge that fails with a full disk, no memory, a damaged chunk or a failing library; each step of the tidy; the round counted and said once, and its end said; the next round merging; a round the engine gives up by itself; a call interrupted while it tidies; the thread of a worker and an engine that was closed; a copy in another process; a credential in the error; the runner, the writer of the built-in indexes and the metered engine sending nothing again; an ingest node with and without receipts |
| Going on without lost segments | `tests/cli/test_cli_engine.py` | `trailgrep engine repair` on an index that lost nothing, on one that lost a segment and on one whose record is gone, which is refused and then done with `--without-record`: the table, the JSON and the line for each segment given up; the refusal without `--index`, for an index that does not exist, for an engine that keeps no segments and for `--api-url` |
| Every chunk suite through the bucket path | the suites above with `TRAILGREP_CHUNK_AS_BUCKET=1` | The same cases with the folder read as a bucket: with and without the grace period, and with worker processes |
| A write that replaces one object and no other | `tests/objstore/test_objstore_conditional.py`, `tests/bench/test_bench_s3_standin.py` | `put_if_match` and `read_tagged` for a folder, Amazon S3, Google Cloud Storage and Azure against the in-memory services: the header that is sent, the refusal for another object and for none, a service or a client without the condition; eight threads that add to one number lose no count; the same over HTTP against the stand-in, with a settings write that arrives late |
| A bucket over real HTTP | `tests/bench/test_bench_s3_standin.py`, the live suite | `bench/harness/s3_standin.py` serves S3's requests on the loopback address and checks the signatures; the live suite passes with the indexes in it |

## 9. Limits

- **In a bucket, only a local stand-in has been used.** The bucket path was built and
  tested against in-memory copies of S3 and Azure Blob Storage and a stand-in for S3 on
  the loopback address that adds latency. No request has been sent to a real cloud
  bucket, so timings against one are not known. The engine has never been run with a
  `gs://` address: that path is the S3 code with Google's endpoint.
- **A search for a word on an empty cache makes one request for every segment in its
  time range**, for a slice of the token index, after one request for the footers
  object (section 4.7). A segment the object does not list costs a second request,
  for its last 256 KiB: the object lists the oldest 1,024 segments that are larger
  than that, and only a writer writes it, at most once a minute while events come
  in. A chunk is fetched whole, although a search unpacks only some of its streams.
  A segment written before the token index was cut into slices is read with its
  whole index until a merge or `trailgrep engine compact` has written it again.
- **The footers object was measured on one laptop, against the local stand-in, on
  one data set** (section 7). With 11 segments or fewer its gain in time was within
  what one run differs from the next.
- **It is the default engine since 26 December 2026, and the files under `deploy/`
  for the server do not use it yet.** They start Quickwit and set
  `TRAILGREP_ENGINE=quickwit`.
- **Each `ingest` call writes at least one object and lists the index twice**, and a
  merge sends events again: the measured ingest sent 2.5 times the size of the
  index. Many small calls cost requests; batch events before they reach the engine.
- **One machine at a time merges and deletes in a bucket index**, and the lease that
  makes it so compares times written by different machines: their clocks have to
  agree to within five seconds. A writer that is killed in a merge holds the others
  off merging for up to 95 seconds. A writer that outlives its lease without
  noticing does not harm the index (section 4.8), but its merge, deletion or
  retention run fails with status 409 and has to be run again.
- **An index without receipts does not notice the loss of a segment of new events
  until a commit record names it.** That is an index created before receipts (its
  settings say `"commits": 1` or nothing) or with `TRAILGREP_CHUNK_RECEIPTS=0`. In a
  bucket the record names the segment at the next merge, deletion or retention run,
  at `trailgrep engine compact`, or `TRAILGREP_CHUNK_SEAL_SECONDS` after it was
  written (60 when the variable is not set) when an `ingest` call then finds the
  lock free. A segment that is lost before that is missing from searches without an
  error. In such an index an upload of new events that arrives after its call
  failed is read as well, so events that were sent again are there twice. A write
  that could not see what became of its segment is answered "not stored" by
  `resolve` only on one of two proofs (section 4.8): the temporary file, which a
  sweep removes after an hour and a bucket does not have, or a commit record that
  is still the newest, which the first call of a process does not know and which
  lasts until the next seal, merge or deletion. Without one the answer stays None
  for as long as the index exists, and the caller's file stays pending. An index
  keeps what it was created with; nothing switches an existing one to receipts.
- **`ingest` can fail without knowing whether its events are stored.** That is the
  error with `unknown` set (section 4.8): the store answered neither the receipt nor
  the void one, or did not answer the look at the index for
  `TRAILGREP_CHUNK_CHECK_SECONDS`. The callers ask the engine again before they
  send anything a second time (`resolve`), the ingest runner for
  `TRAILGREP_INGEST_RESOLVE_SECONDS`. Before polling, the runner checkpoints the
  token and each object's offsets in its file state. The SQLite implementation
  commits them in one transaction and an ingest node writes one part state object.
  With chunk receipts the runner also checkpoints before each publication.
  A spawned backfill worker waits for the parent to save the checkpoint and
  acknowledge it before publishing. The next run checks pending tokens before
  deciding which events to send. Losing the backing state, or using an engine
  without publication callbacks, can still cause duplicate delivery.
- **A missing receipt can make a query partial.** If the listing contains a
  segment without a receipt or commit in the requested time range, the reader checks for its
  receipt again after running the search. If it is still missing, the raw engine
  reports `partial`, `unacknowledged` and a lower bound for the hit count. The
  query executor propagates this through aggregation and paging as a partial,
  inexact result with a note. A legacy write may still be in progress. A persistent
  warning merits inspection with `trailgrep engine repair` before the default
  retention of seven days for unacknowledged segments expires.
- **Taking in segments without a receipt can store events twice.** `repair
  --unacknowledged adopt` cannot tell a segment that lost its receipt from one
  whose writer was stopped before the receipt and whose caller sent the events
  again. For the second kind the events are then there twice.
- **A deleted index leaves one object in a bucket.** `index.json` stays, 25 bytes
  that say the index is deleted, until an index of that name is created again
  (section 4.8). A copy of the bucket made with other tools carries it along, and
  it is no index there either. On a store that cannot write on a condition the
  settings are deleted, and a request to delete them that is carried out late can
  still take the settings of an index made again.
- **A delayed duplicate receipt from a legacy writer can look like damage.** A client that got no answer sends a request again, and the store can
  carry out both. When the second copy of a receipt is written after its segment was
  merged and the merged-away segment removed (300 seconds after the merge at the
  default grace period), the receipt names a segment that is not stored. Searches
  fail until `trailgrep engine repair` is run, which gives up nothing: the events
  are in the merged segment. This was not seen in a test; it follows from the rules.
- **`repair --without-record` guesses.** It takes a merged segment that is stored for
  one that is part of the index. When that segment came from a merge or a deletion
  that never completed, events that were deleted are back, or events are there
  twice. Nothing keeps a copy of the commit record: a bucket with versioning does.
- **An index that lost a segment answers nothing until someone decides.** Searches,
  merges, deletions and retention fail until the segment is put back or
  `trailgrep engine repair` gives it up. The events of a segment that was given up
  are gone, and what that segment had replaced is not taken back.
- **Existing duplicate event numbers stay unchanged.** If two older chunks already
  share a number, a page can skip a row with the same ordinal and millisecond.
  Compaction preserves those numbers. Reingesting the original events into a
  fresh index assigns distinct numbers (section 4.4).
- **Only the reader is native.** Writing a chunk, preparing an event, the token index
  and the exact check are Python. Ingest costs what it cost before, a search got 1.2
  to 3.8 times faster on the measured set and not more, and the threads of one
  process still do not add searches a second (section 7). The library was built on
  macOS for arm64 and, in the Docker image, on Linux for arm64; the test suite ran
  on the first only. The library and `native.py` have to come from the same build:
  the number the library answers `tg_abi_version` with was not raised while it was
  written, and a library that is older than the Python code can crash the process.
- **A chunk damaged on purpose can make the Python reader use a great deal of
  memory.** The checksum of a chunk catches damage by accident. A chunk that was
  changed and given a fitting checksum can name a count of two thousand million
  values, and the Python reader builds a list of that length. The native reader
  checks the counts against what the chunk holds and refuses it. Only someone who
  can write to the index can make such a chunk.
- **Ingest costs more CPU than Quickwit.** On the CloudTrail set it took 190.4 CPU
  seconds per GB against 118.3 for Quickwit's `lean` profile, and 13.7 MB a second
  against 40.3. Short records cost more per GB: 918 CPU seconds for Zeek DNS. Those
  figures are from the Python writer. The native writer took 23% to 36% of the CPU
  time off an ingest of up to 40,000 events of six sets (section 7), and six ingest
  nodes took in ten copies of the CloudTrail set 1.1 to 1.3 times as fast with it
  (`bench/results/chunk-engine-24gb-branches.md`). The CPU time of a whole set was
  not measured again, and the preparation of an event is still Python.
- **Every search opens the chunks that can hold a match.** It unpacks only the
  streams it reads, which costs 4 to 39 ms per chunk of 8,000 events in one
  process, by what the query reads. A word that is in every chunk costs that for
  every chunk, whatever it matches. Worker processes divide the time; they do not
  remove it.
- **A search for a short number that is in most events is the slowest case.** Its
  digits are in most rows, and a timestamp in the stored spelling could match it, so
  every row that holds the digits and has no value that takes the clause is read:
  21 s in one process for `1` on the CloudTrail set. A number that is in few events
  (`443`, 119 events) took 0.2 s.
- **A pattern on a field that holds long values is checked by the query layer.** The
  engine answers as Quickwit does: a string of 255 bytes or more is in no
  value column, the compiled query lets the events with one through, and the query
  layer checks every event it is given. For a page that costs seconds: 2.6 s with 8
  workers for the first page of `errorMessage=*authorized*`. Under an aggregation
  every such event is read, page by page: 110 s with 8 workers for
  `errorMessage=*authorized* | stats count()` (434,488 events).
- **A phrase over text that differs in every event** (a message with a request id in
  it) is checked once per event that holds its words: with a pattern when the text is
  ASCII, by its tokens otherwise.
- **One server plans a search.** Its worker processes are local. The chunks of one
  search are read on several machines only when the server is given search nodes
  (`docs/spec/cluster.md`), and those were run on one laptop only. Without them,
  several machines can search one bucket, each with its own cache, but one search
  is not spread over them.
- **Short records compress less.** A DNS record of 145 bytes has little to share with
  its neighbours; see the size table.
- **A segment holds at most 65,535 chunks and a chunk at most 1,048,576 events.** Merges
  stop at 256 chunks per segment by default and at 4,096 at most
  (`TRAILGREP_CHUNK_SEGMENT_CHUNKS`), far below both. Segments of more than 256
  chunks were not measured.
- **Chunk order follows the clock.** A `uid` starts with the time; a clock that jumps
  back orders new chunks before old ones in an unsorted page and in the tiebreak. No
  event is lost or repeated by that. The time field wraps in 2043.
- **Sizes were measured on four public datasets of up to 2.4 GB.** The one larger
  index that has run is ten copies of the CloudTrail set, 23.9 GB and 19,392,070
  events: the same events ten times, not a larger data set of its own. Nothing has
  run under concurrent load.
- **Aggregations keep one small object per distinct combination of the values they
  read.** A group-by on a field with millions of values uses memory in proportion.
- **The roll-up tree's stored state is not small yet**; see section 6.
- Index profiles (`full`, `lean`, `compact`, `slim`) are a label on a chunk index: every
  chunk index answers every query form. The label is kept so that billing and a move
  to another engine have something to carry.

## 10. Where the code is

| File | What it holds |
|---|---|
| `engine.py` | `ChunkEngine`: the engine contract on top of the rest |
| `rows.py` | How an event becomes a row and back; the keys the index holds for it |
| `codec.py` | The compact chunk format: the writer and the reader in Python |
| `native.py` | The reader and the writer in native code: finds and loads the library built from `native/`, gives a chunk with the interface of the one in `codec.py`, and hands the rows of a new chunk to the library |
| `reference.py` | The simple chunk and index formats that the compact ones are checked against |
| `tokenindex.py` | The token index: build, look up, merge, remap; its slices and the reader that fetches them one by one |
| `segment.py` | The segment file and its footer; the number of a chunk |
| `commit.py` | The commit record: its bytes and its name |
| `receipt.py` | The receipt of a segment of new events: its name, and the void one |
| `store.py` | The index folder: settings, listing, lock, formats; reading by the commit record, writing it, and going on without lost segments |
| `remote.py` | The index in a bucket: listing, ranged reads, the local cache, the lease, the grace period, the footers object, the settings of a reader; the commit record written only when none has its number |
| `maintain.py` | Writing segments, deletions, merges; the events in a chunk, the chunks in a segment and the number of small segments that starts a merge |
| `prune.py` | From a query to what an event must hold; the time bounds |
| `search.py` | One search: chunk selection, the read paths, the answer |
| `weighted.py` | Aggregations from distinct documents and the number of events of each |
| `fanout.py` | Worker processes for searches that read every chunk |

These are in `src/trailgrep/engine/chunk/`. The library `native.py` loads is the Rust
crate in `native/trailgrep-core/`, built by `native/build.sh` and, for the image, by
a stage of `deploy/docker/Dockerfile`; `native/README.md` has its functions and its
tests. Outside it, `src/trailgrep/engine/registry.py`
names the default engine and the order of the engines, and
`src/trailgrep/cli/commands/engine.py` holds `trailgrep engine compact` and
`trailgrep engine repair`.

## 11. What comes next

The footers object, which was first in this list, is built (section 4.7).

1. The cause of the waits between containers and the bucket. The writer and reader
   nodes ran in containers on a public Python base image on 26 December 2026, on one
   laptop (`bench/results/chunk-engine-containers.json`). In the second of two runs
   the nodes waited for the stand-in bucket about half of the time, an ingest node
   lost two leases, and seven of 40 searches on empty caches took 8 to 62 seconds;
   with the nodes as processes none of 20 did.
2. The files under `deploy/` for the server with this engine instead of Quickwit.
3. A run against a real cloud bucket; every bucket figure here is from a local
   stand-in.
4. Ranged reads of single streams from a bucket. A chunk is fetched whole today,
   because its one checksum covers all of it. With a checksum per stream, a field
   filter on an empty cache would fetch the head and one stream of each chunk.
5. Columns read as codes. A filter or a group-by still makes one value per row from a
   dictionary column; working on the distinct values and their row lists would remove
   most of what is left of a scan.
6. A way for an engine to say that it compares strings of any length. The chunk
   engine holds every value whole but answers as Quickwit does, so a pattern
   on a field with long values is still checked event by event by the query layer
   (section 9).
7. The rest of the native core. The reader is native since 26 December 2026 and
   the writer since 27 December 2026 (section 7). Three parts are left, in the order
   of what they would give. The exact check and the aggregation of a search in
   native code, or the chunks of one search read by threads: a chunk is read 13
   times faster by 8 threads than by one thread with the Python reader, and a search
   does not see it yet. The preparation of an event (`rows.prepare`), which is now
   the larger part of an ingest, and with it a way to hand rows to the library
   without writing them as JSON text first. A second compression method for the
   streams: unpacking LZMA is now most of what finding a word costs.
8. The roll-up tree without sample events in every bucket.
9. A chunk that points at the source object instead of holding the events, for sources
   whose raw files stay in the lake: the index would then be the token index alone,
   about 1% of raw, at the price of parsing the object again when a chunk is read.
