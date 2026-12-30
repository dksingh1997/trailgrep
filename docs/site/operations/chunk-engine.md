---
title: The chunk engine
description: Run the built-in chunk engine, the default, with its index near a tenth of the raw logs in a folder or in a bucket, know what it writes there, how to tune, move to and back it up, and what it cannot do yet.
order: 57
---

# The chunk engine

The chunk engine is the search engine that is part of Trailgrep, and the one a
deployment uses when no other is named. It runs inside the Trailgrep process, needs no
other service, and keeps its indexes as files in a folder or as the same files in an
object storage bucket.
It stores every event once, compressed by column, with a small index that says which
blocks of events can hold a word. On the public data sets it was measured on, that
makes the whole index 3 to 11% of the raw logs, where the Quickwit index profiles are
24 to 58%.

It fits when the size of the index decides your cost, or when you want one process
and no engine to run, and a search that takes a second or two is acceptable. Name
Quickwit, the second engine, when searches must answer in milliseconds:
[Search engines](search-engines.md) says how. One machine is enough to start;
[Run on several machines](several-machines.md) adds machines that ingest and machines
that read for searches.

## The shortest example

Set nothing. The engine is `chunk`, and its folder is `chunks` in the data directory:

```bash
trailgrep --data-dir /srv/data config show
```

The first lines of the output:

```text
SETTING                          VALUE                                FROM
data_dir                         /srv/data                            --data-dir
engine                           chunk                                default
engine_url                       /srv/data/chunks                     default
engine_index_prefix              trailgrep-                           default
```

Ingest and search work as with any engine. A folder `lake` that holds one gzip file of
39,207 CloudTrail records from a public data set:

```bash
trailgrep ingest ./lake --source aws:cloudtrail --index cloud --all-files
```

```text
Created the index cloud.
Ingested 1 file, 39207 events (39.5 MB) into cloud in 7.4 s.
```

```query
_index=cloud errorCode=AccessDenied | stats count() as events by eventName | sort -events | head 3
```

Run with `trailgrep query` and `--start all`:

```text
EVENTNAME      EVENTS
ListClusters   99
ListJobs       99
ListPipelines  91
3 rows, 7416 matched, 0 scanned, 54 ms, searched cloud
```

The index is 4.7 MB for 39.5 MB of records. The gzip file the records came in is
5.0 MB:

```bash
trailgrep index list
```

```text
NAME   EVENTS  SIZE    PROFILE  RETENTION  EARLIEST              LATEST
cloud  39207   4.7 MB  lean     -          2020-09-21T22:22:52Z  2020-10-07T21:03:30Z
```

> **Note** These commands ran on one laptop against Trailgrep's code, with the data
> directory in the working folder. The file is one of the 20 files of the public
> flaws.cloud CloudTrail data set. `--all-files` is there because the file's name is
> not one CloudTrail delivery uses.

## When to choose it

| | Chunk engine | Quickwit |
|---|---|---|
| Selected with | Nothing: it is the default. `TRAILGREP_ENGINE=chunk` names it | `TRAILGREP_ENGINE=quickwit` |
| Runs as | Part of the Trailgrep process | A separate service |
| Index lives in | A local folder, or a bucket in Amazon S3, Google Cloud Storage, Azure Blob Storage or an S3-compatible store | A folder or an S3 bucket |
| Index size, public CloudTrail set | 9.5% of raw | 57.6%, 35.6%, 27.8% or 24.1% of raw, by index profile |
| Ingest CPU, same set | 190.4 CPU seconds per GB | 118.3 CPU seconds per GB (`lean`) |
| A word search over all 1.9 million events of that set | 0.9 s with 8 worker processes, 4.1 s with none | 62 ms |
| Answers every query form on its own | Yes | Depends on the index profile |
| Distinct counts | Exact | Estimated |
| More than one machine | Ingest nodes write one index together, and search nodes read the chunks of a search for the server. Run as processes on one laptop only | Yes |
| Status | The default since 26 December 2026. New on 25 December 2026 | The second engine, with the longest test history. Kept for now as the reference the benchmarks compare this engine with, and as a stand-in for a deployment that wants a separate search service |

Two rows matter most: the search time and the status. The small index is paid for in
search time: the engine reads compressed blocks of events where Quickwit reads an
index of every field. And the engine is new: it passes the same live test suite as
Quickwit and is compared with the in-memory reference engine on every query
form, but it has run only on one laptop, on data sets of up to 2.4 GB, and with a
bucket only against stand-ins on that laptop. It is the default because it needs
nothing beside Trailgrep itself, not because it has the longest record.

## What is in the folder

```text
<data directory>/chunks/
  trailgrep-cloud/                     one folder per index: the index prefix and the name
    index.json                         settings: profile, retention, deletion requests
    lock                               held only while segments are merged or events removed
    commit.000000000007-4635232fed483d46   the commit record: which segments are part of the index
    001a2aa2e1fd6-03944e64509d.tgs     a segment: events, their index, a footer
    added.001a2aa2e1fd6-03944e64509d.1874.4635232fed483d46   the receipt of that segment, until the record names it
```

- A segment is never changed after it is written. New events are new segments; a
  merge or a deletion writes a new segment that takes the place of old ones.
- The commit record names every segment that is part of the index, with its size. A
  segment that a merge, a deletion or a retention run wrote counts from the record
  that names it. The section "The commit record" below says what that protects and
  what to do when a segment is lost.
- A segment holds chunks of about 8,000 events: ingest cuts a chunk at 8,000 events
  or 12 MB of text, and a merge joins small chunks into one of up to 12,000. Each
  chunk stores its events once, by column. After the chunks comes an index from the
  hash of every word to the chunks that hold it, and a footer with each chunk's time
  range, `_type` values and row count. A large word index is cut into slices of about
  50 KB, so that a search of a segment in a bucket fetches the slice a word is in and
  not the whole index.
- Nothing else is stored. There is no second copy of the events and no column store
  beside them.
- An event's `_id` is not stored when it follows from the file the event came from
  and its place in it, which is how ingest makes ids. It is worked out again when the
  event is read, so you never see the difference.
- The footer, every chunk and the word index carry a checksum. A damaged file is
  refused with an error that names it; it is never read as if it held fewer events.

A search finds the chunks that can match from the time range, the word index and the
`_type` lists, reads those chunks, and checks them with the query itself: by column
where the query names fields, by value where it is a bare word or an address, and row
by row for what is left. The answer is exact: the index only ever says where to look.
The design, with the reasons for each part, is in `docs/spec/chunk-engine.md` in the
repository.

### Where the folder can be

Keep the folder on a disk of the machine, or on a volume that the machine or the
container mounts as a disk of its own: a local disk, a disk of a cloud provider, a
named volume of Docker or a persistent volume of Kubernetes. The engine relies on
four things there. A file that was linked or renamed into the folder is there for
whoever opens it next. A listing of the folder names every file that was in it for
the whole of the listing. A lock on a file (`flock`) is seen by every process that
opens the file. And a file that was synced is still there after the power was lost.

A folder that is shared into a virtual machine, or mounted over a network, does not
always keep the first two:

- **A folder of the host shared into a container by Docker Desktop** (a bind mount
  such as `-v ./data:/var/lib/trailgrep` on macOS or Windows) can answer "no such
  file" for a few milliseconds for a file the same process has just put in place,
  can list the folder without files that are in it while other files are added and
  removed, and can answer "no such file or directory" for the listing of a folder
  that was removed and made again under its name. All three were met: see the
  measurement below.
- **A network folder** (NFS, SMB) can do the same, can answer with a stale handle,
  and has rules of its own for locks. The engine was never run on one.

What the engine does about it:

- **A writer looks again for its reservation.** A writer that does not find the
  reservation it has just made looks again after 1 ms, then after 2 ms, and so on
  with pauses that double up to 50 ms, for one second in all. A stale handle is
  looked at again in the same way. The looking ends at once when the reservation
  was published or cancelled by someone: then there is nothing to wait for. With
  the index in a bucket, a store that refuses the request that turns the reservation
  into the receipt, while the reservation is there and unchanged, is asked again
  for the same time.
- **A look at the index asks the files before it calls the index damaged.** A look
  that misses a segment the commit record or a receipt names asks for the segment
  by its name, and for the commit record after the one it went by. A look that is
  shown no commit record at all asks for the one the process read last and for the
  16 after it. When one of them is there, the listing left it out, and the look is
  repeated with the same pauses for the same time. After that the search fails and
  says which files the folder does not list. When none is there the index is
  damaged, and the search says so at once.
- **The receipt of a segment is removed by its name before the segment is.** The
  receipts a merge removes are those its look listed. One that the listing left out
  stood on after its segment was merged away, with no commit record that spoke for
  it. Now whoever removes a segment removes the receipt that says it is published
  first, by the name such a receipt has, whether or not it was listed.
- **`trailgrep engine repair` asks the files before it changes anything.** It is
  the command that acts on what a look finds, so it asks for more. Before it goes
  on without a segment it asks for the segment by its name, as a search does.
  Before it takes or removes segments that have no receipt it asks for the commit
  record after the one it went by: with that record not listed, the segments the
  record names look like segments without a receipt. Without a commit record it
  asks for the receipt of every segment it is about to keep without one, so that
  the proof of a cancellation that is not listed still counts. When a file is
  there that the folder does not list, the command looks again with the same
  pauses for the same time, then stops, changes nothing and names the files. A
  process that is shown no commit record and has read none has no name to ask
  for: it lists the folder again for that time before it believes the listing.
- **`trailgrep engine verify` does not pass what it did not count.** A segment
  whose receipt is there and not listed is counted: the look asks for the receipt
  by its name, as an entry below says. A segment that got its receipt while the
  folder was listed is left out of that look. The command looks again for the same
  time, and reports a segment that is still left out as unresolved, with status 1.
- **A commit record that is in place counts as written.** A commit record and the
  reservation of a receipt are written to a temporary file and linked into place.
  A temporary file that cannot be removed afterwards is left for the next sweep, and
  a link that is said to have found its name taken is looked at: when the name
  holds the file that was linked, the link took it. For a commit record, any other
  answer of the link than a plain yes, an I/O error included, has the name read. The
  record is stored when what is under the name is the record that was written, and
  another writer has the number when it is another record. When the name cannot be
  read either, the merge or the deletion fails with `it cannot be told whether the
  commit record ... was stored`, removes nothing, and is run again.
- **Nothing a commit record speaks for is removed as a leftover.** A writer removes
  what it wrote when its merge or its deletion was not committed, and when the index
  turned out to be deleted while it wrote. Before it removes a segment it reads the
  commit records that are stored. A segment that one of them names, or says is
  removed, is or was part of an index: it stays, and so does everything while the
  records cannot be read. What stays that way and is part of nothing is removed by
  the next sweep once it is an hour old.
- **A writer that takes its index for deleted says "send them again" only when it
  took its events back.** After its events are stored, an ingest call looks whether
  the index is still the one they were written for; the settings are asked for as
  the entry below says. When they are not there and the call cannot take back what
  it wrote, because a commit record names it, because its segment is no longer where
  it was written (a merge takes segments in), or because the folder does not answer,
  it does not say "send them again". It says that it does not know, with status 503,
  and the engine is asked again before anything is sent a second time. In a folder
  the call reads the commit records and removes its segment with the lock of the
  index held, so that no record can come to name the segment between the two; it
  does not wait for the lock, and removes nothing when another writer has it. A
  segment that is no longer there counts as taken back only in a folder that holds
  no commit record: where there is one, a merge may have taken the segment in.
- **In a bucket that writer deletes nothing while the index may be there.** A lock
  does not close this in a bucket, because a request can be carried out after its
  sender gave up: the one that deletes the segment, and another machine's commit
  record. So the call takes its index for deleted only from an answer that came:
  `index.json` holds the mark a deletion leaves, or the settings of another index.
  Then it removes what it wrote and says "send them again". When it is told that
  there is no `index.json`, it takes the lease of the index, without waiting for
  it, and writes that mark with a write the bucket carries out only when nothing
  has the name. Carried out, there were no settings: the index is gone. Refused,
  the settings are there, whatever the reads said: the call deletes nothing and
  says that it does not know, with status 503. It says the same when another
  machine holds the lease. A store that cannot write on a condition leaves no mark
  when an index is deleted. There the call takes the lease, reads the commit
  records and removes what none of them names, and a segment that is no longer
  there counts as taken back only when no commit record is left. That is a check
  and not a guarantee, as the lease is on such a store.
- **Asked about an index that is not there, the engine takes back before it
  answers.** `trailgrep collect`, a connection and an ingest node ask what became
  of a batch whose call did not know. When the index is not there, the engine takes
  back what that call wrote, as the two entries above say, and answers "not stored"
  only when nothing is left. Until then it answers that it does not know. That can
  last where a deleted index left a commit record behind and no mark: in a folder
  that was not removed with its index, and on a store that cannot write on a
  condition. Create the index again, or remove what is left of it, and the answer
  is "not stored".
- **A segment whose rename answers with an error is looked for.** A segment is
  written under a temporary name and renamed. When the rename answers with an error,
  the files say what happened. The segment is stored when the file that was written
  is under its name, and the call goes on. It is not stored when the temporary file
  could still be removed, and the call fails as before. When neither can be seen, a
  call into an index without receipts says that it does not know whether its events
  are stored. With receipts the reservation keeps such a segment out of the index,
  and the call fails plainly. With the index in a bucket, a segment without a
  receipt whose request failed is asked for in the same way.
- **"Not stored" is said of such a segment on a proof, and not because it is not
  there.** Asked again, the engine says "stored" when the segment is part of the
  index. It says "not stored" in two cases. In a folder, the temporary file of the
  write is still there: a rename that was carried out leaves none, and the engine
  removes the file so that nothing can be renamed later. In a folder and in a
  bucket, no commit record was written since the writer last read or wrote one: a
  segment leaves an index only by a merge, a deletion or retention, and each of
  them writes a record. The engine asks for the next record by its name before it
  believes that. Without such a proof it goes on answering that it does not know.
  "Limits" at the end of this page says what you see then.
- **"No such file" for the settings of an index is asked again before it is
  believed.** The file `index.json` is what makes a folder an index. When the
  engine is told that it is not there, or that the folder of the index or the
  folder that holds all indexes is not there, it asks again, three times in all,
  and each time it lists the folder that would hold what it asked for. It takes
  "there is no such index" only from three such answers in a row and no listing
  that shows the file. An error on one of these looks is asked again in the same
  way. A file that the last look lists and did not find is asked for once more: it
  may have been made between the question and the listing, as the settings of an
  index are when several processes create it together. When the looks have not
  settled it, the call fails and says so, and
  nothing is concluded: a search does not answer, nothing is merged, created or
  deleted, and an ingest that asks what became of a batch is told that it cannot be
  told yet, so the batch is not sent again. With the index in a bucket the settings
  object is read in the same way, with a listing of its key as the second opinion.
- **The folder of an index is listed again for as long as its settings can be
  read.** An index is deleted by removing its folder, and created again by making a
  folder of that name. The settings of an index cannot be there without its folder.
  So when the three looks above end with "there is no such folder", and the settings
  in it answer or a listing shows the folder, the folder is listed again with the
  pauses and for the time a writer looks for its reservation. After that the call
  fails with `cannot list the index` and does not say `not found`. An index that is
  not there has no settings either, and is told so without a wait.
- **The first settings of an index never replace settings.** Two processes that
  create one index at the same moment are kept apart by the lock of the folder, and
  in a bucket by the lease. The first settings do not rely on that alone. In a
  folder they are linked into place, which the folder does only when no file has
  the name; in a bucket they are written only when none are there. A creator that
  finds settings in place takes back the commit record it wrote, leaves every other
  file alone and goes on with the index that is there: its call answers as it does
  for an index that exists, and what it stores next is stored in that index.
- **In a bucket the first settings are written on the mark their creator knows.**
  A deleted index leaves a mark under the name of its settings, and the settings of
  the next index of that name are written on it. A creator that finds a commit
  record and no settings takes the record for what an unfinished creation left: it
  puts a mark of its own there, so that a late request of that creation is refused,
  and removes the record. A creator keeps the mark it found or wrote when it had
  cleared the place, and writes its settings on that one and on no other. When its
  write is refused it looks at what is there, and once more when the write on the
  mark is refused too. Settings there: it goes on with that index. A mark it does
  not know, or a look that fails: the creation starts over, as the entry after the
  next one says.
- **"No such file" for the lock of an index is asked again before it is believed.**
  The lock is a file in the folder of the index, and opening it makes it, so that
  answer says that the folder is gone. It is asked again as the settings are, three
  times in all, and believed only when the folder that holds all indexes does not
  list the folder of the index either. An error is asked again in the same way.
  When the answer stands and the settings are there all the same, the call fails
  with an error that is not "no such index", and changes nothing.
- **A creation that is overtaken starts over.** Making an index is a look, a lock,
  a first commit record and the settings, and the place can change between any two
  of them: a deletion of an index of that name ends and takes the folder away,
  another creator gets there first, the lease of this one ends. None of that is an
  error of the call. It starts again from the look, three times in all, and ends
  with the index that is there, its own or the one it found. When every start was
  overtaken, the call fails with status 503 and `was not created`, says what
  happened the last time, and nothing of it is an index: run it again.
- **The first commit record of a creator takes no number from the index.** A
  creator writes its first commit record before its settings. The record has the
  number of the newest record that is stored, and 1 when there is none. Its name
  also carries the index of this creator, so it takes the name of no other record.
  A creator that finds the settings of another one takes its record back.
- **A store that cannot write on a condition is looked at before and after the
  first settings.** None of the built-in stores is one: it is a store of your own
  without a write that is done only when nothing has the name. There the first
  settings are written as the lease of such a store is taken. The engine looks,
  writes, waits for the settle time of that lease, 0.3 seconds, and looks again.
  Each look asks as the settings are asked for, and one that fails ends the call
  with nothing written over. A creator that finds the settings of another one, at
  either look, goes on with that index. One that finds its own looks whether its
  first commit record is still stored, and stores it again when another creator
  cleared it away as a leftover. One that finds nothing after its write starts
  over: a deletion took the settings away. This leaves one index that both
  creators have, as long as neither is held up for longer than those 0.3 seconds
  between a look and the write that follows it. That is as far as the lease of such
  a store holds too. A creator that is held up for longer writes last, and its
  settings stand. The other one has been told that it made the index. From its
  next call on it works with the index that is there, and events it stored before
  that are not read any more. A request of a deletion that arrives after the second
  look takes the settings of the index that was made since. Where two machines can
  create the same index, use a store that writes on a condition.
- **A name that is listed twice is one file.** A folder can list a name twice while
  files are added and removed. A segment that was listed twice was read twice: a
  count gave 15 for 12 events and called the number exact. Now it is read once.
- **A writer knows what it wrote.** A merge or a deletion writes its new segment,
  looks at the index and writes the commit record from that look. A look that did
  not show the new segment yet gave a record without it and without the segments it
  replaced, which were then removed: the call answered, and every event of the
  merge was gone. Now the segments a writer wrote and has not committed are part
  of its look whether the listing shows them or not. The look a commit record is
  written from is also compared with the rest of what its writer knows: the commit
  record it read first or wrote last, and the segments it is about to take away. A
  look that lacks one of them is taken again, with the same pauses for the same
  time. After that the call fails with `the listing of the index ... does not show
  what this rewrite knows is stored`, no record is written and nothing is removed.
  A merge that read its segments from a listing of the index as it had been, after
  another merge of the same call had replaced them, is refused at once with `read
  segments that are not part of it any more`: committed, it put every event into
  the index a second time. Run the call again.
- **A receipt is asked for by its name.** A segment that is listed without a
  receipt is asked for its receipt, by the name that receipt has, before it is
  taken to have none. Before, a search left the events of such a segment out and
  called its answer exact, a deletion passed them over, and a sweep removed the
  segment once it was an hour old, as one that nobody had published. And a receipt
  that reads as a reservation beside its segment is read itself: a shared folder
  can give the size a file had before its last write, and a reservation and a
  receipt differ by their size alone.
- **One "no such file" for a receipt settles nothing.** A shared folder can answer
  "no such file" for a file that is there. A look asks for the receipt of a segment
  twice: once to read it, and once more before it takes the segment to have none.
  When the listing left the receipt out, the first question was answered "no such
  file" and the second found it, the segment was taken for one that was being
  written while the folder was listed, and left out without a word. Until
  31 December 2026 a search then answered without its events and called the answer
  exact, and a sweep removed the segment, once it was an hour old, together with
  its receipt: the events were gone for good. Now such a look is taken again, and
  the next one reads the receipt. When the two questions go on disagreeing, the
  look says that it is not sure: a search by it answers with `"partial": true`,
  and a sweep removes no segment as abandoned. And before a sweep removes a
  segment of new events as abandoned it asks for the receipt once more, by its
  name: a segment whose receipt is published or reserved stays.
- **Nor does a receipt that is found afterwards say when it was written.** A
  search asks once more, after it has run, for the receipt of every segment its
  look had without one. A receipt that was there by then was taken for one that a
  writer published during the search, and the segment was left out of an answer
  that was called exact. A folder that had said "no such file" two, three or four
  times for a receipt that was there, and a bucket that had said so twice, were
  answered that way until 31 December 2026: a search, a count and an aggregation
  were short of events that had been acknowledged before they began and said
  nothing, and `trailgrep engine verify` counted the index without them and said
  ok. Now a receipt that says "published" at that question has the look taken
  again and the search run again, four looks at most (`RECEIPT_LOOKS`, fixed in
  the code). The answer of a look that has the segment is whole. When the last
  look is still without it, the answer has `"partial": true` and a total that is
  not exact. `trailgrep engine verify` takes its look again in the same way and
  reports what the last look is still without as unresolved; the figures of an
  index name such segments in `num_unacknowledged_splits` beside the figures of
  the rest. A deletion that every look leaves such a segment out of fails with
  status 503, deletes nothing and says to run it again: it would have passed over
  the events and said that it was done. `trailgrep engine move` does not copy
  from an answer that says it is not whole, and reports the index as failed.
  Three things stay as they were. An index
  whose segments all have a receipt is not asked anything more. A segment that
  still has no receipt, or whose look was not sure, gives `"partial": true` after
  one search. And a segment whose receipt is a cancellation by then is left out
  of an answer that is exact.
- **A segment is removed as abandoned only after the name of its receipt is
  taken.** The question a sweep asks before it removes a segment of new events
  that is an hour old, and `trailgrep engine repair --unacknowledged drop` before
  it removes one, can be answered "no such file" like those before it. Until
  31 December 2026 a published segment was then removed, and its events were gone
  for good. Now both write a void receipt under the name of the receipt, with a
  write that succeeds only when nothing has that name. A segment whose receipt
  is stored, published or reserved, stays, whatever the store answers about it;
  one that has none is cancelled first and removed after, so a writer that
  publishes late is told that its batch was cancelled. A store that cannot write
  on that condition (none of the built-in ones) is asked for the receipt as
  before.
- **A sweep removes nothing as abandoned while a newer commit record is stored.**
  A segment that was written in the place of others and that no commit record names
  is removed once it is an hour old. A sweep whose listing left out the newest
  commit record took the segment that record names for such a leftover. Now it asks
  for the record after the one it went by, by its name, before it removes one.
- **No look goes by a commit record that is not the newest.** A commit writes its
  record and then removes the one before it. That removal can fail, and the writer
  can be stopped between the two: both records are then stored until the next
  commit or sweep. An engine whose listing left the newer one out went by the older
  one, and nothing in that look was odd: by the older record the segment of a merge
  is a rewrite nobody committed, and what it replaced is gone with its receipts.
  Until 30 December 2026 a search then answered with no event of an index that
  held them all and called that exact, `trailgrep engine verify` counted no event
  and reported nothing, and a deletion that found nothing to delete said it was
  done. Now every look asks, by their names, for the record after the one it went
  by and for that record itself. When the next one is stored the look is taken
  again: at once the first time, which is what a commit made during the look
  needs, and then with the pauses and for the time a writer looks for its
  reservation (`TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS`). After that the call fails
  with `does not list ... of the files that are stored in it` and names the record;
  nothing is changed. A search, `trailgrep engine verify`, `trailgrep engine
  repair`, a merge, a deletion and a sweep end that way alike. An engine that stays
  also does not go back below a record it has read: shown a lower number, it asks
  for the record it read and the 16 after it by their names, and fails the same
  way when one is stored. When none is, the index was put back from a copy or
  repaired after it lost its record, and it is read as it is.

The last five hold for an index in a bucket as well, whose listing can show an
object late or as it was a moment before: there the receipt, the commit record and
the size of a segment its writer has just stored are asked for by their keys or
known from the write. The listing of a bucket gives a size with every key. A key
that is listed twice with the same size is one object. With two sizes the listing
shows the object as it is and as it was, and does not say which is which: neither
is taken. The index is listed once more, and when the second listing does the same
the call fails with `names ... twice, with different sizes` and changes nothing. A
search, a merge, a deletion and `trailgrep engine verify` end that way; an ingest
whose events were stored before the listing went wrong says that it could not
find out what became of them. Until 30 December 2026 the size that came last was
taken: a segment was read by a size it does not have, and the search failed with
`gave ... bytes` although the next listing was right. A key that is listed twice
with one size and two times is one object as well, as old as the later time says:
nothing that is removed by its age is removed sooner for the earlier one.

After its listing, the look at an index in a bucket does what the look at an index
in a folder does, with the objects asked for by their keys:

- **A segment that the listing does not show is asked for before the index is
  called damaged.** So is the commit record after the one the look went by, and,
  when no commit record is listed, the one this engine read last and the 16 after
  it. When one of them is there, the listing is behind: the index is listed again
  with the same pauses for the same time, and after that the call fails with `the
  listing of the index ... does not name ... of the objects that are stored in it`
  and names them. When none is there the index is damaged, and the call says so
  after its second listing. Until 30 December 2026 two listings that agreed were
  believed: a search failed with `the index ... is damaged` and named `trailgrep
  engine repair` as the way out, with every object in its place.
- **A look that a commit crossed is taken again.** A commit names the segments of
  new events in its record and then removes their receipts. A look that listed the
  index before the commit and asked for a receipt after it holds a published
  segment as one without a receipt. So for a segment without a receipt the look
  asks whether the commit record it went by is still the newest: for the record
  after it, and for that record itself, by their keys. When it is not, the look is
  taken again, eight times at most. The last look says that it is not sure: a
  search by it answers with `"partial": true` and a total that is not exact,
  `trailgrep engine verify` reports the segment as unresolved, `trailgrep engine
  repair` stops, names the commit record that is not listed and changes nothing,
  and a sweep removes no segment as abandoned. Until 30 December 2026 only a
  folder did this. In a bucket, when the listing of the searching machine left out
  the receipt of a segment and another machine named that segment in a commit
  record during the look, the search answered without the events of the segment,
  which had been stored and acknowledged before it began, and called the answer
  exact; `trailgrep engine verify` counted the index without them and said ok; and
  `trailgrep engine repair --unacknowledged drop`, with the newest commit record
  not listed, removed a segment that record names.
- **A reservation that is listed and not there is not taken at its word.** A
  receipt that the listing shows as a reservation is read by its key. When it is
  not there, a commit took it: the index is listed once more, and a receipt that
  is still listed and still not there is left out, so that its segment is asked
  about as one without a receipt. Before, it was kept as a reservation, and the
  segment was left out of the answer as one that is still being written.
- **`trailgrep engine repair` asks as it does in a folder.** Before it goes on
  without a segment, before it takes or removes segments without a receipt, and,
  without a commit record, before it keeps a segment whose cancellation the listing
  may have left out. Until 30 December 2026 `--without-record` took such a
  cancelled batch into the index beside the batch that was sent again in its place.
- **A commit record is not written over.** On a store that cannot write an object
  only when none is there (none of the built-in ones), the writer of a commit
  record looked at a listing for a record with its number and then wrote. A listing
  that did not show the record of another machine yet had that record written
  over, and what only it named was part of nothing. Now the name of the record is
  asked for by itself as well, which is still a check and not a guarantee.

`trailgrep engine verify` looks again in a bucket, as it does in a folder, for a
segment whose receipt is there when it is asked for after the look, four looks
at most. Until 31 December 2026 it took such a segment for one that was published
after the command began, and said ok without it.

`TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS` sets the time for the first two, for the
folder of an index that is listed again, for the two commands, for the look a
commit record is written from and for a bucket that is listed again, from 0 to 60
seconds. With `0` a writer looks once,
a look at the index is taken twice, which is what they did before, a folder is
asked for three times and no longer, and a commit record is written from the first
look that holds what its writer knows or not at all.

Until 30 December 2026 `trailgrep engine repair` went by one listing. In a folder
that left out a segment it gave the segment up, and the events were gone from an
index that had lost nothing. With the newest commit record left out,
`--unacknowledged drop` removed the segments that record names. `trailgrep engine
verify` counted an index without a segment whose receipt was left out, and said ok.
These were found by tests that hide the files from the listing, and were not seen
to happen. A search left such a segment out in the same way and did not say so,
until a look began to ask for the receipt by its name.

`TRAILGREP_CHUNK_SETTINGS_LOOKS` sets how many times the settings are asked for,
from 2 to 20; it is 3 when the variable is not set. `TRAILGREP_CHUNK_SETTINGS_PAUSE`
sets how long the engine waits before it asks again after an answer that settled
nothing, from 0 to 5 seconds; it is 0.05 seconds when the variable is not set.
Answers that agree follow each other at once, so asking for an index that is not
there costs a few calls and no wait. Both are read when a process starts. The first
also says how many times the lock of an index is asked for, and how many times a
creation that is overtaken starts.

Until 30 December 2026 the writer looked once. It took the answer to mean that its
publication had been cancelled, asked the engine what had become of it, and that
question cancels a publication nobody finishes. The ingest call failed with
`publication of segment ... was cancelled during recovery` although nothing but the
call itself had cancelled it. The events were not stored, and sending them again
stored them once, so nothing was lost or doubled: a call failed that should not
have. An eight-hour test with its index on such a shared folder ended that way after
eleven minutes. A search whose look missed a segment twice in a row failed with
`the index ... is damaged` although every file was there, and the next search
answered. And a merge whose look had not listed the receipt of a segment removed
the segment and left the receipt: from then on every search of the index ended with
`the index ... is damaged`, and no merge ran any more, although every event was
stored in the merged segment. A merge whose commit record was in place, and whose
temporary file could not be removed, would have ended the same way: that was found
by reading and is closed, and was not seen to happen. And a search of an index that
had been deleted and created again failed with `index ... not found`, once in a run
that made the index again six times, although the index was there: the listing of
its new folder had answered that there was no such folder.

Three more were found the same day by tests that make one call of the folder
misbehave once, and were not seen to happen either. A commit record whose link was
carried out and answered with an I/O error was taken for unwritten, and the merge
removed the segment the record names, as above. A writer that was told once that the
settings of its index were not there took the index for deleted and removed the
segment it had just stored, which another writer had named in the commit record a
moment before. And in an index without receipts, a segment whose rename was carried
out and answered with an error was reported as not written: the batch was sent again
and its events were there twice.

Two more were found in a bucket, by tests that let a second machine act between two
requests of the writer, and were not seen to happen. A writer that was told that the
settings were not there deleted its segment after the other machine had named it in
a commit record, and every search of the index failed with `the index ... is
damaged` until `trailgrep engine repair` was run. And a segment that two merges of
the other machine had taken in and removed counted as taken back, because a request
to delete does not say whether the object was there: the batch was sent again and
its events were there twice. Until then, too, the engine never answered "not stored"
about a write into an index without receipts that could not see what became of its
segment, and that batch stayed pending for as long as the index was there.

Until 30 December 2026 one "no such file" for `index.json` was also taken as it
came, as "there is no such index" or as "the index is empty". A search of an index
with stored events answered that it holds none and called the count exact. An
ingest that asked what had become of a batch was told that the batch is not stored,
and stored it a second time. A merge, and a deletion, wrote a commit record for no
index and removed the segments: every later search ended with `the index ... is
damaged`, after the ingest call that set the merge off had answered. A deletion
answered that it was done with the events still there. One I/O error on a look at
`index.json` left the index out of a search over a pattern such as `_index=a*`,
which called its count exact, and made `delete_index` answer without deleting
anything; two in a row made `create_index` create the index again over itself,
empty. In a bucket one "not there" for the settings object did the same to the
question about a batch and to `delete_index`. All of this was found by tests that
give one wrong answer at each look in turn. It was not seen on a real disk.

Until 30 December 2026 the first settings of an index in a folder were also written
over whatever had the name, and a creator removed the commit records it found before
it wrote them. On a local disk the lock keeps two creators apart, and nothing
followed. Where the second one did not see the lock of the first (a folder that two
machines mount), or held a lease the first one still counted as its own, the index
ended with the identity of the creator that wrote last. An event the other one had
stored and confirmed was no longer found, or the index had settings and no commit
record and every search ended with `the index ... is damaged`. In a bucket the
creator that came second was also told `created by another writer at the same
moment`, an error for something it could not have avoided. And a merge, a repair, a
change of retention and a deletion of events answered "no such index" when only the
lock file was said not to be there. This was found by tests that put the second
creator between the steps of the first. It was not seen on a real deployment.

Six more were closed the same day. They were found by tests that put a second
creator, the end of a deletion or one wrong answer between two steps of a creation,
and none was seen on a real deployment. A creation that met the end of a deletion
of the same name failed with `index ... not found`. One whose lease ended, or that
found the settings of another creator while it cleared the place, failed with `was
rewritten by another writer`. The first commit record of a creator had the number
after the newest one: the record of a creator that came too late stood for a moment
with the next number of the index of the other one, a commit at that moment took
the number after it, and a reader that asks for the record after the one it has
would have taken the older one for the newest. In a bucket a creator whose commit
record had been cleared away by another one wrote its settings on the mark that was
to keep them out, and the index had settings and no commit record. One whose write
was refused by a mark it had not seen, or that could not read what had refused it,
answered as for an index that exists when there was none; an index of that name
that had been deleted before was all it took. On a store that cannot write on a
condition the one look before the first settings was taken for "nothing there" when
it failed, and nothing looked after the write. And one "no such file" for the lock
of an index was believed as it came.

The last four changes of the list were made after tests that change what a folder
or a bucket lists: one listing that shows a name twice, does not show a segment or a
commit record that was written a moment before, leaves out a receipt, or gives a
receipt as it was before it was published. None of that was met in the runs below,
which did not look for it: a merge whose record misses its own segment ends without
an error, and the events are gone from the searches that follow.

Measured on 30 December 2026 on one laptop with Docker Desktop on macOS, with
writers and readers that call one index without a pause. Before the changes, with
the index in a shared folder of the host: the 1,498th publication failed after 15
seconds with the cancellation above. In 170 seconds 17,240 searches answered and two
failed for a segment that was not listed. And in two runs of four and five minutes
the index was called damaged for good, after 97 and after 23 seconds, by a receipt
that had outlived its segment. With the index on the container's own disk, 16,801
publications in 90 seconds met none of it.

With the first change alone, 400 seconds in the shared folder with the index made
again every minute had 18,244 publications and 131,051 searches and no failure. No
writer had to look twice for its reservation in any run after the first: that the
second look works is shown by the tests, which hide the reservation themselves.

With the changes but the last two, 300 seconds there on one index: 5,549
publications, none failed, and a search at the end found every event the ingests
had confirmed. Six looks at the index waited for a segment the folder had not
listed, 77 ms at most. 25,806 searches answered and one failed, with `its commit
record is not stored`: the listing had shown no commit record twice in a row. With
the look for the record by its name, 300 seconds on one index had 8,351
publications and 38,380 searches and no failure. 400 seconds with the index made
again every minute had 10,095 publications, none failed, and 47,809 searches
answered and one failed, with `index ... not found`, right after the index had been
made again.

With every change, three runs there had no failed publication and no failed
search. In 400 seconds with the index made again every minute: 14,487 publications
and 67,278 searches, and 22 looks that waited for the folder, 218 ms at most. In 300
seconds on one index: 7,184 publications and 32,967 searches, and 10 looks that
waited, 53 ms at most. And in 300 seconds with the index made again every ten
seconds, 28 times: 9,270 publications and 44,027 searches. Twice in that run the
folder of the index that had just been made again was said not to be there while
its settings answered; it was listed again, after 31 ms at most, and the search went
on.

On the container's own disk, 7,093 publications and 470,385 searches in 90 seconds,
and later 2,212 and 174,444 in 60 seconds, had no failure.

For anything beyond trying Trailgrep out, give the data directory a volume
(`docker volume create`, or a named volume in a Compose file) and not a folder of
the host, or keep the index in a bucket.

## Keep the index in a bucket

Give the engine a bucket address in place of a folder: `s3://bucket/prefix`,
`gs://bucket/prefix` or `az://container/prefix`. The prefix can be left out.

```bash
export TRAILGREP_ENGINE_URL=s3://logs-lake/trailgrep
trailgrep --data-dir /srv/data config show
```

```text
SETTING                          VALUE                                FROM
data_dir                         /srv/data                            --data-dir
engine                           chunk                                default
engine_url                       s3://logs-lake/trailgrep             TRAILGREP_ENGINE_URL
engine_index_prefix              trailgrep-                           default
```

The same ingest and the same query as in the shortest example then write to and read
from the bucket:

```bash
trailgrep ingest ./lake --source aws:cloudtrail --index cloud --all-files
```

```text
Created the index cloud.
Ingested 1 file, 39207 events (39.5 MB) into cloud in 8.6 s.
```

```bash
trailgrep engine show
```

```text
provider      chunk
address       s3://logs-lake/trailgrep
answers       yes
index prefix  trailgrep-
chunk reader  native (the library written in Rust)
chunk writer  native (the library written in Rust)
indexes       1
events        39207

INDEX  EVENTS  PROFILE
cloud  39207   lean
```

> **Note** This ran against a stand-in for S3 on the same laptop
> (`bench/harness/s3_standin.py` in the repository, selected with
> `TRAILGREP_S3_ENDPOINT`), with the example keys of the AWS documentation. Trailgrep
> has not been run against a bucket of a cloud provider; see the limits.

The bucket is reached the way [object storage](../ingestion/storage/index.md) is for
ingest, with the same credentials and settings: the AWS credential chain and
`TRAILGREP_S3_REGION` for Amazon S3, `TRAILGREP_S3_ENDPOINT` for an
[S3-compatible store](../ingestion/storage/s3-compatible.md), an HMAC key for
[Google Cloud Storage](../ingestion/storage/google-cloud-storage.md), and the account
name with a key or SAS token for
[Azure Blob Storage](../ingestion/storage/azure-blob-storage.md). Credentials are never
part of the address.

What the engine needs in the bucket, under its prefix:

| To | It must be allowed to |
|---|---|
| Search | List objects and read them |
| Ingest, merge, delete events, apply retention | List, read, write and delete objects |

A machine that only searches can run with read-only credentials: a search writes
nothing to the bucket.

### What is in the bucket

The objects are the files of the folder, under the same names:

```text
s3://logs-lake/trailgrep/
  trailgrep-cloud/index.json                         settings
  trailgrep-cloud/commit.000000000007-4635232fed483d46   the commit record
  trailgrep-cloud/001a2abbc8413-ce6a41bc361c.tgs     a segment
  trailgrep-cloud/added.001a2abbc8413-ce6a41bc361c.1874.4635232fed483d46   its receipt
  trailgrep-cloud/footers.52-17ccc9f5.tgf            the footers of the segments, in one object
  trailgrep-cloud/rewrite.lease.0000000042           who merges or removes events right now, or did last
```

A folder copied into a bucket is an index there, and a bucket prefix copied to a disk
is a folder index. Copy everything under the index, the `commit.` object included: an
index that is copied without its commit record is not read. There is no other state:
no metadata service and no local file that the index depends on.

The footers object is a copy and nothing depends on it. It holds the footer of every
segment that is larger than the end a reader asks for, and where the slices of its
word index are, so that a machine that has read nothing fetches them with one request.
Its name says how many segments it lists and carries a checksum of their names, so a
reader sees from the listing whether it is the one it already has. A writer writes it
again when the segments change, at most once a minute while events come in, and at
once after a deletion, a retention run or `trailgrep engine compact`. An index with
one segment has none, and neither has an index in a folder. Delete it and searches
give the same answers with more requests.

### The cache

The engine keeps what it has read from the bucket on local disk, so that a second
search does not ask for it again: the footers object, the footer of each segment, the
slices of its word index, and the chunks, each as one file. Every part is stored with
a checksum and read
again from the bucket when it does not match. The cache holds nothing that is not in
the bucket, so you can delete it at any time, and a machine that starts with none
works.

- It is a folder under the system's temporary files unless you set
  `TRAILGREP_CHUNK_CACHE_DIR`. Put it on a local SSD.
- It is trimmed, least recently used first, when it passes `TRAILGREP_CHUNK_CACHE_BYTES`
  (8 GiB when not set; `0` turns the cache off).
- It leaves `TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES` of its disk free (256 MiB when not
  set). On a disk that is smaller than the cache may be, the parts used longest ago
  make room for new ones, and an ingest node that is short of room for its next batch
  takes it from the cache.
- Processes of one user that read the same bucket share the folder, unless each is
  given a `TRAILGREP_CHUNK_CACHE_DIR` of its own. One that has its cache off keeps
  nothing there and removes nothing: an ingest node started with
  `TRAILGREP_CHUNK_CACHE_BYTES=0` that is short of disk waits for room, and what a
  search node on the same machine has read stays. Parts are also never removed from a
  folder that belongs to another user or that others can write to.
- Keep it off memory. A cache folder on a disk that is held in memory (a Docker
  `tmpfs` mount, a Kubernetes `emptyDir` with `medium: Memory`) counts against the
  memory limit of the container, and the kernel cannot give those pages back. A node
  whose limit is not well above the size of that disk is killed for its memory when
  the cache fills. If the cache has to be in memory, give the node the size of the
  disk and, on top of it, the memory it needs to work.
- Size it to hold what you search often. With room for the index of the time range
  you search, about 10% of the raw logs of that range, a repeated search reads nothing
  from the bucket but two listings.
- The engine refuses to start with a cache folder that another user can write to.

### What a search asks of the bucket

1. One listing of the index names and one listing of the index, and after it two
   small requests by key, sent side by side: for the commit record after the one the
   listing shows as the newest, and for that record. A listing can leave the newest
   record out, and the search would answer by the one before it. That is all a
   search asks when everything it reads is in the cache.
2. For an index this process has not read before, its settings and its commit record:
   two requests, sent side by side. They are read again only when a listing shows
   that they changed.
3. For the segments it has not seen, their footers. One request fetches the footers
   object, which holds them all, when that is less to read than the ends of those
   segments. A segment the object does not list, one written since or a small one, is
   asked for its last 256 KiB in one request: the footer is in it, and a small segment
   is in it whole.
4. Of the word index of each segment in the time range, the slice a word of the
   search is in, one request each, side by side. A search for several words that all
   have to be there asks for the longest word first, and for the others only in the
   segments that hold it.
5. The chunks that the word index and the time range leave. Chunks that lie next to
   each other come in one request, 16 requests at a time.

A search that counts or aggregates fetches all its chunks before it reads them. A
search for a page of events fetches the chunks that can be on the page, and reads
ahead when you page on. A count of everything in a time range reads no chunk: the
footers hold the counts.

A server keeps what it knows about an index between searches, so on a filled cache it
asks for the two listings and the two keys alone. A `trailgrep query` command is a new process each
time: for the query of the shortest example it asked for three listings and the
settings object on a filled cache, 8 KB in all. That was measured before there were
commit records. A new process now asks for the commit record as well, one request
more.

To save the two listings as well, set `TRAILGREP_CHUNK_LIST_SECONDS`: a listing is
then used again for that many seconds. Before each search the engine asks the bucket,
with two small requests sent side by side, whether the commit record of that listing
is still the newest one. When it is not, the index is listed again. A deletion, a
retention run or a merge on another machine is therefore seen at once. So is an index
that was deleted and created again: the name of a record carries the identity of its
index, and the records of the new index have other names. Only new events
that another process ingested are found up to that many seconds later; events this
process ingested itself are found at once.

### When the store does not answer

A request to the bucket is sent again when its connection failed or it ran out of
time, and when the store answered that it is busy or broken (status 429, 500, 502, 503
or 504). Any other answer fails the call at once. A request is sent 5 times in all.
Before each new attempt the process waits: at most half a second before the second
one and twice as long each time after that, never more than 20 seconds, and each wait
is drawn between half of that and the whole of it. A write is sent whole again.

Five settings hold these numbers: `TRAILGREP_BUCKET_ATTEMPTS`,
`TRAILGREP_BUCKET_RETRY_SECONDS`, `TRAILGREP_BUCKET_RETRY_MAX_SECONDS`,
`TRAILGREP_BUCKET_REQUEST_SECONDS` and `TRAILGREP_BUCKET_BODY_RESUMES`. The table
under "Settings" says what each one is. They are the same for Amazon S3, Google Cloud
Storage and Azure Blob Storage, and for the buckets a connection reads. Until
28 December 2026 they were fixed.

What the waits of one call add up to says how long the store may be away:

| `TRAILGREP_BUCKET_ATTEMPTS` | The waits add up to at least | And at most |
|---|---|---|
| `5` | 3.75 seconds | 7.5 seconds |
| `6` | 7.75 seconds | 15.5 seconds |
| `7` | 15.75 seconds | 31.5 seconds |
| `8` | 25.75 seconds | 51.5 seconds |
| `9` | 35.75 seconds | 71.5 seconds |
| `10` | 45.75 seconds | 91.5 seconds |

A store that refuses connections, as one does that restarts, fails no call when it is
back within the first number and then stays. One that is away for longer than the
second number fails every search and every ingest call that was under way. In between
it is chance, and so it is when the store goes away a second time before the last
attempt of a call.

This was played against the stand-in for S3, with a store that is killed and started
again later (`bench/results/bucket-retries.md`). Away for 5 seconds, the client as it
comes gave up 11 of 18,116 reads and 9 of 8,635 writes, and none with six attempts.
Away for 20 seconds, it gave up 57 reads and 36 writes as it comes, and none of 56,384
reads and 28,095 writes with eight attempts. When the store came back for 10 seconds
only and went away again, 2 of 13,013 reads gave up with eight attempts. With any of
the settings, no read returned other bytes than its object holds and no write that was
acknowledged was lost. Six ingest nodes and three search nodes on 24 GB, each with
`TRAILGREP_BUCKET_ATTEMPTS=8`, had their store killed for 20 seconds four times while
they ingested and were searched: none of 2,386 answers was an error, and every event
was in the index once. A search that met the store away took 21 to 26 seconds.

More attempts have a price. A call that cannot succeed says so later: after 25.75 to
51.5 seconds of waits with 8 attempts, where it said so after 3.75 to 7.5. Keep what
the waits add up to, with the time of one attempt on top, below
`TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT` (120 seconds), after which a server gives the
chunks of a search node to the others.

`TRAILGREP_BUCKET_REQUEST_SECONDS` is how long one attempt waits for the store, 60
seconds. A store that is frozen answers nothing and refuses nothing: every request
waits for it, and none fails while the store is back within that time. A request that
the store had taken and not answered when it vanished waits that long before it is
sent again: in a replay the slowest read of such a store took 60 seconds, and 33 with
`TRAILGREP_BUCKET_REQUEST_SECONDS=10`, and one search of the fleet above took 71
seconds. Do not make the number smaller than the largest object takes to upload: an
object that is written from memory has to leave within it as a whole.

### More than one machine

- Any number of machines can ingest into and search one bucket, each with its own
  cache. An event can be searched from every machine when `ingest` returns.
- A merge writes a new segment, which counts from the commit record that names it,
  and leaves the ones it replaced in the bucket for
  `TRAILGREP_CHUNK_GRACE_SECONDS` (300 when not set), so that a search another machine
  started before the merge can finish. They are deleted by the next ingest into the
  index or by the hourly retention run. During that time the bucket holds more than
  the index.
- A search that finds a segment gone lists the index again and runs again, up to four
  times. With the period set to `0` and merges that never pause, a search can lose all
  four times and fail with `the segment ... is gone`: one search did in 202 runs of the
  test that merges, deletes and searches at once. Keep the period longer than the
  longest search.
- A deletion of events does not wait: the objects that held them are deleted before
  the request returns, and every other machine leaves them out from its next search
  on, also one that keeps its listing. The whole deletion is one commit record, so
  a search on another machine sees all of it or none of it. A search that was
  reading one of those objects is run again once and reads by the new record.
- One machine at a time merges or removes events in an index. The engine takes a
  lease before it rewrites segments: an object (`rewrite.lease.<number>`) written with
  a write that succeeds for one writer only, good for 90 seconds and written again
  every 30 by its holder. The lease of a machine that died ends by itself.
- A machine that was held up for longer than its lease cannot put what it wrote into
  the index. Its commit record is refused, because another machine wrote one
  meanwhile, and its merge, deletion or retention run fails. Run again, it starts
  from the index as it is now. The section "The commit record" below has the message.
- A merge that fails does not fail the request that set it off. The events of the
  request are stored before the index is tidied, so the request answers with what it
  stored and nothing is sent again. The failed round is counted in
  `trailgrep_writer_maintenance_failures_total` and said once in the log, and the next
  round tries again. [Metrics](metrics.md) says what a rising count means.
- [Run on several machines](several-machines.md) covers the two commands made for
  this: `trailgrep node ingest`, which lets many machines ingest the files of a source
  without reading one twice, and `trailgrep node search`, which reads chunks for the
  searches of the server.

## The commit record

Each index has one object that says which segments are part of it: `commit.`, a
number of twelve digits and the identity of the index, next to the segments, in a
folder and in a bucket. A record written before 26 December 2026 has the number alone
and is read as before. The record names
every segment of the index with its size. A new index gets its first record when it
is created. Whoever merges segments, deletes events or applies retention writes the
next record and deletes the one before it. So does an ingest call when it names the
segments of new events, as described below. A record of 1,000 segments is about 17 KB.

What the record does:

- **A rewrite counts only once the record names it.** A segment that a merge, a
  deletion or a retention run wrote is part of the index only when the newest record
  names it. Until then searches read the segments it would replace.
- **An upload that arrives late changes nothing.** A request that stores a merged
  segment can get no answer and be carried out later. That segment is in no record,
  so no search reads it, and the engine removes it once it is an hour old. Before 26
  December 2026 such a segment brought deleted events back or stored events twice.
- **Two writers cannot both rewrite an index.** The record is written with a request
  that succeeds only when no object has its name. A writer whose lock or lease ended
  without it noticing finds the number taken. Its operation fails with "the index
  cloud was rewritten by another writer while this one was rewriting it", what it
  wrote is removed, and the message says to run it again.
- **A lost segment is noticed.** A segment the record names has to be stored, with
  the size the record gives. The next section says what happens when it is not.
- **The settings are not put back by a late request.** The settings of an index
  (`index.json`) are written with a request that the bucket carries out only on the
  settings that were read. A request that set a retention period and got no answer
  cannot arrive later and undo a newer period. The writer that comes second gets
  "the settings of the index cloud were changed by another writer after this one
  read them, so this change was not written. Run it again".
- **A late request to delete an index does not take the index made since.** In a
  bucket the engine never deletes the settings of an index. It writes over them, with
  the same kind of request, 25 bytes that say the index is deleted, and then deletes
  everything else. When that request gets no answer and the bucket carries it out
  after the index was deleted and created again, the bucket refuses it. Until 26
  December 2026 the settings were deleted, and a delete request that arrived late
  took the settings of the new index: the index was gone and its events were still
  stored. The object `index.json` of a deleted index stays in the bucket until the
  name is used again.

A deletion of events or a retention run is one record, however many segments it
touches. Every segment that loses events is written again first, one record then
puts the new segments in the place of the old ones, and the old ones are removed
after that. So:

- A search sees the index before the deletion or after it, never a part of it. A
  search that was reading an old segment when it was removed is run again once and
  reads by the new record.
- A deletion that fails before its record takes nothing out, and what it had written
  is removed.
- A deletion that stops after its record, because the machine stopped, has taken
  everything out for every reader. Whoever rewrites the index next removes what is
  left of the old segments, in a bucket after the grace period.

Until 26 December 2026 a deletion wrote a record and removed a segment for each
segment it touched. In a bucket, a search beside a deletion over many segments could
then fail with `the segment ... is gone: it was merged or deleted while it was read`.

Writers reserve a receipt before making a segment visible. Its name includes the
segment ID, byte size and index identity. A pending receipt contains `TGPENDING1`
and a newline. Publication changes it to an empty receipt. A writer and a worker
recovering from a crash can only change the same reservation once. A folder uses
a lock on that file and a bucket uses a conditional write against its original tag.

- **Searches stay exact while writes are pending.** A search reads the committed
  snapshot. A writer killed before publication leaves a pending receipt. Recovery
  can cancel it and retry the batch. Cleanup cancels abandoned reservations after
  an hour and removes the data after a fresh check.
- **A segment that is lost is noticed at once.** A receipt whose segment is not
  stored, or has another size, makes the index damaged, as a segment the record
  names does.
- **An upload that arrives late is not read.** When the request that stores a
  segment gets no answer, the ingest call fails and writes a void receipt for that
  segment, which says that the upload was given up. If the bucket carries the
  request out later, no search reads the segment, and the engine removes it once it
  is an hour old. The events you sent again are there once.
- **The engine checks uncertain writes.** If the receipt request times out, the
  engine tries to cancel the same reservation. Only one change can succeed. The engine checks the stored segment, its receipt and the
  commit record. A merge may already have replaced the segment. When neither the
  record nor a committed replacement explains a missing segment, the engine reports
  an unknown outcome. It never infers success from the disappearance alone.
- **What cannot be told is asked again before anything is sent again.** An ingest
  call that fails without knowing says what it did not know, and the engine can be
  asked later. `trailgrep collect`, a connection and an ingest node ask for up to
  `TRAILGREP_INGEST_RESOLVE_SECONDS` (300 when not set) before they send a batch a
  second time. When the answer is that the events are stored, the batch counts as
  sent and is not sent again. Until 26 December 2026 they sent it again at once.
- **The proof of a cancellation is kept for as long as the index is.** A cancelled
  publication leaves a void receipt. It is what tells the writer, or whoever took its
  work, that the events are not stored and have to be sent again. A job can ask for
  it at any time: one that was stopped asks when it is started again. So the engine
  never drops it. A void receipt that is older than a segment without a receipt is
  kept (seven days, `TRAILGREP_CHUNK_UNACKED_SECONDS`), and whose segment is gone, is
  put away: the engine adds its name to one record of the index, the file or object
  `voided.<identity of the index>`, and removes the receipt after that. Whoever
  asks is told that the publication was cancelled, from the receipt or from the
  record, however long ago that was. The record is lines of names that are only ever
  added to, and it is deleted with the index. A name is 54 bytes, 61 at most. A
  million cancelled publications are 54 MB in one file or object, and one name in
  the listing of the index. A search, an ingest and a merge never read the record.
  It is read by whoever asks about a publication the index holds no trace of, and by
  a sweep that has old receipts to put away. With a million names in it, on the disk
  of a laptop, the question took 15 ms in a folder and a sweep that put one receipt
  away took 0.2 seconds. A folder goes through the record once and adds to its end.
  A bucket reads the object and writes it whole, 54 MB each way at a million names.
  Until 30 December 2026 the engine removed the void receipt after seven days and
  kept nothing in its place. Whoever asked after that was told that it cannot be
  told, because nothing that was stored separated the cancelled publication from
  one that was published, merged, and emptied since by retention or a deletion.
- **A segment with no receipt at all is kept.** A segment of new events that has
  no receipt can have lost its acknowledgment or come from an interrupted older writer. It is not part of the index. The
  engine keeps it for seven days (`TRAILGREP_CHUNK_UNACKED_SECONDS`) instead of an
  hour, and `trailgrep engine repair` counts it and can take it in. The section
  "A segment without a receipt" below shows how.

A bucket with conditional writes uses two small PUTs and one GET for each receipt,
then one delete after sealing. A store without conditional replacement keeps the
older protocol and can report a partial read while publication is in progress.
`TRAILGREP_CHUNK_RECEIPTS=0` creates new indexes without receipts.

The next record names the segments of new events, and their receipts are deleted
after it is stored: at the
next merge, deletion or retention run, at `trailgrep engine compact`, or when an
ingest call finds the lock free and the oldest such segment is old enough. How old
depends on where the index is, unless `TRAILGREP_CHUNK_SEAL_SECONDS` says:

| The index is in | A segment of new events is named |
|---|---|
| A folder | At once, by the ingest call that stored it. When that call finds the lock taken, the next call that finds it free does |
| A bucket | Once it is 60 seconds old, by the next ingest call that finds the lock free. Writing the record takes the lease of the index, so it is not done for every call |

When the variable is set, its value applies to both.

An index made before 26 December 2026 has no record. It is read by what its segments
say of each other, as before, until a record is first written for it. You migrate
nothing. Such an index has no receipts either and keeps none: the section "Limits"
says what that means.

### When an index is damaged

When a segment that the record or a receipt names is not stored, a search or a count
of that index does not answer with the events that are left. It fails:

```text
chunk engine: the index main is damaged: 1 of its segments are in its commit record or have a receipt and are not stored (001a2b1b3ae57-6c9324058c88). A search would answer without their events, so it is not run. Put the segments back, or go on without them: trailgrep engine repair --index main
```

Merges, deletions of events and retention fail with the same message. Ingest into the
index still works. Over the API a search answers 502 `engine_error`, and its message
ends with this text.

An index whose commit record is gone fails the same way, with "its commit record is
not stored", and so does one whose record cannot be read. That is what you get when
you copy an index without its `commit.` object.

Put the segment or the record back when you can, for example from a backup. When you
cannot put a segment back, tell the engine to go on without it:

```bash
trailgrep engine repair --index main
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   1              0                goes on without them
main: gave up the segment 001a2b1b3ae57-6c9324058c88
```

The command writes a record of the segments that are stored. Searches work again, and
the events of the segment it gave up are gone from the index: 6 of the 18 events of
this index. The `RESULT` column says `nothing was lost` when the index was whole, in
which case nothing is changed. `--index` is required; repeat it or separate names
with commas. The command talks to the engine and not to the server, so it refuses
`--api-url`. [Run and check the server](../cli/server.md) has the JSON form and the
exit statuses.

You can run the command while events are ingested. It looks at the index twice, and
asks for a segment by its name, before it gives the segment up. Until 30 December
2026 it went by one look. A writer reserves the receipt of a segment, puts the
segment in place and then publishes the receipt, and a look that listed the folder
between the first two steps and read the receipt after the third found a published
segment that was not stored. The command gave that segment up, in an index that had
lost nothing, while its writer was told that the events are stored. A test that
holds the writer between its steps lost 5 of 12 events that way, in a folder and in
a bucket.

When the commit record itself is gone or cannot be read, the command stops, changes
nothing and ends with status 1:

```text
main: chunk engine: the commit record of the index main is not stored or cannot be read, so nothing says which of its 2 stored segments are part of it. 0 of them were written in the place of others (a merge or a deletion); whether that was ever completed, and what a deletion took out, was in the record. Nothing was changed. Put the record back from a copy. Or go on without it, with the segments taken by what they say of each other, which can bring back events that were deleted and have merged events there twice: trailgrep engine repair --index main --without-record
```

The record said which merges and deletions were completed. Without it, a merged
segment whose upload arrived late looks like one that is part of the index. Put the
record back from a copy when you have one. When you have none and accept that risk:

```bash
trailgrep engine repair --index main --without-record
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              0                wrote its commit record again
main: kept in the index 2 segments of new events (12 events) that have no receipt. The lost record may have named them. If it did not, their writer was not told that they are stored, and events that were sent again are there twice
```

Until 26 December 2026 the command did this without being told, and events that had
been deleted could come back.

Without the record, the segments of new events are taken by their receipts:

- A segment whose receipt says that it is published is part of the index.
- A segment whose receipt is a reservation, or the proof that its publication was
  cancelled, is not, and stays as it is. The lost record cannot have named it. Its
  writer was not told that the events are stored, and has sent them again or will.
- A segment with no receipt at all is kept in the index, and the line under the
  table counts it (`"assumed"` in the JSON form lists each one). The lost record
  named the segments it had taken over, and their receipts were removed with that.
  So such a segment is one of those, or one whose writer was stopped before its
  receipt, and nothing that is stored says which. In a folder that is every
  segment the record had named.

Until 30 December 2026 the command took in the cancelled ones as well, so the
events of a batch that was cancelled and sent again were there twice, and it listed
nothing. In a bucket whose store cannot replace an object on a condition, a void
receipt is no proof and its segment is kept in the index as before.

> **Note** The messages and the tables come from a run on an index of 18 invented
> events in three segments in a scratch folder, with one segment file and then the
> commit record moved away by hand, and `TRAILGREP_CHUNK_SEAL_SECONDS=0`. The run
> was made again on 26 December 2026 for the column `WITHOUT RECEIPT`; the id of the
> segment is the one of the first run. The line under the last table is from a run
> made the same way on 30 December 2026.

### When what is stored can be read in two ways

A copy of an index can hold more than the index held at any one moment (see "Backup"
below). The engine sorts most of that out by itself. In two cases it cannot: what is
stored fits two different indexes, and nothing in it says which of them is yours.
`trailgrep engine repair` then changes nothing, whatever options you gave it. It
says what it found and what you can choose, and ends with status 1.
`trailgrep engine verify` does not pass such an index:

```text
INDEX  EVENTS  SEGMENTS  CHUNKS  UNRESOLVED  STATUS  DIAGNOSTIC
main   7       1         1       1           FAILED  Can be read in two ways. Run engine repair to see why.
```

The health check of the engine fails as well, because it runs the same
verification.

**The commit record is older than a segment that is stored.** The copy holds an older
commit record and the merged segment of a newer one, and not the newer record:

```text
main: chunk engine: what is stored of the index main can be read in more than one way, so it was not repaired. Nothing was changed. The segment 001a2c8132ae8-4e7f3e3641a1 (15 events, written 2026-12-30 17:50:29Z) was written in the place of others that are no longer stored, and no commit record that is stored (commit.000000000002-46fbdb9373fa8c57) names it. A segment is removed only after a commit record names the one that took its place: a newer record named this segment and is not stored, or what it replaced was lost. By the record that is stored, the index is without events this segment holds, and may hold events that were deleted since. Put the newest commit record back from a copy. Or go on by what the segments say: move the commit records out of where the index is stored, and run trailgrep engine repair --index main --without-record. Or keep the index as the record has it: move this segment out, and run the command again.
```

The engine removes what a merge or a deletion replaced only after a commit record
names the new segment. A stored segment whose sources are gone was therefore named
by a record once. When the record that is stored does not name it, and the index
lacks events that the segment holds, that record is not the last one the index had.
You have three ways to go on:

- Put the newest commit record back from a copy, when you have one.
- Go on by what the segments say. Move the `commit.` files out of the folder of the
  index (in a bucket, the `commit.` objects out of its prefix) and run
  `trailgrep engine repair --index main --without-record`. In the run above that
  gave the index of 15 events.
- Keep the index as the record has it. Move the segment that the message names out
  and run the command again. In the run above that is the index of 7 events.

A sweep leaves such a segment where it is, however old it is.

Until 30 December 2026 the engine read such a copy by the record it had and said
nothing. A test copy of an index of 15 events answered 7, `trailgrep engine verify
--deep` said ok, and `trailgrep engine repair` said that nothing was lost. An hour
later the merged segment was removed as a rewrite that nobody had committed, and it
was the only copy of the other 8 events. Where the segment that the older record
names was not in the copy either, the command gave that segment up and left an index
of no events beside a stored segment that held all 15.

**Two segments hold the same events.** The commit record is lost. Beside the merged
segment, the copy holds a segment from before that merge which was itself written
in the place of another one, by a deletion or an earlier merge:

```text
main: chunk engine: what is stored of the index main can be read in more than one way, so it was not repaired. Nothing was changed. The segments 001a2c8132da0-3351f559f3b3 (7 events, written 2026-12-30 17:50:29Z) and 001a2c8132ec1-65cb416d0750 (15 events, written 2026-12-30 17:50:30Z) hold events that were first written in one and the same segment: one of them is from before a merge or a deletion that the other has in it, and a search of both returns those events twice. The commit record is lost, and the segments do not say which of the two is part of the index. Move the one that is not part of the index out of where the index is stored, and run the command again. The one that was written last is the index as it was last rewritten, unless that rewrite was never completed.
```

Each segment says which segments it was written in the place of, one step back and
no further. The old segment here is two steps back, so no stored segment names it,
and with the record gone nothing else does. Move one of the two out and run the
command again.

Until 30 December 2026 `trailgrep engine repair --without-record` took both. A test
copy of an index of 15 events then answered 22 and said the count was exact, and
`trailgrep engine verify --deep` said ok. `verify` also reports an index that such a
repair left behind, whose commit record names both segments, and `repair` asks you
the same question about it.

What the engine still does not see:

- A copy with an older commit record whose newer segments hold no event that the
  index lacks by that record, for example because the newer record came from a
  deletion. The copy is read as the index at the older record, with the events
  that were deleted after it.
- A copy with an older commit record in which every segment that record names is
  stored, when the record and the newer segment were written by two machines and
  the clock of the one that wrote the record was ahead by more than the time
  between the two. The engine tells an older record from an old segment that a
  copy put back by these two times. Where the record names a segment that is not
  stored, no clock is asked.
- Chunks from a writer older than the one that puts the id of the segment into the
  number of each chunk. They do not say in which segment their events were first
  written, so two segments made of them are not seen to hold the same events.

> **Note** The messages come from two runs on 30 December 2026, each on an index of
> 15 invented events in a scratch folder. For the first, the commit record and the
> segment of the first 7 events were kept aside, two more batches were ingested and
> merged, and the newest record was replaced with the one kept aside. For the
> second, 4 of 11 events were deleted, the segment the deletion wrote was kept
> aside, two more batches were ingested and merged, the kept segment was put back
> and the commit record removed. The same cases are tested in a folder that is read
> as a bucket; the commands were not run on a bucket.

### A segment without a receipt

A search that finds a segment in its time range without a receipt or a commit
record naming it checks the receipt again before answering. The receipt is asked
for by its name: one that the listing of the folder or the bucket left out counts
like one it showed, and its segment is searched. A pending or
cancelled reservation already explains an unpublished segment. If the gap remains, the search omits that segment, sets
`partial=true` and `exact=false`, and includes a warning in `meta.notes`. Retry the
query. If the warning persists, check whether one of these happened.

- An older writer stopped between storing the segment and storing its receipt. Its
  caller got no answer and sends the events again.
- The call succeeded and the receipt was deleted since, by hand or by a rule of the
  bucket. The events are stored nowhere else.

The engine keeps such a segment for seven days. `trailgrep engine repair` counts the
ones that are older than two minutes; a younger one is still being written:

```bash
trailgrep engine repair --index main
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              1                nothing was lost
main: 1 segment of new events (6 events) stored without a receipt, and not part of the index. Take them in with --unacknowledged adopt, or remove them with --unacknowledged drop
```

The inspection leaves the segments unchanged. Adopt only when you know the
events were not sent again. The engine applies applicable deletion requests
and the current retention period before publishing any recovered rows. It reports
the number excluded and refuses adoption if deletion history may be incomplete.

```bash
trailgrep engine repair --index main --unacknowledged adopt
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              1                wrote its commit record again
main: took in 1 segment of new events (6 events) that had no receipt
```

The count is 18 again. When the events were sent again, taking the segment in would
store them twice; remove it instead:

```bash
trailgrep engine repair --index main --unacknowledged drop
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              1                nothing was lost
main: removed 1 segment of new events (6 events) that had no receipt
```

> **Note** These tables come from three scratch folders, each with an index of 18
> invented events in three segments, `TRAILGREP_CHUNK_SEAL_SECONDS=60`, the receipt
> of one segment moved away by hand and the time of that segment's file set back
> five minutes.

A segment whose events the index holds already is not such a segment. The chunks of
a segment say in which segment their events were first written. When a segment of
new events is stored again after a merge or a deletion wrote its events into
another segment (a copy that keeps what the index removed, see "Backup" below),
the engine treats it as removed: no search reads it, the command does not count it,
`--unacknowledged adopt` does not take it in, and the next sweep removes the file
and its receipt. Until 30 December 2026 the command offered such a segment, and
`adopt` stored its events a second time, those a deletion had removed included.

`adopt` applies every deletion that was made after the segment was written, whether
or not that deletion found the segment when it ran. A segment all of whose events
were deleted leaves no trace in the index, so it is taken for one without a
receipt, and comes back without the deleted events. The time is the one the writer
of the segment had: a segment written after a deletion by a machine whose clock was
behind loses the events that match that deletion, and the command reports how many
events it excluded.

## Settings

| Setting | Variable | Default | Meaning |
|---|---|---|---|
| `engine` | `TRAILGREP_ENGINE` | `chunk` | `chunk` is this engine. `quickwit` selects Quickwit |
| `engine_url` | `TRAILGREP_ENGINE_URL` | `chunks` in the data directory | Where the indexes are: a folder (a path or a `file://` address), or a bucket (`s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`) |
| none | `TRAILGREP_CHUNK_SCAN_WORKERS` | The processors less one, at most 8 | Worker processes for searches that must read many chunks: exact counts, aggregations over many events, and the later pages of a long result. `0` turns them off |
| none | `TRAILGREP_CHUNK_SCAN_MIN_ROWS` | `40000` | The fewest events a search has to read before it uses the worker processes |
| none | `TRAILGREP_CHUNK_GROUP_VALUES` | `2048` | A filter is checked once for every different value a chunk holds in the fields it reads. A chunk with more different values than this (a request id, an event id) is answered through the words of the filter: the rows that hold them are found first and only those are checked. From 0 to 1,000,000; `0` always takes the rows the words leave. Read when a process starts. It changes no answer, only how long a search takes |
| none | `TRAILGREP_CHUNK_ROWS` | `8000` | Events in a chunk, from 100 to 1,000,000. Read when a process starts, by every process that ingests or merges. A search reads chunks of any size, so an index can hold old and new ones. [Run on several machines](several-machines.md) has what other sizes measured |
| none | `TRAILGREP_CHUNK_COMPRESSION` | `auto` | Compression for new or rewritten chunks. `auto` selects between DEFLATE and LZMA2 per stream. `deflate` skips LZMA2 while retaining the column encodings. It can reduce CPU time for writes and searches at the cost of more storage. Existing chunks stay readable with either setting. Restart writers and compactors after changing it. |
| none | `TRAILGREP_CHUNK_DEFLATE_WITHIN` | `30` | With `auto` compression, how readily a stream of a new chunk is written with DEFLATE: when that is at most this many percent larger than LZMA2, from 0 to 1000. DEFLATE is read several times faster than LZMA2, so a larger number trades storage for search time, stream by stream. The default was `5` until 27 December 2026, and `5` writes chunks as before. Against `5`, `30` stored 0.7% to 3.9% more on four sets of events (the 250 MB benchmark set and samples of CloudTrail, Kubernetes audit and Zeek DNS logs), and their searches took 11% to 42% less time. `deflate` stored 0.7% to 14.9% more and was faster again on three of the four. `0` always takes the smaller of the two. Existing chunks stay readable. Restart writers and compactors after changing it. |
| none | `TRAILGREP_CHUNK_SEGMENT_CHUNKS` | `256` | The most chunks in a segment that a merge writes, from 2 to 4096. With `2`, segments are never merged. It was `64` until 26 December 2026: segments written with it are merged into larger ones as events come in, or at once by `trailgrep engine compact` |
| none | `TRAILGREP_CHUNK_MERGE_AT` | `8` | How many small segments of about one size gather before they are merged into one, from 2 to 64. Fewer means fewer segments to read and more bytes written again |
| none | `TRAILGREP_CHUNK_SLICE_KEYS` | `32768` | The most entries in a slice of the word index, from 64 to 4,194,304; an entry is a word in a chunk. `0` cuts no word index into slices. Read when a process starts, by every process that ingests or merges. A search reads either kind |
| none | `TRAILGREP_CHUNK_NATIVE` | `auto` | Which code reads chunks. `auto` uses the library written in Rust when it can be loaded and the Python reader when it cannot, `off` always uses the Python reader, and `require` refuses to start without the library. Both give the same answers; the section "The native reader and writer" below has what each costs |
| none | `TRAILGREP_CHUNK_NATIVE_WRITE` | `auto` | Which code writes chunks. `auto` writes them with the library wherever the library reads them, and `off` always writes them with the Python writer. A chunk of either is read by both readers as the events that went in, so machines with either setting can write to one index. Any other value is an error when the engine opens. Read when a process starts, by every process that ingests or merges |
| none | `TRAILGREP_CHUNK_WRITE_THREADS` | `auto` | The threads the library writes one chunk on: `auto`, or a number from 1 to 64. `auto` takes as many as the process may use, at most `TRAILGREP_CHUNK_WRITE_THREADS_AUTO`. Leave it unset on an ingest node with several worker processes: each worker then takes the processors the node may use, within the CPU limit of its container, divided by the workers. Set to a number or to `auto`, it is what every worker takes, which together can be more threads than processors. The bytes of a chunk do not depend on it |
| none | `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` | `4` | The most threads that `auto` takes for one chunk, and the most a worker process of an ingest node is given, from 1 to 64 |
| none | `TRAILGREP_CHUNK_WRITE_THREAD_BYTES` | `262144` | A chunk with fewer bytes than this to pack or to compress is written on one thread, because starting threads costs more than they save on a small chunk; from 0 to 2,147,483,648, and `0` takes the threads for every chunk. The default, 256 KiB, was set by judgment: other values were not measured |
| none | `TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE` | `1` | Read by the worker processes of an ingest node only. `1` tidies an index (merges, the removal of replaced segments, the commit record, the footers object) on a thread of the worker, after the request that stored the events has answered. `0` tidies before the request answers. Any other value stops the node when it starts. The server and the command-line tools always tidy before they answer |
| none | `TRAILGREP_NATIVE_LIB` | not set | The path of the library (`libtrailgrep_core.so`, or `.dylib` on macOS). When it is not set, the library is looked for in the `_native` folder of the installed package, then in `native/target/release` of a source checkout |
| none | `TRAILGREP_CHUNK_REFERENCE` | not set | `1` writes new chunks in a simple format (JSON lines and zlib) that is larger and slower to search. For checking a doubt about the compact format; both are always readable |
| none | `TRAILGREP_CHUNK_CACHE_DIR` | A folder of this user under the system's temporary files | Bucket only. Where the engine keeps what it has read from the bucket. Each bucket address gets a folder of its own inside it |
| none | `TRAILGREP_CHUNK_CACHE_BYTES` | `8GiB` | Bucket only. The most the cache may hold, as bytes or with a unit (`512MiB`, `20GB`; a unit counts in powers of 1024). `0` turns the cache off |
| none | `TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES` | `256MiB` | Bucket only. The room the cache leaves free on the disk it is on, written like the size above. A part that would take the disk under it is kept only after the parts used longest ago have made room for it; when something else has filled the disk, nothing is removed and the part is read from the bucket again next time. `0` lets the cache fill the disk |
| none | `TRAILGREP_CHUNK_SEAL_SECONDS` | not set | How old a segment of new events is before the commit record of its index names it, from 0 to 86,400 seconds. When it is not set, that is 0 seconds for an index in a folder and 60 seconds for one in a bucket. Until a record names such a segment, its receipt says that it has to be stored. The next ingest call that finds the lock of the index free writes the record |
| none | `TRAILGREP_CHUNK_RECEIPTS` | on | `0` creates new indexes without receipts, skipping the reservation and publication requests. In such an index a segment of new events that is lost before a record names it is not noticed, and an upload that arrives after its call failed is read. An index keeps what it was created with. Read when a process starts |
| none | `TRAILGREP_CHUNK_UNACKED_SECONDS` | `604800` | How long a segment of new events that has neither a receipt nor a void one is kept before the engine removes it, from 3,600 seconds to ten years. `trailgrep engine repair` counts such segments and takes them in or removes them. Read when a process starts |
| none | `TRAILGREP_INGEST_RESOLVE_SECONDS` | `300` | How long `trailgrep collect`, a connection and an ingest node go on asking the engine what became of a batch whose ingest call could not tell, before they give up and leave the batch to the next run, from 0 to 86,400 seconds. `0` asks once. Read when a process starts |
| none | `TRAILGREP_CHUNK_CHECK_SECONDS` | `8` | How long an ingest call goes on asking whether the index is still the one it wrote its events for, when the store does not answer, from 0 to 600 seconds. After that the call fails and says that it cannot tell whether the events are stored |
| none | `TRAILGREP_CHUNK_SETTINGS_LOOKS` | `3` | How many times the engine asks for the settings of an index, for its folder, for its lock or for the folder of all indexes, before it takes "no such file" for "there is no such index", from 2 to 20. An error on such a look is asked again as often, and then the call fails. A creation of an index that is overtaken starts as many times. "Where the folder can be" on this page says what that guards against. Read when a process starts |
| none | `TRAILGREP_CHUNK_SETTINGS_PAUSE` | `0.05` | How long the engine waits before it asks again after such a look settled nothing: an error, or "no such file" for a file that a listing shows. From 0 to 5 seconds. Answers that agree follow each other at once. Read when a process starts |
| none | `TRAILGREP_CHUNK_LIST_SECONDS` | `0` | Bucket only. How long a listing of an index is used again. `0` lists for every search. A kept listing is checked before each search with two small requests, so a deletion, a retention run or a merge on another machine, and an index that was deleted and created again, are seen at once and only new events are seen up to this many seconds late |
| none | `TRAILGREP_CHUNK_GRACE_SECONDS` | `300` | Bucket only. How long a segment that a merge replaced stays in the bucket |
| none | `TRAILGREP_CHUNK_FOOTERS_SEGMENTS` | `1024` | Bucket only. The most segments the footers object of an index lists, from 0 to 65,535. `0` writes and reads no such object |
| none | `TRAILGREP_CHUNK_FOOTERS_SECONDS` | `60` | Bucket only. The least time between two footers objects of an index while events come in, from 0 to 86,400 seconds |
| none | `TRAILGREP_CHUNK_TAIL_BYTES` | `256KiB` | Bucket only. How much of the end of a segment a reader asks for when it has no footer of it, from 64 bytes to 64 MiB. A segment up to this size comes whole |
| none | `TRAILGREP_CHUNK_FETCH_THREADS` | `16` | Bucket only. Requests to the bucket that one process sends at a time, from 1 to 256 |
| none | `TRAILGREP_BUCKET_IDLE_CONNECTIONS` | `16` | Bucket only. Connections to one host of the store that a process keeps open without a request, to use for the next one, from 0 to 256. `0` keeps none: every request then opens a connection and closes it, as every request did before. Requests that go through a proxy keep none. Read at each request |
| none | `TRAILGREP_BUCKET_IDLE_SECONDS` | `4` | Bucket only. How long a connection is kept without a request, from 0.1 to 300 seconds. Keep it below the time after which the store closes a quiet connection: Amazon S3 had closed one after 6 seconds and not after 4. Read at each request |
| none | `TRAILGREP_BUCKET_CONNECTION_SECONDS` | `300` | Bucket only. How old a connection may get, from 1 to 86,400 seconds. One that is older when its answer has been read is closed, so a process that is never quiet still asks for the address of the store again. Read at each request |
| none | `TRAILGREP_BUCKET_ATTEMPTS` | `5` | Bucket only. How often a request to the store is sent before the call fails, from 1 to 20. `1` sends it once and never again. A request is sent again when its connection failed or it ran out of time, and when the store answered that it is busy or broken. "When the store does not answer" on this page says what the number covers. Read when a process starts |
| none | `TRAILGREP_BUCKET_RETRY_SECONDS` | `0.5` | Bucket only. The longest wait before the second attempt, from 0.01 to 60 seconds. It doubles with each attempt after that, and each wait is drawn between half of its longest and the whole of it. Read when a process starts |
| none | `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` | `20` | Bucket only. The longest single wait, from 0.01 to 600 seconds, and the most that is taken from a `Retry-After` of the store. Read when a process starts |
| none | `TRAILGREP_BUCKET_REQUEST_SECONDS` | `60` | Bucket only. How long one attempt may wait for the store, from 1 to 3,600 seconds: to connect, to take the request, and for each piece of the answer. An object that is written from memory has to leave within it as a whole. Read when a process starts |
| none | `TRAILGREP_BUCKET_BODY_RESUMES` | `3` | Bucket only. How often the rest of an object is asked for when its body broke off while it was read, from 0 to 20. `0` never asks. Read when a process starts |
| none | `TRAILGREP_CHUNK_RUN_GAP_BYTES` | `64KiB` | Bucket only. Two parts of a segment this close to each other are fetched with one request, and what lies between is read over. From 0 to 64 MiB |
| none | `TRAILGREP_CHUNK_RUN_BYTES` | `16MiB` | Bucket only. The most one request fetches, from 64 KiB to 1 GiB |
| none | `TRAILGREP_CHUNK_REQUEST_BYTES` | `1MiB` | Bucket only. What one request counts as, in bytes, when the engine chooses between one large read and several small ones: the whole word index or its slices, the footers object or the ends of the segments. From 0 to 1 GiB. Raise it where a request is slow and bytes are cheap |
| none | `TRAILGREP_CHUNK_SEARCH_NODES` | not set | The search nodes that read chunks for this server, as `http://host:port` addresses separated by commas. See [Run on several machines](several-machines.md) |
| none | `TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT` | `120` | Seconds the server waits for one search node before it gives its chunks to the others |
| none | `TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT` | `3` | Seconds a search node has to take a connection, never more than the timeout above. A node whose machine is gone does not refuse a connection, it is silent |
| none | `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` | `2` | Seconds between two looks of a search at the nodes it waits for. A node that does not answer `/healthz` twice in a row is given up at once and its chunks go to the others; so is one that missed a single look, once another node has answered for it. `0`: a node is waited for until the timeout |
| none | `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` | `5` | Once a node has answered, or one was asked nothing: seconds without another answer before what the slower nodes still owe is also asked of such a node, and of a further one when that one is silent as long. The first answer is used. What a node owes that missed a look is asked of one at once. `0`: never |
| none | `TRAILGREP_CHUNK_REPLY_CACHE_BYTES` | `8MiB` | Search nodes only. How many bytes of whole replies a node keeps in memory and gives again to an exact repeat of a request, as bytes or with a unit (`512KiB`, `64MiB`). `0` keeps none. A node keeps at most 512 replies of at most 512 KiB each. It changes no answer |
| none | `TRAILGREP_CLUSTER_KEY` | not set | The key the server and the search nodes sign their requests with. At least 16 characters. Needed when search nodes are named |

An address that is neither a folder nor a bucket stops the start with one line:

```text
trailgrep: The settings cannot be used: engine_url (command line) must be a folder or a bucket, because the chunk engine keeps its indexes in one: a path such as /var/lib/trailgrep/chunks or a bucket such as s3://bucket/prefix, not 'http://127.0.0.1:7280'
```

The variables without a setting are read by the engine itself when a process starts,
so `trailgrep config show` does not list them, and every process that reads or writes
the index needs them in its environment: the server, each search node and each ingest
node. A value that is not a number is ignored and the default is used; a number
outside the range is moved to its nearest end. The worker processes start with the first search that is large enough (four
chunks and 40,000 events to read) and stay. A search that reads few chunks never uses
them.

## The native reader and writer

The code that reads a chunk and the code that writes one exist twice: in Python, and
as a library written in Rust that Python loads (`native/` in the repository). Both
read the same bytes and give the same answers, and each reads the chunks the other
writes. Everything else is the same Python code with either: events are prepared, the word
index is built and matches are checked by it.

```bash
trailgrep engine show
```

```text
provider      chunk
address       /var/lib/trailgrep/chunks
answers       yes
index prefix  trailgrep-
chunk reader  native (the library written in Rust)
chunk writer  native (the library written in Rust)
indexes       0
events        0
```

The rows `chunk reader` and `chunk writer` say which code this installation uses. The
Docker image builds the library and uses it. A source checkout reads and writes with
Python until the library is built, which needs a Rust toolchain (`cargo`) and a C
compiler; `native/README.md` has the command. Without the library nothing else
changes.

`TRAILGREP_CHUNK_NATIVE=off` reads and writes with Python although the library is
there. `TRAILGREP_CHUNK_NATIVE=require` makes a process that cannot load the library
stop when it starts, where `auto` would let it run slower.
`TRAILGREP_CHUNK_NATIVE_WRITE=off` keeps the library for reading and writes chunks
with Python.

Where the library writes chunks it also makes the keys of the word index for the
values that are all ASCII, in one call for each chunk. The Python tokenizer makes the
keys of every other value, and of all values where the library does not write chunks.
Both make the same keys, and a library that stops answering leaves the keys of that
chunk to Python.

### Reading

Measured on 26 December 2026 on one laptop with nothing else running, on the
CloudTrail set (1,939,207 events, 221 chunks, the index in a local folder). Each
search ran three times and the best time is shown. Every search gave the same answer
with both readers.

| Search | Python reader, one process | Native reader, one process | Python reader, 8 workers | Native reader, 8 workers |
|---|---|---|---|---|
| A word, newest 100: `CreateKeyPair` | 3.7 s | 1.3 s | 876 ms | 374 ms |
| An IP address, newest 100 | 7.3 s | 1.9 s | 1.3 s | 554 ms |
| Two fields, newest 100 | 2.8 s | 2.0 s | 705 ms | 524 ms |
| A common word, newest 100: `AccessDenied` | 2.4 s | 948 ms | 613 ms | 318 ms |
| A phrase, newest 100 | 5.7 s | 3.4 s | 1.2 s | 806 ms |
| Count of a filter | 904 ms | 662 ms | 128 ms | 108 ms |
| Top 10 values of a filter | 2.0 s | 1.3 s | 296 ms | 221 ms |
| Top 10 values, all events | 2.4 s | 1.6 s | 444 ms | 354 ms |
| Distinct count, all events | 3.4 s | 2.4 s | 615 ms | 495 ms |
| Events per day, all events | 4.1 s | 2.7 s | 675 ms | 507 ms |
| A prefix, newest 100: `eventName=Delete*` | 1.6 s | 816 ms | 301 ms | 167 ms |
| A word found in two events: `403` | 86 ms | 27 ms | 88 ms | 28 ms |

- **Searches at once.** Four threads of one process, running eight searches in turn
  for 20 seconds with 8 worker processes, finished 1.94 searches a second with the
  Python reader and 3.31 with the native one. The median search took 2.3 s and
  1.3 s.
- **One chunk.** Finding a word in a chunk of 8,000 CloudTrail events took 10.1 ms
  in Python and 4.6 ms in the library; building 10 of its events took 17.7 ms and
  5.3 ms; building all of them took 98.7 ms and 81.2 ms.
- **Threads.** Eight threads of one process that only read chunks (find a word, build
  50 events) got through 115 chunks a second with the Python reader and 1,517 with
  the native one, because the library runs without Python's interpreter lock. A
  whole search does not gain that much from threads: what it does with the chunk
  afterwards is still Python. Without worker processes, 8 threads finished 0.40
  searches a second with the Python reader and 0.70 with the native one, about
  what one thread finished (0.39 and 0.69).

The figures are in `bench/results/chunk-engine-native.json`, with three more data
sets for the single chunk.

### Writing

Python hands the rows of a chunk to the library as JSON text and the library writes
the chunk the Python writer would have written: it makes the same choices in the same
order. A chunk of either writer is read by both readers as the events that went in,
so an index can be written by machines with the library and machines without.

How alike the chunks of the two are was compared, not proven. Where both compress
with the same zlib, every chunk that was compared had the same bytes from both: the
chunks of the tests, and each chunk of the ingests measured below, by its SHA-256.
The library of the Docker image brings a zlib of its own. There the bytes were the
same on the same events as well, and nothing promises that they always are.

The library does not write every chunk. The Python writer writes these, and stores
or refuses them as it did before:

- a chunk with a row that holds something JSON does not have: a tuple, a key that is
  no text, a subclass of `str`;
- a chunk in which timestamps are followed by text with a character outside ASCII
  that is no letter, such as a numeral of another script;
- a chunk of 2 GiB or more.

One thing differs on purpose. The library writes an event as it was when the engine
took it. The Python writer reads the lists and objects inside an event when the chunk
is cut, which can be thousands of events later. This matters only to a program that
hands events to the engine itself (`engine.ingest`) and goes on changing one it has
handed over: the Python writer stores the changed event, or refuses it when the
change is no JSON, and the library stores the event as it was handed over.

A chunk with enough to compress is written on several threads:
`TRAILGREP_CHUNK_WRITE_THREADS` is `auto` or a number from 1 to 64, `auto` takes at
most `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` (4), and a chunk with less than
`TRAILGREP_CHUNK_WRITE_THREAD_BYTES` (256 KiB) to pack or to compress is written on
one. The bytes of a chunk do not depend on any of the three.

A worker process of an ingest node takes the processors the node may use divided by
the workers of the node, so a node with one worker for each processor writes each
chunk on one thread. The node counts the processors it is bound to and the CPU limit
of its container, not those of the machine. It shares them out only while
`TRAILGREP_CHUNK_WRITE_THREADS` is not set: set to a number or to `auto`, that is what
every worker takes.

Measured on 28 December 2026 on one laptop with `bench/harness/chunk_writer.py`. One
process ingested the events of a set into a new index in a local folder, in batches of
8,000;
each writer ran three times and the fastest ingest is shown. The three indexes of a
set gave the same answers and held the same chunk bytes. The events are those the
pipeline hands to the engine, parsed and normalized, so their size is not the size
of the raw log.

| Set | Events | Python writer | Library, one thread | Library, up to four threads |
|---|---|---|---|---|
| CloudTrail (flaws.cloud) | 40,000 | 4.05 s | 3.12 s | 3.01 s |
| Kubernetes audit | 40,000 | 5.19 s | 3.83 s | 3.13 s |
| Zeek DNS (MACCDC 2012) | 40,000 | 3.79 s | 2.50 s | 2.30 s |
| CloudTrail, generated | 40,000 | 6.83 s | 4.41 s | 3.82 s |
| Okta system log, generated | 23,478 | 4.67 s | 3.40 s | 2.96 s |
| GitHub audit log, generated | 33,994 | 3.35 s | 2.67 s | 2.17 s |

- **Time.** An ingest took 1.3 to 1.6 times less time with the library on one thread
  and 1.3 to 1.8 times less with up to four. In a container of the Docker image with
  four CPUs it was 1.3 to 1.6 and 1.5 to 2.0 times.
- **CPU.** The process used 23% to 36% less CPU time with the library on one thread,
  and 24% to 36% less in the container. More threads shorten an ingest and do not
  save CPU.
- **The writer alone** took 1.6 to 2.2 times less time on one thread and 2.1 to 2.9
  times less on up to four. It was about half of an ingest and is about a third;
  most of the rest is the preparation of the events, which is Python.

The figures are in `bench/results/chunk-writer-native.json` and
`bench/results/chunk-writer-native.md`. The whole CloudTrail set under "Measured"
below was ingested by one process with the Python writer. With the library, six
ingest nodes took in ten copies of that set 1.1 to 1.3 times as fast as with the
Python writer (`bench/results/chunk-engine-24gb-branches.md`); the CPU time of that
was not measured.

## Measured

One laptop with 14 cores and a local SSD, 8 ingest worker processes, public data sets,
a quiet machine. The index size is everything in the index folder after merges, as a
share of the raw, uncompressed records.

| Data set | Events | Raw | Bytes an event | Index | Events | Word index | Chunks |
|---|---|---|---|---|---|---|---|
| CloudTrail (flaws.cloud) | 1,939,207 | 2.39 GB | 1232 | **9.5%** | 8.2% | 1.3% | 221 |
| Kubernetes audit | 94,287 | 92.8 MB | 984 | **4.5%** | 3.0% | 1.5% | 13 |
| Zeek DNS (MACCDC 2012) | 427,935 | 62.1 MB | 145 | **10.9%** | 7.4% | 3.5% | 54 |
| Zeek HTTP (MACCDC 2012) | 2,048,442 | 1.38 GB | 673 | **3.4%** | 2.5% | 0.9% | 257 |

Ingest of the CloudTrail set ran at 13.7 MB a second and took 190.4 CPU seconds
per GB. Quickwit's `lean` profile ran at 40.3 MB a second and took 118.3 on the same
set. The gzip files the CloudTrail set is delivered in are 10.5% of raw.

### Searches with the index in a folder

The CloudTrail index, 221 chunks in 5 segments. Each search covers the whole time
range of the set and asks for an exact total. Quickwit holds the same events with the
`lean` profile, on the same laptop. The chunk engine read with its Python reader in
this table; the section "The native reader and writer" above has the same searches
with the library:

| Search | Events matched | Chunk engine, one process | Chunk engine, 8 workers | Quickwit, `lean` |
|---|---|---|---|---|
| A word, newest 100: `CreateKeyPair` | 4,500 | 4.1 s | 895 ms | 62 ms |
| An IP address, newest 100: the busiest source address of the set | 1,321,919 | 8.6 s | 1.3 s | 46 ms |
| Two fields, newest 100: `eventName=RunInstances userIdentity.userName=backup` | 640,767 | 3.5 s | 700 ms | 53 ms |
| A common word, newest 100: `AccessDenied` | 120,988 | 2.5 s | 635 ms | 40 ms |
| A phrase, newest 100: `"not authorized to perform"` | 435,426 | 6.0 s | 1.2 s | 41 ms |
| Count of a filter: `errorCode=AccessDenied \| stats count()` | 120,988 | 892 ms | 132 ms | 5.7 ms |
| Top 10 values of a filter: `errorCode=AccessDenied \| stats count() by eventName` | 120,988 | 1.9 s | 298 ms | 9.9 ms |
| Count of everything: `\| stats count()` | 1,939,207 | 0.6 ms | 0.5 ms | 3.8 ms |
| Top 10 values, all events: `\| stats count() by eventName` | 1,939,207 | 2.4 s | 450 ms | 10 ms |
| Distinct count, all events: `\| stats dc(sourceIPAddress) by eventSource` | 1,939,207 | 3.4 s | 612 ms | 8.2 ms |
| Events per day, all events: `\| timechart span=1d count()` | 1,939,207 | 4.0 s | 673 ms | 7.6 ms |
| A prefix, newest 100: `eventName=Delete*` | 194 | 1.8 s | 308 ms | 19 ms |
| One event by its `_id` | 1 | 23 ms | 22 ms | 4.1 ms |
| A word found in two events: `403` | 2 | 84 ms | 85 ms | 4.5 ms |

Every count is the same on both engines. The chunk engine is slower wherever it has to
look into every chunk, which is most searches over a whole data set; it is quick
where the word index or the time range leaves few chunks.

- **A time range.** Three searches over one day of this set (421,560 events) took
  0.4 s to 0.7 s with 8 workers.
- **A pattern on one field.** With 8 workers `userAgent=Boto3*` took 0.6 s,
  `userAgent=*Boto3*` 1.1 s and `eventName=*Instances` 1.0 s; each matches 1.3
  to 1.6 million events. The first page of `errorMessage=*authorized*`, on a field
  that holds a value of 255 bytes or more in every chunk, took 2.6 s.
- **The slowest search measured** is a short number that is in most events: `1`
  took 21 s in one process and 3.5 s with 8 workers. The year `2019`, in
  1,555,710 events, took 11 s and 1.6 s.

These figures are for the second version of the chunk format, which compresses each
column of a chunk apart, so that a search unpacks only the columns it reads. The first
version, measured earlier the same day on the same laptop, gave an index of 9.3%
for the CloudTrail set, 0.2 points smaller, and took 1.6 s for the word search,
3.0 s for the phrase and 2.1 s for the top values of all events with 8 workers.

### Searches with the index in a bucket

The same index copied into a stand-in for S3 on the same laptop, which adds 15 ms and
a transfer rate of 100 MB a second to every request; 8 scan workers. "Empty cache" is
a first search on a machine that has read nothing. "Filled cache" is the best of three
searches after it.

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

- On a filled cache each of these searches asked the bucket for two listings and
  nothing else, and took 34 to 80 ms longer than with the index in a folder.
- With `TRAILGREP_CHUNK_LIST_SECONDS=5` the listings are saved as well: the search
  for one event by its `_id` took 22 ms and the count of everything 0.2 ms. That was
  measured before a kept listing was checked against the commit record. The check is
  two small requests for each search, and the searches were not timed again with it.
- On an empty cache a search that looks into every chunk downloads every chunk,
  195.8 MB in 23 requests here. A search for one event downloads 1.3 MB in 10
  requests: two listings, the settings of the index, the footers object (46 KB for
  these 5 segments), one slice of each of the 5 word indexes and the chunk that holds
  the event.
- These searches were measured before the footers object as well, on the same index.
  Each search then read the last 256 KiB of each of the 5 segments: 4 requests and
  1.3 MB more than now. The search for one event made 14 requests for 2.6 MB and took
  204 ms where it now takes 191 ms, and the count of everything made 8 requests for
  1.3 MB. With 5 segments the times of the two runs are within what one run differs
  from the next. [Run on several machines](several-machines.md) has the same
  comparison on an index of 52 segments, where it is 108 requests against 57.
- Before the word index was cut into slices, with each word index in one piece, the
  search for one event downloaded all five, 33.4 MB, and took 353 ms. A search that
  looks into every chunk downloaded 228.0 MB.
- Ingest of the whole set straight into the bucket ran at 12.7 MB a second and took
  206.8 CPU seconds per GB. It wrote 1,239 objects, asked for 2,913 listings
  and sent 576.2 MB for an index of 226.0 MB: a merge sends events a second time.

> **Note** These figures are in `bench/results/chunk-engine.json` and
> `bench/results/chunk-engine-bucket.json` in the repository. They are one laptop and
> one run. The stand-in is not a cloud bucket: it answers from a local disk and its
> delay is the same for every request. No request was sent to a cloud provider.

## Move a deployment to it

A new deployment is on the chunk engine already. For one that runs on Quickwit,
`trailgrep engine move` copies every index and checks the copy. With the server
stopped:

```bash
trailgrep engine move --to chunk
```

```text
note: cloud: 39207 of 39207 events copied

INDEX  STATUS  SOURCE  TARGET  DAYS COMPARED  RESULT
cloud  moved   39207   39207   17             verified

Every index verified. To use the new engine, change these two settings and restart the server:
  engine: chunk
  engine_url: /srv/data/chunks
```

The output goes on with the same two settings as environment variables and with the
way back. The engine you move from is only read.
[Move to another search engine](move-engines.md) has every step, the checks and the
way back. In this run the path was a scratch folder; it is written here as
`/srv/data/chunks`.

To move a deployment whose index is in a folder into a bucket, name the bucket:

```bash
trailgrep engine move --to chunk --to-url s3://logs-lake/moved
```

The end of the output:

```text
note: cloud: 39207 of 39207 events copied

INDEX  STATUS  SOURCE  TARGET  DAYS COMPARED  RESULT
cloud  moved   39207   39207   17             verified

Every index verified. To use the new engine, change these two settings and restart the server:
  engine: chunk
  engine_url: s3://logs-lake/moved
or, in the environment of the server:
  TRAILGREP_ENGINE=chunk
  TRAILGREP_ENGINE_URL=s3://logs-lake/moved
The engine in use (chunk at /srv/data/chunks) was not changed. To go back, set the two settings to it again and restart the server.
```

This ran against the stand-in for S3 of the bucket section. It took 12 seconds, wrote
42 objects and sent 10.3 MB for an index of 5.1 MB. The folder was a scratch folder
again.

The same two queries gave the same rows on both engines, with one difference that is
worth knowing: a distinct count of `eventName` was 706 on Quickwit, which estimates,
and 707 on the chunk engine, which counts. The file holds 707.

## Index profiles

A chunk index answers every query form, so the [index profile](../ingestion/index-profiles.md)
does not change what it stores or how large it is. The profile is kept as a label: it
is what usage is priced by, and what a move to another engine creates there.

## Backup

The folder is the index. Stop the server, or make sure nothing is ingesting, and copy
all of it: the settings, the segments and the `commit.` file. Segments are whole files
that are renamed into place, so a copy never holds half a segment. The copy has to
hold the commit record and every segment that record names. A copy without the
record, or without a segment it names, is a damaged index: searches of it fail until
you put the missing file back or run `trailgrep engine repair`. `trailgrep backup`
covers the metadata store, not this folder; see
[Backup and restore](backup-and-restore.md).

In a bucket the prefix is the index. Objects are written whole and never changed, so
the means of your store apply as they are: versioning, replication, or a copy to
another bucket or prefix while nothing is ingesting. The same rule holds: the copy
needs the `commit.` object and every segment it names. A copy made while ingest runs
can miss events: a merge that finishes during the copy deletes the segments it
replaced after the grace period, and the copy may have listed those and not the new
one. The cache is not part of a backup.

A copy can also keep what the index removed: a folder that is copied in two passes
without removing from the copy what the source removed, a replica that does not
carry deletions, an old object that is put back. Such a copy holds a segment of new
events, often with its receipt, beside the merged segment that holds the same
events. The engine tells by the chunks of the merged segment, which say in which
segment their events were first written, and treats the old segment as removed: a
search of the copy counts every event once, `trailgrep engine verify` counts the
same, and the next sweep removes the old segment. Until 30 December 2026 a search
of such a copy counted these events twice and said the count was exact: a test
copy of an index of 15 events answered 22, and `trailgrep engine verify --deep`
said ok.

Two things such a copy can still bring back, because nothing in it tells:

- **A segment all of whose events were deleted or have expired.** No segment of the
  index holds any of its events, so nothing says that it was ever replaced. With
  its receipt in the copy, its events are searched again. Without the receipt it is
  a segment without a receipt, which `trailgrep engine repair` counts.

  For deleted events the two commands now say so. They ask every deletion that
  the index settings still list whether a segment holds events that match it and
  were written before it. `trailgrep engine verify` then fails, with `Holds events
  that were deleted. Make the deletion again.` in the row, and `trailgrep engine
  repair` prints which deletion and how many events. Neither removes anything:
  make the deletion again, and the events are gone. Without `--deep`, `verify`
  asks only the segments that no commit record names yet, which is where a copy
  leaves such a segment; run `trailgrep engine verify --deep` after a restore, so
  that every segment is asked. A writer that needed more than two minutes from
  its segment to its receipt, with a deletion in between, is reported the same
  way. A deletion that the settings no longer list is not asked, and a search
  does not ask at all: until the deletion is made again it finds these events.
  Expired events are not reported: the next retention run removes them.
- **An older commit record without the newer one.** When the copy also holds a
  segment of the newer record with events that the index lacks by the older one,
  `trailgrep engine verify` fails and `trailgrep engine repair` asks which of the
  two you want (see "When what is stored can be read in two ways" above). Else the
  copy is the index as it was at that record, when the segments the record names
  are in the copy too.

Copy with the means that remove from the copy what the source removed (`rsync
--delete`, replication that carries deletions), or copy into an empty place.

`trailgrep engine verify` without `--index` also names what is stored under the
name of an index that has no settings: a copy that came without `index.json` holds
segments that nothing reads, and no index is listed for them. The command reports
it as an index that did not verify, with status 1. Until 30 December 2026 it
printed `No indexes to verify.` for such a copy, with status 0.

## Related pages

- [Search engines](search-engines.md)
- [Run on several machines](several-machines.md)
- [Move to another search engine](move-engines.md)
- [Index profiles](../ingestion/index-profiles.md)
- [Capacity planning](capacity-planning.md)
- [Security data lake](../overview/security-data-lake.md)

## Limits

- **A bucket has only ever been a stand-in on one laptop.** The engine was built and
  tested against in-memory copies of S3 and Azure Blob Storage and a stand-in for S3
  that answers over HTTP on the loopback address. No request has been sent to Amazon
  S3, Google Cloud Storage, Azure Blob Storage or any other provider, and the engine
  has never been run with a `gs://` address at all: that path is the S3 code pointed
  at Google's endpoint. Expect to find problems on a first real bucket.
- **One server plans every search.** Its own worker processes or the search nodes of
  [Run on several machines](several-machines.md) read the chunks. The nodes were run
  as processes on one laptop, never on separate machines.
- **The lease that lets one machine at a time merge compares clocks.** The clocks of
  the machines have to agree to within five seconds. A machine that dies in a merge
  keeps the others from merging for up to 95 seconds; they go on ingesting. A machine
  that outlives its lease without noticing does not harm the index, but its merge,
  deletion or retention run fails and has to be run again.
- **An index without receipts does not notice the loss of a segment of new events
  until a commit record names it.** That is an index created before receipts, on 26
  December 2026 or earlier, or with `TRAILGREP_CHUNK_RECEIPTS=0`. In a bucket the
  record names the segment at the next merge, deletion or retention run, at
  `trailgrep engine compact`, or 60 seconds after it was written, when an ingest call
  then finds the lock free. A segment that is lost before that is missing from
  searches without an error. In such an index an upload of new events that arrives
  after its call failed is read as well, so events you sent again are there twice.
  A write that was carried out before its call got an error is found by the call
  itself, which then answers that the events are stored; only one that is carried
  out after the call has looked is read late.
  When such a call could not see whether its segment was stored, the engine is asked
  again and answers "not stored" on a proof only: in a folder the temporary file of
  the write is still there, or, in a folder and in a bucket, no commit record was
  written since the writer last read or wrote one. The file is there for an hour;
  after that a sweep removes it. A bucket has no such file, an index that takes in
  events gets a new commit record every minute or so there, and the first call of a
  process has read no record. With neither proof the engine keeps answering that it
  does not know for as long as the index exists. A segment that is not there may
  never have been stored, or it was stored, merged into another segment and emptied
  since by retention or a deletion, and nothing that is stored tells the two apart:
  sent again, events that were deleted would be back. `trailgrep collect` then
  stops at that file with `pending receipt for ... is still unresolved` and sends
  none of its events, and an ingest node leaves the file pending. What you can do
  is under "A publication whose events were all removed" below. And a store that
  answers a write with success without carrying it out loses those events without
  an error. None of this can be closed for such an index, because nothing but the
  segment itself says that it counts. An index with receipts, which is what you get
  unless
  `TRAILGREP_CHUNK_RECEIPTS` is `0`, has none of it: a segment counts from its
  receipt, a call that failed can be sent again, and a segment that a receipt names
  and that is not stored makes every search of the index fail and say so.
  Nothing switches an existing index to receipts.
- **An ingest call can fail without knowing whether its events are stored.** The
  error says so, and `trailgrep collect`, a connection and an ingest node ask the
  engine again for up to `TRAILGREP_INGEST_RESOLVE_SECONDS`. The runner saves the
  pending request with each affected file's progress. On indexes with receipts,
  ingest nodes and the SQLite-backed ingest runner save this checkpoint before
  publication, including when processing notifications or backfilling with
  worker processes. After a timeout or restart, the next run checks the receipt.
  If the engine still cannot confirm the outcome, the file remains pending.
  Losing the checkpoint store can still cause duplicate delivery.
- **A publication whose events were all removed before its job asked cannot be
  told.** A job that died after a publication was made, and before it wrote that
  down, asks what became of the publication when it is started again. The engine
  answers from the segment, its receipt, the commit record and the segments that
  replaced it. When the segment was merged into others, and retention or a deletion
  has removed every event of it since, nothing that is stored speaks for it any
  more, and the engine does not guess. `trailgrep collect` then stops at that file
  with `pending receipt for ... is still unresolved` and sends none of its events,
  and an ingest node leaves the file pending. A cancelled publication is never in
  this state, at any age: the record of the cancelled publications says what became
  of it. Trailgrep has no command yet that settles one such file on your word. The
  way that exists is to forget what the job wrote down (`trailgrep node ingest
  --forget`, for an ingest job) and read the source again into an index that does
  not hold it yet. The same answer is given for a publication that was cancelled
  before 30 December 2026 and whose void receipt was removed after seven days, as
  it was then: no record was kept of those.
- **A lost receipt can leave a search incomplete.** A search omits the segment
  and reports a partial result. If the warning persists, run `trailgrep engine
  repair` within the seven days the engine keeps these segments by default.
- **Taking in a segment without a receipt can store events twice.**
  `trailgrep engine repair --unacknowledged adopt` cannot tell a segment that lost
  its receipt from one whose writer was stopped and whose caller sent the events
  again. You decide which it is.
- **A deleted index leaves one small object in a bucket.** `index.json`, 25 bytes
  that say the index is deleted, stays until an index of that name is created
  again. An ingest call that finds no `index.json` after its events were stored
  writes the same object. What else is under the name then, the lease object
  included, goes when an index of that name is created.
  On a store that cannot write on a condition the settings are deleted as
  before, and a delete request that is carried out late can still take the settings
  of an index made again.
- **A delayed duplicate receipt from a legacy writer can look like damage.** A client that gets no answer sends its request again, and a bucket can
  carry out both. When the second one is carried out after the segment was merged
  and the old segment removed, 300 seconds after the merge at the default grace
  period, searches of the index fail until you run `trailgrep engine repair`. The
  command gives up no events then: they are in the merged segment. This was not seen
  in a test.
- **`trailgrep engine repair --without-record` guesses.** It takes every merged
  segment that is stored for one that is part of the index. Events that were deleted
  can come back. Where two stored segments hold the same events it stops and asks
  (see "When what is stored can be read in two ways" above). It does not see that
  in segments whose chunks do not say where their events were first written, and
  the events of a merge that never completed can then be there twice.
  It keeps every segment of new events that has no receipt, and counts them: one
  whose writer was stopped before its receipt cannot be told from one the lost
  record named, and when its events were sent again they are there twice.
  Trailgrep keeps no copy of the commit record; a bucket with versioning does.
- **`trailgrep engine repair --without-record` cannot ask for a commit record by
  its name when the process has read none.** In a folder or a bucket that lists
  late (see "Where the folder can be" above) it lists the index again for
  `TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS` and then goes by what is listed.
- **A listing that is behind as a whole is not noticed.** What the engine asks for
  by its name is what a listing contradicts: a receipt for a segment that has
  none, a segment a receipt names, the commit record after the one that is listed.
  A listing that shows an index exactly as it was a moment ago, without a segment
  and its receipt that were stored since, contradicts nothing, and a search by it
  answers without those events. Amazon S3, Google Cloud Storage and Azure Blob
  Storage document that a listing shows what was written before it; a store of
  another make that speaks the S3 protocol may not.
- **A deletion that stopped is on record in the engine only.** Its task says
  `"state": "started"` in the settings of the index, which means that none or all of
  its events are gone. The engine does not run it again by itself. A deletion made
  through the API is sent again by the server; see
  [Data lifecycle](../admin/data-lifecycle.md).
- **A damaged index answers nothing until you decide.** Searches, merges, deletions
  and retention of that index fail until you put the lost segment back or run
  `trailgrep engine repair`. The events of a segment the command gives up are gone.
  When the lost segment came from a merge or a deletion, the segments it had
  replaced are not taken back, even where they are still stored.
- **The health survey checks publication metadata.** A missing committed
  segment or an unresolved receipt can fail this check while the engine still
  answers. A survey cannot detect every damaged byte. To read through the word
  index and decode each live chunk, run `trailgrep engine verify --index main --deep`
  locally against the same engine URL. Omit `--index main` to inspect all listed
  indexes. This read-only check can generate considerable storage traffic.
  A failed verification exits with status 1, and so does one that finds segments
  stored under the name of an index that has no settings. An engine that holds
  nothing verifies with status 0 and says `No indexes to verify.` Preserve source
  objects, receipts and checkpoints before deciding how to recover.
- **Old duplicate chunk numbers can still affect paging.** New writes include the
  original segment ID in each chunk number, so two writers drawing the same number
  get different cursors. Existing cursors survive upgrades and compaction. If
  older chunks already shared a number, a page can skip an event at the same row
  and millisecond. Reingest the original events into a fresh index to correct it.
- **On an empty cache a search makes one request for every segment in its time
  range**, for a slice of its word index, after one for the footers object. A segment
  written since that object was costs a second request, for its end. A chunk is always
  fetched whole.
- **The footers object lists the oldest 1,024 segments of an index.** The others are
  read as before, by their ends. It is written by a machine that may write to the
  bucket: one that ingests, or the server on its hourly retention run. Machines with
  read-only credentials use it and never write it.
- **A segment written before the word index was cut into slices keeps its index in
  one piece**, and a search on an empty cache downloads all of it. A merge writes the
  new kind, and `trailgrep engine compact` writes every such segment again.
- **Every `ingest` call writes at least one object**, and merges send events again:
  2.5 times the size of the index in the measured ingest. Batch events before
  they reach the engine.
- **Ingest takes more CPU than Quickwit**: 1.6 times on the CloudTrail set, at a
  third of the speed, measured when the code that writes a chunk was Python. With
  the library an ingest of a sample of that set used 23% less CPU time (33% in a
  Linux container); the CPU time of the whole set was not measured again.
- **Reading and writing a chunk are native, the rest is not.** Preparing an event,
  the word index and the check of each match are Python, so an ingest got 1.3 to 1.8
  times faster and a search 1.2 to 3.8 times, not more. Threads of one process still
  do not add searches a second; worker processes and search nodes do.
- **The library was built and tested on one laptop** (macOS, arm64) and in the
  Docker image for linux/arm64, where only a few commands were run with it. The
  library and the Python code that loads it have to come from the same build.
- **A search that looks into every chunk is slow next to Quickwit.** With 8 worker
  processes on 1.9 million events it took 0.1 s to 1.3 s, where Quickwit took
  under 0.1 s, and 0.9 s to 8.6 s in one process. The time grows with the number
  of chunks in the time range.
- **A short number that is in most events is the slowest search**: `1` took 21 s in
  one process and 3.5 s with 8 workers on the same set.
- **A pattern on a field that holds long values is checked event by event.** A value
  of 255 bytes or more is in no value column, as on Quickwit. For a field
  that has such a value in the time range, the engine returns the events that may
  match and Trailgrep checks each one. The first page of `errorMessage=*authorized*`
  took 2.6 s with 8 workers. Under `stats` every such event is read, page by page:
  `errorMessage=*authorized* | stats count()` took 110 s with 8 workers.
- **Short records compress less.** Zeek DNS records, 145 bytes each, came to 10.9%
  of raw.
- **Tested on data sets of up to 2.4 GB and 2 million events**, on one laptop, without
  concurrent load.
- **No size on disk per profile.** `trailgrep index list` shows the profile label, and
  the size is the same under any of them.
- Chunks written before 25 December 2026 by a development build do not hold the
  folded copies that a case-insensitive pattern needs for the dotless i and the long
  s. No released version wrote such chunks.
