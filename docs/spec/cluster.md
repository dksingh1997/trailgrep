# The chunk engine on several machines

This document specifies how one deployment of the chunk engine is spread over several
machines: which processes there are, what they share, what they say to each other, and
what happens when one of them stops. The code is `src/trailgrep/cluster/`; the engine
side is `ChunkEngine._fanned` and `trailgrep.engine.chunk.search`. The format of the
index is in `docs/spec/chunk-engine.md` and is not changed by anything here.

## 1. Roles

| Role | Command | How many | What it holds |
|---|---|---|---|
| Server | `trailgrep serve` | one (a second one is a standby) | The data directory: users, rules, alerts, connections. Plans every search |
| Search node (reader) | `trailgrep node search` | any number | Nothing but a cache of what it read |
| Ingest node (writer) | `trailgrep node ingest` | any number | Nothing: its progress is written next to the index |

The three share two things and nothing else:

1. **The place of the index**, `TRAILGREP_ENGINE_URL`: a bucket (`s3://`, `gs://`,
   `az://`) or a folder that every machine sees at the same path.
2. **The cluster key**, `TRAILGREP_CLUSTER_KEY`: at least 16 characters, the same on the
   server and on every search node. Ingest nodes do not need it: they talk to no
   other process, only to the bucket.

Readers and writers are separate processes with separate commands. A machine may run
one of each. Neither opens the data directory of the server.

## 2. Search nodes

### 2.1 What a node does

A search that has to read many chunks is planned by the server: it reads the listing of
the index and the word index, and ends with a list of chunks to read. Without nodes, the
worker processes of the server read them (`TRAILGREP_CHUNK_SCAN_WORKERS`). With nodes,
the list is split among the nodes, each reads its share with its own worker processes
and sends back what it found in each chunk (matching rows, or partial aggregates), and
the server puts the answers together exactly as it does for its own workers. A search
gives the same answer however it was spread; the tests compare the two for every kind
of search.

What a node sends back for an aggregation is small. The events of a chunk that agree
in every field the aggregations read are one document, and the node answers with the
distinct documents of the chunk and the number of events each stands for: counting
19 million events by a field of a few hundred values sends a few numbers for each
chunk, not one for each event. The server asks for that (`"weigh": true` in the
request) when the aggregations are ones the counts answer exactly (`terms`,
`date_histogram`, `cardinality`, `min`, `max`, and `sum`, `avg` and `stats` of whole
numbers). A `percentiles`, and a sum or an average in which a fraction turns up, need
the events one by one in the order they came in: the node then sends one number for
each matching event, as it did for every aggregation before, and the server holds as
many. When a fraction turns up in a search that was weighed, the server runs the
search once more event by event, and remembers the aggregation (the last 256 of
them, by the indexes they were asked of) so that the next search like it is not run
twice. A node that runs older code ignores the request and answers event by event;
the server takes that as well and weighs it itself, so the nodes and the server can be
updated in any order.

A search that reads fewer than four chunks or fewer than
`TRAILGREP_CHUNK_SCAN_MIN_ROWS` events is read by the server itself, with or without
nodes.

Whoever reads a chunk checks a filter once for every different value the chunk holds in
the fields the filter reads. A chunk with more than `TRAILGREP_CHUNK_GROUP_VALUES`
different values (2048; 0 to 1,000,000) is answered through the words of the filter: the
rows that hold them are found first and only those are checked. The setting is read when
a process starts, by the server and by every search node, and changes no answer.

### 2.2 The interface

A node listens for HTTP on `--listen` (default `127.0.0.1:8291`). Keep this port on a
private network. Allow only planners and authorized health and monitoring probes.
The reader caps connections waiting for TLS or their first headers per source IP
and globally. Under pressure it closes the oldest unfinished connection to leave
room for new work. The request line and headers share a 32 KiB limit and a deadline
of three seconds or the reader task timeout, whichever is shorter. Reused sockets
have one second for the next request line and headers.

| Request | Signed | Answer |
|---|---|---|
| `GET /healthz` | no | `{"ok": true, "role": "search", "workers": N}` with `"ready": false` when new work is unavailable |
| `GET /readyz` | no | 200 if ready for work, otherwise 503 |
| `GET /metrics` | bearer token | Read-only Prometheus instrumentation, 401 when disabled or unauthorized |
| `POST /v1/scan` | yes | For each chunk named in the request, what `search.scan_chunk` returns. With `"weigh": true` the aggregation documents of a chunk come with the number of events of each |
| `POST /v1/page` | yes | For each chunk named in the request, the rows asked for |
| `GET /v1/stats` | yes | Counters of the node, and of its bucket when it reads one |

A chunk is named by the key of its segment relative to the address of the engine
(`<index id>/<segment>.tgs`), the size of the segment, and the number of the chunk. A
node refuses a key of any other shape, so a request cannot make it read another object.

Bodies are JSON with tags for the Python types JSON lacks (tuples, bytes, sets, dicts
with keys that are not strings), compressed with zlib from 2,048 bytes. Nothing is
unpickled. A request body may be at most 64 MiB.

### 2.3 Signing

A signed request carries `X-Trailgrep-Time` (epoch seconds) and
`X-Trailgrep-Signature`. HMAC-SHA256 covers the version, method, path, time
and SHA-256 of the body. On POST the planner also sends this digest as
`X-Trailgrep-Content-SHA256`. The reader first authenticates the digest and headers,
then reserves capacity for the declared number of bytes before reading the body.
It compares the received body to that digest before decoding it or accessing the
reply cache. Readers reject a POST without this header. Requests with `X-Trailgrep-Budget-Ms` or
`X-Trailgrep-Reuse` use version `v2` and cover both header values. Requests
without either header use `v1`. Upgrade the planner first and the readers after it. A
reader of this release refuses a planner of an earlier one, which sends no digest
header. That planner then reads every chunk itself: answers stay complete and
searches are slower. A planner of this release works with readers of an earlier
one. To go back, take the readers back first and the planner last. A node refuses a request whose time is more
than 300 seconds from its own clock. The answer is signed over the signature of the
request and its own body, and the server refuses an answer whose signature is wrong, so
a process that does not know the key can neither ask nor answer. Enable TLS for confidentiality. Set `TRAILGREP_CLUSTER_TLS_CERT` and
`TRAILGREP_CLUSTER_TLS_KEY` on the node listeners and `TRAILGREP_CLUSTER_REQUIRE_TLS=1`
on nodes and planners. The planner verifies the hostname against its trust roots.
Use `SSL_CERT_FILE` for a private CA bundle including the usual public roots.

### 2.4 Which nodes

`TRAILGREP_CHUNK_SEARCH_NODES` on the server is a list of `https://host:port`
addresses, separated by commas or spaces. Use one DNS identity per reader.
For plain HTTP only, a host name that resolves to several addresses stands for all of them, which is how a headless service of a container
platform or a DNS name of a group of machines is used: nodes that are added to the
name are used, without a restart.

The server asks every address for `/healthz` every 10 seconds, in the background. A
node that answers is live and says how many worker processes it has. New work
is split among ready nodes in proportion to their configured worker processes.
An in-flight health probe ignores temporary admission pressure. HTTP 429 moves
the rejected share elsewhere for that search without evicting a live reader.
Concurrent first searches wait for the same discovery. A scan orders the chunks by
segment name and ordinal for assignment, then restores the planner's order. With a
stable fleet, appending newer segments usually leaves older chunks on the same node.

For a large filtered first page sorted by time with an exact total, the planner
can first scan four chunks per worker. Once that batch supplies a full page, its
last qualifying millisecond bounds the final page. Later chunks strictly outside
the bound still contribute exact counts. The planner keeps equal timestamps in
contention for the tie-breaker. If a batch cannot be read, the fallback starts
from the entire original set of chunks.

Nodes share in-progress scans and retain their encoded results for immutable
chunks. A hit requires the same packed search body, segment key and size, chunk
ordinal, index and scan flags. The planner selects the live segments on each
search, including after deletion, compaction and retention. The cache holds up
to 65,536 entries or 64 MiB of encoded answers, with a 256 KiB limit per entry.
It excludes failures. A restart discards it.

Above it a node keeps whole replies. The key is the path of the request and the
SHA-256 of its bytes, so a hit is an exact repeat of a scan or page request: the same
items in the same order, the same rows, flags, search body and footers object. Only
the body of a complete answer is kept: no error, no page with fewer rows than were
asked for, no signature. The request is authenticated before the cache is read, and
the reply is signed for that request. The cache holds up to 512 replies in
`TRAILGREP_CHUNK_REPLY_CACHE_BYTES` (8 MiB; `0` keeps none), none of them larger
than 512 KiB. A reply stays true for as long as it can be asked for: a segment has a
name of its own (the time and 48 random bits) and never changes, and a deletion, a
merge, new events and an index that is created again all write segments under new
names, which the planner asks for.

### 2.5 When a node fails

| What happens | What the server does |
|---|---|
| A node does not answer `/healthz` | It gets no chunks until it answers again (looked at every 10 seconds) |
| A node fails, or does not answer within `TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT` (120 s), in the middle of a search | It is dropped from the list, and its share is sent to the nodes that are left, in the same search. The search does not fail |
| A node is gone without a word: its machine stopped, or the network between dropped | A connection that is not taken within `TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT` (3 s) is a failure like a refused one: the node is dropped and its share goes to the others |
| A node took a request and then stops answering: the process is frozen, the machine hangs | Every `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` (2 s) the search asks the nodes it still waits for whether they answer `/healthz`. A node that does not, twice in a row, is given up at once: it is dropped, its request is abandoned and its share goes to the others. With the defaults that is 6 to 8 seconds after it stopped, not 120. The nodes are asked side by side, so that is as long when several of them stop at once. With second requests on (the next row), the chunks of a node that missed one look are asked of a node that answered at once, 2 to 4 seconds after it stopped, and when that node answers the silent one is given up without a second look. A search of several rounds then waits for it in one round and not in each. A node that is given up is asked again once the look at the nodes every 10 seconds finds it |
| A node is there and one request of it hangs or is slow: a worker process that is stuck, a slow disk, a processor that is taken | Once another node has answered, or one was asked nothing in that round, and `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` (5 s) pass without a further answer, the chunks still owed are also asked of such a node. When that node is silent for as long as well, they are asked of a further one, as long as there is one that was not asked for them: two nodes that hang at once cost 10 seconds and not the timeout. A node that was waited for that long is the last to be asked for the chunks of another, so a node that hangs is not the one that is asked for what a second one owes. The first answer is used and the other requests are abandoned. The slow node stays in the list, because it answers `/healthz`. A chunk is only read, so asking twice is safe; it costs the work of the slower request. With one node there is nobody to ask, and the timeout applies |
| A worker process of a node ends under a search: it was killed, or the machine ran out of memory | The node notices within half a second that its worker processes are no longer the ones the search started with. It reads the chunks of that request in its own process and starts a new set of worker processes for the next one. A pool of processes never hands out again what was with a worker that ended, so before this the request waited until the planner's timeout |
| A worker process of a node ends between two searches | The next search finds that the worker processes are no longer the ones the pool was started with, and starts a new set before it hands out a chunk. A worker that waits for a task holds the lock the others take a task under; one that is killed then never gives it back, the pool starts a process in its place, and no chunk is read by that pool again. Before this the node said it was there and every search that needed its workers waited for it, for as long as it ran |
| The store closed a connection that a process kept for its next request (`trailgrep.aws.pool`): it was quiet for too long, the store restarted | The connection is looked at before a request is written to it; one that is closed, or has something to read where nothing was asked, is closed and a new one is opened. A request that was written before the close was seen fails without an answer: a `GET` or `HEAD` is sent once more on a new connection, any other request fails as on a new connection and the client tries it again (it cannot be told whether the store took a write; a conditional write that it did take is refused the second time, as before). The others kept for that host are closed with it. No search and no ingest call fails |
| The store is away for some seconds and refuses connections, or its name cannot be looked up | A client of the store (`trailgrep.aws.s3`, `trailgrep.objstore.azure`) sends a request again when its connection failed or it ran out of time, and after status 429, 500, 502, 503 or 504: `TRAILGREP_BUCKET_ATTEMPTS` times in all (5, 1 to 20), with a wait before retry `n` (from 0) of at most `TRAILGREP_BUCKET_RETRY_SECONDS` (0.5) times 2 to the power `n`, never more than `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` (20), drawn between half of that and the whole (`trailgrep.aws.retries`). The waits of five attempts add up to 3.75 to 7.5 seconds, of eight to 25.75 to 51.5. A store that is back within the smaller number and stays fails no call; one that is away for longer than the larger number fails every call under way, with the error of the last attempt. One attempt waits `TRAILGREP_BUCKET_REQUEST_SECONDS` (60) for the store: a request that the store had taken and not answered when it vanished waits that long before it is sent again. Until 28 December 2026 these numbers were constants |
| The connection to the bucket drops in the middle of a chunk: the bucket restarts, a proxy closes the connection | Whoever reads (a node, a worker process, the server) asks for the rest of that range, of the same version (`If-Match`), three times at most for one body (`TRAILGREP_BUCKET_BODY_RESUMES`), and each request is tried again as any other (`TRAILGREP_BUCKET_ATTEMPTS`, five, with pauses that double from half a second at most, `TRAILGREP_BUCKET_RETRY_SECONDS`). The search does not fail. Until 28 December 2026 only a whole object was asked for again, and the search failed with `cannot read ...: object body ended after N of M bytes` |
| All configured readers refuse admission and local scans are disabled | The API returns 429 with a retry delay. A busy or timed-out reader stays eligible for later work |
| Every node is gone | The worker processes of the server read the chunks (when `TRAILGREP_CHUNK_SCAN_WORKERS` is 2 or more), otherwise the search reads them itself. The search is slower and does not fail |
| A node says a segment is gone (a merge replaced it) | An open local file can still serve the search. For a vanished bucket segment the planner refreshes the listing and retries within the same search, with a bounded retry count |
| A reply omits a requested chunk, page row or required scan data | The planner redistributes the affected share and falls back to a local read if necessary |
| A node answers with a wrong signature | It counts as failed |
| The server no longer waits for a node (it gave it up, or the answer of another node came first) and closes the connection | The node observes the disconnect at cooperative checkpoints and releases its reservation. It counts the disconnect as `hung_up` in `GET /v1/stats`. A synchronous read may still have to finish |
| Nodes are named and the cluster key is missing or shorter than 16 characters | Searches that would use the nodes fail with a message that names both variables |

A node keeps nothing that has to survive it. A node that is started again is used
within 10 seconds.

## 3. Ingest nodes

### 3.1 The job

`trailgrep node ingest <path or url> --source <type> --index <name>` works on a
**job**: the files under one path, read as one source type into one index. Every node
started with the same arguments works on the same job. The name of the job is made
from the index, the path and the source type, or given with `--job`.

The files are spread over `--partitions` **parts** (64 when not given) by a hash of
their names (`crc32(name) % partitions`). A worker process of a node takes a part
nobody holds, ingests its files one after another, lets go of it, and takes the next.
A node ends when no part has anything left, or with `--watch` looks for new files
every `--interval` seconds for ever.

The settings of a job (source type, index, path, number of parts) are written once,
with a write that succeeds for one writer only. A node that is started with other
settings under the same job name stops with a message.

A job is true of one index. `job.json` also holds what the engine says the index is
(`Engine.index_uid`, another text for every creation of the name) and where the node
was told to write. A node compares them when it starts and each time it takes a
part. When the index is gone although files are written down as done, or is not the
index they were written down for (it was deleted and created again, or the node
writes to another engine), the node ingests nothing and says so (`StaleJob`): going
on would leave the files that are written down out of the new index.
`trailgrep node ingest` with the same arguments and `--forget` removes what the job
wrote down and ingests nothing; the nodes started next read every file again. An
engine that cannot tell one creation of a name from another is trusted for as long
as an index of that name exists.

### 3.2 What is written, and where

Next to the indexes, under the address of the engine (or under `--state`, in a bucket
or folder every node sees):

```text
_ingest/<job>/job.json                          the settings of the job, and the index it writes into
_ingest/<job>/parts/p0007.lease.0000000003      who holds part 7 (generation 3)
_ingest/<job>/parts/p0007.g<number>.state.json  progress of part 7 at this generation
_ingest/<job>/parts/p0007.g<number>.checkpoint.<epoch>  witness for the saved state
_ingest/<job>/forgotten.json                    when the job was last forgotten (`--forget`), if ever
```

A holder writes its own state object. Its generation is normally the lease number.
If an offline restore omitted the lease and reset numbering, the holder uses one
more than the highest surviving state generation. For each file, the furthest
recorded offset across all the state objects counts. A write of a former
holder that arrives late therefore cannot take back what the next holder wrote. A
holder removes the state objects it read once its own holds all they said.

This is version 3 of the state (`STATE_VERSION`), of 30 Dec 2026. Version 1 kept one
object, `p0007.state.json`, for a part. Version 2 gave every holder a state object of
its own and wrote the index into `job.json`. Version 3 adds the witness of a
checkpoint and the record with the index, which the next paragraphs describe.
`job.json` says the version. This release goes on with a job of version 1 or 2 and
makes it one of version 3 when it opens it. A release refuses a job of a version it
does not know, so a release that wrote version 2 refuses a job this release has
opened. It has to: it would replace the state object of a part with one that names no
publication, next to a witness and a record it knows nothing of, and this release
would then refuse the part although nothing was lost. So every node of a job runs the
same release, and every node of a job is stopped before it is upgraded.

The chunk writer also keeps an independent record under the index itself,
`<index id>/ingested.<index tag>.<hex job name>.p0007.g<number>`. This stores the
job epoch and the latest segment ID for one part. The writer first checkpoints
the pending receipt with its previous and proposed publication IDs, then saves
the proposed ID with a `pending/` prefix in the index, then allows the engine
to publish. The ordinary receipt protocol resolves the offsets. Before writing
settled offsets, the writer replaces the provisional index record with the
settled ID. This costs one additional small write per settled publication.
A provisional record is accepted only with a matching unresolved receipt.
A settled checkpoint requires a settled record with the same ID. A mismatch
stops that part with `StaleJob`, including when all its files look complete.
After writing its own record the holder can remove earlier generations.
`--forget` clears the job’s records and allows an intentional replay.

Only the newest record of a part is read, so a holder needs a record of its own
before it changes what the checkpoint says. It writes one, with the value it
found, before the first checkpoint of its generation (`-` when the part has
published nothing yet). That costs one more small write for each lease that
writes something down. Without it the newest record would still be the former
holder's, and a write of that holder that reaches the store late (a lost reply,
a store that was held up) would be read as the part's publication after the new
checkpoint had stopped naming it: every later holder would stop with `StaleJob`.
With it the late write lands on a lower generation, which no reader looks at,
and the next holder removes it. A holder that stops between its record and its
first checkpoint leaves a record with a generation no state object has. When a
restore omitted the leases, the next holder therefore numbers itself above the
newest record as well as above the newest state object.

A part that a release before version 3 wrote has ingested files and no record.
Nothing ties such a part to its index: with `_ingest/` lost, or only its `parts/`,
the next node would start the part again and store every event of it a second time.
The first holder of this release therefore binds the part before it ingests
anything, and also when nothing is left to ingest. It gives the part a publication
of its own, `legacy.g<number>.<digest>`, which names no segment: the generation of
the holder and a digest of what the checkpoint says of every file. It writes the
record first and then the checkpoint that names it, in the order above. A node
without the lease does not pass over such a part: it takes the lease once. A holder
that stops between the two writes leaves the record without the checkpoint. The
next holder takes up the same publication when the checkpoint still says what the
first holder read, and stops with `StaleJob` when it does not: the job was then put
back from an older copy than the index. A part whose checkpoint has no finished
file, no counted event and no request the engine may have stored is not bound: it
has published nothing.

A loss before this release has opened the job once leaves no record to go by: a job
folder of an earlier release that is lost before the upgrade looks like a new job.
So does the lost state of a job on a chunk index without receipts, whose records
never name a publication, and of a job on another engine, which keeps none. The
holder of a part that has no state object of the job therefore asks the index itself
before it reads a file (`Claimer._not_in_index`): a search for the events whose
`_file` is one of the part's files, `TRAILGREP_INGEST_CHECK_FILES` (1000) names at a
time, with a count that has to be exact. An event is a `StaleJob`, and the node
ingests nothing more. With none, the holder writes the first checkpoint of the part
before its first request (`_PartState.begin`): it names no file, and with the chunk
engine it comes after the record `-` and before the witness, like every first
checkpoint of a generation. A part without a state object is therefore one of which
nothing was sent, and a part is asked about once. An answer for a part of the index,
or none, fails the pass as any error does. `forget_job` writes
`_ingest/<job>/forgotten.json` (`{"at": seconds}`) before it removes anything. The
next `job.json` keeps it as `forgotten`, and the question then counts only events
whose `_ingest_time` is at least the first whole second that is more than the allowed
difference of two clocks (5 s) after it: the earlier ones are ingested again on
purpose. `TRAILGREP_INGEST_CHECK_INDEX=0` leaves the question out, and 2 asks
always. With 1, the default, a part is not asked about when the records tell
(`Claimer._records_tell`): the job was started by this release in a folder that held
no state (`"records": true` in `job.json`) and its chunk index has gone by receipts
since it was created. A question searches every segment for each name, so it is
asked only there where nothing else can tell. The default does not see the whole
folder of an older job that is lost before this release opened it, on an index with
receipts: the next `job.json` is that of a new job. A name of 255
bytes or more, which no engine holds as one word, is not asked about. A node that
is told to stop while it asks writes nothing and leaves the part as it found it.
Not covered: a part of an earlier release, of an index without receipts or of
another engine whose state was put back from an older copy and still names files.
It cannot be told from a part whose holder was killed between a request and the
write that follows it, and that one goes on.

The version does not hold off a node of an earlier release that was running when
this release first opened the job: it read `job.json` before. When such a node
writes to a part, it leaves a state object that names no publication, and the
witness and the record of this release stay where they are. This release then stops
at that part with `StaleJob` (`missing established ingest checkpoint`, or `ingest
checkpoint does not match the index`), and nothing was lost. The way out is by hand.
Stop every node of the job. For the part the message names, remove its witnesses
(`_ingest/<job>/parts/p0007.g*.checkpoint.*`) and its records with the index
(`<index id>/ingested.<index tag>.<hex job name>.p0007.g*`), both: either alone is
still refused. The part is then one of the earlier release again, and the next
holder binds it as above and goes on after the files that are written down. This is
only right while the job folder is the newest there is. When the job or the index
was put back from a copy, both are restored from the same snapshot instead.
`--forget` is no way out here: it reads every file again.

The events themselves go where every ingest goes: each request to the engine becomes
one segment object `<index id>/<id>.tgs`. Writers take no lock for that: a segment has
a name of its own, so any number of them write at once.

### 3.3 Leases

A lease on a part is an object whose name ends in a generation number, holding the
owner and the time it runs out. The rules:

- **Take.** Read the newest generation. When it is in force, the part is someone
  else's. Otherwise write the next generation with a conditional write that succeeds
  only when no object of that name exists: S3 `If-None-Match: *`, GCS
  `x-goog-if-generation-match: 0`, Azure `If-None-Match: *`, a hard link in a folder.
  Of any number of takers, one gets it. A taker lists again after it has written and
  gives way when it sees a generation after its own.
- **Renew.** The holder writes its generation again every third of `--lease-seconds`
  (60 when not given).
- **Release.** The holder marks its generation released, and another node can take
  the part at once.
- **Run out.** A lease that was not renewed is in force until five seconds after its
  time, which is how far the clocks of two machines may be apart.

A store without conditional writes is used the way the engine locks an index in a
bucket: write, wait 0.3 seconds, read back. `atomic_create` finds out which kind a
store is, once.

### 3.4 Progress and repeats

The progress of a file is written after **every** request the engine accepted: how many
events of the file are in the index. A node that takes over a part goes on after the
last event that is written down.

For a chunk index with receipts the holder also writes a pending record before
each segment is published. It records the segment identity, expected size, index
generation and the per-file offsets on both sides of publication. This adds a
state write per segment. After a crash, the next holder checks the receipt before
advancing or retrying. It stops if the outcome is still unknown.

| What happens | What follows |
|---|---|
| A node is stopped (Ctrl-C, `SIGTERM`) | It sends no further request, writes its progress, releases its parts and ends. Another node goes on at once, in the middle of the file |
| A node is killed, or its machine goes away | Its leases run out after `--lease-seconds`. Another node takes the parts and goes on after the last request that was written down. Without receipt checkpoints up to one request per worker can repeat |
| A node is held up for longer than its lease (a long pause, a network that was down) | It notices before the next request, sends none, writes no progress and gives the part up. The other holder goes on from what is written down. A holder that loses its lease before completing its publication checkpoint cannot publish. Without receipt checkpoints, an in-flight request can repeat. The node says in `errors` that the lease was lost and looks for another part. That is no failure of the node: one that is told to stop after it leaves with status 0. Five passes in a row that lost their lease or failed, with none between them that went through, end the worker process |
| The engine refuses a request (the bucket cannot be reached) | The request is tried again after 5 seconds. After five failures in a row the worker ends with an error, and the part is released |
| The store or the engine fails while a worker opens the job (`Claimer.open`) | A worker of a node that watches asks again with the waits of a pass that failed (5 seconds to a minute, not the same for two workers), is not ready meanwhile and says so once on the standard error, and once more when it could start (`Claimer._start`). Until 30 December 2026 it ended with status 0 and nothing took its place. A worker of a node without `--watch` ends, and the node ends with status 1. What is told as a `ValueError` is no failure of a store: the job refuses the worker (other settings, another release, a `StaleJob`), its report says `refused`, and it is not asked again |
| The engine fails after it stored a part of a request | Its error says how many events, from the first, are settled (`accepted` and `rejected` on `EngineError`). Those are written down, each on the file it came from, and the next request goes on after them |
| The engine fails and cannot tell whether the events of a request are stored (`unknown` on `EngineError`) | The runner asks the engine what became of them (`resolve`, with what the error carries in `pending`) for `TRAILGREP_INGEST_RESOLVE_SECONDS`, 300 when not set, with pauses that double from 0.2 to 5 seconds, and sends nothing meanwhile. Before asking, the runner checkpoints the request token and the accepted prefix for each affected file together in the part's state. After a stop or timeout, the next holder asks again. A confirmed write advances each file by its own share of the accepted prefix. A confirmed failure allows a retry. Files without a verdict remain pending |
| The answer of the engine does not account for every event of a request (`ingested` and `rejected` do not add up to the number sent) | The request is taken as failed (`EngineAnswerError`) and its events are sent again. Nothing is written down as done on the word of such an answer |
| A file is replaced or written to after it was listed | The read is held to the listing: an object by its ETag, a local file by its size and modification time (`objstore.open_listed`). The file is left out, nothing is written down for it, the report counts it as `changed`, and the next listing shows it as what it is then. A node that does not watch ends without it and says to start it again |
| The index is deleted, or deleted and created again, while files are written down as done | The node ingests nothing and says so (`StaleJob`, section 3.1) |
| A file cannot be read because of what it holds (damaged, wrong format) | It is tried three times, then marked failed in the state and left; the node ends with status 1. `trailgrep node status` counts it |
| A file cannot be read because the store failed (it could not be opened, its bytes stopped coming, or the store could not be asked about it after the read) | The read is recorded as failed and uses up none of the three attempts (`ObjectResult.store_failed`, `retry_store_failures` of the runner). The state object of the part notes the file under `waits` with its ETag, the number of such failures in a row and the time of the last. A node that watches reads the file again `TRAILGREP_INGEST_OBJECT_RETRY_SECONDS` (5) after the first failure and twice as long after each further one, `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS` (300) at most, and does not take a part in which every file that is left waits. Any other outcome of the file ends its waits, and so do events of it that the engine accepts. A node without `--watch` does not wait: it reads the file three times in its run and ends with status 1. `trailgrep node status` counts the file as `failed`, `retrying` and `left` until it is read, and `trailgrep_writer_source_failures_total` counts the reads. A release before these entries ignores `waits` and reads the file at once |
| A worker process of a node with several dies: the system killed it for its memory, the native library crashed | The node starts another in its place within a second and says so on its standard error, `TRAILGREP_INGEST_WORKER_RESTARTS` times at most (5) in `TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS` (3600; 0: in the life of the node) and 5 seconds apart. The part the worker held is taken over when its lease runs out, as for a killed node. The report of the node counts the starts (`restarted`). A node that has started as many as it may, or with the first setting at 0, says so, goes on with the workers it has and is not ready; it starts the missing worker when a start has left the count, and ends with status 1 when it is short of a worker at its end. A node none of whose workers runs, and that may start none, ends |
| A worker process of a node that watches ends without being told to | The status it leaves with says what the node does (`_claimer_main`). 75 (`EXIT_AGAIN`): it ended with a failure nobody sent it away with, and was not refused; its report is marked `again` and does not stand for its place. The node starts another as for a worker that died, with the same count and the same 5 seconds. 0: the job refused it; another would be refused as well, so none is started, and the node says why once the other workers have gone on for 5 seconds. A worker of a node without `--watch` always leaves with 0: it is done, or its report says what failed |
| The node process dies | Its worker processes notice that their parent is gone and stop |

Delivery is **at least once**. An event keeps the same `_id` when it is ingested a
second time, so the repeats can be found; they are not removed.

### 3.5 Settings of a node

| Option | Default | Meaning |
|---|---|---|
| `--workers` | `TRAILGREP_INGEST_WORKERS`, else one for each processor, at most 64 | Worker processes of this node, 1 to 64. Each holds one part at a time. The default was 1 until 26 Dec 2026 |
| `--partitions` | 64 | Parts of the job. At most this many worker processes work at once, over all nodes |
| `--batch-events` | 16000 | Events in one request to the engine, and so in one segment before merging |
| `--lease-seconds` | 60 | How long a part stays held after its node went away |
| `--state` | next to the index | Where the job is kept, when not next to the index |
| `--job` | from index, path and type | The name of the job |
| `--watch`, `--interval` | off, 30 | Keep looking for new files |
| `--profile` | `lean` | The profile of an index the job creates |
| `--all-files` | `TRAILGREP_INGEST_ALL_FILES` (`1` or `0`), else off | Also files whose names do not look like the source type. Not part of what the nodes of a job have to agree on: a job goes on with more names, and a file is still ingested once |
| `--forget` | off | Ingest nothing: remove what the job has written down as done, so that the nodes started next read every file again. For an index that was deleted. Every node of the job is stopped first |

A node writes one note to its standard error when files are left alone because of their
names, and again when their number changes; the report of a node that ends has
`files_seen` and `files_matching`. Until 26 Dec 2026 nothing was said, and a node
started with `--watch` on files with other names looked as if it had nothing to do.

## 4. What stays as it was

- **Merging.** After a request, a writer merges the small segments of the index when
  enough have gathered and no other writer is merging. Merges of an index are
  serialized by the lease of the index (`<index>/rewrite.lease.<n>`, the same kind of
  lease as that of a part: taken with a conditional write, 90 s, written again every
  30 s by its holder, so the lease of a writer that was killed in a merge ends 95 s
  after its last renewal); a writer that does not
  get it does not wait and goes on writing.
- **The commit record.** The lease keeps two writers from rewriting an index at once;
  the commit record of the index (`<index>/commit.<number>-<identity>`,
  `docs/spec/chunk-engine.md`, section 4.8) is what keeps the index right when the
  lease does not. A merged segment is part of the index only when the newest record
  names it, and the record is written only when none has its number. A writer that
  was held up for longer than its lease while it merged or removed events finds its
  number taken: its operation fails with status 409, what it wrote is removed, and
  it starts from the index as it is now when it runs again. The upload of a merged
  segment that gets no answer and arrives later is named by no record: it is not
  read, and it is removed an hour later. A segment the record names that is not
  stored makes the searches of that index fail until it is put back or
  `trailgrep engine repair --index NAME` gives it up. A segment of new events is
  part of the index from the moment its receipt is stored
  (`<index>/added.<segment>.<size>.<identity>`, written by `ingest` after the
  segment, without the lease): a lost one is missed at once, and an upload that
  arrives after its call failed has no receipt and is not read. The next record
  names such segments and their receipts go. In a bucket that is at the latest 60
  seconds after they
  were written, or what `TRAILGREP_CHUNK_SEAL_SECONDS` says, when a writer then
  finds the lease free. A deletion of events or a retention run is one record,
  however many segments it rewrites: a search sees the index before it or after it.
  The settings of an index are written only on the settings that were read
  (`objstore.put_if_match`), so a request that arrives late does not undo a newer
  change.
- **Reading while writing.** A segment a merge replaced stays for
  `TRAILGREP_CHUNK_GRACE_SECONDS`, so a search a node started before the merge ends.
  What a deletion replaced is removed at once: a search that was reading such a
  segment is run again once and reads by the record of the deletion.
  A search node that keeps its listing (`TRAILGREP_CHUNK_LIST_SECONDS`) asks before
  each search whether the commit record of that listing is still the newest, so what
  a deletion or a merge took out is not read again. It asks by the name of the
  record, which carries the identity of the index, so an index that was deleted and
  created again is listed anew.
- **The server.** One server process plans searches, runs detections and serves the
  API. A second server on the same data directory is a standby
  (`docs/spec/server.md`).

## 5. Stopping a node

A node is told to stop with Ctrl-C or `SIGTERM`. Two things send that signal to every
process of the node at once and not to the main one alone: a terminal, and
`systemctl stop` unless the unit says `KillMode=mixed` (the shipped units do).

A node that is told to stop while it still starts, before it has taken a request or a
part, leaves at once with status 143 (`trailgrep.cli.entry`). In a container it used to
miss that signal, because the first process of a container gets none it has not asked
for: it ran on and was killed when its time to stop was over.

- **Ingest node.** Its worker processes ignore both signals. The main process tells
  them to stop; each sends no further request, writes its progress, releases its parts
  and ends. With the chunk engine a worker also starts no merge of small segments from
  then on (`ChunkEngine.leaving`, which the node sets to its stop signal): it finishes
  the one that is under way, and the next writer merges what is left. A merge reads and
  writes whole segments, and over a slow store one takes longer than a node is given.
  A worker that has not ended after 120 seconds is killed, and what it held is taken
  over as after any kill.
- **Search node, and the worker processes of the server.** The workers are a pool of
  the standard library, which ends them with `SIGTERM` and takes the lock of its task
  queue to do so. A worker that the signal to the group killed while it waited for a
  task died holding that lock, and the pool then never closed: the node did not stop.
  `fanout._end` gives the pool 3 seconds, then kills the workers and goes on.

## 6. Sizes

Two sizes decide what a search has to fetch and decode, and a third when segments
are merged. They are read from the environment when a process starts, by every
process that ingests or merges.

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_CHUNK_ROWS` | 8000 | Events in a chunk (100 to 1,000,000). A chunk is fetched and decoded whole |
| `TRAILGREP_CHUNK_COMPRESSION` | auto | Writers and compactors can use `deflate` to skip LZMA2 on new streams, keeping the same column encodings and format. Readers accept mixed chunks. |
| `TRAILGREP_CHUNK_DEFLATE_WITHIN` | 30 | With `auto`: a stream is written with DEFLATE when that is at most this many percent larger than LZMA2 (0 to 1000). DEFLATE is read several times faster, so a larger number gives a larger index that is searched faster. It was 5 until 27 December 2026. Readers accept mixed chunks. |
| `TRAILGREP_CHUNK_SEGMENT_CHUNKS` | 256 | The most chunks in a merged segment (2 to 4096). A segment is one object, with one footer and one word index. With 2, nothing is merged. The default was 64 until 26 Dec 2026 |
| `TRAILGREP_CHUNK_MERGE_AT` | 8 | Small segments of about one size are merged once this many have gathered (2 to 64) |

A search reads chunks and segments of any size, so the sizes can be changed on an index
that holds data: new chunks have the new size, and a merge re-packs chunks that are
smaller than half of it. `trailgrep engine compact` merges what is there at once.
`bench/harness/sizing.py` measures what other sizes cost;
`bench/results/chunk-engine-sizing.json` has the figures.

## 7. Limits

- Signing authenticates requests. Use HTTPS and strict cluster TLS for encryption.
  Upgrade the planner before its readers, and take the readers back before the
  planner (section 2.3).
- A reader admits up to `TRAILGREP_READER_MAX_INFLIGHT` active requests and
  `TRAILGREP_READER_QUEUE_SIZE` waiting requests. A saturated reader may reject
  work before either count is reached if the byte allowance is exhausted.
- The server plans every search and reads the word index itself. Nodes add reading
  capacity, not planning capacity.
- For a `percentiles`, and for a `sum`, `avg` or `stats` over values with a fraction,
  a node sends one number for each matching event and the server holds them until the
  search ends: four bytes an event. The other aggregations are answered from counts
  (section 2.1).
- A search lists the index in the bucket before it asks a node. While the bucket does
  not answer, searches wait for it and no node can stand in. In the failure drills
  (`bench/results/failure-drills-24gb.md`) the bucket was frozen for 12 and 15
  seconds: the searches of that time took that long, and none failed or was wrong.
- Stream detections (rules that look at each event as it arrives) are fed the events
  the server ingests, not the events ingest nodes write. Once a minute the evaluator
  compares, per index and minute, what the stream matcher was fed with what the
  engine holds, and evaluates a window that holds a minute with more events in the
  engine by search (`docs/spec/detections.md`). An event an ingest node writes more
  than five minutes after its time is found up to ten minutes later. Scheduled
  detections search the index and see everything.
- An index without receipts does not notice the loss of a segment of new events
  until a commit record names it, and an `ingest` can fail without knowing whether
  its events are stored (`docs/spec/chunk-engine.md`, section 9).
- Ingest nodes read files from a path or a bucket. Sources that are pulled from an API
  or pushed to the server are ingested by the server.
- Search nodes read the indexes of the chunk engine; `trailgrep node search` is refused
  for another engine, which has its own way to search on several machines. Ingest
  nodes write through the engine contract, so they work with every engine: with
  Quickwit there is no place next to the index, and `--state` has to name a bucket or
  a folder every node sees.
- Measured on one machine only, with every node a process of its own and the index in
  a local S3 stand-in. `bench/results/chunk-engine-cluster.json` has the figures.
