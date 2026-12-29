# How often a request to the bucket is sent again

28 December 2026 · [Every figure](bucket-retries.json) · Code: `src/trailgrep/aws/retries.py`, tests: `tests/aws/test_aws_retries.py`

> **Which builds these are.** The commit ids in this report are those of the machine
> it was measured on, not of the public repository. Every replay ran the code of this
> change. What differs between two rows of a table is the settings of the client.

**A client of the bucket sent a request five times, with waits between the attempts
that add up to 3.75 to 7.5 seconds. Those numbers were fixed in the code. They are five
settings now, and the numbers that were fixed are their defaults. In replays against the
stand-in for S3 the store was killed and stayed away. Away for 5 seconds, the client as
it comes gave up 11 reads and 9 writes, and with six attempts, or with a first wait of
2 seconds, none. Away for 20 seconds, it gave up 57 reads and 36 writes as it comes
and none with eight attempts (56,384 reads, 28,095 writes). Away for 40 seconds, it gave up
none with ten attempts (68,018 reads, 32,081 writes). That holds when the store stays once it
is back: when it went away again 10 or 15 seconds later, 2 reads of 13,013 with eight
attempts and 2 of 14,486 with ten had their last attempt in the second absence and gave
up. In 36 replays, 579,550 reads and 268,344 writes, no read returned other bytes than its object
holds and no write that was acknowledged was missing or different afterwards. A
fleet of six ingest nodes and three search nodes on 24 GB, given eight attempts, had
its store killed for 20 seconds four times: none of its 2,386 answers was an error or
wrong, and every one of the 19,392,070 events was in the index once. With five
attempts 29 of its 2,384 answers were errors, all of them while the store was killed, and
every event was in the index once as well.**

## What changed

The S3 client, which Google Cloud Storage uses too, and the Azure Blob Storage
client send a request again when its connection failed or it ran out of time, and when
the store answered that it is busy or broken. How often, and how long they wait, is
read from the environment when a client is made:

| Setting | Default | From | To | What it is |
|---|---|---|---|---|
| `TRAILGREP_BUCKET_ATTEMPTS` | 5 | 1 | 20 | How often a request is sent before the call fails |
| `TRAILGREP_BUCKET_RETRY_SECONDS` | 0.5 | 0.01 | 60 | The longest wait before the second attempt. It doubles with each attempt after that |
| `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` | 20 | 0.01 | 600 | The longest single wait, and the most that is taken from a `Retry-After` |
| `TRAILGREP_BUCKET_REQUEST_SECONDS` | 60 | 1 | 3,600 | How long one attempt waits for the store: to connect, to take the request, and for each piece of the answer |
| `TRAILGREP_BUCKET_BODY_RESUMES` | 3 | 0 | 20 | How often the rest of an object is asked for when its body broke off |

Each wait is drawn between half of its longest and the whole of it. So the waits of
one call, when every attempt fails, add up to:

| `TRAILGREP_BUCKET_ATTEMPTS` | At least | At most |
|---|---|---|
| `5` | 3.75 s | 7.5 s |
| `6` | 7.75 s | 15.5 s |
| `7` | 15.75 s | 31.5 s |
| `8` | 25.75 s | 51.5 s |
| `9` | 35.75 s | 71.5 s |
| `10` | 45.75 s | 91.5 s |

A call whose attempts all fall into the time the store is away gives up. A store
that refuses connections and is back within the first number cannot make a call give
up; one that is away for longer than the second number makes every call give up that
was under way. The replays below look at both ends and at what lies between.

## The store away for 5, 20 and 40 seconds

A client in a container reads or writes while the store, in another container, is
killed, stays away and is started again. Reads: 8 threads, parts of 256 KiB at 64
places of 8 objects, each compared with what the object holds. Writes: 4 threads,
objects of 64 KiB, every third with `If-None-Match: *`; at the end every write that was
acknowledged is read back and compared. A thread waits 20 ms between its requests.
Connections are kept, as they are by default. "Failed" is a call that gave up after its
last attempt. The settings are written without their `TRAILGREP_BUCKET_` in front. While
the store is away its name cannot be looked up, or a connection to its address is
refused: an attempt fails without waiting for the time it may take.

**Reads**

| Store | Settings of the client | Its waits add up to | Reads | Failed | Wrong bytes | Slowest |
|---|---|---|---|---|---|---|
| Away for 5 s, four times, 8 s apart | as they come | 3.75 to 7.5 s | 18,116 | 11 | 0 | 7.23 s |
| Away for 5 s, four times, 8 s apart | `ATTEMPTS=6` | 7.75 to 15.5 s | 16,172 | 0 | 0 | 12.3 s |
| Away for 5 s, four times, 8 s apart | `RETRY_SECONDS=2` | 15 to 30 s | 14,546 | 0 | 0 | 12.75 s |
| Away for 20 s, three times, 10 s apart | as they come | 3.75 to 7.5 s | 18,037 | 73 | 0 | 6.96 s |
| Away for 20 s, three times, 10 s apart | `ATTEMPTS=7` | 15.75 to 31.5 s | 13,777 | 5 | 0 | 35.88 s |
| Away for 20 s, three times, 10 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 13,013 | 2 | 0 | 36.86 s |
| Away for 20 s, three times, 60 s apart | as they come | 3.75 to 7.5 s | 61,054 | 57 | 0 | 35.74 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=7` | 15.75 to 31.5 s | 59,693 | 1 | 0 | 35.85 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 56,384 | 0 | 0 | 39.73 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=8`, `REQUEST_SECONDS=10` | 25.75 to 51.5 s | 63,206 | 0 | 0 | 38.71 s |
| Away for 40 s, twice, 15 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 14,541 | 8 | 0 | 96.21 s |
| Away for 40 s, twice, 15 s apart | `ATTEMPTS=10` | 45.75 to 91.5 s | 14,486 | 2 | 0 | 79 s |
| Away for 40 s, twice, 100 s apart | `ATTEMPTS=10` | 45.75 to 91.5 s | 68,018 | 0 | 0 | 60.5 s |

**Writes**

| Store | Settings of the client | Its waits add up to | Writes | Failed | Wrong bytes | Acknowledged and lost | Slowest |
|---|---|---|---|---|---|---|---|
| Away for 5 s, four times, 8 s apart | as they come | 3.75 to 7.5 s | 8,635 | 9 | 0 | 0 | 6.65 s |
| Away for 5 s, four times, 8 s apart | `ATTEMPTS=6` | 7.75 to 15.5 s | 7,694 | 0 | 0 | 0 | 11.58 s |
| Away for 5 s, four times, 8 s apart | `RETRY_SECONDS=2` | 15 to 30 s | 6,470 | 0 | 0 | 0 | 12.26 s |
| Away for 20 s, three times, 10 s apart | as they come | 3.75 to 7.5 s | 6,298 | 18 | 0 | 0 | 65.54 s |
| Away for 20 s, three times, 10 s apart | `ATTEMPTS=7` | 15.75 to 31.5 s | 5,117 | 0 | 0 | 0 | 60.5 s |
| Away for 20 s, three times, 10 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 6,516 | 0 | 0 | 0 | 60.41 s |
| Away for 20 s, three times, 60 s apart | as they come | 3.75 to 7.5 s | 28,507 | 36 | 0 | 0 | 7.02 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=7` | 15.75 to 31.5 s | 27,900 | 1 | 0 | 0 | 27.69 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 28,095 | 0 | 0 | 0 | 35.75 s |
| Away for 20 s, three times, 60 s apart | `ATTEMPTS=8`, `REQUEST_SECONDS=10` | 25.75 to 51.5 s | 27,766 | 0 | 0 | 0 | 36.84 s |
| Away for 40 s, twice, 15 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 8,428 | 5 | 0 | 0 | 48.81 s |
| Away for 40 s, twice, 15 s apart | `ATTEMPTS=10` | 45.75 to 91.5 s | 7,212 | 0 | 0 | 0 | 55.67 s |
| Away for 40 s, twice, 100 s apart | `ATTEMPTS=10` | 45.75 to 91.5 s | 32,081 | 0 | 0 | 0 | 54.72 s |

**As it comes.** Five attempts cover 3.75 to 7.5 seconds. A store that is away for 5
seconds lies between the two, and which calls give up is chance: 11 reads and 9
writes did. Away for 20 seconds, a call that met the absence early enough gave up
before the store was back: 57 reads and 36 writes, and 73 and 18 when the store came
back for 10 seconds only.

**More attempts, or longer waits.** With six attempts the waits add up to at least
7.75 seconds, and with a first wait of 2 seconds to at least 15: more than the 5 seconds
the store was away. No call gave up, of 16,172 reads and 7,694 writes with six attempts and of
14,546 and 6,470 with the longer wait. Away for 20 seconds, seven attempts (15.75 to 31.5
seconds) lie between: 1 read and 1 write gave up. Eight attempts (at least 25.75
seconds) gave up none of 56,384 reads and 28,095 writes, and ten attempts (at least 45.75)
none of 68,018 and 32,081 with the store away for 40 seconds.

**A store that goes away again.** The numbers above say how long one absence may
last. In the replays where the store came back for 10 or 15 seconds and went away
again, 2 reads gave up with eight attempts and 20 seconds, and 2 with ten attempts
and 40 seconds. The last wait of such a call is 10 to 20 seconds long, and its last
attempt fell into the next absence. That this is the cause was not read from a log: it
is what the times allow, and in the replays where the next absence came after every
call of the one before had ended, none gave up.

**What it costs.** A call that waits takes that long. With eight attempts the slowest
read of the store that was away for 20 seconds took 39.73 seconds and the slowest write
35.75; as it comes, a call that gave up had done so after 3.75 to 7.5 seconds of waits.

## A store that goes without a word, and one that is frozen

In three of the replays above the slowest write took 60 seconds and more (65.54, 60.5
and 60.41 seconds), with five, seven and eight attempts alike. 60 seconds is what one
attempt may take. What fits is a write that the store had taken and not answered when
it was killed, on a connection that was not closed for the client: the client waited
for an answer until its time ran out and sent the write again. It was not looked into
further. To see it on purpose the store was taken off the network first, so that
nothing is told to anybody, then killed, and started again after 20 seconds. The same
is played with a store that is frozen for 8 seconds: it refuses nothing and answers
nothing.

**Reads**

| Store | Settings of the client | Its waits add up to | Reads | Failed | Wrong bytes | Slowest |
|---|---|---|---|---|---|---|
| Gone without a word for 20 s, twice, 70 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 47,839 | 0 | 0 | 60.06 s |
| Gone without a word for 20 s, twice, 70 s apart | `ATTEMPTS=8`, `REQUEST_SECONDS=10` | 25.75 to 51.5 s | 51,383 | 0 | 0 | 33.06 s |
| Frozen for 8 s, four times | as they come | 3.75 to 7.5 s | 16,751 | 0 | 0 | 8.06 s |
| Frozen for 8 s, four times | `REQUEST_SECONDS=2` | 3.75 to 7.5 s | 15,913 | 0 | 0 | 9.32 s |
| Frozen for 8 s, four times | `ATTEMPTS=3`, `REQUEST_SECONDS=1` | 0.75 to 1.5 s | 16,621 | 39 | 0 | 5.18 s |

**Writes**

| Store | Settings of the client | Its waits add up to | Writes | Failed | Wrong bytes | Acknowledged and lost | Slowest |
|---|---|---|---|---|---|---|---|
| Gone without a word for 20 s, twice, 70 s apart | `ATTEMPTS=8` | 25.75 to 51.5 s | 22,109 | 0 | 0 | 0 | 27.06 s |
| Gone without a word for 20 s, twice, 70 s apart | `ATTEMPTS=8`, `REQUEST_SECONDS=10` | 25.75 to 51.5 s | 22,618 | 0 | 0 | 0 | 34.65 s |
| Frozen for 8 s, four times | as they come | 3.75 to 7.5 s | 7,923 | 0 | 0 | 0 | 8.07 s |
| Frozen for 8 s, four times | `REQUEST_SECONDS=2` | 3.75 to 7.5 s | 7,331 | 0 | 0 | 0 | 9.07 s |
| Frozen for 8 s, four times | `ATTEMPTS=3`, `REQUEST_SECONDS=1` | 0.75 to 1.5 s | 7,644 | 19 | 0 | 0 | 4.35 s |

**Gone without a word.** No call gave up, with eight attempts. With the 60 seconds
of one attempt as they come, the slowest read took 60.06 seconds: the time of one attempt,
and an answer to the next. With 10 seconds for one attempt the slowest read took 33.06
seconds. The writes show no such difference in these two replays (slowest: 27.06 and 34.65
seconds): none of them waited out the time of an attempt.

**Frozen.** As it comes, every request waited for the store, 8.07 seconds at most,
and none failed: 8 seconds is less than the 60 one attempt may take. With 2 seconds for
one attempt a request ran out of time, was sent again, and again, until the store
answered; none failed, and the slowest took 9.32 seconds. A write that ran out of time
can have reached the store all the same. When it is sent again with `If-None-Match` and
refused, the client of the replay reads the object and compares it with what it sent:
no write was wrong or lost. With 1 second and three attempts, which cover 3 seconds and waits of 0.75 to
1.5, 39 reads and 19 writes gave up: the time of one attempt and the number of attempts
together have to cover the time a store may be silent.

## A fleet on 24 GB with the store away for 20 seconds

The drill harness (`bench/harness/fleet_drills.py`) has a plan for this,
`store-away`: six ingest nodes and three search nodes in containers ingest 200 files,
24 GB and 19,392,070 events, into a bucket in the stand-in while three clients search. While
the files go in, and again when they are in, the store is killed and stays away for 20
seconds, twice, and for 5 seconds, is frozen for 15 seconds and is restarted. Every
answer of a client is checked, and three times every event of the index against the
files. A search that fails makes the round fail. The image was built from commit
`1310e87`.

**Every node and client with `TRAILGREP_BUCKET_ATTEMPTS=8`**

| When | The store is | Answers | Errors | Partial, wrong or stale | 95 of 100 within | Slowest |
|---|---|---|---|---|---|---|
| while the files go in | killed, away for 20 s | 34 | 0 | 0 | 21.27 s | 25.74 s |
| while the files go in | killed, away for 5 s | 31 | 0 | 0 | 6.46 s | 11.45 s |
| while the files go in | frozen for 15 s | 33 | 0 | 0 | 14.8 s | 15.23 s |
| while the files go in | killed, away for 20 s | 33 | 0 | 0 | 21.33 s | 25.2 s |
| while the files go in | restarted | 49 | 0 | 0 | 1.16 s | 2.25 s |
| when they are in | killed, away for 20 s | 28 | 0 | 0 | 25.45 s | 71.26 s |
| when they are in | killed, away for 5 s | 37 | 0 | 0 | 6.24 s | 71.26 s |
| when they are in | frozen for 15 s | 52 | 0 | 0 | 14.77 s | 71.26 s |
| when they are in | restarted | 79 | 0 | 0 | 1.57 s | 2.12 s |
| when they are in | killed, away for 20 s | 42 | 0 | 0 | 24.42 s | 26.31 s |

The round passed. Of 2,386 answers none was an error, partial, wrong or stale. The
three audits each found 19,392,070 events, none missing, doubled or changed. The ingest took 525.9
seconds. No node was started again by Docker.

A search that met the store away took as long as the store was away and some
seconds more: 21 to 26 seconds for 20 seconds, 6 to 11 for 5, 15 for the 15 it was
frozen. One search took 71.3 seconds, and it is the slowest of three rows because it
ran through all three: it was sent within 0.1 seconds of the kill and was answered
when the frozen store answered again, 71 seconds later. What fits is the finding of
the replays above: a read that the store had taken and not answered waited the 60
seconds of one attempt, and the attempt after that met the frozen store. No log of the
round says so; the times do. The other two clients' searches of that moment took 23
and 25 seconds. A node of the
search fleet waits 120 seconds for another (`TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT`),
so a search of 71 seconds was answered; with more attempts, or a store away for
longer, the waits of the client can pass that.

**Every node and client with the settings as they come**

| When | The store is | Answers | Errors | Partial, wrong or stale | 95 of 100 within | Slowest |
|---|---|---|---|---|---|---|
| while the files go in | killed, away for 20 s | 36 | 6 | 0 | 5.83 s | 5.89 s |
| while the files go in | killed, away for 5 s | 36 | 2 | 0 | 5.72 s | 6.01 s |
| while the files go in | frozen for 15 s | 28 | 0 | 0 | 14.75 s | 14.77 s |
| while the files go in | killed, away for 20 s | 37 | 6 | 0 | 6.1 s | 6.36 s |
| while the files go in | restarted | 48 | 0 | 0 | 1.09 s | 3.4 s |
| when they are in | killed, away for 20 s | 39 | 6 | 0 | 6.35 s | 71.32 s |
| when they are in | killed, away for 5 s | 33 | 0 | 0 | 7.3 s | 71.32 s |
| when they are in | frozen for 15 s | 51 | 0 | 0 | 14.98 s | 71.32 s |
| when they are in | restarted | 87 | 0 | 0 | 0.82 s | 1.68 s |
| when they are in | killed, away for 20 s | 60 | 9 | 0 | 6.23 s | 6.71 s |

The harness calls this round failed, because a search that fails makes a round
fail: 29 of 2,384 answers were errors. All of them were searches sent while the store was
killed (6, 2, 6, 6, 0 and 9 in the six drills that killed it), and each said that the store's name
could not be looked up (`Temporary failure in name resolution`). None failed while the store was frozen or restarted. No answer was
partial, wrong or stale. The three audits each found 19,392,070 events, none missing, doubled
or changed, and every ingest node left with status 0: what fails with the store away
is the call, and nothing is lost. The ingest took 549 seconds, against 525.9 with eight
attempts; two runs of one build on this laptop differ by more than that.

One search took 71.3 seconds in this round too, at the same place and through the same
three drills. The 60 seconds of one attempt do not depend on the number of
attempts.

## What was not measured

- All of it is one laptop and the stand-in for S3. No cloud store was away, and none
  was contacted for this page. Against Azure Blob Storage and Google Cloud Storage the
  settings are covered by unit tests only; the Azure client reads the same five.
- A store whose address takes a connection and says nothing more, and one whose
  address swallows the first packet, were not played apart from the frozen store. Each
  attempt then waits up to `TRAILGREP_BUCKET_REQUEST_SECONDS`, so five attempts can
  take five times that and the waits on top.
- `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` and `TRAILGREP_BUCKET_BODY_RESUMES` were set in
  unit tests only, and no replay had a store that sends `Retry-After`.
- How long a real store is away when it fails over was not looked at. The table says
  what a number of attempts covers; which number a deployment needs is its own to
  find.
- A request other than these (to STS, SQS or Kinesis) keeps the numbers it had.
- The scripts that drove the replays are not in the repository. What each did is
  described above. The fleet round can be run again with
  `bench/harness/fleet_drills.py run --plan store-away --set TRAILGREP_BUCKET_ATTEMPTS=8`.
