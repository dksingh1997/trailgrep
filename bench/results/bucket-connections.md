# Connections to the bucket that are kept

28 December 2026 · [Every figure](bucket-connections.json) · Code: `src/trailgrep/aws/pool.py`, tests: `tests/aws/test_aws_pool.py`

> **Which builds these are.** The commit ids in this report are those of the machine
> it was measured on, not of the public repository. "A new connection for each" is the
> same code with `TRAILGREP_BUCKET_IDLE_CONNECTIONS=0`, which sends every request as it
> was sent before this change. Only the runs on 24 GB compare two builds: the tree
> before this change and the tree with it.

**Until this change every request to the bucket opened a connection and closed it
after the answer. Now a connection is kept after an answer, and the next request to
that host uses it. A read from Amazon S3 took 1.23 to 1.75 seconds over a new connection
and 0.33 over a kept one, from a laptop far from the bucket. Against the stand-in
for S3 on the same laptop one thread read 2,458 to 3,254 small objects a second where it
read 1,228 to 1,350, and 32 threads, which had run out of local ports and lost 217 and 224
reads in a minute, lost none. A search on empty caches and the ingest of 24 GB take
what they took. In 19 replays of a store that is killed, stopped, frozen, cut off,
quick to close a quiet connection, answering with errors, cutting answers short or
dropping requests, 190,701 reads and 74,531 writes were made over kept connections: no read
returned other bytes than the object holds, and no write that was acknowledged was
missing or different afterwards. Calls gave up in one replay only, the store that is
away for five seconds, and there with a new connection for each request as well.**

One thing was found by measuring and is corrected in the same change. Over a kept
connection, reading an object of 200 bytes took 45 ms where it takes 0.3 ms, and the
ingest of 24 GB was 2 to 6% slower than before. The cause and what was done are in
"A short answer took 45 ms" below.

## What changed

`trailgrep.aws.pool.pooled_transport` is what the S3 client (Amazon S3, and Google
Cloud Storage through its S3 interface) and the Azure Blob Storage client send their
requests with, where they used `trailgrep.aws.http.urllib_transport`. After an answer
whose body was read to its end, the connection is put aside for its host; the next
request to that host takes it.

| Setting | Default | Range | |
|---|---|---|---|
| `TRAILGREP_BUCKET_IDLE_CONNECTIONS` | 16 | 0 to 256 | connections without a request that are kept for one host, in one process. 0 keeps none: every request goes as before |
| `TRAILGREP_BUCKET_IDLE_SECONDS` | 4 | 0.1 to 300 | how long one is kept without a request |
| `TRAILGREP_BUCKET_CONNECTION_SECONDS` | 300 | 1 to 86,400 | how old a connection may get, however busy it is |

- A kept connection is looked at before a request is written to it. One that the store
  has closed, or that has something to read where nothing was asked, is closed and a
  new one is opened.
- A `GET` or `HEAD` that fails on a kept connection before a byte of its answer is sent
  once more, on a new connection. Any other request fails as it would on a new
  connection, and the client decides as it always has: it cannot be told from here
  whether the store took a write.
- When a kept connection fails, the others kept for that host are closed with it.
- A request that ran out of time is not sent again by this layer.
- A connection whose answer was not read to its end, or broke, is closed.
- A forked process starts with none of the connections of its parent.
- Through a proxy from the environment nothing is kept: such a request goes as before.

## Against Amazon S3

Unsigned reads of one public object of the AWS open data programme: bucket
`noaa-ghcn-pds`, key `ghcnd-stations.txt`, 11,441,526 bytes, in `us-east-1`. The laptop
is far from that region. A turn is 30 reads of 65,536 bytes each, at places chosen at
random, one after another; two turns each way, alternating. The bytes were the same
both ways. No account and no key was used, and nothing was written.

| From | Median of a read, a new connection for each | Median, kept | 30 reads, a new connection for each | 30 reads, kept |
|---|---|---|---|---|
| macOS, Python 3.9, LibreSSL 2.8, TLS 1.2 | 1,739, 1,746 ms | 329, 331 ms | 50.9, 51.2 s | 9.95, 9.82 s |
| Linux container, Python 3.12, OpenSSL 3.0, TLS 1.3 | 1,235, 1,422 ms | 332, 334 ms | 38.4, 41.1 s | 9.91, 9.81 s |

A new connection costs a name lookup, a TCP handshake and a TLS handshake, each of
which crosses the distance; a read over a kept connection crosses it once and back. A
machine in the region of its bucket saves less in seconds and the same in handshakes.

**How long S3 keeps a quiet connection.** One read, then nothing for some seconds,
then one more read:

| Quiet for | macOS: the connection | macOS: the next read | Linux: the connection | Linux: the next read |
|---|---|---|---|---|
| 2 s | still open, used | 320 ms | still open, used | 331 ms |
| 4 s | still open, used | 320 ms | still open, used | 362 ms |
| 6 s | closed by S3, seen before the request | 1,647 ms | closed by S3, seen before the request | 1,594 ms |
| 10 s | closed by S3, seen before the request | 1,714 ms | closed by S3, seen before the request | 1,844 ms |
| 15 s | closed by S3, seen before the request | 1,680 ms | closed by S3, seen before the request | 1,171 ms |
| 20 s | closed by S3, seen before the request | 1,724 ms | closed by S3, seen before the request | 1,505 ms |
| 30 s | closed by S3, seen before the request | 1,654 ms | closed by S3, seen before the request | 1,442 ms |
| 45 s | closed by S3, seen before the request | 1,663 ms | closed by S3, seen before the request | 1,336 ms |
| 60 s | closed by S3, seen before the request | 1,998 ms | closed by S3, seen before the request | 1,184 ms |

S3 had closed the connection after 6 seconds and not after 4, each time. That is
why the default is 4 seconds. Every connection that S3 had closed was seen to be closed
before a request was written to it, and no read failed.

## Against the stand-in, in containers

A client in one container (2 processors) and the stand-in for S3
(`bench/harness/s3_standin.py`) in another (4), on one Docker network. A turn with a new
connection for each request and a turn with kept connections follow each other, each in
a new container against a new store. The figures of the turns are given one by one.
The laptop was not idle all the time, and two turns of one way differ by up to a third:
the rows are to be read for their size.

|  | Requests a second, a new connection for each | Requests a second, kept | p50 ms, new | p50 ms, kept | p99 ms, new | p99 ms, kept | Failed, new | Failed, kept | Connections opened, new | Connections opened, kept |
|---|---|---|---|---|---|---|---|---|---|---|
| small objects, 1 thread, 200 bytes | 1,350, 1,328, 1,228 | 2,458, 3,254, 3,217 | 0.64 to 0.79 | 0.3 to 0.32 | 1.41 to 1.86 | 0.52 to 1.39 | 0, 0, 0 | 0, 0, 0 | 24,561 to 27,009 | 1 |
| reads, 1 thread, 4 KiB | 1,329, 1,320, 1,292 | 2,475, 3,045, 2,950 | 0.62 to 0.65 | 0.32 to 0.33 | 1.43 to 1.66 | 0.51 to 1.27 | 0, 0, 0 | 0, 0, 0 | 25,835 to 26,588 | 1 |
| reads, 8 threads, 64 KiB | 2,075, 2,139, 1,994 | 3,896, 2,752, 3,926 | 3.2 to 3.37 | 1.89 to 2.46 | 23.6 to 30.9 | 4.7 to 8.14 | 0, 0, 0 | 0, 0, 0 | 19,950 to 21,393 | 8 |
| reads, 32 threads, 4 KiB, 60 s | 590, 578 | 3,281, 3,352 | 13.0 to 13.2 | 8.55 to 8.78 | 65.8 to 69.1 | 27.6 to 28.4 | 217, 224 | 0, 0 | 37,604 to 38,055 | 32 |
| writes, 4 threads, 64 KiB | 1,407, 1,044, 1,420 | 1,585, 1,585, 1,175 | 2.71 to 2.84 | 2.4 to 2.51 | 4.94 to 12.9 | 4.84 to 11.6 | 0, 0, 0 | 0, 0, 0 | 20,890 to 28,406 | 4 |

With 32 threads the client that opens a connection for each request ran out of
local ports: 441 of its reads in the two turns failed with `[Errno 99] Cannot assign requested address`, after the five attempts
of the S3 client. A port that was used stays taken for a time after its connection is
closed, and at some hundreds of new connections a second a machine has none left. With
kept connections the same threads made 5.68 times as many reads over 32 connections and
none failed.

## A short answer took 45 ms over a kept connection

The first version of this change made the ingest of 24 GB slower: six ingest nodes
took in 50,842, 52,434 events a second where the tree before took 54,309, 54,994 (see "A search on empty
caches, and 24 GB"). An ingest node reads and writes leases, receipts and commit
records, which are objects of some hundreds of bytes. Read alone, such an object took
45 ms over a kept connection:

| Objects of 200 bytes, one thread | Reads a second, a new connection for each | Reads a second, kept | p50 ms, new | p50 ms, kept |
|---|---|---|---|---|
| The first version | 1,661, 1,641 | 21.2, 21.5 | 0.55 | 45.9 to 46.6 |
| `TCP_QUICKACK` asked for before the request is written | 1,644, 1,669 | 22.1, 21.5 | 0.55 | 44.6 to 45.3 |
| `TCP_QUICKACK` asked for after the request is written (what is in the code) | 1,616, 1,637 | 3,212, 3,155 | 0.55 to 0.56 | 0.31 |
| The same, 8 threads | 2,185, 2,156 | 2,184, 4,030 | 3.14 to 3.17 | 1.89 to 3.33 |
| The first version, against a stand-in that sends small pieces at once | 1,647, 1,652 | 3,128, 2,070 | 0.55 to 0.56 | 0.31 to 0.34 |
| Both | 1,658, 1,653 | 3,169, 1,484 | 0.55 | 0.31 to 0.37 |

The stand-in writes the head of an answer and its body in two pieces, and the system
it runs on holds the second small piece back until the first is acknowledged. A
connection that has just been opened acknowledges at once. One that has gone back and
forth holds its acknowledgements for up to 40 ms, to send them along with its next
request, and a client that is waiting for the body has no next request to send. So the
body of a short answer arrived 40 ms late, on every read, on a kept connection only. An
answer of more than two packets does not wait: the packets of its body are acknowledged
as they come.

On Linux a client can ask for acknowledgements to be sent at once
(`TCP_QUICKACK`). Asking before the request is written did nothing, because writing
puts the connection back into holding them. Asking after the request is written is what
the code does now, for every request on a kept connection: the read takes 0.31 ms,
against 0.55 to 0.56 ms over a new connection. A store that sends its small pieces at once does
not need it, and with one that does not, a client cannot know. The stand-in was left as
it is, so that the tests and the drills keep running against a store of this kind.

The code asks a second time since: when the head of an answer has arrived, on a
new connection as on a kept one. On a runner of GitHub Actions (Ubuntu 24.04, Python
3.9) the test of this finding failed with the question asked after the request only:
each of its 40 reads took 36 ms or more, the first of them, on a new connection,
too. Why that system holds the acknowledgement back was not found: Python 3.9 and 3.12
in a Linux container on the laptop (kernel 6.10) do not show it. Asking when the head
is here has the system send an acknowledgement that it holds, whatever made it hold
it. In the container either question alone is enough. With `http.client` against a
server of some lines that writes head and body apart, the middle of 60 reads over a
kept connection took 41 ms with nothing asked, 0.04 to 0.07 ms asked after the request, 0.04 to 0.07 ms
asked after the head and 0.06 to 0.07 ms with both, against 0.21 to 0.33 ms over a new connection for
each. Whether the second question removes the wait on that runner was not measured
there, and the test no longer needs it to: it compares a kept connection with new ones
on the machine it runs on.

macOS has no such option and did not need one here: against the stand-in on the
same machine, over the loopback interface, a read of 200 bytes took 0.35 ms over a kept
connection and 0.49 to 0.5 ms over a new one. Over another kind of network a Mac may wait; that
was not measured.

`tests/aws/test_aws_pool.py` has a test that reads from a store which sends head and
body apart, over a kept connection, and fails when a read takes 20 ms. It runs on Linux
only. With the option taken out of the code it fails.

## Eight threads against a store that takes 15 ms

One row of the series goes the other way. Against a stand-in that waits 15 ms before
each answer, eight threads made 452, 435, 431 reads a second with a new connection for each and
444, 415, 400 over kept ones.

| Taken apart (before the acknowledgements were asked for) | Reads a second, a new connection for each | Reads a second, kept | p50 ms, new | p50 ms, kept |
|---|---|---|---|---|
| reads, 8 threads, 64 KiB, 15 ms, kept first | 434, 439 | 413, 397 | 17.9 to 18.2 | 18.9 to 19.6 |
| reads, 8 threads, 4 KiB, 15 ms | 438, 439 | 398, 399 | 17.9 to 18.0 | 19.6 to 19.7 |
| reads, 1 thread, 64 KiB, 15 ms | 46.5, 43.6 | 45, 46 | 20.8 to 22.0 | 21.6 to 22.2 |
| reads, 1 thread, 4 KiB, 15 ms | 46.7, 42.2 | 45.2, 47.1 | 20.5 to 23.9 | 21.1 to 22.2 |
| reads, 8 threads, 64 KiB, 0 ms | 2,122, 2,155 | 3,715, 2,501 | 3.19 to 3.29 | 2.02 to 2.44 |
| reads, 2 threads, 64 KiB, 0 ms | 2,266, 2,318 | 4,203, 4,214 | 0.78 to 0.82 | 0.44 |

It is not the order of the turns, not the size of the answer and not the
acknowledgements: asking for them did not change this row. It shows only with a wait in
the store and several threads. Timed inside the store, a request that waits 15 ms took
17.3 to 17.4 ms when each came over a new connection and 19.0 to 19.7 ms when they came over kept ones:
the time is lost inside the store's own wait, not on the connection. With two programs
of the lowest priority keeping the processors of the virtual machine busy, the store
took 16.4 to 17.4 ms both ways and kept connections made 481 to 483 reads a second against 448 to 466. That
fits a thread that sleeps 15 ms being woken later on a machine that is otherwise idle,
with the opening of connections keeping the machine less idle; it was not looked into
further. It is a property of this stand-in on this laptop: a store that takes 15 ms
because it is far away does not sleep on the client's machine.

## A search on empty caches, and 24 GB

**Searches.** An index of 400,000 events in the stand-in. A turn is five times a new
engine with an empty cache folder that answers the same six searches; the figure is the
median time of the six together. Three turns each way, alternating. The answers were
the same in every turn.

|  | Seconds, a new connection for each | Seconds, kept | Requests | Connections, new | Connections, kept |
|---|---|---|---|---|---|
| in process | 1.11, 1.15, 1.12 | 1.14, 1.12, 1.13 | 125 | 125 | 6 |
| 15 ms store, in process | 1.4, 1.39, 1.41 | 1.4, 1.39, 1.42 | 125 | 125 | 6 |
| 15 ms store, 4 worker processes | 1.51, 1.5, 1.59 | 1.52, 1.5, 1.5 | 125 | 125 | 6 |

The six searches make 125 requests, over 125 connections or over 6, and take the
same time: on one Docker network a connection costs a fraction of a millisecond, and
the time of a search is in reading and unpacking what it fetched. Before the
acknowledgements were asked for, the same searches were slower over kept connections
(1.46, 1.46, 1.51 s against 1.39, 1.39, 1.39 s with the 15 ms store).

**Ingest of 24 GB.** The 200 files of the 24 GB set (19,392,070 events) are ingested
for 120 seconds by six ingest nodes in containers, into a new bucket in the stand-in;
the tree before this change and the tree with it take turns. Events a second, turn by
turn:

|  | The tree before | With kept connections |
|---|---|---|
| six ingest nodes, with the fix | 54,964, 54,301, 53,882 | 54,156, 55,254, 53,135 |
| six ingest nodes, three search nodes and two clients, with the fix | 53,158, 52,351 | 51,680, 51,246 |
| the same, eight more turns in the order kept, before, before, kept | 51,520, 50,294, 51,627, 51,185 | 51,390, 52,008, 51,627, 51,756 |
| six ingest nodes, before the fix | 54,309, 54,994 | 50,842, 52,434 |
| with search nodes and clients, before the fix | 51,673, 51,764 | 51,101, 50,621 |

With the fix the two trees take in the same within what two turns of one tree
differ by. With searches beside the ingest the first four turns had the tree before
ahead by 2.4%, both times after it had run first; eight more turns in an order that
gives neither tree the first place had kept connections ahead by 1.1% (51,695 events a
second on average against 51,156). Other programs ran on the laptop during all of them.
Against a store on the same network there is little to gain: a connection to it is
opened in a fraction of a millisecond. What is gained there is that a node no longer
uses a local port for every request.

## When the store fails

A client in a container reads or writes for one to two and a half minutes while
something happens to the store, once with a new connection for each request and once
with kept connections, at the same time against stores of their own. Reads: 8 threads,
parts of 256 KiB at 64 places of 8 objects, each compared with what the object holds.
Writes: 4 threads, objects of 64 KiB, every third with `If-None-Match: *`; at the end
every write that was acknowledged is read back and compared. A thread waits 20 ms
between its requests. "Failed" is a call that gave up after the attempts of the S3
client (five, with waits between them). The last column is what the kept connections
met: found closed before use / reads sent once more on a new connection / requests that
failed on a kept connection and went back to the client.

**Reads**

|  | Connections | Reads | Failed | Wrong bytes | Slowest | Found closed / sent again / failed on kept |
|---|---|---|---|---|---|---|
| The store is killed and started again, 10 times | a new one for each | 24,844 | 0 | 0 | 1.35 s | – |
| The store is killed and started again, 10 times | kept | 25,489 | 0 | 0 | 1.36 s | 61 / 7 / 0 |
| The store is down for 5 s, 4 times | a new one for each | 18,037 | 2 | 0 | 6.83 s | – |
| The store is down for 5 s, 4 times | kept | 18,536 | 11 | 0 | 6.87 s | 31 / 0 / 0 |
| The store is frozen for 8 s, 4 times | a new one for each | 16,133 | 0 | 0 | 8.07 s | – |
| The store is frozen for 8 s, 4 times | kept | 16,498 | 0 | 0 | 8.06 s | 0 / 0 / 0 |
| The client is off the network for 8 s, 3 times | a new one for each | 40,333 | 24 | 0 | 6.73 s | – |
| The client is off the network for 8 s, 3 times | kept | 38,319 | 0 | 0 | 13.4 s | 0 / 0 / 0 |
| The store is off the network for 8 s, 3 times | a new one for each | 38,791 | 3 | 0 | 13.5 s | – |
| The store is off the network for 8 s, 3 times | kept | 38,324 | 0 | 0 | 13.5 s | 0 / 0 / 0 |
| The store closes a connection after 1 quiet second; threads wait about 1 s | a new one for each | 477 | 0 | 0 | 0.01 s | – |
| The store closes a connection after 1 quiet second; threads wait about 1 s | kept | 477 | 0 | 0 | 0.01 s | 21 / 0 / 0 |
| The same, one thread that comes back as the store closes | a new one for each | 119 | 0 | 0 | 0.01 s | – |
| The same, one thread that comes back as the store closes | kept | 119 | 0 | 0 | 0.01 s | 88 / 1 / 0 |
| Every 20th request is answered `503 SlowDown` | a new one for each | 11,036 | 0 | 0 | 1.41 s | – |
| Every 20th request is answered `503 SlowDown` | kept | 11,235 | 0 | 0 | 1.46 s | 0 / 0 / 0 |
| Every 25th read loses its connection in the middle of the answer | a new one for each | 20,049 | 0 | 0 | 0.03 s | – |
| Every 25th read loses its connection in the middle of the answer | kept | 20,590 | 0 | 0 | 0.03 s | 0 / 0 / 0 |
| Every 20th request loses its connection without an answer | a new one for each | 11,100 | 0 | 0 | 1.44 s | – |
| Every 20th request loses its connection without an answer | kept | 21,114 | 0 | 0 | 0.5 s | 0 / 1,087 / 0 |

**Writes**

|  | Connections | Writes | Failed | Wrong bytes | Acknowledged and lost | Slowest | Found closed / sent again / failed on kept |
|---|---|---|---|---|---|---|---|
| The store is killed and started again, 10 times | a new one for each | 11,303 | 0 | 0 | 0 | 1.45 s | – |
| The store is killed and started again, 10 times | kept | 11,709 | 0 | 0 | 0 | 1.37 s | 20 / 0 / 10 |
| The store is down for 5 s, 4 times | a new one for each | 8,663 | 5 | 0 | 0 | 6.52 s | – |
| The store is down for 5 s, 4 times | kept | 8,672 | 3 | 0 | 0 | 7.01 s | 16 / 0 / 0 |
| The store is frozen for 8 s, 4 times | a new one for each | 7,091 | 0 | 0 | 0 | 8.08 s | – |
| The store is frozen for 8 s, 4 times | kept | 7,287 | 0 | 0 | 0 | 8.06 s | 0 / 0 / 0 |
| The client is off the network for 8 s, 3 times | a new one for each | 18,345 | 6 | 0 | 0 | 13.4 s | – |
| The client is off the network for 8 s, 3 times | kept | 17,787 | 0 | 0 | 0 | 13.5 s | 0 / 0 / 0 |
| The store is off the network for 8 s, 3 times | a new one for each | 17,765 | 3 | 0 | 0 | 13.2 s | – |
| The store is off the network for 8 s, 3 times | kept | 17,715 | 0 | 0 | 0 | 13.3 s | 0 / 0 / 0 |
| The store closes a connection after 1 quiet second; threads wait about 1 s | a new one for each | 237 | 0 | 0 | 0 | 0.03 s | – |
| The store closes a connection after 1 quiet second; threads wait about 1 s | kept | 237 | 0 | 0 | 0 | 0.02 s | 2 / 0 / 0 |
| The same, one thread that comes back as the store closes | a new one for each | 119 | 0 | 0 | 0 | 0.06 s | – |
| The same, one thread that comes back as the store closes | kept | 119 | 0 | 0 | 0 | 0.41 s | 90 / 0 / 1 |
| Every 20th request is answered `503 SlowDown` | a new one for each | 5,425 | 0 | 0 | 0 | 1.47 s | – |
| Every 20th request is answered `503 SlowDown` | kept | 5,436 | 0 | 0 | 0 | 2.08 s | 0 / 0 / 0 |
| Every 20th request loses its connection without an answer | a new one for each | 5,297 | 0 | 0 | 0 | 6.79 s | – |
| Every 20th request loses its connection without an answer | kept | 5,569 | 0 | 0 | 0 | 1.42 s | 0 / 300 / 284 |

No read returned other bytes than its object holds, and no write that was
acknowledged was missing or different when it was read back, in any replay, either way.

**Killed and started again.** The kept connections died with the store. 61 and 20
of them (reads, writes) were seen to be closed before a request was written to them.
7 reads had been written to one at that moment and were sent once more; 10 writes went
back to the S3 client, which sent them again. No call failed.

**Down for 5 seconds.** Calls gave up both ways: 11 reads and 3 writes with kept
connections, 2 and 5 with a new connection for each. The S3 client makes five
attempts, and its waits between them add up to between 3.75 and 7.5 seconds. A call
whose attempts all fall into the time the store is away gives up, and which calls those
are is chance: in a play of the same before the last changes to the code it was 7 and
4 with kept connections against 15 and 5. Kept connections change nothing in it:
while the store is away there is nothing to keep a connection to. The number of
attempts and the waits are settings now (`bucket-retries.md`): with six attempts no
call gave up when the store was away for 5 seconds.

**Frozen for 8 seconds.** Every request waited for the store, both ways, for 8.08
seconds at most. None failed.

**Off the network for 8 seconds.** With a new connection for each request a call
could not look up the address of the store and gave up after its five attempts: 24
reads and 6 writes when the client was cut off, 3 and 3 when the store was. A
request on a kept connection waited until the network was back and was answered: none
failed, and the slowest took 13.5 seconds.

**A store that closes a quiet connection.** With threads that came back after 0.9
to 1.1 seconds to a store that closes after 1, 21 and 2 connections were found closed
before use. With one thread timed to come back as the store closes, 88 of 119 reads
found the connection closed and 1 was written into it at that moment and sent once
more; 90 of 119 writes found it closed and 1 was written into it, failed, and was sent
again by the S3 client 0.41 seconds later. No call failed.

**`503` on every 20th request.** The S3 client waits and asks again, as it did.
The connection stays in use after an answer that is an error. None failed.

**An answer cut in the middle.** 858 answers lost their connection after 100,000 of
262,144 bytes. The S3 client asks for the rest of the part, of the same version of the
object, and a connection whose answer broke is closed and not kept. All 20,590 reads
returned the bytes of the object.

**A request dropped without an answer.** 1,087 reads were dropped on a kept connection
and sent once more at once: the client made 21,114 reads in the minute, where the one that
opens a connection for each and waits before it asks again made 11,100. 284 writes were
dropped on a kept connection and went back to the S3 client, which sent them again;
half of the writes that were dropped had been stored before the connection went. A
write with `If-None-Match` that is sent again after it was stored is refused, and the
caller reads the object and finds its own bytes. None was lost. When a kept connection
fails, the others kept for that host are closed with it; with a store that drops one
request in twenty that closed 1,982 connections that were good, and 86% of the requests
still went over a kept connection.

The unit tests play the same things one at a time against a scripted socket, on
plain connections and with TLS 1.2 and 1.3: a kept connection that the store closed or
reset, one that it closed with a TLS goodbye, bytes where none were asked, an answer
without a length, a body that ends early, a request that runs out of time, a store that
restarts, a client that forks, eight threads at once. The failure drills on 24 GB ran
one more round on this code (`failure-drills-24gb.md`, round 10).

## What was not measured

- All of it is one laptop. Against Amazon S3 only unsigned reads of one public object
  were made, from far away: no signed request, no write, no listing, no other region
  and no machine in the region of its bucket.
- Google Cloud Storage and Azure Blob Storage were not contacted. The Azure client uses
  the same connections. How long those services keep a quiet connection was not looked
  at. One that closes sooner than after 4 seconds costs a new connection, and now and
  then one more attempt of a write, as in the replays above; it does not fail a call.
- The stand-in is one kind of store: it writes head and body apart and holds small
  pieces back. No other S3-compatible store (MinIO, Ceph, and so on) was run.
- Nothing was run through a proxy: with a proxy in the environment connections are not
  kept.
- The connections in use at one time are not bounded, as they were not before. A
  process with `TRAILGREP_CHUNK_FETCH_THREADS=16` and worker processes can have that
  many open for each process.
- HTTP/2 is not spoken. A connection carries one request at a time.
- macOS and other systems without `TCP_QUICKACK` were measured over the loopback
  interface only.
- The scripts that drove these turns are not in the repository. What each did is
  described above; the old way can be had at any time with
  `TRAILGREP_BUCKET_IDLE_CONNECTIONS=0`.
- A name that changes its address is noticed when a connection is 300 seconds old
  (`TRAILGREP_BUCKET_CONNECTION_SECONDS`) or was closed; that was tested with a clock
  in the unit tests, not against a service.
