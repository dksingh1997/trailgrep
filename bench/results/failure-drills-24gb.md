# Trailgrep failure drills on 24 GB

28 December 2026 · [Figures for every round and drill](failure-drills-24gb.json) · Harness: `bench/harness/fleet_drills.py`

> **Which builds these are.** The commit ids in this report are those of the machine
> it was measured on, not of the public repository. The baseline is the tree with the
> chunk writer in Rust, the reply cache of the search nodes and the single-tenant
> reliability work together, before anything the drills found was changed. Each later
> round ran the tree with the fixes made until then.

**In 11 rounds, 358 failures were played against a fleet in
containers that ingested and searched 24 GB of logs. No round lost, doubled or changed
an event: 33 audits each found all 19,392,070 events of the 200 files exactly
once. Of 38,509 answers to searches, 0 were wrong, partial or stale, and
2 were an error, both in round 8.** The first two sentences held in the
baseline too. What the baseline failed on was what a failure costs: a search waited up to 53 seconds for a node that was gone, the process that
plans searches was killed for its memory, and five of six writers left with an error
when told to stop. Rounds 3 to 6 have no such failure. Round 6, the first with the
failures in another order, passed and still found something: a reader whose worker
process was killed between two searches stopped using its worker processes, and with a
second reader slow at the same time two answers took 40 and 27 seconds. Round 7, the
same order on the build that corrects it, answered those in 2.4 seconds at most and did
not pass for another reason: a writer that had been frozen for longer than its lease
half a minute before the end said it had failed when it was told to stop, with every
event in the index. Round 8, the same order on the build that corrects that, had every
writer leave as it should, and two searches that failed: the store was restarted while
they read a part of a segment, and such a read was not asked for again. Round 9 is the
same order on the build that corrects that. It has no hard failure, and no search of it failed. Round 10 is the
same order on a build that keeps its connections to the store and uses them again,
which no round before it did. It has no hard failure either, and no search of it
failed. Round 6 was played twice: the first time a fault of the
harness left four of six writers dead for most of the ingest, which the index came
through whole and the round did not pass.

## What was run

**The data.** 200 gzipped CloudTrail files, 23,892,234,520 bytes unpacked, 19,392,070
events: the flaws.cloud set copied ten times, as `bench.harness.cluster multiply`
writes it. Before a round, every file is read once and the four fields `eventID`,
`eventName`, `eventTime` and `errorCode` of every event are hashed; that is what an
index is compared with.

**The fleet.** One Docker network that reaches nothing else, on one laptop (Apple M4
Pro, Docker with 10 processors and 33.6 GB):

| Container | How many | Processors | Memory | What it is |
|---|---:|---:|---|---|
| Store | 1 | not limited | not limited | The S3 stand-in (`bench.harness.s3_standin`) with the files and the index |
| Writer | 6, and a seventh that replaces one | 2 | 4 GB | `trailgrep node ingest --watch`, 64 parts, a lease of 30 seconds. The sixth has two worker processes |
| Reader | 3 | 4 | 6 GB | `trailgrep node search` with 8 worker processes and a disk cache of 2 GiB |
| Client | 2 while the files go in, 3 afterwards | 2 | 3 GB | A process that plans searches as a server does, asks one question after another with 0.7 seconds between them and writes down every answer |

Readers and writers are started again by Docker when they exit with an error, as an
orchestrator starts a pod again. The library in Rust is required
(`TRAILGREP_CHUNK_NATIVE=require`); chunks have 8,000 rows and automatic compression.

**The questions.** A count of everything, a count by event name (the ten largest), a
count of `AccessDenied`, a count for each of six event names, the newest 100 events
with a word, one event by its id, and two questions that are new every time, so that
no cache answers them and every chunk is read.

**The failures.** While the files go in, 17 of them, about 22 seconds apart: a writer
is killed and comes back, is frozen for longer than its lease (twice), is given a
twentieth of a processor, is cut off the network, is given 64 MB of memory, has one
worker process frozen and later one killed, is restarted, is replaced by a new one, is
kept busy by six processes inside its container, and all writers are killed at once.
A reader is killed and another frozen. The store is frozen and later restarted. When
every file is in, the writers are started once more and have to write nothing; a merge
is killed after 3 and after 9 seconds and then finished; the readers go through 16
failures while three clients ask: killed, frozen, a tenth of a processor, 16 busy
processes, a worker process frozen, a worker process killed, one scan held up inside a
reader, cut off the network, 64 MB of memory, restarted, two readers killed at once,
all three killed at once, the store frozen, the store restarted, the readers restarted
one after another, and a client killed and started again. Last, the segments the
merge replaced are deleted after their five minutes of grace.

**What is checked.**

- Every answer. Before the last file is in, a count may not be larger than the truth
  and may not go down for the same client. Afterwards it has to be the truth exactly,
  and so do the groups and the 100 events.
- The index against the files, three times in every round: after the ingest, after the
  merge, and after the replaced segments were deleted. Every event of every file has
  to be there exactly once with its four fields.
- What the job says of itself: every file done, none failed, none half done.
- How each node left: a writer that is told to stop has to leave with status 0; no
  container may have been killed by the system for its memory unless a drill did it;
  no client may be silent for four minutes.
- That no search failed. A node or the store that goes down may make a search slow and
  may not make it fail. Until round 8 the harness counted a search that failed and
  let the round pass; round 8 is judged here as round 9 was.

Something that breaks one of these is a hard failure, and a round with one has not
passed. How long answers took during each failure is counted and reported, and is not
a pass or fail by itself.

## The rounds

| Round | Build | Plan | Answers | Errors | Partial | Wrong | Stale | p50 | p95 | Slowest | Ingest | Hard failures |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | `6423145` | first | 2,029 | 0 | 0 | 0 | 0 | 0.032 s | 3.43 s | 53.2 s | 525 s | 9 |
| Round 2 | `d8fecc5` | first | 2,386 | 0 | 0 | 0 | 0 | 0.033 s | 3.24 s | 15.6 s | 530 s | 4 |
| Round 3 | `be10857` | first | 3,626 | 0 | 0 | 0 | 0 | 0.030 s | 1.59 s | 15.7 s | 453 s | 0 |
| Round 4 | `1fa9818` | first | 3,878 | 0 | 0 | 0 | 0 | 0.028 s | 1.50 s | 14.8 s | 514 s | 0 |
| Round 5 | `229a9ed`, image | as checked in | 3,763 | 0 | 0 | 0 | 0 | 0.030 s | 1.41 s | 15.9 s | 463 s | 0 |
| Round 6, the first time | `229a9ed`, image | as checked in, shuffled with seed 9 | 4,410 | 0 | 0 | 0 | 0 | 0.027 s | 1.50 s | 15.7 s | 773 s | 4 |
| Round 6 | `229a9ed`, image | as checked in, shuffled with seed 9 | 3,529 | 0 | 0 | 0 | 0 | 0.031 s | 1.88 s | 40.3 s | 487 s | 0 |
| Round 7 | `f181c93`, image | as checked in, shuffled with seed 9 | 3,761 | 0 | 0 | 0 | 0 | 0.030 s | 1.56 s | 14.8 s | 466 s | 1 |
| Round 8 | `6a034c1`, image | as checked in, shuffled with seed 9 | 3,657 | 2 | 0 | 0 | 0 | 0.030 s | 1.75 s | 15.0 s | 480 s | 1 |
| Round 9 | `77c01e2`, image | as checked in, shuffled with seed 9 | 3,789 | 0 | 0 | 0 | 0 | 0.032 s | 1.73 s | 15.5 s | 574 s | 0 |
| Round 10 | `e92125d`, image | as checked in, shuffled with seed 9 | 3,681 | 0 | 0 | 0 | 0 | 0.030 s | 1.62 s | 16.5 s | 476 s | 0 |

"Answers" are all answers of the round, during failures and between them. The first
plan had its last drill, a worker process of a writer killed, 465 seconds after the
writers started; once the ingest took less than that the drill was not run, so the plan
was shortened to end at 386 seconds and the client that is killed was added. Rounds 5
to 9 ran the code inside the image `deploy/docker/Dockerfile` builds, the earlier ones
the checkout mounted into it. Rounds 6 to 9 play the failures in another order and on
other nodes (`--plan shuffled --seed 9`).

**Round 6, the first time.** The shuffled plan killed all writers 20 seconds after it
had killed one of them, which was to come back after 40. Docker killed the other five
and refused the one that was down; the harness took that for a drill it could not do
and did not start the five again. One of them was replaced by a seventh writer a
little later, as planned. So four of six writers were gone for the last 60% of the
ingest. The two that were left had every file in after 773 seconds instead of about
460, all three audits found every event exactly once, and all 4,410 answers were
right. The round still counts as not passed: the four dead writers were "told to stop"
at the end and had the status of the kill. The harness now starts every node of a kill
again whatever Docker said, and kills all writers only when none is in a drill of its
own. The round was then played again with the same seed.

**Round 6** has no hard failure and one answer of 40.3 seconds, where the slowest of
the rounds before took 15 to 16. Findings 10 and 11 below say why. **Round 7** played
the same failures in the same order on the build with both corrected. With a worker
process of a reader killed, with a reader given too little memory and with a worker
process of a reader frozen, the slowest answers took 2.3 to 2.4 seconds, where round 6
had 7.6, 7.6 and 40.3. It has one hard failure, which is finding 12. **Round 8** is the
same order on the build with that corrected as well. Every writer left with status 0,
the one that was frozen twice and killed once among them. Two of its 3,657 searches
failed, in the same second, while the store was restarted under the ingest: finding
13. **Round 9** is the same order on the build with that corrected. The store was restarted under the ingest and under the searches as before, and no
search failed: all 3,789 answers were right, the three audits found every event once,
and every writer left with status 0. A build of another project used the laptop while
this round ran, which no other round had: the files took 574 seconds to go in, where
rounds 7 and 8 took 466 and 480, so its times are not to be set against theirs.
**Round 10** is the same order on the build that keeps a connection to the store after
an answer and sends its next request over it, where every round before opened a
connection for each request (`bucket-connections.md`). Every node now holds connections
that die when the store is frozen or restarted, and the store was frozen twice and
restarted twice, under the ingest and under the searches. No search failed: all 3,681
answers were right, the three audits found every event once, and every writer left
with status 0. The files took 476 seconds to go in.

- **Baseline.** client1 wrote nothing for 245 seconds; client2 wrote nothing for 404 seconds; client1 was killed for its memory; client2 was killed for its memory; writer1, told to stop, left with status 1; writer2, told to stop, left with status 1; writer4, told to stop, left with status 1; writer5, told to stop, left with status 1; writer7, told to stop, left with status 1.
  - Note: the drill stop_process on writer6 could not be done.
  - Note: the drill kill_process on writer6 could not be done.
  - Note: the drill stop_process on reader2 could not be done.
  - Note: the drill kill_process on reader1 could not be done.
- **Round 2.** client1 wrote nothing for 304 seconds; client2 wrote nothing for 683 seconds; client1 was killed for its memory; client2 was killed for its memory.
- **Round 3.** No hard failure.
- **Round 4.** No hard failure.
- **Round 5.** No hard failure.
- **Round 6, the first time.** writer1, told to stop, left with status 137; writer3, told to stop, left with status 137; writer5, told to stop, left with status 137; writer6, told to stop, left with status 137.
  - Note: the drill kill_all on writers could not be done.
- **Round 6.** No hard failure.
- **Round 7.** writer4, told to stop, left with status 1.
- **Round 8.** 2 searches failed, the first: {"at": 1798434251.9136038, "client": "client2", "query": "name:GetCallerIdentity", "error": "EngineError: chunk engine: cannot read s3://fleet/index/trailgrep-flaws/001a2bb08dfa5-56f474f13b21.tgs: object body ended after 147696 of 262144 bytes: connection closed early"}.
- **Round 9.** No hard failure.
- **Round 10.** No hard failure.

The four drills of the baseline that could not be done are those on one worker process
of a node: the helper of the harness that looks for a worker process found none. It
was corrected before round 2.

The index after each phase:

| Round | After the ingest | After the merge | After the sweep |
|---|---|---|---|
| Baseline | 19,392,070 events, 0 missing, 0 extra, 0 changed, 33 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments |
| Round 2 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 26 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments |
| Round 3 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 30 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments |
| Round 4 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 42 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments |
| Round 5 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 22 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments |
| Round 6, the first time | 19,392,070 events, 0 missing, 0 extra, 0 changed, 25 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 14 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 14 segments |
| Round 6 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 28 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments |
| Round 7 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 22 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments |
| Round 8 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 34 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments |
| Round 9 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 27 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 12 segments |
| Round 10 | 19,392,070 events, 0 missing, 0 extra, 0 changed, 30 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments | 19,392,070 events, 0 missing, 0 extra, 0 changed, 13 segments |

## What each failure cost

For each failure: the answers that were given from when it began until 15 seconds
after it ended, and the slowest of them. The four rounds of the first plan, side by
side:

| While | Failure | On | Baseline | Round 2 | Round 3 | Round 4 |
|---|---|---|---|---|---|---|
| ingest | killed, back after 40 s | writer1 | 124, 20.4 s | 130, 4.2 s | 126, 4.2 s | 131, 4.6 s |
| ingest | killed, back after 15 s | reader2 | 27, 20.4 s | 60, 4.2 s | 62, 4.2 s | 65, 4.6 s |
| ingest | frozen for 55 s | writer2 | 117, 20.4 s | 154, 4.2 s | 152, 4.2 s | 160, 4.6 s |
| ingest | frozen for 12 s | store | 34, 12.2 s | 32, 12.1 s | 33, 12.4 s | 37, 11.9 s |
| ingest | 0.05 of a processor for 60 s | writer3 | 136, 12.2 s | 132, 12.1 s | 142, 12.4 s | 147, 11.9 s |
| ingest | cut off the network for 50 s | writer4 | 56, 39.2 s | 100, 6.1 s | 98, 10.7 s | 128, 4.9 s |
| ingest | frozen for 40 s | reader3 | 28, 39.2 s | 66, 6.1 s | 72, 10.7 s | 99, 4.9 s |
| ingest | 64 MB of memory for 30 s | writer5 | 60, 39.2 s | 74, 3.8 s | 88, 2.2 s | 92, 2.4 s |
| ingest | one worker process frozen for 50 s | writer6 | 30, 1.2 s (the drill could not be done) | 106, 4.5 s | 126, 2.7 s | 128, 3.0 s |
| ingest | restarted | writer1 | 28, 2.8 s | 34, 4.5 s | 36, 2.5 s | 38, 2.4 s |
| ingest | all killed at once | writers | 42, 4.4 s | 48, 3.6 s | 60, 3.1 s | 59, 2.6 s |
| ingest | restarted | store | 28, 6.8 s | 32, 6.5 s | 46, 3.9 s | 45, 3.3 s |
| ingest | removed, a new one started | writer3 | 16, 7.8 s | 23, 7.5 s | 35, 1.2 s | 32, 5.2 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 70, 7.8 s | 56, 7.8 s | 96, 4.6 s | 88, 5.2 s |
| ingest | killed, back after 5 s | writer5 | 24, 6.1 s | 20, 7.8 s | 40, 2.7 s | 45, 2.2 s |
| ingest | frozen for 55 s | writer4 | 72, 6.1 s | 83, 7.8 s | 136, 3.8 s | 144, 3.7 s |
| ingest | one worker process killed | writer6 | 20, 6.1 s (the drill could not be done) | 40, 5.2 s | not run | 63, 2.4 s |
| search | killed, back after 20 s | reader1 | 18, 36.0 s | 79, 4.4 s | 97, 4.9 s | 99, 5.1 s |
| search | frozen for 40 s | reader2 | 48, 39.9 s | 89, 8.3 s | 144, 15.7 s | 160, 5.6 s |
| search | 0.1 of a processor for 40 s | reader3 | 55, 41.6 s | 72, 8.8 s | 101, 9.1 s | 142, 8.6 s |
| search | 16 busy processes inside for 40 s | reader1 | 116, 15.1 s | 94, 7.5 s | 170, 5.3 s | 154, 7.1 s |
| search | one worker process frozen for 40 s | reader2 | 33, 4.4 s (the drill could not be done) | 113, 2.8 s | 190, 1.6 s | 195, 1.7 s |
| search | one worker process killed | reader1 | 48, 3.4 s (the drill could not be done) | 61, 3.0 s | 106, 2.4 s | 104, 1.5 s |
| search | one scan held up for 40 s | reader3 | 109, 53.2 s | 97, 8.6 s | 185, 6.3 s | 183, 5.4 s |
| search | cut off the network for 30 s | reader1 | 9, 53.2 s | 79, 4.4 s | 134, 5.6 s | 148, 4.4 s |
| search | 64 MB of memory for 20 s | reader2 | 51, 53.2 s | 66, 4.4 s | 110, 2.4 s | 114, 1.9 s |
| search | restarted | reader3 | 28, 3.4 s | 16, 3.6 s | 49, 1.6 s | 46, 2.1 s |
| search | killed, back after 20 s | reader1, reader2 | 3, 41.9 s | 21, 6.9 s | 84, 4.7 s | 87, 5.8 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 33, 41.9 s | 22, 10.2 s | 78, 12.9 s | 73, 9.9 s |
| search | frozen for 15 s | store | 12, 14.4 s | 12, 15.6 s | 47, 15.1 s | 41, 14.8 s |
| search | restarted | store | 25, 3.2 s | 26, 2.9 s | 87, 2.8 s | 89, 1.8 s |
| search | restarted one after another | readers | 44, 3.1 s | 44, 4.3 s | 160, 3.3 s | 147, 3.0 s |

The rounds of the plan as it is checked in, each in the order it was played. "Errors"
counts answers that were an error, partial, wrong or stale:

**Round 5** (`229a9ed`, image, as checked in)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | killed, back after 40 s | writer1 | 130 | 0 | 0.26 s | 4.4 s |
| ingest | killed, back after 15 s | reader2 | 60 | 0 | 0.92 s | 4.4 s |
| ingest | frozen for 55 s | writer2 | 147 | 0 | 0.86 s | 11.8 s |
| ingest | frozen for 12 s | store | 36 | 0 | 11.73 s | 11.8 s |
| ingest | 0.05 of a processor for 60 s | writer3 | 130 | 0 | 1.06 s | 11.8 s |
| ingest | cut off the network for 50 s | writer4 | 132 | 0 | 1.19 s | 4.7 s |
| ingest | frozen for 40 s | reader3 | 110 | 0 | 1.24 s | 4.7 s |
| ingest | 64 MB of memory for 30 s | writer5 | 92 | 0 | 1.53 s | 2.0 s |
| ingest | restarted | writer1 | 36 | 0 | 1.72 s | 2.0 s |
| ingest | one worker process frozen for 50 s | writer6 | 137 | 0 | 1.14 s | 2.0 s |
| ingest | all killed at once | writers | 55 | 0 | 1.28 s | 2.4 s |
| ingest | restarted | store | 51 | 0 | 1.26 s | 2.7 s |
| ingest | removed, a new one started | writer3 | 32 | 0 | 2.74 s | 3.3 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 108 | 0 | 1.17 s | 3.4 s |
| ingest | killed, back after 5 s | writer5 | 34 | 0 | 2.54 s | 3.0 s |
| ingest | frozen for 55 s | writer4 | 125 | 0 | 1.58 s | 3.4 s |
| ingest | one worker process killed | writer6 | 58 | 0 | 1.58 s | 3.4 s |
| search | killed, back after 20 s | reader1 | 82 | 0 | 2.70 s | 5.1 s |
| search | frozen for 40 s | reader2 | 154 | 0 | 2.33 s | 4.5 s |
| search | 0.1 of a processor for 40 s | reader3 | 149 | 0 | 2.38 s | 8.6 s |
| search | 16 busy processes inside for 40 s | reader1 | 154 | 0 | 2.05 s | 7.2 s |
| search | one worker process frozen for 40 s | reader2 | 190 | 0 | 1.20 s | 1.8 s |
| search | one worker process killed | reader1 | 106 | 0 | 0.81 s | 1.6 s |
| search | one scan held up for 40 s | reader3 | 187 | 0 | 1.20 s | 7.0 s |
| search | cut off the network for 30 s | reader1 | 138 | 0 | 1.49 s | 5.1 s |
| search | 64 MB of memory for 20 s | reader2 | 109 | 0 | 1.59 s | 2.4 s |
| search | restarted | reader3 | 48 | 0 | 1.36 s | 1.5 s |
| search | killed, back after 5 s | client2 | 64 | 0 | 1.20 s | 1.4 s |
| search | killed, back after 20 s | reader1, reader2 | 85 | 0 | 2.74 s | 5.6 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 70 | 0 | 5.18 s | 15.9 s |
| search | frozen for 15 s | store | 53 | 0 | 14.49 s | 14.9 s |
| search | restarted | store | 88 | 0 | 1.28 s | 1.6 s |
| search | restarted one after another | readers | 161 | 0 | 1.39 s | 1.9 s |

**Round 6, the first time** (`229a9ed`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 172 | 0 | 0.44 s | 4.2 s |
| ingest | frozen for 40 s | reader2 | 111 | 0 | 1.25 s | 4.2 s |
| ingest | frozen for 55 s | writer4 | 145 | 0 | 0.89 s | 4.2 s |
| ingest | restarted | writer2 | 48 | 0 | 1.39 s | 1.5 s |
| ingest | killed, back after 5 s | writer5 | 42 | 0 | 1.43 s | 1.7 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 109 | 0 | 1.39 s | 2.2 s |
| ingest | one worker process killed | writer6 | 64 | 0 | 0.87 s | 1.7 s |
| ingest | 64 MB of memory for 30 s | writer1 | 90 | 0 | 1.12 s | 1.8 s |
| ingest | one worker process frozen for 50 s | writer6 | 122 | 0 | 1.60 s | 2.9 s |
| ingest | cut off the network for 50 s | writer2 | 114 | 0 | 2.13 s | 2.9 s |
| ingest | all killed at once | writers | 38 | 0 | 2.13 s | 2.1 s |
| ingest | removed, a new one started | writer2 | 38 | 0 | 0.99 s | 1.1 s |
| ingest | killed, back after 40 s | writer4 | 120 | 0 | 1.20 s | 2.5 s |
| ingest | killed, back after 15 s | reader2 | 28 | 0 | 12.87 s | 13.1 s |
| ingest | frozen for 12 s | store | 32 | 0 | 12.87 s | 13.1 s |
| ingest | restarted | store | 60 | 0 | 1.42 s | 1.6 s |
| ingest | frozen for 55 s | writer4 | 160 | 0 | 1.16 s | 2.1 s |
| search | restarted one after another | readers | 147 | 0 | 1.80 s | 2.4 s |
| search | restarted | reader3 | 50 | 0 | 0.95 s | 1.1 s |
| search | killed, back after 5 s | client2 | 62 | 0 | 1.57 s | 2.5 s |
| search | one worker process killed | reader1 | 107 | 0 | 0.66 s | 1.6 s |
| search | 64 MB of memory for 20 s | reader2 | 107 | 0 | 1.78 s | 2.7 s |
| search | one worker process frozen for 40 s | reader2 | 189 | 0 | 0.90 s | 1.9 s |
| search | restarted | store | 78 | 0 | 1.82 s | 2.9 s |
| search | killed, back after 20 s | reader1, reader2 | 77 | 0 | 4.30 s | 5.5 s |
| search | frozen for 40 s | reader2 | 154 | 0 | 2.23 s | 4.4 s |
| search | one scan held up for 40 s | reader3 | 176 | 0 | 1.33 s | 7.2 s |
| search | 16 busy processes inside for 40 s | reader1 | 168 | 0 | 1.25 s | 5.2 s |
| search | killed, back after 20 s | reader1 | 101 | 0 | 1.41 s | 5.2 s |
| search | 0.1 of a processor for 40 s | reader3 | 132 | 0 | 4.05 s | 9.1 s |
| search | cut off the network for 30 s | reader1 | 139 | 0 | 1.54 s | 4.8 s |
| search | frozen for 15 s | store | 55 | 0 | 14.48 s | 15.7 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 74 | 0 | 3.21 s | 12.6 s |

**Round 6** (`229a9ed`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 174 | 0 | 0.41 s | 4.2 s |
| ingest | frozen for 40 s | reader2 | 116 | 0 | 0.88 s | 4.2 s |
| ingest | frozen for 55 s | writer4 | 152 | 0 | 0.80 s | 4.2 s |
| ingest | restarted | writer2 | 48 | 0 | 0.81 s | 1.1 s |
| ingest | killed, back after 5 s | writer5 | 46 | 0 | 1.25 s | 1.9 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 116 | 0 | 1.04 s | 1.9 s |
| ingest | one worker process killed | writer6 | 58 | 0 | 1.80 s | 1.9 s |
| ingest | 64 MB of memory for 30 s | writer1 | 92 | 0 | 1.88 s | 2.0 s |
| ingest | one worker process frozen for 50 s | writer6 | 134 | 0 | 1.11 s | 2.0 s |
| ingest | cut off the network for 50 s | writer2 | 125 | 0 | 1.91 s | 2.6 s |
| ingest | killed, back after 40 s | writer4 | 109 | 0 | 2.07 s | 3.5 s |
| ingest | all killed at once | writers | 37 | 0 | 11.46 s | 11.5 s |
| ingest | removed, a new one started | writer2 | 10 | 0 | 11.48 s | 11.5 s |
| ingest | killed, back after 15 s | reader2 | 24 | 0 | 11.46 s | 11.5 s |
| ingest | frozen for 12 s | store | 27 | 0 | 11.46 s | 11.5 s |
| ingest | restarted | store | 42 | 0 | 3.61 s | 4.9 s |
| ingest | frozen for 55 s | writer4 | 128 | 0 | 1.81 s | 3.8 s |
| search | restarted one after another | readers | 139 | 0 | 2.10 s | 4.9 s |
| search | restarted | reader3 | 42 | 0 | 1.74 s | 2.8 s |
| search | killed, back after 5 s | client2 | 65 | 0 | 0.73 s | 1.8 s |
| search | one worker process killed | reader1 | 61 | 0 | 6.68 s | 7.6 s |
| search | 64 MB of memory for 20 s | reader2 | 45 | 0 | 7.13 s | 7.6 s |
| search | one worker process frozen for 40 s | reader2 | 67 | 0 | 7.42 s | 40.3 s |
| search | restarted | store | 60 | 0 | 6.65 s | 7.4 s |
| search | killed, back after 20 s | reader1, reader2 | 94 | 0 | 2.03 s | 5.1 s |
| search | frozen for 40 s | reader2 | 153 | 0 | 1.93 s | 4.8 s |
| search | one scan held up for 40 s | reader3 | 180 | 0 | 1.23 s | 6.2 s |
| search | 16 busy processes inside for 40 s | reader1 | 166 | 0 | 1.29 s | 7.6 s |
| search | killed, back after 20 s | reader1 | 93 | 0 | 3.03 s | 5.3 s |
| search | 0.1 of a processor for 40 s | reader3 | 140 | 0 | 2.94 s | 6.1 s |
| search | cut off the network for 30 s | reader1 | 131 | 0 | 1.94 s | 5.0 s |
| search | frozen for 15 s | store | 56 | 0 | 14.84 s | 15.1 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 78 | 0 | 3.15 s | 12.4 s |

**Round 7** (`f181c93`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 175 | 0 | 0.41 s | 4.2 s |
| ingest | frozen for 40 s | reader2 | 122 | 0 | 0.61 s | 4.2 s |
| ingest | restarted | writer2 | 36 | 0 | 0.89 s | 1.1 s |
| ingest | frozen for 55 s | writer4 | 156 | 0 | 0.70 s | 4.2 s |
| ingest | killed, back after 5 s | writer5 | 42 | 0 | 1.22 s | 1.6 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 120 | 0 | 1.22 s | 1.6 s |
| ingest | one worker process killed | writer6 | 64 | 0 | 1.25 s | 1.6 s |
| ingest | 64 MB of memory for 30 s | writer1 | 102 | 0 | 0.54 s | 1.7 s |
| ingest | one worker process frozen for 50 s | writer6 | 134 | 0 | 1.45 s | 2.8 s |
| ingest | cut off the network for 50 s | writer2 | 126 | 0 | 1.25 s | 2.8 s |
| ingest | killed, back after 40 s | writer4 | 110 | 0 | 0.97 s | 2.9 s |
| ingest | all killed at once | writers | 44 | 0 | 4.21 s | 11.8 s |
| ingest | removed, a new one started | writer2 | 10 | 0 | 11.78 s | 11.8 s |
| ingest | killed, back after 15 s | reader2 | 28 | 0 | 11.78 s | 11.8 s |
| ingest | frozen for 12 s | store | 20 | 0 | 11.78 s | 11.8 s |
| ingest | restarted | store | 45 | 0 | 1.24 s | 3.3 s |
| ingest | frozen for 55 s | writer4 | 126 | 0 | 2.49 s | 3.7 s |
| search | restarted one after another | readers | 143 | 0 | 1.71 s | 4.7 s |
| search | restarted | reader3 | 48 | 0 | 0.87 s | 1.9 s |
| search | killed, back after 5 s | client2 | 66 | 0 | 1.27 s | 1.5 s |
| search | one worker process killed | reader1 | 107 | 0 | 1.15 s | 2.3 s |
| search | 64 MB of memory for 20 s | reader2 | 103 | 0 | 1.63 s | 2.4 s |
| search | one worker process frozen for 40 s | reader2 | 187 | 0 | 1.15 s | 2.4 s |
| search | restarted | store | 77 | 0 | 1.85 s | 2.2 s |
| search | killed, back after 20 s | reader1, reader2 | 81 | 0 | 3.13 s | 4.6 s |
| search | frozen for 40 s | reader2 | 152 | 0 | 2.40 s | 5.2 s |
| search | one scan held up for 40 s | reader3 | 185 | 0 | 0.96 s | 5.7 s |
| search | 16 busy processes inside for 40 s | reader1 | 166 | 0 | 1.42 s | 5.4 s |
| search | killed, back after 20 s | reader1 | 96 | 0 | 1.86 s | 5.4 s |
| search | 0.1 of a processor for 40 s | reader3 | 146 | 0 | 3.01 s | 5.9 s |
| search | cut off the network for 30 s | reader1 | 137 | 0 | 1.82 s | 5.1 s |
| search | frozen for 15 s | store | 52 | 0 | 14.41 s | 14.8 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 75 | 0 | 3.98 s | 12.1 s |

**Round 8** (`6a034c1`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 176 | 0 | 0.36 s | 4.2 s |
| ingest | frozen for 40 s | reader2 | 118 | 0 | 0.76 s | 4.2 s |
| ingest | restarted | writer2 | 40 | 0 | 0.76 s | 1.0 s |
| ingest | frozen for 55 s | writer4 | 154 | 0 | 0.68 s | 4.2 s |
| ingest | killed, back after 5 s | writer5 | 42 | 0 | 0.94 s | 1.8 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 114 | 0 | 1.31 s | 1.8 s |
| ingest | one worker process killed | writer6 | 58 | 0 | 1.49 s | 1.6 s |
| ingest | 64 MB of memory for 30 s | writer1 | 92 | 0 | 1.58 s | 1.9 s |
| ingest | one worker process frozen for 50 s | writer6 | 139 | 0 | 1.14 s | 1.9 s |
| ingest | cut off the network for 50 s | writer2 | 140 | 0 | 1.69 s | 2.3 s |
| ingest | killed, back after 40 s | writer4 | 112 | 0 | 1.92 s | 3.3 s |
| ingest | all killed at once | writers | 40 | 0 | 12.18 s | 12.2 s |
| ingest | removed, a new one started | writer2 | 4 | 0 | 12.19 s | 12.2 s |
| ingest | killed, back after 15 s | reader2 | 18 | 0 | 12.19 s | 12.2 s |
| ingest | frozen for 12 s | store | 16 | 0 | 12.19 s | 12.2 s |
| ingest | restarted | store | 41 | 2 | 1.69 s | 4.2 s |
| ingest | frozen for 55 s | writer4 | 116 | 2 | 3.41 s | 4.7 s |
| search | restarted one after another | readers | 145 | 0 | 1.71 s | 5.0 s |
| search | restarted | reader3 | 45 | 0 | 1.33 s | 2.0 s |
| search | killed, back after 5 s | client2 | 61 | 0 | 1.37 s | 2.2 s |
| search | one worker process killed | reader1 | 96 | 0 | 1.63 s | 2.1 s |
| search | 64 MB of memory for 20 s | reader2 | 106 | 0 | 1.66 s | 3.1 s |
| search | one worker process frozen for 40 s | reader2 | 85 | 0 | 5.22 s | 5.5 s |
| search | restarted | store | 87 | 0 | 0.82 s | 2.1 s |
| search | killed, back after 20 s | reader1, reader2 | 68 | 0 | 3.80 s | 6.7 s |
| search | frozen for 40 s | reader2 | 159 | 0 | 2.25 s | 4.3 s |
| search | one scan held up for 40 s | reader3 | 174 | 0 | 1.42 s | 6.5 s |
| search | 16 busy processes inside for 40 s | reader1 | 150 | 0 | 1.66 s | 7.6 s |
| search | killed, back after 20 s | reader1 | 101 | 0 | 1.77 s | 4.3 s |
| search | 0.1 of a processor for 40 s | reader3 | 125 | 0 | 3.02 s | 7.2 s |
| search | cut off the network for 30 s | reader1 | 141 | 0 | 1.55 s | 4.8 s |
| search | frozen for 15 s | store | 52 | 0 | 14.58 s | 15.0 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 69 | 0 | 4.94 s | 13.8 s |

**Round 9** (`77c01e2`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 161 | 0 | 0.65 s | 4.3 s |
| ingest | frozen for 40 s | reader2 | 102 | 0 | 1.45 s | 4.3 s |
| ingest | restarted | writer2 | 30 | 0 | 1.93 s | 2.0 s |
| ingest | frozen for 55 s | writer4 | 134 | 0 | 1.02 s | 4.3 s |
| ingest | killed, back after 5 s | writer5 | 44 | 0 | 0.89 s | 1.5 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 112 | 0 | 1.40 s | 1.9 s |
| ingest | one worker process killed | writer6 | 57 | 0 | 0.90 s | 1.9 s |
| ingest | 64 MB of memory for 30 s | writer1 | 74 | 0 | 1.96 s | 2.5 s |
| ingest | one worker process frozen for 50 s | writer6 | 112 | 0 | 1.96 s | 2.5 s |
| ingest | cut off the network for 50 s | writer2 | 114 | 0 | 2.08 s | 2.9 s |
| ingest | killed, back after 40 s | writer4 | 94 | 0 | 2.40 s | 2.9 s |
| ingest | all killed at once | writers | 33 | 0 | 11.90 s | 11.9 s |
| ingest | removed, a new one started | writer2 | 6 | 0 | 11.93 s | 11.9 s |
| ingest | killed, back after 15 s | reader2 | 20 | 0 | 11.93 s | 11.9 s |
| ingest | frozen for 12 s | store | 16 | 0 | 11.93 s | 11.9 s |
| ingest | restarted | store | 40 | 0 | 3.09 s | 4.0 s |
| ingest | frozen for 55 s | writer4 | 113 | 0 | 2.56 s | 4.0 s |
| search | restarted one after another | readers | 145 | 0 | 1.71 s | 5.9 s |
| search | restarted | reader3 | 41 | 0 | 1.37 s | 3.0 s |
| search | killed, back after 5 s | client2 | 68 | 0 | 1.20 s | 1.6 s |
| search | one worker process killed | reader1 | 99 | 0 | 1.29 s | 1.9 s |
| search | 64 MB of memory for 20 s | reader2 | 109 | 0 | 1.39 s | 2.4 s |
| search | one worker process frozen for 40 s | reader2 | 130 | 0 | 5.53 s | 7.7 s |
| search | restarted | store | 88 | 0 | 1.43 s | 1.7 s |
| search | killed, back after 20 s | reader1, reader2 | 72 | 0 | 4.77 s | 7.3 s |
| search | frozen for 40 s | reader2 | 163 | 0 | 1.68 s | 4.7 s |
| search | one scan held up for 40 s | reader3 | 178 | 0 | 1.38 s | 5.7 s |
| search | 16 busy processes inside for 40 s | reader1 | 151 | 0 | 2.73 s | 7.2 s |
| search | killed, back after 20 s | reader1 | 97 | 0 | 1.87 s | 5.3 s |
| search | 0.1 of a processor for 40 s | reader3 | 139 | 0 | 4.05 s | 6.0 s |
| search | cut off the network for 30 s | reader1 | 143 | 0 | 1.60 s | 4.1 s |
| search | frozen for 15 s | store | 48 | 0 | 14.93 s | 15.5 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 65 | 0 | 5.42 s | 11.8 s |

**Round 10** (`e92125d`, image, as checked in, shuffled with seed 9)

| While | Failure | On | Answers | Errors | p95 | Slowest |
|---|---|---|---:|---:|---:|---:|
| ingest | 0.05 of a processor for 60 s | writer2 | 174 | 0 | 0.39 s | 4.4 s |
| ingest | frozen for 40 s | reader2 | 118 | 0 | 0.78 s | 4.4 s |
| ingest | restarted | writer2 | 36 | 0 | 0.78 s | 1.1 s |
| ingest | frozen for 55 s | writer4 | 156 | 0 | 0.60 s | 4.4 s |
| ingest | killed, back after 5 s | writer5 | 42 | 0 | 1.32 s | 1.6 s |
| ingest | 6 busy processes inside for 40 s | writer2 | 116 | 0 | 1.26 s | 1.6 s |
| ingest | one worker process killed | writer6 | 58 | 0 | 1.62 s | 2.0 s |
| ingest | 64 MB of memory for 30 s | writer1 | 94 | 0 | 1.53 s | 2.0 s |
| ingest | one worker process frozen for 50 s | writer6 | 142 | 0 | 1.16 s | 1.9 s |
| ingest | cut off the network for 50 s | writer2 | 131 | 0 | 1.45 s | 3.1 s |
| ingest | killed, back after 40 s | writer4 | 104 | 0 | 1.79 s | 3.6 s |
| ingest | all killed at once | writers | 44 | 0 | 4.54 s | 12.0 s |
| ingest | killed, back after 15 s | reader2 | 27 | 0 | 11.97 s | 12.0 s |
| ingest | frozen for 12 s | store | 22 | 0 | 11.97 s | 12.0 s |
| ingest | removed, a new one started | writer2 | 22 | 0 | 2.93 s | 3.5 s |
| ingest | restarted | store | 38 | 0 | 2.96 s | 3.6 s |
| ingest | frozen for 55 s | writer4 | 118 | 0 | 2.96 s | 4.0 s |
| search | restarted one after another | readers | 153 | 0 | 1.67 s | 2.3 s |
| search | restarted | reader3 | 52 | 0 | 0.74 s | 1.4 s |
| search | killed, back after 5 s | client2 | 66 | 0 | 1.28 s | 1.4 s |
| search | one worker process killed | reader1 | 104 | 0 | 1.07 s | 1.4 s |
| search | 64 MB of memory for 20 s | reader2 | 111 | 0 | 1.53 s | 2.1 s |
| search | one worker process frozen for 40 s | reader2 | 90 | 0 | 5.92 s | 15.4 s |
| search | restarted | store | 83 | 0 | 1.23 s | 1.6 s |
| search | killed, back after 20 s | reader1, reader2 | 89 | 0 | 3.03 s | 4.9 s |
| search | frozen for 40 s | reader2 | 159 | 0 | 2.21 s | 4.8 s |
| search | one scan held up for 40 s | reader3 | 179 | 0 | 1.30 s | 5.9 s |
| search | 16 busy processes inside for 40 s | reader1 | 160 | 0 | 1.98 s | 6.1 s |
| search | killed, back after 20 s | reader1 | 107 | 0 | 1.40 s | 4.1 s |
| search | 0.1 of a processor for 40 s | reader3 | 112 | 0 | 5.36 s | 9.4 s |
| search | cut off the network for 30 s | reader1 | 135 | 0 | 1.84 s | 5.2 s |
| search | frozen for 15 s | store | 56 | 0 | 13.88 s | 16.5 s |
| search | killed, back after 30 s | reader1, reader2, reader3 | 73 | 0 | 3.25 s | 12.7 s |

Three things are as slow after the fixes as before, and are meant to be:

- **The store is frozen.** A search lists the index in the bucket first, so it waits
  as long as the bucket is silent: 12 and 15 seconds here. No answer failed.
- **Every reader is gone.** The process that plans the search reads the chunks itself,
  with two worker processes and nothing cached. The answer is right and takes as long
  as that takes.
- **A reader is slow and there.** A node that answers `/healthz` is given 5 seconds
  (`TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS`) before its chunks are also asked of
  another, which then reads them from the store.

## What the drills found, and what was changed

1. **A search waited for a node that was gone until the node's whole timeout was
   over.** A node whose machine is gone does not refuse a connection, it is silent. In
   the baseline the slowest answer took 36 seconds after a reader was killed, 40 after
   one was frozen, 42 with a tenth of a processor or with two readers killed, and 53
   with a scan held up or a reader cut off the network. Now a connection has a timeout
   of its own (`TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT`, 3 s); a search asks the
   nodes it waits for whether they are there, every
   `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` (2 s) and all of them side by side, and
   gives up one that misses two looks; and once a node has answered, what a slower one
   owes is also asked of a node that answered, after
   `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` (5 s). In the rounds after that the same failures cost 4 to 9
   seconds: what is left is the wait until the node is given up or asked a second
   time, and the time another reader takes to fetch chunks it has not cached.
2. **A search node did not answer a request during which one of its worker processes
   was killed.** A pool of processes never hands the work of a dead worker to another.
   The node now reads the chunks of that request itself and starts new workers.
3. **The process that plans searches grew until the system killed it.** Two of three
   clients were killed at their limit of 3 GB in the baseline and in the round after
   it. For an aggregation every node sent one number for each matching event, and each
   thread that read such an answer kept that memory in a heap of its own (the next
   section). Nodes now send, for each chunk, the distinct values and how many events
   have each, and the image and the systemd units start every process with
   `MALLOC_ARENA_MAX=4`. Since then no client held more than 0.5 GB.
4. **A writer that was told to stop left with status 1, in the middle of a request.**
   Under Python 3.12 an interrupt inside `Thread.join` makes the thread look ended, so
   a node with one worker closed the engine under its own background maintenance.
   Five of six writers of the baseline stopped that way. They now finish the request,
   write down how far they got and leave with 0.
5. **A writer that lost a worker process went on with one worker fewer** for as long
   as it ran. It now starts the worker again, at most
   `TRAILGREP_INGEST_WORKER_RESTARTS` times (5).
6. **A search of several rounds waited for a frozen node in each round.** The search
   for the newest 100 events runs three rounds over the nodes. In each, the chunks of
   the frozen reader were asked of a second node after 5 seconds, that node answered
   before the frozen one had missed two looks, and the frozen one stayed in the list:
   15.7 seconds. A node that missed a look now has its chunks asked of another at once
   and is given up when that one answers. The slowest answer with a reader frozen was
   4.3 to 5.6 seconds in the rounds after.
7. **A search node printed a traceback each time an asker hung up**, which a planner
   now does to a node it gives up. The node counts it (`hung_up` in `GET /v1/stats`).
8. **A node that was told to stop while it started did not stop.** The first process of
   a container gets no signal it has not asked for, and a node asked for SIGTERM only
   once it served. Found by a short round on 400,000 events that told a writer to stop
   in the instant Docker had started it: the writer ran on for its 90 seconds and was
   killed. Measured apart: a search node and an ingest node stopped 0 and 0.15 seconds
   after their start took the whole 20 seconds they were given and left with status
   137; they now take 0.1 seconds and leave with 143. `trailgrep ingest --watch`, which
   sets no way of its own to stop, did not stop at any time: `docker stop` took the 15
   seconds it was given and killed it, and now takes 0.4 seconds and gets status 0.
   SIGTERM is what Ctrl-C is from the first moment of every command
   (`trailgrep.cli.entry`).
9. **The documents said a standby server takes over from one that hangs.** It takes
   over from one whose process exits; a liveness check has to kill one that hangs.
10. **A reader whose worker process was killed between two searches never read a chunk
    in a worker process again.** A worker that waits for a task holds the lock the
    others take a task under. One that is killed then never gives it back; the pool
    starts a process in its place, and no task of that pool is taken again. The reader
    noticed a worker that ended while a search waited (finding 2), and not one that
    ended in between. It went on saying it was there and answered what it had kept. In
    round 6 the worker was killed 120 seconds into the failures of the readers: from
    then until a later failure restarted that reader, 147 seconds, each of the 22
    questions no cache could answer waited 5 seconds for it and was then answered by
    another reader, in 5.4 to 7.6 seconds where the same questions took 0.3 to 3
    before. Without a restart it would have gone on for 600 seconds. A reader now
    compares its worker processes with the ones it started before it hands out a chunk,
    and starts new ones. Replayed alone, with three readers on the index of a round and
    every worker process of one of them killed while it was up: before, 18 of 18 new
    questions of the next 80 seconds were asked of a second reader (6.6 seconds in the
    middle, 7.4 the slowest) and 9,963 chunks were waiting on the reader at the end;
    after, none of 29 (0.95 seconds in the middle, 1.8 the slowest) and none waiting.
11. **What a slow reader owed was asked of one more reader, once, and of the first
    that had answered.** While the reader of finding 10 was in that state, a worker
    process of a second reader was frozen for 40 seconds. Its chunks were asked, after
    5 seconds, of the reader that had answered first, which was the one that read
    nothing new; and they were not asked a third time. Two counts took 40.3 and 27.3
    seconds, until the frozen process went on; a third, whose first answer came from
    the healthy reader, took 5.1. A search now asks a further reader when the second is
    silent for as long, asks a reader last that it had to wait for that long, and can
    also ask one that got none of the chunks of the round: a few chunks all go to one
    reader, and when that one hung no other had answered.
12. **A writer that had been frozen for longer than its lease said it had failed when
    it was told to stop.** Round 7 froze a writer for 55 seconds, and the writers were
    told to stop half a minute after it went on. Another writer had taken its file, and
    every event was in the index once. The frozen writer noticed at its publication
    checkpoint, sent nothing more, found every part that was left held by another
    writer, and left with status 1 and "The node stopped with a failure". The rounds
    before had the same freeze earlier in the ingest, where the writer worked on
    another part afterwards. A pass that lost its lease is now told apart from one
    that failed: the lost lease is said in the report, and a node that is sent away
    after it leaves with status 0. Five passes in a row that lost their lease or failed
    still end the worker process. Replayed alone, with two writers on one part, the
    holder frozen for 40 seconds and told to stop 1.5 seconds after it went on: status
    1 before, status 0 after.
13. **A search failed when the connection to the store dropped in the middle of a
    chunk.** Round 8 restarted the store while the files went in. Two searches for an
    event name that no cache could answer were reading a part of a segment in that
    second, and failed with `cannot read ...: object body ended after 147696 of 262144
    bytes: connection closed early`. The client of the store asked for the rest of a
    body that broke only when the whole object had been asked for; a search reads
    parts of segments, and a part that broke was given up at once. The rounds before
    restarted the store as well, and no search failed then. The rest of a part is now asked
    for as the rest of a whole object is: of the same version, three times at most
    for one body, and an answer for another version or another part is refused. The
    harness had counted the two searches and let the round pass; a search that fails
    now fails the round. Replayed alone: eight threads read 4 MiB parts of the files
    in the store, 20 milliseconds apart, for 80 seconds, while the store was killed and
    started again ten times. Before, 13 of 19,300 reads failed. After, none of 19,472
    failed, every part was what it had been at the start, and the slowest read took
    1.3 seconds.

## The memory of the process that plans searches

The most each kind of container held in a round, as `docker stats` says it every 15
seconds (the baseline was not sampled):

| Round | Clients (3 GB each) | Readers (6 GB each) | Writers (4 GB each) | Store |
|---|---|---|---|---|
| Baseline | not sampled | not sampled | not sampled | not sampled |
| Round 2 | 1.94 to 3.08 GB | 1.26 to 1.77 GB | 0.54 to 1.79 GB | 1.14 GB |
| Round 3 | 0.45 to 0.47 GB | 0.63 to 0.70 GB | 0.49 to 1.17 GB | 0.25 GB |
| Round 4 | 0.41 to 0.45 GB | 0.65 to 0.69 GB | 0.45 to 1.15 GB | 0.38 GB |
| Round 5 | 0.39 to 0.46 GB | 0.65 to 0.69 GB | 0.49 to 1.10 GB | 0.24 GB |
| Round 6, the first time | 0.43 to 0.46 GB | 0.66 to 0.68 GB | 0.41 to 0.81 GB | 0.34 GB |
| Round 6 | 0.39 to 0.47 GB | 0.63 to 0.66 GB | 0.47 to 1.03 GB | 0.26 GB |
| Round 7 | 0.42 to 0.47 GB | 0.63 to 0.65 GB | 0.40 to 1.47 GB | 0.23 GB |
| Round 8 | 0.41 to 0.47 GB | 0.63 to 0.67 GB | 0.45 to 1.23 GB | 0.22 GB |
| Round 9 | 0.41 to 0.48 GB | 0.63 to 0.67 GB | 0.45 to 1.60 GB | 0.33 GB |
| Round 10 | 0.41 to 0.47 GB | 0.63 to 0.67 GB | 0.46 to 1.43 GB | 0.39 GB |

Measured apart from the rounds, on the index one round left (19,392,070 events, three
readers), with a limit of 3 GB and the questions of the drills for 150 seconds:

| Build | Askers | Anonymous memory | Questions answered |
|---|---:|---|---:|
| Before | 1 | 29 MB rising to 656 MB, still rising at the end | 132 |
| Before | 8 | killed by the system within 15 seconds (2.28 GB after 11) | none counted |
| Counts for aggregations | 1 | 187 to 194 MB, flat | 221 |
| Counts for aggregations | 8 | 840 to 930 MB | 451 |
| Counts, and `MALLOC_ARENA_MAX=4` | 8 | 450 to 580 MB | 439 |

For a count of all 19.4 million events by a field, every reader sent one number for
each event: 78 MB in all, for an answer of ten lines. The C library gives each thread
that reads such an answer a heap of its own and keeps in it what the thread freed: with
the old build five heaps held 66 MB each of which 0.23 MB was in use. Giving the freed
memory back from time to time (`malloc_trim`) was tried and not kept: under load it
saved nothing and stopped the process for up to 490 ms. Four heaps cost the writer
nothing that could be measured: six sets written three times each were between 0.7%
faster and 4.8% slower, and the writer in Python, which has one thread, moved as much.

## What was not tested

- One laptop. Every container shared its ten processors, so a failure of one node also
  changed what the others had, and the times above are not those of separate machines.
- The store is a stand-in on a local disk. Real object storage is slower, fails in other
  ways, and was not used. The stand-in was frozen, killed and restarted. One that
  answers with errors, cuts answers short or drops requests was played against one
  client and not against the fleet (`bucket-connections.md`); a slow one was not
  played.
- arm64 only.
- A node that is cut off was taken off the Docker network as a whole. A node that
  reaches the others and not the store, a slow or lossy network, and a network that
  drops only one direction were not played.
- No disk was filled, no clock was moved, and no file in the store was damaged. The
  unit tests cover damaged segments and leases that ran out; the drills do not.
- The HTTP API of the server was not in the loop: the clients plan searches inside
  their own process. A standby server (`serve --failover`) was tested on its own.
- Requests between planner and nodes were plain HTTP. With `https://` nodes the name of
  a node is looked up on every request, and that path was not drilled.
- Three readers and six writers. What a failure costs with thirty was not measured.
- The seconds of the settings (3, 2 and 5) were chosen and not swept.
