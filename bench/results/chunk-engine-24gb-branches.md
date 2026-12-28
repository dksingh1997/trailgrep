# The 24 GB fleet run, build by build

28 December 2026 · [Figures](chunk-engine-24gb-branches.json) · [Failure drills on the same data](failure-drills-24gb.md) · [The writer by itself](chunk-writer-native.md) · [Warm search](warm-search-24gb.md) · [The reliability changes](single-tenant-reliability.md)

> **Which builds these are.** The commit ids in this report are those of the machine it
> was measured on, not of the public repository.
>
> - **Combined** is the first tree with everything together: the chunk writer in Rust
>   with the fixes of its review, the 14 reliability changes and the reply cache of the
>   search nodes. It was run three times: runs 1 and 2 in the night, run 3 the
>   next afternoon straight after run 2 of the tree below, to compare the two under the
>   same conditions.
> - **After the drill fixes** is that tree and what the
>   [failure drills](failure-drills-24gb.md) changed in the planner, the search nodes,
>   the ingest nodes, the client of the bucket and the image. Run 1 is before the last
>   four fixes (worker processes killed between two searches; a third node for what two
>   nodes owe; a lost lease that is no failure of a node; the rest of a part of a
>   segment asked for again). Runs 2 and 3 are the tree this change was proposed from.
> - **Reliability branch** has the 14 reliability changes and the reply cache, and
>   writes chunks in Python.
> - **PR base** is what the public `main` has since pull request 4: chunks written in
>   Python, no reply cache.
> - **Local main** is older than the public `main`: it lacks the value grouping of
>   filters and the DEFLATE setting of pull request 4.

**Every run was right.** 9 runs and 175,117 searches had 0 errors,
partial answers, wrong counts or wrong groups, and after each run all 19,392,070 events
were in the index once and unchanged. In every run a writer and a reader were killed
together twice while the files went in, and a second start of all six writers read no
file and wrote no event.

**Ingest is 1.1 to 1.3 times as fast with the writer in Rust.** The 200 files (23.9 GB of
raw logs) went in in 437 to 506 seconds in the runs that have it
(38,348 to 44,341 events a second) and in 569 to 574 seconds in the runs that write in
Python (33,777 to 34,057). The index is the same size either way: 9.19 to 9.26 % of the raw
logs.

**Questions that were asked before are answered 3.0 to 3.9 times as often.** Four
clients for 60 seconds, after the replaced segments were removed: 232 to 247 searches
a second on the combined builds and 245 on the reliability branch, against
78 on the PR base and 63 on local main. The p95 was
97 ms on the PR base and is 25 to 28 ms on the combined builds. This is the reply cache of the search
nodes and helps a question that is asked again. A question that is new still reads its
chunks: a count for one event name took 1,770 to 2,748 ms (p50) the first time on the
builds of this change and 37 to 45 ms the second time.

**What the drill fixes cost.** Nothing that could be measured. The runs after the fixes
answered 232 to 245 searches a second against 233 to 247 before them. They
ingested in 480, 506 and 437 seconds against 464, 456 and 450: two of them
are slower than the three runs before the fixes and the third is faster than all of them.
[The two slower runs](#two-runs-that-ingested-slower) were looked into, and it is the
machine at the time of the run, not the tree. The planner now looks every 2 seconds at
the nodes it still waits for and asks a second node for a share that is 5 seconds late;
in these runs no share was asked for twice (`hedged_chunks` is 0 in every phase
of the runs after the fixes).

**A count by group is 2.4 to 3.1 times as fast after the drill fixes.** The count of
every event by its name, the slowest of the six questions, took 1,712 to 1,851 ms on
the combined tree (p50 of eight, after the merge) and takes 593 to 715 ms. For an
aggregation the search nodes now send counts, not one number for each event, which is
the fix for what the third finding of the drills was. It is what moves the p95 of "six
questions, eight times" from 1,745 to 1,905 ms to 593 to 722 ms.

## The figures

| | Combined, run 1 | Combined, run 2 | Combined, run 3 | After the drill fixes, run 1 | After the drill fixes, run 2 | After the drill fixes, run 3 | Reliability branch | Local main | PR base |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Ingest (six writers, one killed twice)** | | | | | | | | | |
| Seconds | 464.1 | 455.6 | 450.4 | 480.0 | 505.7 | 437.3 | 574.1 | 571.2 | 569.4 |
| Events a second | 41,788 | 42,568 | 43,052 | 40,401 | 38,348 | 44,341 | 33,777 | 33,950 | 34,057 |
| Raw MB a second | 51.48 | 52.45 | 53.04 | 49.78 | 47.25 | 54.63 | 41.62 | 41.83 | 41.96 |
| An ingest call, p50, ms | 1,220 | 1,225 | 1,210 | 1,318 | 1,295 | 1,187 | 1,730 | 1,783 | 1,700 |
| An ingest call, p95, ms | 1,933 | 1,802 | 1,772 | 1,927 | 2,011 | 1,795 | 2,667 | 2,813 | 2,738 |
| Ingest calls that failed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Searches while the files went in (two clients, one question every 1.5 s)** | | | | | | | | | |
| Answers | 516 | 503 | 503 | 547 | 565 | 511 | 639 | 628 | 645 |
| p50, ms | 105.3 | 102.3 | 101.6 | 110.0 | 124.1 | 96.67 | 85.43 | 132.5 | 99.04 |
| p95, ms | 1,201 | 1,244 | 1,380 | 843.8 | 1,004 | 670.5 | 1,342 | 1,215 | 1,145 |
| Slowest, ms | 4,761 | 4,472 | 4,023 | 3,757 | 2,555 | 1,885 | 4,613 | 4,206 | 3,134 |
| **Six questions, eight times, after the merge** | | | | | | | | | |
| p50, ms | 27.86 | 22.97 | 23.74 | 22.65 | 25.14 | 25.23 | 29.36 | 50.60 | 43.50 |
| p95, ms | 1,905 | 1,745 | 1,852 | 593.5 | 721.7 | 679.4 | 2,059 | 1,765 | 1,772 |
| **Four clients for 60 s, before the replaced segments were removed** | | | | | | | | | |
| Searches a second | 126.1 | 121.5 | 122.4 | 125.2 | 129.3 | 117.5 | 138.5 | 49.88 | 57.93 |
| p50, ms | 30.35 | 32.23 | 31.33 | 31.06 | 29.63 | 32.91 | 28.14 | 73.95 | 65.86 |
| p95, ms | 48.11 | 47.07 | 47.12 | 47.37 | 46.49 | 50.24 | 40.66 | 141.0 | 110.5 |
| **The same six questions on readers that were just started** | | | | | | | | | |
| p50, ms | 38.38 | 37.79 | 41.01 | 33.65 | 30.37 | 35.32 | 28.67 | 72.05 | 56.42 |
| Slowest, ms | 4,704 | 5,254 | 7,170 | 4,442 | 5,031 | 4,790 | 4,321 | 5,505 | 5,417 |
| **A count for each event name, asked once (new readers)** | | | | | | | | | |
| p50, ms | 2,198 | 1,770 | 2,145 | 2,589 | 2,748 | 2,047 | 2,154 | 3,534 | 2,143 |
| p95, ms | 3,652 | 3,652 | 3,495 | 3,373 | 3,887 | 3,273 | 3,770 | 4,652 | 3,395 |
| **The same counts asked again** | | | | | | | | | |
| p50, ms | 37.04 | 40.81 | 41.80 | 41.72 | 45.13 | 37.60 | 42.77 | 92.05 | 79.76 |
| p95, ms | 64.57 | 59.32 | 75.35 | 62.35 | 79.25 | 64.97 | 75.99 | 149.5 | 123.3 |
| **Four clients for 60 s, after the replaced segments were removed** | | | | | | | | | |
| Searches a second | 233.5 | 246.9 | 242.5 | 244.7 | 231.7 | 238.7 | 245.4 | 62.88 | 78.45 |
| p50, ms | 17.35 | 16.72 | 16.90 | 17.08 | 17.35 | 17.19 | 16.78 | 59.66 | 49.70 |
| p95, ms | 28.27 | 25.11 | 26.12 | 24.60 | 28.29 | 26.71 | 26.18 | 131.4 | 96.73 |
| **What was checked** | | | | | | | | | |
| Searches in all | 22,236 | 22,758 | 22,536 | 22,906 | 22,361 | 22,020 | 23,813 | 7,530 | 8,957 |
| Errors | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Partial answers | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Wrong counts | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Wrong groups or events | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Events missing | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Events more than once or not in the files | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Events changed | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **The index** | | | | | | | | | |
| Segments after the ingest | 21 | 29 | 29 | 29 | 19 | 33 | 28 | 27 | 25 |
| Segments after the merge | 14 | 13 | 14 | 14 | 13 | 13 | 13 | 18 | 18 |
| Bytes after the merge | 2,202,512,855 | 2,203,012,397 | 2,206,433,492 | 2,202,021,056 | 2,203,044,109 | 2,203,400,487 | 2,201,275,886 | 2,193,507,172 | 2,209,148,445 |
| Share of the raw logs, % | 9.22 | 9.23 | 9.24 | 9.22 | 9.23 | 9.23 | 9.22 | 9.19 | 9.26 |
| Most bytes in the bucket at a time | 5,098,666,946 | 5,288,827,407 | 5,459,721,131 | 5,045,608,952 | 5,026,936,722 | 5,233,503,868 | 4,543,232,544 | 4,437,368,418 | 4,630,173,736 |
| The merge after the ingest, s | 4.36 | 39.03 | 7.94 | 7.92 | 4.36 | 35.33 | 27.25 | 2.86 | 2.68 |
| **The run** | | | | | | | | | |
| Looks at the machine, every 8 s | 105 | 109 | 105 | 107 | 109 | 105 | 121 | 119 | 118 |
| Of them, with a test or another container running | 0 | 1 | 2 | 1 | 3 | 1 | 2 | 2 | 0 |

A p95 of the two rows with few answers is close to the slowest answer: the readers that
were just started answered 12 questions, and the counts for each event name are 10
questions.

| Run | Commit | Chunks written by | Keys from the library | Killed while ingesting, seconds after the start |
|---|---|---|---|---|
| Combined, run 1 | `6423145` | the library in Rust | yes | 77, 165 |
| Combined, run 2 | `6423145` | the library in Rust | yes | 79, 176 |
| Combined, run 3 | `6423145` | the library in Rust | yes | 71, 168 |
| After the drill fixes, run 1 | `804ed3a` | the library in Rust | yes | 79, 178 |
| After the drill fixes, run 2 | `77c01e2` | the library in Rust | yes | 86, 184 |
| After the drill fixes, run 3 | `77c01e2` | the library in Rust | yes | 76, 171 |
| Reliability branch | `4c2a5f6` | Python | no | 97, 225 |
| Local main | `d6f9184` | Python | no | 105, 226 |
| PR base | `c3a48ad` | Python | no | 104, 237 |

## Two runs that ingested slower

Runs 1 and 2 after the drill fixes took 480 and 506 seconds for the files, against
450 to 464 for the combined tree. Three things were done to find out whether
that is the code.

1. **The combined tree was run again straight after run 2**, in the same image and on
   the same afternoon (run 3): 450 seconds. So it is not the image
   (`MALLOC_ARENA_MAX`) and not the day.
2. **The two trees were run in turns for a fixed time**, the same fleet and the same
   files, the combined tree and the proposed tree one after the other, twice. Counted
   are the events of the ingest calls that ended between second 15 and the end.

   | | Turn | Tree | Seconds | Ingest calls | Events a second | An ingest call, p50, ms |
   |---|---:|---|---:|---:|---:|---:|
   | Six ingest nodes | 1 | Combined | 100 | 301 | 55,605 | 1,022 |
   | Six ingest nodes | 2 | Proposed | 100 | 301 | 55,746 | 1,024 |
   | Six ingest nodes | 3 | Combined | 100 | 296 | 55,116 | 1,037 |
   | Six ingest nodes | 4 | Proposed | 100 | 296 | 54,984 | 1,046 |
   | Six ingest nodes, three search nodes, two clients that search | 1 | Combined | 120 | 352 | 52,983 | 1,054 |
   | Six ingest nodes, three search nodes, two clients that search | 2 | Proposed | 120 | 362 | 54,568 | 1,033 |
   | Six ingest nodes, three search nodes, two clients that search | 3 | Combined | 120 | 352 | 52,899 | 1,056 |
   | Six ingest nodes, three search nodes, two clients that search | 4 | Proposed | 120 | 354 | 53,273 | 1,058 |

3. **The proposed tree was run once more** (run 3): 437 seconds, the fastest
   of all runs. A fourth run of the combined tree straight after it was given up in its
   last phase, when a build of another project started. Its files had gone in before
   that, with no build seen, in 502 seconds: slower than every other run
   of that tree. It is not in the table.

In the two slower runs an ingest call was slower from the first minute on, when the
fleet does the same as in the test in turns:

| Run | Ingest calls in the first minute | An ingest call in the first minute, p50, ms | The most recent 100 of a filter while the files went in, p50, ms |
|---|---:|---:|---:|
| Combined, run 1 | 202 | 1,060 | 152 |
| Combined, run 2 | 191 | 1,081 | 159 |
| Combined, run 3 | 203 | 1,021 | 154 |
| After the drill fixes, run 1 | 181 | 1,170 | 183 |
| After the drill fixes, run 2 | 168 | 1,205 | 196 |
| After the drill fixes, run 3 | 193 | 1,044 | 154 |
| Combined, the run that was given up | 176 | 1,127 | 173 |

So each of the two trees has runs of about 450 seconds and runs of about 500 on this
laptop, the proposed tree 437 and 506 and the combined tree
450 and 502, and what differs is the machine at the time.
During run 2 after the drill fixes builds of another project ran on the laptop at times:
two of its looks saw one. For the other slow runs no look saw another program at work,
and what slowed them was not found.

## What a run is

One laptop (Apple M4 Pro, 14 cores), Docker with 10 CPUs and 33.6 GB for its virtual
machine, every node in its own container of the same image, the code of the build mounted
into it. The bucket is a stand-in for S3 in a container of its own. The index starts
empty.

1. **Ingest.** Six ingest nodes with one worker each read 200 gzip files of CloudTrail
   logs (the public flaws.cloud set copied ten times with new identifiers and account
   numbers: 23.9 GB unpacked, 19,392,070 events) into one index of 64 parts. Leases are 30 seconds, a chunk has 8,000 rows, compression is
   `auto`, and the library is required (`TRAILGREP_CHUNK_NATIVE=require`). Three search
   nodes with eight worker processes each are up from the start.
2. **Two clients ask one question every 1.5 seconds** while the files go in.
3. **A writer and a reader are killed together, twice**: once before the writer has
   written the receipt of a file, once after it has published a segment and before it
   has recorded its progress. A new writer and a new reader are started 8 seconds later.
4. **All six writers are started once more** when every file is in. They must find
   nothing to do.
5. **Merge**, then **six questions eight times** (the total, one event by its id, a word,
   the most recent 100 of a filter, a filter, a count by group).
6. **Four clients for 60 seconds**, before the segments that the merge replaced are
   removed.
7. **New questions**, then the three readers are stopped and started, and the six
   questions are asked of the new readers twice.
8. **Every event is checked** against a list made from the raw files: that it is in
   the index once, and that its fields are unchanged.
9. **305 seconds after the merge the replaced segments are removed**, three new search
   nodes are started, a count for each of ten event names is asked once and once more,
   and four clients ask for 60 seconds.

The same scripts ran every build. A build that does not have a setting ignores it.

## How the runs were kept apart

A run starts when no other container, no test and no build of another project has been
seen for a while, and the machine is looked at every 8 seconds while it runs. Of the
looks that the table counts as "with a test or another container running", two of run 2
after the drill fixes saw a build of another project; every other one saw one test
process that had been idle on the machine for more than a day. No look saw another
container.

**One run is left out.** A first run of the proposed tree was made while another project
was built on the laptop: 29 of its 110 looks saw a build. It
was right in everything that is checked and took 525 seconds for the
files; it is no measurement and is not in the table. Two more starts were stopped in
their first minutes for the same reason, and one run of the combined tree in its last
phase (above).

The runs were made one after another on 27 and 28 December 2026. The image of combined
runs 1 and 2 and of the three builds without the writer in Rust did not set
`MALLOC_ARENA_MAX`; the image of the other runs sets it to 4, as the image of this
change does.

## What these runs do not show

- **One run for three of the builds.** The reliability branch, the PR base and local main
  were run once. Runs of the same build differ by up to 16 % here (ingest
  time, searches a second), so a difference of that size between two builds is not a
  finding. Before the replaced segments were removed, the reliability branch answered
  139 searches a second and the builds of this change 117 to 129;
  whether that is the build or the run was not found out.
- **"The merge after the ingest"** is the time of the one merge that was asked for when
  the files were in. It depends on how many merges the writers had left to do (the
  segments before and after are in the table), and says nothing about how fast a merge
  is.
- **A laptop, not a fleet.** All nodes share one machine and one disk, the bucket is a
  local stand-in, and the processor is arm64. Network latency, a real object store and
  amd64 were not measured.
- **One data set.** CloudTrail events of one account, repeated. Other sources have other
  shapes; the [writer page](chunk-writer-native.md) has six.
