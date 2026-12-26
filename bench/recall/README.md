# Detection recall on public attack logs

Two checks of the shipped AWS rule pack (`rules/aws`), both on public CloudTrail logs:

- `bench.recall.stratus`: of the attack techniques in the Stratus Red Team detonation logs,
  how many raise a detection? This is **recall**.
- `bench.recall.noise`: how many alerts does each rule raise on logs that were not written
  for it? This is a first look at **noise**.

Both load every rule of the pack as active and evaluate it with the code the product uses
to detect. Neither has a matcher of its own.

## The data

| Dataset | What it is | Licence | Source |
| --- | --- | --- | --- |
| Stratus Red Team detonation logs | 36 files, one per AWS attack technique, each a JSON array of the CloudTrail events of one detonation. Regions, account ids, names and addresses are anonymised. | Apache-2.0 | the `docs/detonation-logs` folder of the stratus-red-team project (DataDog) |
| Invictus IR AWS dataset | 55 CloudTrail files, 2,900 events, about one hour of one account in which attacks were simulated with Stratus Red Team | MIT | the `aws_dataset` repository of Invictus Incident Response |
| flaws.cloud CloudTrail logs | 20 gzip files of 100,000 events each from a public training account | none stated | Summit Route |

The data is not part of the repository. The checks expect it where the orchestrator put
it:

- `bench/data/stratus/raw/stratus-red-team-main/docs/detonation-logs/*.json`
- `bench/data/invictus/raw/aws_dataset-main/CloudTrail/*.json`
- `bench/data/flaws/raw/flaws_cloudtrail_logs/*.json.gz`

`bench/datasets/fetch.py` downloads the Stratus and flaws.cloud logs to another folder
(`bench/data/public`); pass that folder with `--data` if you use it. That download was not
run while this was written.

The files are untrusted input. They are read as JSON by the ingest reader and nothing in
them is executed. Text taken from them is stripped to a safe character set before it is
printed.

## Recall

```bash
cd <repo>
PYTHONPATH=src /usr/bin/python3 -m bench.recall.stratus
```

Options: `--data DIR` (folder with one `*.json` file per technique), `--rules DIR`
(default `rules/aws`), `--json OUT` (default `bench/results/recall-stratus.json`),
`--markdown OUT` (default `bench/results/recall-stratus.md`). The exit code is 2 when
there is no technique file or no rule folder, and 0 otherwise, whatever the recall is.

For each technique file on its own:

1. The events go through `trailgrep.ingest.pipeline.process_object` with the `aws:cloudtrail`
   source type, so they carry `_type`, `_time` and `ecs.*` exactly as after ingest.
2. They are fed, in the order of their `_time`, to a `trailgrep.detect.Evaluator` holding the
   whole pack. Stream rules are matched by the evaluator's stream matcher. Scheduled rules
   are run through `trailgrep.query.execute` on the in-memory engine. This is the path the
   server takes.
3. The clock is event time. The evaluator is ticked at every multiple of the shortest
   `every` in the pack, from the first event until no window can hold an event any more.
   There is no wall clock and no sleep, so the same files and rules always give the same
   result.

A technique counts as detected when at least one rule records a detection.

### Reading the result

The table on stdout has one line per technique: the number of events, `HIT` or `MISS`, and
the rules that raised a detection. For every miss the nearest rules follow, with the reason
each stayed quiet. "Nearest" means the rule's query names an `eventName` that occurs in the
file, or failing that the file's `eventSource`. The reason is found by running the rule's
own filter one condition at a time, then its stages one at a time. Two reasons from the
run before any rule was changed:

```text
no event passes the filter: `not errorCode:*` is false for 30 of 30 (errorCode is Client.UnauthorizedOperation)
5 event(s) pass the filter; `where parameters >= 20` leaves nothing (parameters=5)
```

The JSON has `techniques`, `detected`, `recall`, `missed`, `rules_fired` and
`by_technique`. Each technique lists `events`, `event_names`, `first_event`, `last_event`,
`detected`, `rules` (id, severity, detections, suppressed, mode) and `nearest`.

### What it does not prove

- **Nothing about noise.** Each file holds one clean detonation and no ordinary activity. A
  rule that alerts on every `RunInstances` call would score full marks here.
- **Not an independent estimate.** The pack detected 25 of the 36 techniques before the
  misses were read and 36 after rules were fixed or added for them. The number now shows
  that these techniques stay detected. It does not predict recall on attacks nobody looked
  at.
- **A detection is not always of the defining step.** `ec2-steal-instance-credentials` is
  detected through the Run Command call that reads the credentials, not through their use
  from an outside address, which this one file gives no baseline for.
- **One trace per technique.** A variant of the technique with another API call or another
  request shape may still be missed.

## Noise

```bash
cd <repo>
PYTHONPATH=src /usr/bin/python3 -m bench.recall.noise
```

Options: `--rules DIR`, `--max-events N` (default 200000, over all datasets),
`--flaws-files N` (default 0), `--json OUT`.

By default the Invictus logs are read and the result goes to
`bench/results/noise-aws.json`. `--flaws-files 2` adds the first two flaws.cloud files.
Their publisher states no licence, and `bench/datasets/fetch.py` records that nothing
derived from them may be committed. A run that reads them therefore prints its numbers and
writes no file unless `--json` names one. Keep that file out of the repository.

Each rule is run by the product's backtest (`trailgrep.detect.backtesting.backtest`): the
live evaluator on a private store, with the rule's window, schedule, grouping and dedup, on
event time. The events a rule's filter matches are found in one pass over the files with
the rule's own compiled filter and kept in memory. Everything else is dropped, so 200,000
events fit comfortably. The recall check ticks the evaluator minute by minute, which is
exact but would mean several hundred thousand ticks of every rule over the flaws.cloud
range. A test (`tests/bench/test_bench_recall.py`) shows that both paths name the same
rules on every Stratus file.

The output lists, per dataset, every rule with at least one alert: events its filter
matched, alerts, repeats suppressed by dedup, groups that alerted, and the alerts of the
busiest group. Group values are counted and never written.

The check only reports. A rule with many alerts is something to look at, not a failure:

- The Invictus hour is an attack simulation, so most of its alerts are true detections.
- flaws.cloud is attacked all day by strangers with leaked keys. Denied calls, enumeration
  and root use are far more common there than in a company account.
- Neither dataset is a quiet production account. No such public dataset was at hand, so the
  alert rate of the pack in ordinary operation is still not measured.
- A rule with `let`, a set or a subquery would be listed as not evaluated; the AWS pack has
  none. A rule no event matches is not run, so a rule that alerts on silence would not be
  measured.
- A range longer than the backtest limit is evaluated in pieces and dedup does not carry
  from one piece to the next, which can add one alert per group and piece.

## Web rules on Zeek HTTP records

```bash
cd <repo>
PYTHONPATH=src /usr/bin/python3 -m bench.recall.web
```

Options: `--rules DIR` (default `rules/network`), `--json OUT` (default
`bench/results/recall-web.json`), `--markdown OUT` (default `bench/results/recall-web.md`).

This check needs no data. `bench/recall/web.py` holds labelled cases of web traffic as
Zeek `http.log` records: twelve attack cases, each with the rules that must raise an
alert, and two cases of ordinary traffic on which no rule of the pack may fire. The
records are made by the module (documentation addresses, `example.com`) and are shaped
after a public capture of a web scan: the default user agents of DirBuster, Nikto and
the Nmap scripting engine, a wordlist run answered almost only with 404, traversal out
of the web root. They go through `process_object` as `zeek:http` and through the
evaluator on event time, like the CloudTrail files above.

The report has, for each case, the alerts each rule would have opened. The 3,000
requests of the DirBuster case must give one alert for each rule that covers them.
`tests/bench/test_bench_recall.py` runs the cases against `rules/network/web` and fails
when a case is missed, when ordinary traffic raises an alert, or when the scan raises
more than one alert for a rule.
