---
title: Alerts, cases and sinks
description: List and read alerts and cases from the terminal, print the case figures of a period, and check that an alert destination delivers.
order: 60
---

# Alerts, cases and sinks

These commands read what the detection engine produced. Use them to check for new
alerts from a script, to read one alert with its evidence without opening the web app,
and to test a sink after you set it up. Triage itself (acknowledging, assigning, closing)
happens in the web app or through the API.

```bash
trailgrep alerts list
```

```text
ID                              RAISED                SEVERITY  STATUS  RULE                           TITLE                                       EVENTS
alr_01makdmrz0qewdxfdpvbtphkn7  2026-12-24T07:01:00Z  high      open    aws.console-password-guessing  Console password guessing from one address  4
```

> **Note** The outputs on this page come from test runs on a data directory with
> invented events. No real destination received a message for this page.

## trailgrep alerts list

`alerts list` prints alerts, newest first. Without options it shows the last 24 hours.

| Option | Meaning |
|---|---|
| `--since TIME` | Only alerts raised at or after this time. Default `-24h` |
| `--severity` | Only this severity: `info`, `low`, `medium`, `high` or `critical`. Repeat for more than one |
| `--status` | Only this status: `open`, `acknowledged` or `closed`. Repeat for more than one |
| `--rule ID` | Only alerts of this rule |
| `--limit N` | The most alerts to list. Default 100 |

```bash
trailgrep alerts list --since -7d --severity high --severity critical --status open
```

When more alerts match than `--limit` lists, a note on standard error says so, and the
object of `--json` has `"more": true`.

For a script, `--json` prints the alerts as an object with `items`. A job that pages
someone when a critical alert is open can test whether `items` is empty.

## trailgrep alerts show

`alerts show` prints one alert: the rule, why it fired, the query, and a sample of the
events that matched. Deliveries to sinks follow when there are any.

```bash
trailgrep alerts show alr_01makdmrz0qewdxfdpvbtphkn7
```

```text
id           alr_01makdmrz0qewdxfdpvbtphkn7
title        Console password guessing from one address
severity     high
status       open
rule         aws.console-password-guessing (Console password guessing from one address)
raised       2026-12-24T07:01:00Z
events       4
first event  2026-12-24T06:55:00Z
last event   2026-12-24T06:58:00Z
group        -
source type  aws:cloudtrail
assignee     -
verdict      -
case         -
tags         attack.t1110
why          4 matching events in 1h.
query        @index=cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Failure | stats count() as failures by sourceIPAddress | where failures >= 4
runbook      -
```

A table of the sample events follows under the heading `Sample events`. It is left out
here because it is wide. An unknown id fails with status 1:

```text
trailgrep: No such alert. Nothing is stored at /v1/alerts/nope.
```

## trailgrep cases

A case groups alerts that belong to one investigation. `cases list` prints cases, newest
first; `cases show` prints one case with its alerts, tasks and notes.

```bash
trailgrep cases list
```

```text
ID                               TITLE                          SEVERITY  STATUS  OWNER  ALERTS  OPENED
case_01makqwh805pm526fcmrpgmy24  Password guessing against bob  high      open    -      0       2026-12-24T10:00:00Z
```

```bash
trailgrep cases show case_01makqwh805pm526fcmrpgmy24
```

```text
id           case_01makqwh805pm526fcmrpgmy24
title        Password guessing against bob
severity     high
status       open
owner        -
tags         -
opened       2026-12-24T10:00:00Z by system
resolved     -
resolution   -
alerts       0
notes        0
tasks        0 of 0 done
description  -
```

`cases list --status` takes `open`, `in_progress` or `resolved` and can be repeated.
`--limit N` sets the most cases to list (default 100). When there are more, a note on
standard error says so, and the object of `--json` has `"more": true`.

`cases metrics` prints the figures of a period: how many cases were opened and resolved,
how many are open now, and how long resolving took. The period defaults to the last 30
days; `--start` and `--end` set it, and `--start all` counts from the first case.

```bash
trailgrep cases metrics
```

```text
period                            2026-11-24T12:05:01Z to 2026-12-24T12:05:01Z
opened                            2
resolved                          1
merged                            0
open now                          1
open by severity                  critical 1
time to resolve, median           2h 5m
time to resolve, 90th percentile  2h 5m

By owner

OWNER  OPENED  RESOLVED  OPEN NOW  MEDIAN SECONDS TO RESOLVE
-      2       1         1         7500

By resolution

RESOLUTION                                 CASES
The sign-ins were a known travel pattern.  1
```

Only the cases you may see are counted. `--json` prints the object of
`GET /v1/cases/metrics`, which a script can chart over time.

## trailgrep sinks

A sink is a destination for alerts, such as a webhook or a chat channel. `sinks list`
shows each sink with its health; `sinks test` sends a marked test alert through one.

```bash
trailgrep sinks list
```

```text
ID                              NAME         TYPE     ENABLED  STATUS   LAST DELIVERY  FAILURES 24H  LAST ERROR
snk_01makqwh80gskp0dckawgc3shp  soc-webhook  webhook  yes      healthy  -              0             -
```

```bash
trailgrep sinks test snk_01makqwh80gskp0dckawgc3shp
```

When the destination accepts the message, the command prints what it answered and how
long it took. When it does not, the command exits with status 1, and the one line on
standard error holds the reason and the fix:

```text
trailgrep: The test message to soc-webhook was not delivered: the host in the url does not resolve (gaierror). The address is not allowed. Use a public https address, or set allow_private or allow_http on the sink if that is intended.
```

> **Note** That failure is what the test environment produces, because it has no
> network. A successful delivery is tested only with a stand-in for the destination.

Create and change sinks in the web app or through the API. See
[sinks](../detections/sinks.md).

## Related

- [Alert formatting](../detections/alert-formatting.md) and
  [deduplication](../detections/deduplication.md).
- [Cases](../triage/cases.md) explains case status, owners and the figures of
  `cases metrics`.
- [The Python SDK](../sdk/index.md) can acknowledge and close alerts from a script.
- [Command reference](reference.md) lists every option.
