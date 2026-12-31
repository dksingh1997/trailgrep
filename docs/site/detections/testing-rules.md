---
title: Testing rules
description: Test a detection rule three ways before it alerts anyone, with inline tests, the rule checker and a backtest over past data.
order: 15
---

# Testing rules

A rule that was never tested fails in one of two ways: it never fires, or it fires all
the time. Trailgrep gives you three checks, from fastest to most realistic:

| Check | Needs | Answers |
|---|---|---|
| Inline tests | Nothing but the rule file | Does the rule fire on the events it should, and stay quiet on the ones it should not? |
| The rule checker | Python and the rule files | Is every rule in the folder valid, and do all inline tests pass? Made for CI |
| Backtest | A running server with data | How many alerts would this rule have raised on my real logs? |

After these, a rule runs in [staging](staging-and-promotion.md) on live data.

## The shortest example

Put the rules of these pages in a folder, one file each, and run the rule checker on it:

```bash
/usr/bin/python3 -m trailgrep.detect.check rules/ --quiet
```

```text
10 rule(s), 20 test(s): 20 passed, 0 failed, 0 error(s)
```

The line is the checker's real output for the ten example rules of the detections
pages. The documentation tests run the same check and compare this line.

## Inline tests

A test lives in the rule file, under `tests`. It gives the rule some events and a
moment to evaluate at, and says what should come out:

```yaml
tests:
  - name: fires when the key is for someone else
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: mallory}, requestParameters: {userName: alice}}
    expect: {alerts: 1, groups: [alice]}
  - name: quiet when a user makes their own key
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: alice}, requestParameters: {userName: alice}}
    expect: {alerts: 0}
```

The complete rule is in [Writing a rule](writing-rules.md).

| Key | Required | Meaning |
|---|---|---|
| `name` | no | Shown in the test report |
| `now` | yes | The evaluation time. The rule is evaluated once, over the window that ends at `now` |
| `events` | yes for a query rule | The events, as they would be after ingest. Give each one `_time` and `_type` |
| `expect.alerts` | | How many detections the evaluation must give |
| `expect.groups` | | The group values of those detections. For several `group_by` fields, join the values with a vertical bar: `"alice|ap-southeast-2"` |
| `lookups` | no | Rows for lookup tables the query reads: `{table_name: [rows]}` |
| `detections` | correlation rules | Detections of the member rules, instead of `events` |

How a test runs:

- The events are treated as ingested. The rule is evaluated once at `now` over
  `[now - window, now)`. An event outside that window is not seen, which is how you test
  the window itself.
- A rule whose query uses `let`, a subquery or a lookup table runs against an in-memory
  search engine that holds the test's events. An event can say which index it is in with
  `_index`.
- Dedup does not apply inside one test: there is one evaluation.
- A correlation rule's test that gives raw `events` runs the member rules at each of
  their evaluation times from the oldest event to `now`. One test runs at most 5,000 of
  them (`TRAILGREP_DETECT_TEST_TICKS`, from 1 to 1,000,000): 83 hours and 20 minutes
  for members that run every minute. A test that needs more is not run in part. It
  fails, and the message says how many evaluation times it needs. Move the oldest
  event closer to `now`, or give what the members raise as `detections`.
- A rule whose query has a subquery, a `let` or a lookup table is run through the
  query engine for its tests. One such test evaluates at most 10,000 matching
  events (`TRAILGREP_DETECT_TEST_EVENTS`, from 1 to 1,000,000). A test whose
  events match more is not judged on the newest of them: it fails, and the
  message says so. Give the test fewer events.
- No server, no search engine and no network are needed.

Write at least two tests for each rule: one that expects an alert and one that expects
none. The second one is what protects you from a filter that matches everything.

### Events for a test

Take real events. Run the rule's filter in the search page, copy one matching event and
one near miss as JSON, and replace names, addresses and account numbers. Keep the
structure exactly as it is: a test with a hand-typed field name proves nothing about
the real field.

## Run the tests

### Through the API

`POST /v1/rules/test` runs the tests of the rule you send, saved or not:

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/test \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/yaml" \
  --data-binary @rules/okta/failed-sign-ins-by-address.yaml
```

This is the answer from the server code for the grouped rule in
[Rule types](rule-types.md), sent with its first test only:

```json
{
  "passed": 1,
  "failed": 0,
  "tests": [
    {
      "rule_id": "docs.okta.failed-sign-ins-by-address",
      "name": "one alert for the address that guesses",
      "passed": true,
      "expected": "alert",
      "actual": "alert",
      "expected_alerts": 1,
      "alerts": 1,
      "expected_groups": ["203.0.113.80"],
      "groups": ["203.0.113.80"],
      "message": null
    }
  ]
}
```

### With the rule checker

The checker reads rule files and folders, validates every rule and runs every test. It
needs the Trailgrep source tree on the Python path and nothing else:

```bash
/usr/bin/python3 -m trailgrep.detect.check rules/
```

```text
PASS  docs.okta.failed-sign-ins-by-address  'one alert for the address that guesses'
PASS  docs.okta.failed-sign-ins-by-address  'quiet for one user who mistypes a password'
1 rule(s), 2 test(s): 2 passed, 0 failed, 0 error(s)
```

A failing test and an invalid rule look like this, and the exit status is 1:

```text
FAIL  docs.okta.failed-sign-ins-by-address  'one alert for the address that guesses': expected 0 alert(s), got 1
ERROR rules/bad.yaml: `severity`: must be one of info, low, medium, high, critical
ERROR rules/bad.yaml: `window`: must be a duration such as 30s, 5m, 1h or 7d, not '5x'
```

| Option | Effect |
|---|---|
| `--quiet` | Print only failures and the summary line |
| `--json` | Print the report as JSON, for a CI system to read |
| `--strict` | Also require each query rule to have a test that expects an alert and one that expects none, and each rule that a correlation rule names to be in the files |

The checker also checks the rules as a set: an id used by two files is an error.
Without `--strict` it does not check that the rules a correlation rule names exist; a
sync does. Use the
checker as the test step of your rules repository; see
[Detection as code](detection-as-code.md).

## Backtest

A backtest answers the question tests cannot: what would this rule do on your data? It
evaluates the rule at every time it would have been evaluated in a past range, with the
same grouping, exceptions and dedup as live, and writes nothing.

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/docs.okta.failed-sign-ins-by-address/backtest \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"start": "2026-12-20T11:00:00Z", "end": "2026-12-20T12:00:00Z"}'
```

The answer below is from the server code, over an index that held four failed sign-ins
from one address. Some fields are left out:

```json
{
  "rule_id": "docs.okta.failed-sign-ins-by-address",
  "mode": "replay",
  "window": "15m",
  "every": "1m",
  "dedup": "1h",
  "evaluations": 9,
  "queries": 1,
  "events_read": 4,
  "alerts": 1,
  "suppressed": 5,
  "days": [{"day": "2026-12-20", "alerts": 1, "suppressed": 5}],
  "groups": [
    {"group": {"client.ipAddress": "203.0.113.80"}, "alerts": 1, "suppressed": 5}
  ],
  "truncated": false,
  "approximate": false,
  "exceptions_applied": 0,
  "notes": [
    "5 more evaluation(s) matched inside the dedup period of 1h and would not have raised an alert."
  ]
}
```

Send `{"days": 7}` instead of `start` and `end` to cover the last 7 days, which is also
the default. To try a change before you save it, send the edited rule as `rule` in the
same body; the stored rule is not touched. Lowering the threshold of the example from 4
to 3 this way reported 1 alert and 6 suppressed evaluations. A rule that does not exist
yet has to be saved first, in staging.

The events are read with your own permissions, so a data scope on your role applies to
the backtest as well.

`step` sets how far apart the evaluations are, as a duration such as `15m` or as
seconds. The default is the rule's `every`. A larger step makes a long range cheaper
for a rule that runs a query per evaluation; it may not be larger than the rule's
`window`, so that no event falls between two evaluations. The answer says which step
was used.

To run every rule, or a selection of them, over a range in one call, see
[Check past data against your rules](retro-hunt.md).

### Reading the result

| Field | Meaning |
|---|---|
| `alerts` | Alerts the rule would have opened |
| `suppressed` | Evaluations that matched inside the dedup period of an earlier alert |
| `days` | The same two numbers for each day. A rule that fires every day at the same hour shows here |
| `groups` | Which group values fired, and how often. One value that produces most alerts is a candidate for an [exception](tuning-and-exceptions.md) |
| `detections` | The first detections with title and sample events, at most 100 |
| `mode` | How the events were read: `empty`, `replay`, `screened`, `aggregate`, `new_value`, `query`, `correlation` or `waiting` |
| `evaluations`, `queries`, `engine_queries` | What it cost: how often the rule was evaluated (in `screened` mode, how often its own query ran), the searches the backtest made, and the requests those made to the search engine |
| `screen` | In `screened` mode, what the screen found. See below |
| `new_value` | In `new_value` mode, how many combinations the history holds. See [First-seen rules](first-seen-rules.md) |
| `took_ms` | How long the backtest took |
| `approximate` | `true` when evaluations were spread more thinly than `every` to bound the work |
| `partial` | `true` when not every matching event or every evaluation that could fire could be looked at, or when an evaluation failed. The counts are then a lower bound: `lower_bound` is `true` |
| `evaluations_failed`, `failed_windows` | How many evaluations failed, for example because a search failed or timed out, and their windows with the error (`window_start`, `window_end`, `error`; the first 100). What those windows would have raised is missing from the result, so it is `partial`, and their days are marked `partial` in `days`. See "When an evaluation fails" below |
| `events_read`, `events_matched` | Events the backtest read, and events that match the rule's filter in the range when the engine could count them exactly |
| `complete_from` | With `partial`: the time from which the result is complete. Earlier events were not read |
| `first_at`, `last_at` | Time of the first and the last event that would have raised an alert |
| `warnings`, `notes` | What limited the backtest, in words |

The rule page shows a `partial` backtest as a lower bound: "At least 7 alerts would have
been raised", marked **Partial**, with the time from which the result is complete and
the days that are not covered in full. **Approximate** marks a backtest whose
evaluations were spread more thinly. The list of earlier checks under "Check past data"
says "At least" before the number of a check in which a rule was partial.

### How a backtest reads events

A first small read of the events that match the rule's filter settles most rules: it
holds all of them, or it says how many there are.

| Mode | Used for | How |
|---|---|---|
| `empty` | A rule whose filter matches nothing in the range | Done after that one request |
| `replay` | Most rules | The events matching the rule's filter are read once for the whole range. Every window is computed from them in memory |
| `screened` | A rule of the shape filter, `stats ... by ...`, `where ...` whose filter matches more than 10,000 events | The events are not read. A few `timechart` aggregations over the whole range say at which times and for which groups the rule can fire. The rule's own query then runs only there, narrowed to those groups |
| `new_value` | First-seen rules | One aggregation gives when every combination was first seen. See [First-seen rules](first-seen-rules.md) |
| `aggregate` | A rule with `stats` that cannot be screened, whose filter matches more events than one read returns | The counts come from the search engine, not from rows. One histogram query finds the times with events; the rule's own query then runs for each window that has any |
| `waiting` | A rule that reads a lookup table that is missing or empty | Nothing is evaluated. `waiting` names the tables |
| `query` | Rules with a subquery, or a `let` that is not a lookup table | The rule's query runs once for each evaluation. Above 1,500 evaluations they are spread more thinly and the result is marked `approximate` |
| `correlation` | Correlation rules | The stored detections of the member rules are matched |

A rule that only matches a field against lookup tables is read once like any other
rule, because a table is the same at every evaluation time.

**Screening** is what makes a threshold rule cheap on a busy source. A window that
slides lies inside two adjacent buckets as long as the window, so the sum of the two
bounds what the window can count. Where that bound cannot reach the rule's threshold,
the rule cannot fire and nothing is run. The screen never leaves out an evaluation that
could fire; it only saves the ones that cannot. `screen` in the report says what it
found:

```json
{
  "mode": "screened",
  "alerts": 3,
  "suppressed": 126,
  "evaluations": 3,
  "queries": 14,
  "engine_queries": 37,
  "events_matched": 35187,
  "events_read": 0,
  "partial": false,
  "screen": {
    "candidate_times": 202,
    "candidate_groups": 3,
    "settled_by_buckets": 128,
    "to_evaluate": 63,
    "fine_pass": true,
    "counted_from_buckets": 126,
    "repeats_not_run": 62,
    "suppressed_is_lower_bound": true
  }
}
```

This is the shipped rule `network.web.directory-brute-force` over two days of synthetic
web logs in which three addresses scan a site: 35,187 events match its filter, none is
read, and the rule's own query runs three times, once for each alert.

| Field | Meaning |
|---|---|
| `candidate_times`, `candidate_groups` | Evaluation times and group values where the rule can fire |
| `settled_by_buckets` | Candidates where buckets that tile the window show for certain that the rule fires |
| `to_evaluate` | Candidates the buckets leave open. The rule's own query decides them |
| `fine_pass` | Whether a second pass with shorter buckets narrowed the candidates |
| `counted_from_buckets` | Settled candidates inside the dedup period of an alert already raised. They are counted as suppressed without a query and carry no sample events |
| `repeats_not_run`, `suppressed_is_lower_bound` | When many evaluations are left, a group inside the dedup period of its alert is not looked at again. Every alert is still counted; `suppressed` is then a lower bound |

Columns the engine does not aggregate, such as `values(...)`, are made from a read of
at most 1,000 events of each group that becomes an alert. Whether the rule fires never
depends on that read.

One request of the screen asks for at most 20,000 buckets. A range that holds more
windows than that (about 69 days of a five-minute window, 14 of a one-minute window) is
asked for in pieces, and every piece ends where a bucket ends, wherever the range
starts. Each bucket of a group is so counted once, with all its events. The number is
`TRAILGREP_DETECT_SCREEN_BUCKETS`, from 1 to 60000, read from the environment when the
server starts; a value that is not a whole number is replaced by the default, and one
outside the range by the nearest end of it. A smaller number makes more and smaller
requests and changes no result. When the pass that counts per group, or the one with
shorter buckets, would need more than 16 requests, that pass is not made: every
candidate the pass before it left is then decided by the rule's own query, which is
slower and leaves nothing out.

A group value that is a number in some events and the same digits as text in others
(`7` and `"7"`) is two rows of the rule's result and one group of the screen. The screen
adds the two, so it can only keep such a group as a candidate, and the rule's own query
decides it: the buckets never settle it.

### When an evaluation fails

A backtest evaluates the rule many times, and one evaluation can fail by itself: the
search engine does not answer for a moment, a search times out, the stored detections of
a correlation rule cannot be read. The backtest does not stop there and does not hide
it. It goes on with the next evaluation time and says in the result what is missing:

```json
{
  "evaluations": 3,
  "evaluations_failed": 1,
  "failed_windows": [
    {
      "window_start": "2026-12-20T10:10:00.000Z",
      "window_end": "2026-12-20T10:20:00.000Z",
      "error": "EngineError: the search engine answered 503"
    }
  ],
  "alerts": 2,
  "partial": true,
  "lower_bound": true
}
```

`warnings` and `notes` say the same in words and name the first windows that failed. The
command line prints them as notes, and the MCP tool `backtest_rule` returns them in
`warnings`. It makes no difference where in the range the evaluation failed: the first,
one in the middle and the last are reported the same way. Run the backtest again to
cover the windows that failed. When not one evaluation could be made, there is no
result to mark and the backtest fails with the error.

## Limits

- A backtest covers at most 366 days.
- One read returns at most the server's `query_max_limit` events (10,000 by default).
  A rule without `stats` whose filter matches more is reported with `partial: true`:
  the newest events were read, `complete_from` says from when, and `alerts` is a lower
  bound. Narrow the filter or shorten the range. A rule with `stats` is not affected:
  it runs in `screened` or `aggregate` mode and its counts are exact.
- In `query` mode a window that holds more matching events than one read returns is
  read on to its end, as the live rule reads it, through the API, the command line and
  the MCP tool. Only a window that holds more than the live rule reads of one window
  (200,000 events by default, see [Rule health](rule-health.md)) is evaluated on what
  was read, and the result is then `partial`.
- In `screened` and `aggregate` mode at most 1,500 evaluations are run. Beyond that the
  newest ones are, and the result is `partial`.
- In `screened` mode a range of more than 20,000 windows
  (`TRAILGREP_DETECT_SCREEN_BUCKETS`) is screened in pieces. The result is the same as
  for a shorter range; it is not `partial` for that.
- A rule whose first stage the engine cannot compute, or whose filter the engine cannot
  answer exactly (a pattern made of punctuation, for example), is computed from events.
  When they do not fit one read, the newest are read and the result is `partial`.
- A rule that uses `top` or `rare` is not screened.
- A backtest of a correlation rule can only see detections that were recorded. If the
  member rules were not running during the range, there is nothing to correlate.
- A backtest uses today's lookup tables and today's exceptions, not those of the past.
- Inline tests do not measure noise. A rule can pass all its tests and still fire 500
  times a day; the backtest and staging show that.
