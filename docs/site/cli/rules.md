---
title: Detection rules
description: Validate and test rule files, sync a folder or a git repository of rules, backtest one rule or every rule over history, convert Sigma rules and install rule packs.
order: 50
---

# Detection rules

These commands are the detection-as-code workflow. `rules validate` and `rules test`
check rule files on your machine or in CI and need no server and no engine. `rules sync`
deploys a folder of rules. `rules backtest` shows what a rule would have raised before
you turn it on, and `rules backtest-all` does the same for many rules at once.

```bash
trailgrep rules test rules
```

```text
PASS  aws.console-password-guessing  'four failures from one address raise an alert'
PASS  aws.console-password-guessing  'one failure raises nothing'
1 rule, 2 tests: 2 passed, 0 failed, 0 errors.
```

> **Note** The outputs on this page come from test runs on a data directory with 26
> invented CloudTrail events and a stand-in for the search engine. Syncing from a git
> URL was tested with a stand-in for `git`; no real repository was cloned.

The examples use this rule file, `rules/aws/console-password-guessing.yml`:

```yaml
id: aws.console-password-guessing
name: Console password guessing from one address
description: One address fails the AWS console sign-in four times or more in an hour.
severity: high
status: staging
query: >-
  @index=cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Failure
  | stats count() as failures by sourceIPAddress
  | where failures >= 4
window: 1h
every: 5m
tags: [attack.t1110]
tests:
  - name: four failures from one address raise an alert
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:51:00Z", eventName: ConsoleLogin, sourceIPAddress: 203.0.113.50, responseElements: {ConsoleLogin: Failure}}
      - {_time: "2026-12-24T09:52:00Z", eventName: ConsoleLogin, sourceIPAddress: 203.0.113.50, responseElements: {ConsoleLogin: Failure}}
      - {_time: "2026-12-24T09:53:00Z", eventName: ConsoleLogin, sourceIPAddress: 203.0.113.50, responseElements: {ConsoleLogin: Failure}}
      - {_time: "2026-12-24T09:54:00Z", eventName: ConsoleLogin, sourceIPAddress: 203.0.113.50, responseElements: {ConsoleLogin: Failure}}
    expect: {alerts: 1}
  - name: one failure raises nothing
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:51:00Z", eventName: ConsoleLogin, sourceIPAddress: 198.51.100.9, responseElements: {ConsoleLogin: Failure}}
    expect: {alerts: 0}
```

## trailgrep rules validate

`validate` checks rule files against the rule schema and parses their queries. Give it
files or folders; folders are read recursively for `.yml` and `.yaml` files.

```bash
trailgrep rules validate rules
```

```text
1 rule file checked: 1 valid, 0 not valid.
```

Every problem prints as one line with the file and the field, and the command exits
with status 3:

```bash
trailgrep rules validate drafts
```

```text
ERROR drafts/broken.yml: `severity`: must be one of info, low, medium, high, critical
ERROR drafts/broken.yml: `query`: does not parse: unknown stage `nosuchstage`; the stages are avg, count, countdistinct, dc, dedup, distinct_count, eval, fields, groupbycount, head, join, limit, lookup, max, median, min, mode, percentile, rare, rename, rex, sort, stats, stdev, sum, table, tail, timechart, top, var, where (at character 25)
1 rule file checked: 0 valid, 1 not valid.
```

```text
trailgrep: 1 rule file is not valid. The lines above say what to change.
```

`--strict` also requires what a shipped rule pack needs: one test that expects an alert
and one that expects none.

## trailgrep rules test

`test` runs the inline tests of each rule: it loads the events of a test into memory,
runs the rule as the scheduler would at the test's `now`, and compares the alerts with
`expect`. No engine is involved.

A failing test prints what was expected and what happened, and the command exits with
status 3:

```bash
trailgrep rules test wrong
```

```text
PASS  aws.wrong  'four failures from one address raise an alert'
FAIL  aws.wrong  'one failure raises nothing': expected 2 alert(s), got 0
1 rule, 2 tests: 1 passed, 1 failed, 0 errors.
```

```text
trailgrep: 1 test failed. The lines above say which.
```

| Option | Meaning |
|---|---|
| `--quiet` | Do not list the tests that pass |
| `--strict` | Also fail a rule that lacks a test expecting an alert or a test expecting none |

A rule file that is not valid counts as an error here too, so one command is enough for
a CI job:

```bash
trailgrep rules test rules --quiet
```

```text
1 rule, 2 tests: 2 passed, 0 failed, 0 errors.
```

## trailgrep rules sync

`sync` makes the stored rules match a folder: it creates the rules that are new, updates
the ones that changed, and deletes the ones an earlier sync created that are gone now.
Rules made by hand in the web app are never removed.

Look first with `--dry-run`:

```bash
trailgrep rules sync rules --dry-run
```

```text
Dry run of /srv/detections/rules: would create 1, update 0 and delete 0 rules; 0 unchanged. Nothing was changed.
  created  aws.console-password-guessing
```

```bash
trailgrep rules sync rules
```

```text
Synced /srv/detections/rules: 1 created, 0 updated, 0 deleted, 0 unchanged.
  created  aws.console-password-guessing
```

A sync is all or nothing. One invalid file or one failing test refuses the whole sync,
lists the problems, and changes nothing. The exit status is 1:

```bash
trailgrep rules sync drafts
```

```text
ERROR broken.yml: `severity`: must be one of info, low, medium, high, critical
ERROR broken.yml: `query`: does not parse: unknown stage `nosuchstage`; the stages are avg, count, countdistinct, dc, dedup, distinct_count, eval, fields, groupbycount, head, join, limit, lookup, max, median, min, mode, percentile, rare, rename, rex, sort, stats, stdev, sum, table, tail, timechart, top, var, where (at character 25)
```

```text
trailgrep: 2 problem(s) in the archive; nothing was changed.
```

| Argument or option | Meaning |
|---|---|
| `<source>` | A folder, a zip or tar archive, or a git URL |
| `--dry-run` | Report what would change and change nothing |
| `--no-prune` | Keep rules an earlier sync created that are gone from the folder |
| `--ref NAME` | With a git URL: the branch or tag to read |

With a git URL the command clones the repository into a temporary folder with your own
`git` and your own credentials, syncs the rule files in it, and records the commit:

```bash
trailgrep rules sync https://git.example.com/security/detections.git --ref main
```

Only `.yml` and `.yaml` files are sent. Hidden folders and symbolic links are skipped.

To deploy from CI to a running server, give the job an API key with the role
`detection_engineer` and set `TRAILGREP_API_URL` and `TRAILGREP_API_KEY`. See
[detection as code](../detections/detection-as-code.md).

## trailgrep rules list, enable and disable

```bash
trailgrep rules list
```

```text
ID                             NAME                                        SEVERITY  STATUS   TYPE       ALERTS 7D  LAST FIRED  ERRORS 24H
aws.console-password-guessing  Console password guessing from one address  high      staging  threshold  0          -           0
```

`--status`, `--severity` and `--tag` filter the list.

A rule in `staging` runs and records what it finds, but raises no alerts. `rules enable`
makes it active; the inline tests of the rule must pass first. `rules disable` pauses it.

```bash
trailgrep rules enable aws.console-password-guessing
```

```text
Enabled the rule aws.console-password-guessing: it is active.
```

```bash
trailgrep rules disable aws.console-password-guessing
```

```text
Disabled the rule aws.console-password-guessing: it is paused.
```

An unknown id fails with status 1:

```text
trailgrep: No such rule. Nothing is stored at /v1/rules/nope/promote.
```

## trailgrep rules backtest

`backtest` runs a rule over a past time range and reports what it would have raised,
without raising anything. Give it a rule file, or the id of a stored rule. Both `--start`
and `--end` are required.

```bash
trailgrep rules backtest rules/aws/console-password-guessing.yml --start -12h --end now
```

```text
Rule aws.console-password-guessing from 2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z (replay).
It would have raised 1 alert (11 more suppressed as repeats) from 5 events read.

DAY         ALERTS  SUPPRESSED
2026-12-23  0       0
2026-12-24  1       11
```

```text
note: 11 more evaluation(s) matched inside the dedup period of 1h and would not have raised an alert.
```

The table has one line per day so that you can see whether a rule is noisy before you
enable it. `--json` prints the whole report, including sample events.

When a part of the range could not be read or could not be evaluated, the number is a
lower bound. The first line then says `at least`, and a note says which part is missing
and why. Each note is printed once:

```text
It would have raised at least 1 alert (0 more suppressed as repeats) from 5 events read.
```

```text
note: 1 of 12 evaluations failed, so alerts may be missing: the window ending at 2026-12-24T03:00:00Z (the search timed out). The number of alerts is a lower bound. Run the backtest again to cover it.
```

## trailgrep rules backtest-all

`backtest-all` checks a past time range against many rules in one go and lists the rules
that would have fired. Use it after you load older logs, after you install a rule pack,
or when you want to know what your rules would have found last week. It writes nothing
unless you pass `--open-alerts`.

```bash
trailgrep rules backtest-all --start -12h
```

```text
Checked 2 rules from 2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z: 1 would have raised 1 alert.

RULE                           SEVERITY  STATUS  ALERTS  SUPPRESSED  GROUPS  FIRST                 LAST                  NOTE
aws.console-password-guessing  high      active  1       11          1       2026-12-24T06:58:00Z  2026-12-24T06:58:00Z  -
```

The table lists only the rules that would have fired. `--all` lists the quiet ones as
well. `--start` defaults to seven days ago and `--end` to now.

With no selection the command checks every active rule. These options narrow it; each
can be repeated:

| Option | Meaning |
|---|---|
| `--rule ID` | Check this rule |
| `--pack ID` | Check the rules installed from this pack |
| `--source-type TYPE` | Check the rules for this source type, for example `aws:cloudtrail` |
| `--severity LEVEL` | Check the rules of this severity |
| `--status STATUS` | Which rules to check when none is named: `active` (default), `staging` or `paused` |
| `--index NAME` | Read this index instead of the ones each rule names, for example the index that holds a backfill |
| `--max-rules N` | Check at most this many rules. A note says how many were left out |
| `--step DURATION` | Evaluate this often, for example `15m`, instead of each rule's own interval |

```bash
trailgrep rules backtest-all --start -12h --severity critical
```

```text
Checked 1 rule from 2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z: 0 would have raised 0 alerts.
No rule would have fired. Pass --all to list the rules that were checked.
```

Through a server (`--api-url`) the check runs on the server as a job. The command waits
for it, up to `--wait` seconds (default 600), and exits with status 1 when the check
failed or did not finish in time. The other options work on a job that exists already:

| Option | Meaning |
|---|---|
| `--wait SECONDS` | How long to wait for the result. `0` starts the check and prints its id |
| `--job ID` | Show a check that was started earlier, instead of starting one |
| `--cancel` | With `--job`, stop that check |
| `--list` | List the checks that are kept, newest first |

```bash
trailgrep rules backtest-all --list
```

```text
ID                   STATE  STARTED               BY      RANGE                                         RULES   FIRED  ALERTS  OPENED ALERTS
bt_b1993f84e4ca4269  done   2026-12-24T10:00:00Z  system  2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z  1 of 1  0      0       no
bt_dae86df53531b423  done   2026-12-24T10:00:00Z  system  2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z  2 of 2  1      1       no
```

On a data directory the check runs inside the command, so `--wait 0` is refused there
with status 2.

`--open-alerts` opens real alerts for what the active rules would have raised, so that
a finding in old data is triaged like any other. It asks first on a terminal and needs
`--yes` in a script. The alerts are not sent to the sinks unless you add `--notify`.

```bash
trailgrep rules backtest-all --start -12h --open-alerts --yes
```

```text
Checked 2 rules from 2026-12-23T22:00:00Z to 2026-12-24T10:00:00Z: 1 would have raised 1 alert.

RULE                           SEVERITY  STATUS  ALERTS  SUPPRESSED  GROUPS  FIRST                 LAST                  NOTE
aws.console-password-guessing  high      active  1       11          1       2026-12-24T06:58:00Z  2026-12-24T06:58:00Z  1 opened, 0 already there

Opened 1 alert (0 already existed, 0 muted, 0 not opened).
```

Running the same command again opens nothing new: an alert that exists already is
counted as "already there". `--open-alerts` needs the permission `alerts:write` and a
role whose data scope is not limited.

> **Note** The runs above checked two rules on 26 events. `--job`, `--cancel` and
> `--wait 0` were tested with a stand-in for the server, not with a server process.

## trailgrep rules import-sigma

`import-sigma` converts Sigma rules to Trailgrep rules. Without `--out` it prints the
converted rules; with `--out DIR` it writes one file per rule.

```bash
trailgrep rules import-sigma sigma/console-login.yml
```

```yaml
# Converted from a Sigma rule by Trailgrep. Review it before promoting it from staging.
# Sigma id: 5b2c2f0e-0b6c-4a8e-9d4f-2f0a1e7c9b11
# Notes:
# - Comparisons in the `where` stage read the first value when a field holds several values.
id: sigma.console-login-without-mfa-5b2c2f0e
name: Console login without MFA
description: |-
  A console sign-in that did not use MFA.

  Converted from Sigma rule 5b2c2f0e-0b6c-4a8e-9d4f-2f0a1e7c9b11.
severity: medium
status: staging
query: |
  _type=aws:cloudtrail eventName:"ConsoleLogin" additionalEventData.MFAUsed:"No"
  | where lower(eventName) == "consolelogin" and lower(additionalEventData.MFAUsed) == "no"
window: 5m
every: 1m
license: DRL-1.1
origin: sigma
```

A summary goes to standard error:

```text
converted 1, refused 0
```

```bash
trailgrep rules import-sigma sigma --out converted
```

```text
wrote converted/sigma.console-login-without-mfa-5b2c2f0e.yml
converted 1, refused 0
```

Existing files are kept unless you pass `--force`. The exit status is 1 when a rule was
refused, kept or needs a check, so a script notices:

```text
kept converted/sigma.console-login-without-mfa-5b2c2f0e.yml: it already exists (use --force to replace it)
converted 1, refused 0
trailgrep: Some rules were refused, kept or need a check. The lines above say which.
```

Converted rules start in `staging`. Read them, add tests, and backtest them before you
enable them. See [Sigma](../detections/sigma.md) for what converts and what is refused.

## trailgrep packs

Trailgrep ships rule packs, one per platform. `packs list` shows them and what is
installed; `packs install` installs or upgrades one.

```bash
trailgrep packs install aws
```

```text
Installed the pack aws: 221 rules created as staging, 0 updated, 0 unchanged.
```

| Option | Meaning |
|---|---|
| `--status` | The status new rules start in: `staging` (default), `active` or `paused` |
| `--force` | Replace rules that you edited with the shipped ones |

The start of `trailgrep packs list`:

```text
ID                    NAME                  VERSION  RULES  STATUS     INSTALLED  OUTDATED  SOURCE TYPES
atlassian             Atlassian             1        14     available  -          -         atlassian:audit
auth0                 Auth0                 1        18     available  -          -         auth0:logs
aws                   Amazon Web Services   1        221    available  -          -         aws:cloudtrail, aws:guardduty, aws:securityhub, aws:confi...
```

### Upgrading a pack

`packs install` on an installed pack upgrades it. `OUTDATED` in the list says what that
would do, counted from the content of the rules, so a pack that changed without a new
version number still shows it. `no` means the installed pack is up to date, and `-` that
the pack is not installed.

```text
ID    NAME  VERSION  RULES  STATUS            INSTALLED  OUTDATED                     SOURCE TYPES
acme  Acme  1        3      update_available  1          1 new, 1 changed, 2 removed  custom:json
```

| In `OUTDATED` | The upgrade will |
|---|---|
| `new` | Create these rules, in the status `--status` names |
| `changed` | Replace these rules with the shipped version. They keep their status |
| `removed` | Take out these rules, which the pack no longer ships |

The upgrade then says what it did. Each kind of rule the pack no longer ships gets its
own line, with the ids of up to five rules:

```bash
trailgrep packs install acme
```

```text
Installed the pack acme: 1 rules created as staging, 1 updated, 0 unchanged.
1 rule was edited here and kept. Pass --force to replace them with the shipped ones.
1 rule the pack no longer ships was deleted, because nobody had edited it: acme.one. The alerts it opened stay.
1 rule the pack no longer ships was kept and paused, because somebody edited it here: acme.two. From now on installs leave it alone.
```

| A rule the pack no longer ships | What happens to it |
|---|---|
| Nobody edited it | Deleted. The alerts it opened stay |
| Somebody edited it here | Kept and paused. It is yours from then on: later installs leave it alone |
| Taking it out needs `rules:promote` and the caller lacks it | Left untouched. The pack stays outdated until someone with that permission installs it |

Without `rules:promote` an upgrade also puts the active rules it rewrites back to
`staging`, and says so in a line of its own. `--json` prints the ids under `removed`,
`kept_modified`, `needs_promote` and `demoted`.

> **Note** The upgrade above ran on a data directory with a pack of four test rules in a
> temporary folder: the pack then dropped two rules, changed one and gained one. The
> lines for `rules:promote` are tested against a scripted server, because on a data
> directory the command holds every permission.

## Related

- [Writing rules](../detections/writing-rules.md) and [testing rules](../detections/testing-rules.md).
- [Staging and promotion](../detections/staging-and-promotion.md).
- [Check past data against your rules](../detections/retro-hunt.md) explains the bulk
  backtest behind `rules backtest-all`.
- [Rule packs](../detections/rule-packs.md).
- [Command reference](reference.md) lists every option.
