---
title: Demo data
description: Load two weeks of sample security logs for a fictional company, with connections, detection rules, alerts, cases, a watchlist and dashboards, and remove it again.
order: 15
---

# Demo data

The demo fills an empty install with the logs of a made-up company, Example Corp, and
with everything that normally takes weeks to appear: connections, indexes, enabled
detection rules, alerts in every state, a resolved case and one in progress, a
watchlist, dashboards and a usage history. Use it to look around before you connect your
own logs, to try queries and rules against data with known attacks in it, and to take
screenshots. You can remove it with one command.

> **Note** Status on 24 December 2026. Loading, loading twice, removing, the three API
> endpoints and the `python3 -m trailgrep.demo` command were run in the project's tests with
> the stand-in search engine. The Home page figures, alert times, response targets,
> entity risk, skipped events, case metrics, rule health, dashboards and the
> limited-role check on this page were read from the real server app on that engine.
> The tests behind this page did not load the demo into a real Quickwit node: the test
> that does (`tests/demo/test_demo_live.py`) needs a running node and was not run for
> this page. The API endpoints were called through the router and the server's request
> handler, not over a network. The `trailgrep demo` command is covered on the
> [server commands](../cli/server.md) page and was not run for this page.

## Load it

There are three ways. All do the same thing.

**From first-run setup.** After you create the administrator, the setup page asks
"Load demo data?". Choose **Load demo data**. You can leave the page while it loads.

**From the command line.** Run this on the machine that holds the data directory:

```bash
trailgrep demo
```

**From the API.** This needs a caller with the `settings:write` permission:

```bash
curl -X POST "http://127.0.0.1:8280/v1/demo/seed" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{}'
```

The default size is about 200,000 events over the last 14 days. With the stand-in engine
that took 139 seconds on a laptop: 5 seconds to write the log files, 18 to install the
rule packs, 55 to ingest the files, 30 to run the rules over the two weeks and 32 for
the rest, which is the workspace content, the requests through the server and writing
the built-in indexes. A load of 3,000 events took 10 to 22 seconds. Neither was timed
against a real engine for this page.

When the load ends, the server log and the summary carry one sentence that says what was
loaded. This is the sentence for 3,000 events:

```text
Demo data loaded: 3112 events of 10 source types over 14 days in 4 indexes (demo-cloud, demo-identity, demo-endpoint, demo-network), 10 connections, 698 active rules of which 45 fired, 92 alerts (5 critical, 22 high, 20 medium, 15 low, 30 info; 19 open), 2 cases, 10 dashboards.
```

The sentence holds nothing that differs between two loads. How long the load took is
beside it: under `seconds` in the summary, and at the end of the log line
("Loading took 21.6 seconds.").

Loading the demo when it is already there changes nothing. To load it with other
settings, remove it first.

Two loads with the same seed at the same moment give the same demo: the same events,
the same alerts in the same state with the same assignee and case, and the dashboards
and saved queries in the same order. Only the ids differ.

## What you get

Example Corp has 40 people in Boston, Austin and Dublin, two AWS accounts
(`123456789012` production and `111122223333` staging), an Okta tenant, a GitHub
organization, Google Workspace, Slack, 1Password, a Kubernetes cluster named `prod-use1`
and a laptop per person. Every person is made up. The account ids are the ones AWS uses
in its own documentation. Public addresses come from the ranges reserved for
documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), internal ones from
the private range `10.0.0.0/8`, and every domain is under `example.com` or ends in
`.example`.

| What | In the demo |
|---|---|
| Log files | Under `<data directory>/demo/logs/`, one folder per source, in each source's real file format and folder layout |
| Storage account | `Demo logs`, a local folder |
| Connections | Ten, one per source, named `Demo: ...`, each with its index rule |
| Indexes | `demo-cloud` and `demo-identity` (profile `full`), `demo-endpoint` and `demo-network` (profile `lean`) |
| Rule packs | `aws`, `okta`, `github`, `google-workspace`, `kubernetes`, `network`, `slack`, `onepassword`, `endpoint`, `cross-source` and `correlation`, installed with their rules active |
| Alerts | 185 at the default size: 5 critical, 22 high, 25 medium, 21 low, 112 informational. 25 are open, 26 acknowledged and 134 closed |
| Cases | Two, with notes, tasks and the alerts of the stories below. The case of the first story is resolved. The case of the second and third stories is in progress |
| Watchlist | Three entities with the tag `demo` and a note each: the address `203.0.113.141`, the service account `system:serviceaccount:ci:deployer` and the user `maya.patel@example.com` |
| Skipped events | Nine lines in the osquery files that are not valid records, listed on the page of the connection `Demo: osquery results` |
| Dashboards | Ten built-in dashboards, opened on the demo period: Overview, AWS activity, Identity sign-ins, Kubernetes audit, DNS activity, Network flows, GitHub activity, Detections and alerts, Ingest and usage, Audit of this product |
| Saved queries | Seven, named `Demo: ...`, shared with the workspace |
| Sink | `Example: security team webhook`, disabled. It never sends anything |
| Users | `demo-admin`, `demo-detection-engineer`, `demo-analyst`, `demo-reader`, `demo-ingest` and `demo-agent`, one per built-in role |
| Usage | Bytes and events ingested on each of the 14 days, and query counts for the demo users |

The demo users have no password and cannot sign in. They exist so that cases have an
owner and the roles page has members.

The sources, and where their events go:

| Source type | Index | Events at the default size | Folder |
|---|---|---|---|
| `aws:cloudtrail` | `demo-cloud` | 36,008 | `cloudtrail/` |
| `k8s:audit` | `demo-cloud` | 19,970 | `k8s/` |
| `github:audit` | `demo-cloud` | 8,013 | `github/` |
| `okta:system` | `demo-identity` | 10,028 | `okta/` |
| `google:workspace` | `demo-identity` | 8,047 | `google/` |
| `slack:audit` | `demo-identity` | 2,992 | `slack/` |
| `1password:events` | `demo-identity` | 3,027 | `onepassword/` |
| `osquery:results` | `demo-endpoint` | 7,982 | `osquery/` |
| `aws:vpcflow` | `demo-network` | 59,862 | `vpcflow/` |
| `zeek:dns` | `demo-network` | 44,163 | `zeek/` |

## Two weeks of history

The events are spread over the 14 days before the moment of loading. Weekdays are about
twice as busy as weekends, and most activity falls in the working hours of the three
offices. Each event carries an ingest time between 6 seconds and 2.5 minutes after its
own time, as if it had been collected when it happened, so nothing shows as arriving
late.

Most events are ordinary work: sign-ins in the morning, deployments, DNS lookups, quiet
weekends, and the small failures every company has, such as a mistyped password or a
denied API call. Every day raises a few minor alerts, for example a console sign-in or a
command run in a pod. Five attack stories are mixed in.

Alerts, cases and their history carry the times at which they would have happened:

- An alert is created when its rule would have fired, not when the demo was loaded.
- Most alerts are acknowledged inside the default response target of their severity:
  critical ones after 3 to 13 minutes, high ones after 6 to 48 minutes. About one in
  twelve is acknowledged late.
- The alerts of the two cases are assigned to `demo-analyst`. The first case was
  resolved 38 hours after it was opened, with every alert closed as a true positive and
  every task done. In the open case the critical alerts and about a quarter of the
  others are still being worked. Everyday alerts older than a day and a half are mostly
  closed, most of them as benign.
- The newest story is left untouched, so there is something to work on when you
  arrive. Its alerts are open, and its critical alert is past the 15 minutes in which a
  critical alert should be acknowledged.
- Every rule that was evaluated shows a last run at the moment of loading, also after
  a restart.

## Pages that have something to show

Besides Home, Alerts, Detections and Dashboards, these pages and endpoints have data.
The figures are those of a load of 3,000 events with the default seed.

| Page or endpoint | What the demo puts there |
|---|---|
| Entity risk, `GET /v1/entities?sort=risk` | `olivia.brown@example.com` has the highest score among users, critical, from the twelve rules of the fifth story in five ATT&CK tactics. The intruder address `203.0.113.141` is critical too and is on the watchlist. More than half of the users on the list are low or have no score. At the default size 51 of 63 users and 17 of 23 addresses are |
| Response targets, `GET /v1/alerts/metrics` | Critical alerts are acknowledged after a median of 8 minutes and high ones after 27 minutes. Of the alerts with a target, 44 were acknowledged inside their target and 12 were not. Most of those 12 are the open alerts of the newest story, among them its critical alert |
| First-seen rules | `okta.signin-from-new-country` raises "olivia.brown@example.com signed in from Brazil for the first time", with the United States as the country seen before |
| Skipped events, `GET /v1/connections/{id}/rejects` | `Demo: osquery results` lists 9 lines with two reasons: `invalid_json`, a result that stops half way, and `not_an_object`, the empty batch `[]` of a log forwarder |
| Case metrics, `GET /v1/cases/metrics` | One resolved case with a time to resolve of 38 hours, and one case in progress |
| Audit of this product | Requests that were made through the server while the demo loaded |

### Requests through the server

The audit log would otherwise hold only the loading of the demo. The loader therefore
makes eight requests through the server, and the audit entries are the server's own
record of them:

- `demo-reader` asks for `/v1/users`, `/v1/settings` and `/v1/audit`, which its role may
  not read, and is refused three times.
- `demo-analyst` runs three of the saved queries.
- A key of `demo-ingest` that may only be used from `192.0.2.0/24` is used from another
  address and is refused.
- One sign-in as `demo-analyst` fails. The demo users have no password.

The requests come from the loading process, so their address is `127.0.0.1`. The three
API keys made for them are deleted as soon as the requests are done, and they expire
after a day in any case. The audit log shows that they were created and deleted. The
summary counts the requests that got the expected answer under `requests`.

## The five stories

Each story crosses more than one source, and the rule packs raise alerts for it. The
first starts about ten days before the moment of loading, the second and third six days
before, the fourth two days before, and the last one in the final hours. With fewer
days the same order is kept in a shorter time. The queries below show the main steps.
Run them on the search page over the last 14 days.

### 1. Push fatigue on Okta, then AWS data theft

Maya Patel gets ten Okta push requests in ten minutes and approves one. The intruder
signs in to the production AWS account from Amsterdam, creates an access key for a
service user, stops a trail and reads the database backups.

```query
_type=okta:system actor.alternateId=maya.patel@example.com eventType=(system.push.send_factor_verify_push user.mfa.okta_verify.deny_push user.authentication.auth_via_mfa) | stats count() by eventType, outcome.result
```

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups | stats count() as objects, sum(additionalEventData.bytesTransferredOut) as bytes by userIdentity.arn, sourceIPAddress
```

Thirteen rules fire, among them `okta.mfa-push-denied-then-approved`,
`okta.impossible-travel`, `aws.iam.access-key-created-for-another-user`,
`aws.cloudtrail.logging-stopped`, `aws.s3.bulk-download` and the correlation rule
`correlation.identity.okta-push-fatigue-then-cloud-credential`.

### 2. Stolen GitHub token clones the organization

Daniel Kim's personal access token, normally used from Boston, is used from Singapore to
clone 28 repositories in a quarter of an hour.

```query
_type=github:audit action=git.clone actor_ip=203.0.113.141 | stats dc(repository) as repositories by actor
```

Rules: `github.token-used-from-two-countries`, `github.bulk-repository-clone` and
`correlation.github.token-in-two-countries-then-bulk-clone`.

### 3. Privileged pod and a shell on a cluster node

The deployment pipeline's service account is used from the same address. It starts a
privileged pod with the node's root file system mounted, opens a shell in it, and a
reverse shell leaves the node.

```query
_type=k8s:audit verb=create objectRef.resource=pods objectRef.namespace=payments user.username="system:serviceaccount:ci:deployer"
```

```query
_type=aws:vpcflow dstaddr=203.0.113.141 dstport=4444 | stats sum(bytes) as bytes, count() as records by srcaddr
```

Twelve rules fire, among them `k8s.pod.privileged-container-created`,
`k8s.pod.sensitive-hostpath-mount`, `k8s.serviceaccount.used-from-public-address`,
`endpoint.osquery.shell-or-netcat-outbound-connection` and
`correlation.kubernetes.privilege-escalation-signals`.

### 4. DNS tunneling from a workstation

A program starts from `/tmp` on Liam Murphy's workstation and sends 260 long, unique
lookups under `cdn-telemetry.example` in 25 minutes, most of them TXT.

```query
_type=zeek:dns query=*.cdn-telemetry.example | stats count() as lookups, dc(query) as names by id.orig_h, qtype_name
```

Rules: `network.dns.long-label-queries`, `network.dns.unique-subdomain-volume`,
`network.dns.txt-or-null-query-volume`,
`endpoint.osquery.process-running-from-temporary-directory` and
`correlation.network.dns-command-and-control-indicators`.

### 5. Finance account used from two continents within minutes

Olivia Brown signs in from Boston and, twenty minutes later, from Sao Paulo, a country
she has not signed in from before. The second session opens the finance vault in
1Password, forwards her mail to an outside address and downloads 64 files from Drive.

```query
_type=okta:system eventType=user.session.start actor.alternateId=olivia.brown@example.com | stats count() by client.ipAddress, client.geographicalContext.country
```

```query
_type=1password:events target_user.email=olivia.brown@example.com | stats count() by location.country, client.ip_address
```

```query
_type=google:workspace id.applicationName=drive events.name=download ipAddress=203.0.113.201 | stats count() as downloads by actor.email
```

Twelve rules fire: `okta.signin-from-new-country`,
`okta.signin-new-device-and-new-country`, `okta.impossible-travel`,
`okta.session-used-from-two-countries`, the critical
`okta.correlation.multiple-takeover-signals`, `google-workspace.suspicious-login`,
`google-workspace.mail-forwarding-out-of-domain`, `google-workspace.drive-mass-download`,
`onepassword.signin-from-distant-locations`, `onepassword.item-reveal-burst`,
`cross.auth.sign-in-from-multiple-countries` and
`slack.anomaly-session-takeover-signals`.

The first of them is a first-seen rule. It calls a country new only for a person it has
a week of history for, so the demo expects it when the period is longer than seven days
and about four hours, as the default 14 days are. A shorter demo raises the other
eleven.

One query finds all three intruder addresses in every source:

```query
ecs.source.ip=(203.0.113.66 203.0.113.141 203.0.113.201) | stats count() as events by ecs.source.ip, _type
```

## Remove it

```bash
trailgrep demo --remove
```

Or, with the `settings:write` permission:

```bash
curl -X DELETE "http://127.0.0.1:8280/v1/demo" -H "Authorization: Bearer $API_KEY"
```

The answer of the API counts what was removed and says what stays. This is the answer for
a demo of about 3,000 events:

```json
{
  "removed": {"cases": 2, "alerts": 92, "detections": 287, "saved_queries": 7, "dashboards": 10, "entities": 3, "sinks": 1, "users": 6, "connections": 10, "index_rules": 10, "storage_accounts": 1, "rules": 698, "rule_packs": 11, "indexes": 4, "files": 1743},
  "left": [
    {"what": "_detections", "count": 287, "why": "The detections of the demo's rules. The built-in indexes take no deletions (`builtin_index`), and the engine removes single events only once their splits are mature. These documents leave when the retention of the index removes them."},
    {"what": "_usage", "count": null, "why": "The ingest and query usage of the days the demo covers, and the daily usage counters behind the usage pages. The built-in indexes take no deletions (`builtin_index`), and the engine removes single events only once their splits are mature. These documents leave when the retention of the index removes them."},
    {"what": "_audit", "count": null, "why": "What was recorded while the demo was loaded, used and removed. An audit log is not edited. The built-in indexes take no deletions (`builtin_index`), and the engine removes single events only once their splits are mature. These documents leave when the retention of the index removes them."}
  ],
  "line": "Demo data removed: 92 alerts, 2 cases, 10 connections, 10 dashboards, 287 detections, 3 entities, 1743 files, 10 index rules, 4 indexes, 11 rule packs, 698 rules, 7 saved queries, 1 sink, 1 storage account, 6 users. Its documents in the built-in indexes _detections, _usage, _audit stay until the retention of each index removes them: built-in indexes take no deletions."
}
```

Removing takes out exactly what loading made. Anything that existed before under the
same name is left alone: a rule pack that you had installed stays installed.

### What stays, and why

The answer lists what stays under `left`, each with the reason, and `line` says the same
in one sentence, which is also written to the server log.

- **The demo's documents in the built-in indexes.** The detections of the demo's rules
  are in `_detections`, its ingest and query usage is in `_usage`, and what was recorded
  while it was loaded, used and removed is in `_audit`. The built-in indexes take no
  deletions: a request to delete events from one of them is refused with
  `builtin_index`. Their retention removes these documents, by default after 1,095 days
  for `_detections` and `_usage` and 2,555 days for `_audit`. See
  [Retention and deletion](../operations/retention-and-deletion.md).
- **The usage counters of the days the demo covers.** The usage pages keep showing what
  was ingested and searched on those days.
- **An index that existed before.** If an index with one of the demo names already
  existed, the demo events were added to it, and removing the demo leaves that index
  and those events in place. `left` names such an index.

The demo's own four indexes are deleted as whole indexes, which removes their events at
once. Deleting selected events would not: the engine hides them at once and removes
them only when their splits are mature. See [Data lifecycle](../admin/data-lifecycle.md).

### When a demo index is under legal hold

An index under legal hold is never deleted, and the demo's own indexes are no
exception. While one of them is held, removing the demo is refused with 409
`legal_hold`, and nothing of the demo is removed: not the other indexes, not a rule, not
a file.

```json
{
  "error": {
    "code": "legal_hold",
    "message": "The index demo-identity is under legal hold since 2026-12-24T12:00:00Z, so the demo data cannot be removed. Release the hold first (DELETE /v1/indexes/demo-identity/legal-hold) if it no longer applies.",
    "index": "demo-identity",
    "legal_hold": {
      "on": true,
      "reason": "Litigation notice received 24 December",
      "reference": "MATTER-2026-17",
      "by": "morgan",
      "at": "2026-12-24T12:00:00Z",
      "until": null
    }
  }
}
```

`trailgrep demo --remove` says the same and removes nothing. Release the hold, then
remove the demo again. Loading the demo again after a load that was cut short is
refused in the same way, because it removes what that load left first. A hold on an
index that existed before the demo does not stand in the way: the removal leaves that
index alone.

A hold that is asked for while the removal runs waits for it and answers 404, because
the index is gone by then. If one of the demo's indexes is busy for longer than 30
seconds, for example while a change of its retention is applied, the removal answers
503 `index_busy` and has removed nothing. Run it again.

## Check the state

`GET /v1/demo` needs only `health:read`, which every role has.

```bash
curl "http://127.0.0.1:8280/v1/demo" -H "Authorization: Bearer $API_KEY"
```

Before anything is loaded the answer is:

```json
{"present":false,"state":"absent","summary":null,"progress":null,"error":null}
```

| Field | Meaning |
|---|---|
| `state` | `absent`, `seeding`, `ready` or `failed` |
| `present` | `true` exactly when `state` is `ready`. It stays `false` for the whole load, also in its last steps, and after a load that failed |
| `progress` | While loading: the stage (`generate`, `connections`, `rules`, `ingest`, `detect`, `workspace`, `done`) and, for some stages, `done` and `total` |
| `error` | Why the last load failed, when `state` is `failed` |
| `summary` | Once loaded: events per source, indexes, alerts by severity and by status, the cases with their status, the dashboards, the watchlist, the skipped lines per source under `skipped_records`, the requests made through the server under `requests`, the one-sentence summary under `line`, how long the load took under `seconds`, and each story with its steps, the query for each step and the alerts it raised |

`POST /v1/demo/seed` accepts these fields. All are optional.

| Field | Default | Meaning |
|---|---|---|
| `days` | 14 | Days of logs, 1 to 30 |
| `events` | 200000 | About how many events, 2,000 to 2,000,000 |
| `seed` | 1 | A whole number. The same seed and the same moment give the same logs |
| `wait` | false | With `true` the request returns when the demo is loaded. Otherwise it answers `202` at once and you poll `GET /v1/demo` until `state` is `ready` |

## Only the log files

To get the raw files without loading anything, for example to put them in a bucket and
connect them like real logs:

```bash
python3 -m trailgrep.demo --out ./sample-logs --days 2 --events 20000
```

```text
Wrote 20006 events in 592 files (1.7 MB compressed) to ./sample-logs in 0.6 seconds.
Period: 2026-12-18T14:00:00Z to 2026-12-20T14:00:00Z.
  1password:events        327 events  under onepassword/
  aws:cloudtrail         3567 events  under cloudtrail/
  aws:vpcflow            5861 events  under vpcflow/
  github:audit            810 events  under github/
  google:workspace        847 events  under google/
  k8s:audit              1953 events  under k8s/
  okta:system            1018 events  under okta/
  osquery:results         781 events  under osquery/
  slack:audit             292 events  under slack/
  zeek:dns               4550 events  under zeek/
On purpose, 3 lines of osquery:results are not valid records. A reader skips them.
Attack stories in the data:
  2026-12-19T03:34:00Z  Push fatigue on Okta, then AWS data theft
  2026-12-19T17:28:00Z  Stolen GitHub token clones the organization
  2026-12-19T18:47:00Z  Privileged pod and a shell on a cluster node
  2026-12-20T06:17:00Z  DNS tunneling from a workstation
  2026-12-20T11:14:15Z  Finance account used from two continents within minutes
```

The osquery files hold a few lines that are not valid records: a result that stops half
way and an empty batch. They are there so that a connection has skipped events to list.

That run also passed `--now 1797775200` to fix the end of the period. Without `--days`
the files cover 14 days. `--seed N` changes the random choices. The same `--seed`,
`--now`, `--days` and `--events` write the same bytes every time.

## Limits

- The alerts come from a replay of the two weeks, not from the live detection service,
  which only looks at new events. Streaming rules are evaluated as usual. Scheduled
  rules are evaluated four times per rule window, not at every scheduled run, so a few
  alerts that two live weeks would raise more than once appear once. Nothing is sent to
  sinks.
- The same holds for the work on the alerts. The demo acknowledges and closes its alerts
  the way a request does, as of the time each change would have been made, but it sends
  no [resolve notification](../detections/sinks.md). Sinks of your own that are switched
  on hear nothing while the demo is loaded. After the load a demo alert is an alert like
  any other: when you close one yourself, a sink of yours that supports resolve
  notifications is told, although it was never sent that alert.
- The two cases send no case message either, to any sink you have. They were opened and
  resolved days ago. What you do to them after the load is told to your sinks like any
  other change of a case.
- Five rules that compare with a list they build in a subsearch, or with a
  threat-intelligence list, are not replayed: `okta.admin-console-first-access`,
  `google-workspace.oauth-app-first-seen`, `network.dns.newly-seen-domain`,
  `cross.threat-intel.sign-in-from-tor-exit-node` and
  `cross.threat-intel.connection-to-botnet-controller`. The summary lists them under
  `not_replayed`, and they show no run until the live service evaluates them. Rules that
  fire when a source goes silent are not replayed either. First-seen rules are
  replayed.
- The replay goes through the two weeks once. A rule of which one evaluation failed, or
  one detection could not be stored, is listed in the summary under `rule_errors` with
  how many of its evaluations failed, the windows and the error. What its other windows
  raised is kept, and the rule shows no run until the live service evaluates it.
- Two dashboard panels that need a country stay empty: "Where calls come from" on AWS
  activity and "Where flows come from" on Network flows. CloudTrail and flow records
  carry no country. Only GeoIP enrichment adds one, a fresh install has no GeoIP
  database, and no database has a country for documentation addresses. Okta, GitHub and
  1Password events carry the country, so "Failures by country" on Identity sign-ins has
  data and the country rules of those sources fire.
- The requests through the server are made when the demo is loaded into the server app,
  which all three ways above do. The sign-in panel of "Audit of this product" lists the
  refused key and not the failed sign-in: the server records a failed sign-in under no
  account (the name that was tried is in the detail of the entry), and the panel groups
  by account.
- Time goes on after the load. Open alerts pass more of their response targets hour by
  hour. Entity risk counts the alerts of the last 7 days, and the list of skipped
  events keeps an entry for 7 days, so a week after loading both are empty.
- The ingest figures are the real sizes of the demo files, which are small: 3,000 events
  are about 2 MB over the two weeks, so a figure in GB can round to zero. The query
  counts of the demo users are made up, so that the usage pages have a history.
- The demo connections read local files that never change. Their expected cadence is set
  to 30 days so that they do not show as silent the next morning.
- A load that was cut short because the server stopped while it ran leaves `state` at
  `seeding` with no `progress`, and the demo connections paused. Load the demo again:
  what the interrupted load left is removed first. `DELETE /v1/demo` removes it
  without loading again.
- While the load writes its detections and alerts, a few seconds near the end, other
  changes to the workspace wait for it. Reading and searching are not held up.
- Removing the demo does not delete its documents in the built-in indexes or the usage
  counters of the 14 days it covers. See "What stays, and why" above.
