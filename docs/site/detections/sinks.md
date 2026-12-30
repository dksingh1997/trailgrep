---
title: Sinks
description: Send alerts to chat, paging, ticketing and automation tools, and control routing, retries, digests and rate limits for each destination.
order: 60
---

# Sinks

A sink is a destination for alerts: a Slack channel, a PagerDuty service, a webhook, a
mailbox. A detection rule names the sinks it alerts, and each sink decides which alerts
it accepts and how it delivers them. Read this page to set up a destination, to
understand why an alert did or did not arrive, and to see what Trailgrep does to keep
secrets and internal addresses safe.

## The shortest example

A sink has a name, a type and the settings of that type:

```yaml
name: secops-slack
type: slack
config:
  webhook_url: https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX
```

A detection rule lists sinks by name:

```yaml
id: aws.iam.access-key-created-for-another-user
name: IAM access key created for another user
severity: high
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
  | where `userIdentity.userName` != `requestParameters.userName`
group_by: [userIdentity.arn]
sinks: [secops-slack]
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.arn }}"
  fields:
    - {label: Source IP, value: "{{ sourceIPAddress }}"}
  runbook: https://example.com/runbooks/iam-keys
```

Create sinks in the app's sink settings or with the API (`POST /v1/sinks`). The API takes
the same object as JSON. Each sink has a **Send test alert** action
(`POST /v1/sinks/{id}/test`).

> **Note** The examples on these pages were checked with the Python functions that the server calls (`validate_sink`, `deliver`, `send_test`). The HTTP API calls themselves were not run for these pages.

## Sink types

| Type | Sends | Resolve |
|---|---|---|
| [`email`](sinks/email.md) | Sends a plain-text and HTML email through an SMTP server. | no |
| [`github`](sinks/github.md) | Opens an issue in a GitHub repository. | no |
| [`jira`](sinks/jira.md) | Creates an issue in a Jira Cloud project. | no |
| [`objstore`](sinks/objstore.md) | Writes alerts as JSON lines to object storage. | yes |
| [`opsgenie`](sinks/opsgenie.md) | Creates and closes alerts through the Opsgenie Alert API. | yes |
| [`pagerduty`](sinks/pagerduty.md) | Triggers and resolves incidents through the Events API v2. | yes |
| [`slack`](sinks/slack.md) | Posts a Block Kit message through an incoming webhook or a bot token. | no |
| [`sns`](sinks/sns.md) | Publishes the detection to an SNS topic. | yes |
| [`splunk_hec`](sinks/splunk_hec.md) | Sends the detection as an event to a Splunk HTTP Event Collector. | yes |
| [`syslog`](sinks/syslog.md) | Sends each alert as an RFC 5424 syslog message, in CEF or JSON. | yes |
| [`teams`](sinks/teams.md) | Posts an adaptive card to a Teams workflow webhook. | no |
| [`tines`](sinks/tines.md) | Sends the detection to a Tines webhook action. | yes |
| [`torq`](sinks/torq.md) | Sends the detection to a Torq webhook trigger. | yes |
| [`webhook`](sinks/webhook.md) | Sends the detection as JSON to any HTTPS endpoint, optionally signed. | yes |

The **Resolve** column says whether the destination is told when an alert is closed. Every
sink page states that it was tested against the documented request format of its
destination and not against the live service.

## Sink options

These keys sit next to `name`, `type` and `config`. All are optional except the first
three.

| Option | Default | Meaning |
|---|---|---|
| `name` | | The name rules use in `sinks`. |
| `type` | | One of the types above. |
| `config` | | The settings of the type. See the page of the type. |
| `id` | | Set by the server. Delivery state is kept per ID. |
| `description` | | Free text for your own notes. |
| `enabled` | `true` | A disabled sink receives nothing except test alerts. |
| `min_severity` | none | Accept only alerts at or above this severity. |
| `include_tags` | none | Accept only alerts with at least one tag that matches one of these patterns. |
| `exclude_tags` | none | Refuse alerts with a tag that matches one of these patterns. |
| `rule_ids` | none | Accept only rules whose ID matches one of these patterns. |
| `exclude_rule_ids` | none | Refuse rules whose ID matches one of these patterns. |
| `digest_seconds` | `0` | Group alerts for this many seconds into one message. `0` turns digests off. At most 86,400. |
| `digest_max` | `100` | Send the digest early when it holds this many alerts. 2 to 500. |
| `digest_bypass_severity` | none | Alerts at or above this severity skip the digest and are sent at once. |
| `rate_limit_per_minute` | `0` | Send at most this many messages a minute. `0` means no limit. |
| `max_retries` | `3` | Retries after the first attempt. 0 to 10. |
| `timeout_seconds` | `10` | Time allowed for one attempt. 1 to 120. |
| `backoff_seconds` | `1` | Wait before the first retry. It doubles for each further retry. |
| `backoff_max_seconds` | `30` | The longest wait between two attempts. |
| `max_retry_after_seconds` | `120` | The longest `Retry-After` wait the sink accepts from a destination. |
| `breaker_threshold` | `5` | Failed deliveries in a row that open the circuit breaker. |
| `breaker_cooldown_seconds` | `60` | How long the circuit stays open before one trial delivery. |
| `send_resolved` | `true` | Send a resolve notification when the destination supports one. |
| `allow_private` | `false` | Allow a destination on a private, loopback or link-local address. See [Security](#security). |
| `allow_http` | `false` | Allow plain `http` and unencrypted SMTP. See [Security](#security). |
| `app_url` | none | The URL of your Trailgrep app, for the link back to the alert, when the server does not know it. |

The server adds `created_at` and `updated_at`. An unknown option is refused, so a typing
mistake is found when you save the sink and not when an alert is missed.

## Routing

A rule sends each alert to every sink it names. Each sink then applies its own filters,
in this order: `min_severity`, `include_tags`, `exclude_tags`, `rule_ids`,
`exclude_rule_ids`. An alert that fails a filter is skipped for that sink only, and the
delivery record says which filter refused it.

Patterns use `*` for any run of characters and `?` for one character. They are
case-sensitive.

```yaml
name: oncall
type: pagerduty
config:
  routing_key: 0123456789abcdef0123456789abcdef
min_severity: high
include_tags: ["attack.*"]
exclude_rule_ids: ["*.staging.*", "lab.*"]
```

This sink pages only for high and critical alerts that carry an ATT&CK tag, and never
for rules whose ID contains `.staging.` or starts with `lab.`.

Changing a sink does not remove a filter by leaving it out. `PUT /v1/sinks/{id}`
replaces the rest of the sink with what it is sent, but each of the five filters keeps
its stored value unless the request names it. To remove a filter, send it as `null` or
as an empty list. `routes`, as a read shows it, can be sent back in place of the five:
it is then the whole routing, and a condition taken out of it is removed. The console's
form shows `min_severity` and `include_tags`; it keeps the other three and says so.

The stored value is the one at the moment the change is written. When two people
change one sink at the same moment, and one of them saves a filter while the other
renames the sink without naming any filter, the filter stays, whichever of the two
servers that share the data directory answered them. The rest of the sink is still
whatever the later of the two requests sent.

Three kinds of alert never reach a sink: alerts of a rule in `staging` status, alerts that
the rule's `dedup` setting suppressed, and alerts for a disabled sink.

## Delivery and retries

Each delivery makes one attempt and, when that fails in a way that may pass, up to
`max_retries` more. With the defaults that is four attempts.

| Outcome of an attempt | What happens |
|---|---|
| `2xx` response | Delivered. |
| `408`, `425`, `429` or `5xx` response | Retried. |
| Timeout, refused or reset connection | Retried. |
| Any other `4xx` response | Failed at once. The destination refused the request, and sending it again would not help. |
| `3xx` response | Failed at once. A sink never follows a redirect. |
| Address not allowed, certificate not verified | Failed at once. |

The wait before retry number *n* is `backoff_seconds` times 2 to the power *n* minus 1,
capped at `backoff_max_seconds`. The sink then picks a random wait between half of that
value and all of it, so that many sinks that failed together do not retry together. With
the defaults the three waits are at most 1, 2 and 4 seconds.

When a destination answers `429` or `503` with a `Retry-After` header, the sink waits for
the time the destination asks for instead. If that time is longer than
`max_retry_after_seconds`, the delivery fails with the reason `retry_after_too_long` and
the record holds the requested wait.

Alerts are sent by one thread of the server, apart from rule evaluation. When the system
gives no thread for it at the start, the server log says so, alerts are still accepted
and wait in the metadata store, and the server asks for the thread again: at the next
alert, and each time it renews its worker lease, but not sooner than 5 seconds after
the refused start. `TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS` sets that time, from
0.1 to 3600 seconds. The detection status shows `delivery.worker` (the thread runs),
`delivery.worker_expected` (this process is meant to send) and
`delivery.worker_start_failures`. [Metrics](../operations/metrics.md) has the same three
as `trailgrep_alert_delivery_worker_*`.

An error in one delivery does not end that thread. Whatever a transport raises is a
failed delivery of that alert to that sink, with the reason `internal_error`, and it is
not retried. The alert goes on to its other sinks, and the alerts behind it are sent.
That holds for an error that is not an ordinary one too, such as a plugin that tries to
end the process. When something else fails on the way, such as a delivery record that
cannot be written, the alert is taken once more for the sinks that have no record of it.
If that fails as well, the alert gets a `failed` record with `internal_error`. The
server log names each such error.

Some sinks read more than the status. Slack reports errors inside a `200` response, Amazon
SNS reports throttling inside a `400`, GitHub reports rate limits with a `403`, and SMTP
reply codes have their own meaning. The page of each sink says what is retried.

## Circuit breaker

Each sink has a circuit breaker so that a destination that is down does not slow down
every alert.

- After `breaker_threshold` failed deliveries in a row, the circuit opens.
- While it is open, alerts for that sink are not attempted. Each gets a delivery record
  with the status `circuit_open`. They are not queued for later.
- A [resolve notification](#resolve-notifications) is the exception. It waits for the
  sink and is sent when the circuit closes.
- After `breaker_cooldown_seconds` one delivery is let through with a single attempt. If
  it succeeds the circuit closes. If it fails the circuit opens again for the same time.
- A `400`, `413` or `422` response does not count. It means one message was refused, not
  that the destination is unhealthy.

## Duplicates

Every delivery has an idempotency key made from the sink, the detection and the action.
When an alert was already delivered to a sink, a second delivery of the same alert inside
24 hours is skipped with the status `duplicate`. The webhook, Tines and Torq sinks also
send the key in the `Idempotency-Key` header, so a receiver can drop a repeat when a retry
arrives after a response was lost.

## Digests

A digest groups alerts into one message. Use it for destinations where one message per
alert is too many, such as email or a busy channel.

```yaml
name: secops-email-digest
type: email
config:
  smtp_host: smtp.example.com
  from: Trailgrep <alerts@example.com>
  to: [secops@example.com]
digest_seconds: 300
digest_bypass_severity: critical
```

- The first alert opens a window of `digest_seconds`. Alerts that arrive during the window
  are held. Their delivery status is `queued`.
- When the window is over, the sink sends one message that lists the alerts, most recent
  last, with the highest severity as the severity of the message.
- A window that holds one alert sends that alert as it is.
- A digest that reaches `digest_max` alerts is sent at once.
- Alerts at or above `digest_bypass_severity` are sent at once and on their own.
- Resolve notifications never join a digest.

For three alerts below `critical`, the digest of this sink reads:

```text
3 Trailgrep alerts, highest severity high

- HIGH Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice (aws.iam.access-key-created-for-another-user)
- MEDIUM Console sign-in without MFA for bob (aws.console.sign-in-without-mfa)
- LOW Security group opened to the internet (aws.ec2.security-group-open)
```

A sink that sends records to a machine, such as the webhook sink, sends the full records
of the grouped alerts under `detections` and sets `trailgrep.event` to `alert.digest`.

The digest has a delivery record of its own. That record names no alert, because the
digest stands for several. Each alert keeps its own records:

- An alert that is held gets the status `queued`. An alert that fills a digest gets it
  before the record of that digest is written.
- When the digest arrives, the alerts get no further record. The record of the digest
  says `delivered`.
- When the digest is not delivered after its retries, it is not sent later. Every alert
  in it gets a delivery record with the status `failed` and the reason `digest_failed`,
  with the error of the digest. So no alert stays `queued` for a digest that never
  arrived. These records count as failed deliveries of the sink on the health page.
- A window that held one alert is recorded on that alert, as `delivered` or `failed`.

A held alert does not depend on the process staying alive. It is written to the metadata
store before its delivery status becomes `queued`, and a process that starts after a
restart or a kill goes on with the same window. See [After a restart](#after-a-restart).
When two processes send for a short time, the digest is sent once, by the process that
holds it. See [With more than one process](#with-more-than-one-process).

## Rate limits

`rate_limit_per_minute` caps how many messages a sink sends in a minute. It protects a
destination, and the people who read it, from a rule that fires far more often than
expected.

- The first alerts in a minute are sent, up to the limit.
- Further alerts in that minute are held back. Their delivery status is `rate_limited`.
- When the minute is over the sink sends one summary that says how many alerts were held
  back and lists them. The count is exact. The list names at most 200 alerts.
- The summary counts as the first message of the next minute.
- A [resolve notification](#resolve-notifications) that arrives when the limit is used
  up is not an alert that was held back, and the summary does not count or list it. It
  waits for the sink and is sent when the limit has room again.

```yaml
name: secops-slack-limited
type: slack
config:
  webhook_url: https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX
rate_limit_per_minute: 20
```

The summary for two held alerts reads:

```text
2 Trailgrep alerts were held back by the rate limit

This sink allows a limited number of messages per minute. These alerts were recorded in Trailgrep but not sent one by one:

- CRITICAL Root account used from 203.0.113.9 (aws.root.account-used)
- LOW Security group opened to the internet (aws.ec2.security-group-open)
```

Alerts that were held back are still recorded as detections. The limit changes what is
sent, not what is detected.

When the summary is not delivered after its retries, it is not sent later. Every alert
that was held back for it gets a delivery record with the status `failed` and the reason
`summary_failed`, with the error of the summary. The server writes that record for
every held alert, also for the ones the summary had no room to name.

## After a restart

Alerts that wait to be sent are written to the metadata store. They are not only in the
memory of the process. That covers four places: the queue between rule evaluation and
delivery, the open digest of a sink, the alerts a rate limit held back for its summary,
and the resolve notifications that wait for a sink.

An alert and its place in that queue are written in one transaction. A process that is
killed while it opens an alert leaves the alert with its delivery waiting, or it leaves
neither. It does not leave an open alert that no destination is ever told about.

When the process is stopped, restarted or killed (`kill -9`, a crash, a container that is
replaced), the process that next does the delivery work takes up what waited:

| What waited | What the next process does |
|---|---|
| An alert in the queue | Delivers it. A sink that already has a delivery record for the alert is skipped |
| An open digest | Goes on with the window the digest had. The digest is sent when that window ends, or at once when the window ended while no process ran. Alerts that arrive before then join it |
| A digest or a summary that was being sent | Sends it again at once, with the same alerts in the same order |
| Alerts held back by a rate limit | Sends the summary when the minute is over, or at once when it ended while no process ran |
| A resolve notification that waited for a sink | Offers it to the sink again and sends it when the sink can take it |

A sink holds an alert once. A process can be killed after it put an alert into a digest
and before it wrote the delivery record that says so. The next process delivers that
alert again, finds it in the digest and leaves it there: the digest names the alert
once. The same holds for an alert that a rate limit held back, and for
[case messages](#case-messages).

A process that is stopped in the normal way still sends what is queued, its open
digests and the summaries of its rate limits before it ends, for at most 5 seconds. What
it has no time left for stays in the store for the next start.

That includes the alert that is being sent when the time is over. Say a destination is
down and the alert waits for its next attempt. The wait ends, no further attempt is made,
and no further sink is begun. The alert stays in the store, and the next process sends it
to every sink that has no delivery record for it. An attempt that is under way at that
moment is not broken off. When the destination accepts it after all, the delivery record
says so and that sink is not sent the alert again.

Delivery is at least once. The delivery record of a digest or a summary and the removal
of its alerts from the store are one transaction, so a message that was recorded as sent
is not sent again. One case can repeat a message: the process is killed after the
destination accepted the message and before the record was written. The repeat has the
same content and the same idempotency key as the first message. The webhook, Tines and
Torq sinks send that key in the `Idempotency-Key` header, so a receiver can drop the
repeat. A destination that does not look at such a key can get the message twice.

After the restart a destination that fails is handled as before: the retries of
[Delivery and retries](#delivery-and-retries) run, and a message that still fails gets a
`failed` delivery record and is not sent later.

Alerts that waited for a sink that was deleted in the meantime are not sent. Each gets a
delivery record with the status `failed` and the reason `unknown_sink`. That holds for
the alerts in the open digest of the sink and for the alerts its rate limit held back
for a summary, also when that digest or summary was being sent when its process was
killed. It holds for a sink that is deleted while the server runs as well: the process
that does the delivery work writes those records when it next looks at what is due, a
few seconds later, and whichever process deleted the sink. The records and the removal
of the held alerts are one transaction. When the records cannot be written, the alerts
stay held and are recorded at the next look.

What is written survives the kill of the process. It is a row of the metadata store like
an alert or a delivery record, and is in every backup of that store.

### Case messages

Trailgrep also tells the sinks when a case is opened, when its status changes and when it
gets an owner. A case message is routed, retried, held for a digest and recorded like an
alert. Its delivery records have the rule id `trailgrep.case`.

The cases of the [demo data](../getting-started/demo-data.md) are the exception. Loading
the demo sends no case message. A change you make to one of its cases afterwards does.

A merge of two cases sends one message. It is about the case that was merged in:
"Case resolved", with the resolution "Merged into" and the title and id of the case that
was kept. If the merged case was resolved before, the message says "Case merged", so its
closing is told once. The case that was kept takes over the history of the other case,
and nothing of that history is told again.

A text in a case message (title, description, resolution, owner, tags) is at most 4,000
characters. A longer text is cut and ends with "…". The case keeps the whole text. If
the whole message would still be larger than the store takes for one message (256 KiB),
every text is cut to half as many characters until it fits. A long text in any script
never keeps a case message from being written.

A case message does not go through the queue of alerts. It is written to the metadata
store in the same transaction as the change of the case, and it stays there until a
delivery record is written for every sink. The process that does the background work
looks every 5 seconds and sends what waits, oldest first. This means:

- A change of a case whose message cannot be written is not made. If the store cannot
  take the message, for example because the database has no room left, the request that
  opens the case, changes its status or its owner, or merges it fails with an error. The
  case stays as it was, and the server log names the case and the reason. No change of a
  case goes untold without anyone noticing.
- A full alert queue does not hold a case message back. A case message never gets a
  delivery record with the reason `queue_full`, and it is not counted as dropped.
- A process that is killed loses no case message. The next process sends the message to
  the sinks that have no delivery record for it. As with an alert, one message can
  repeat: the message a destination had accepted when the process was killed before the
  record was written. The repeat has the same idempotency key.
- Without a kill a case message is sent once. If the store refuses a write after the
  message went out, the message is not sent again. Only the missing write is tried again.
- While the metadata store takes no writes, no case message is sent. The messages wait.
  The server log says why the job `housekeeping.cases` failed, and the messages are sent
  when the store takes writes again.
- If a message went out and the store cannot take its delivery record, for example
  because the database has no room left, the server log names the message and the sink.
  The message is not sent again while the process runs. If the store also refused to
  take the message off the list of waiting messages, and the process is restarted before
  the store takes writes again, nothing in the store says that the message went out. The
  next process then sends it again, with the same idempotency key.
- With several processes on one data directory, only the process that holds the worker
  lease sends case messages. A process looks in the metadata store whether it still
  holds the lease each time it begins to send a message. A process that lost the lease
  without noticing, for example because it was suspended, and a process that is being
  stopped therefore begin no further message. One message can go out twice at a
  hand-over of the lease: the message that the old holder was sending at that moment.
  The new holder cannot know whether it arrived and sends it to the sinks that have no
  delivery record for it. Both copies carry the same idempotency key.

One run of the job sends for at most 60 seconds. Then it ends, and the next run goes on
with the messages that are left. `TRAILGREP_CASE_EVENTS_RUN_SECONDS` sets that time, from
1 to 900 seconds. A sink that answers slowly therefore delays case messages, but the job
never looks stuck.

At most 10,000 case messages wait. If more than that wait, the oldest are removed and the
server log says how many. If no sink is configured there is nobody to tell, and a case
message is removed without a delivery record.

Trailgrep shows how the case messages stand, so that you see when they pile up:

| Figure | In `GET /v1/status`, under `case_events` | On the metrics page |
|---|---|---|
| Messages that wait to be sent | `waiting` | `trailgrep_case_events_waiting` |
| Of those, messages whose delivery began and is not finished | `begun` | `trailgrep_case_events_begun` |
| Seconds the oldest of them has waited | `oldest_seconds` | `trailgrep_case_events_oldest_seconds` |
| Messages sent | `sent` | `trailgrep_case_events_sent_total` |
| Messages that a sink did not get | `failed` | `trailgrep_case_events_failed_total` |
| Messages removed because more than 10,000 waited | `removed` | `trailgrep_case_events_removed_total` |

The first three and the last are read from the metadata store. Every process on a data
directory shows the same numbers for them, and `removed` keeps its count across restarts.
`sent` and `failed` are counted by one process since it started, and only the process that
does the background work counts any. A message counts as failed when a sink did not get
it: its delivery record says `failed` or `circuit_open`. Every other message that went
through delivery counts as sent, also one that a sink holds for a digest. The delivery
record of the digest says what became of that one.

`begun` is 1 while a message is being sent. If it stays above 0, a run ended before it
finished: the process was killed, or the store refused a write. The next run takes the
message up.

If the oldest message has waited longer than 15 minutes, `late` is `true` under
`case_events`, and the health check of the alert destinations warns and says how many
messages wait and for how long. `TRAILGREP_CASE_EVENTS_LATE_SECONDS` sets that time, from
30 to 86400 seconds. See [Health and self-monitoring](../operations/health.md).

A server that works does not warn. Messages are sent every 5 seconds, so a message that
waits between two runs is far from late. A server that starts with messages left from
before it stopped sends them in its first run, and they are not late before that run has
ended. A process that sends nothing itself, because another process does the background
work, allows about one minute after its own start before it calls an old message late.

## With more than one process

Several Trailgrep processes can share one data directory. One of them holds the worker
lease and sends the alerts. The others accept alerts as well, for example from a backtest
that is asked to notify, and send nothing. See
[Running more than one process](../operations/running-more-than-one.md).

- An alert is written to the metadata store when it is accepted, whichever process
  accepts it. The process that sends looks in the store for alerts that no process is
  sending. It does so at once for an alert it accepted itself, and every 2 seconds for
  the others. No process has to be restarted for an alert to be sent.
- Every waiting alert is held by one process at a time. A process asks the store whether
  an alert, a digest or a summary is still its own before it sends it. For a short time
  at a hand-over of the lease two processes can send. They do not send the same alert,
  and a digest goes out once, from the process that holds it.
- A process that stops gives back what it holds, and the next one takes it up at once.
- A process that was killed keeps what it held until another process sees that it is
  gone. Where the other process can look for it, that is at once. The rule is the one for
  a killed holder of the lease, in the section "A restart" of
  [Running more than one process](../operations/running-more-than-one.md). Where it
  cannot look, as between two containers, that is after 60 seconds without a sign of
  life.

Two environment variables set the two times. Both are read once, when the process starts.

| Variable | Default | Range | Meaning |
|---|---|---|---|
| `TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS` | `2` | `0.2` to `60` | How often the process that sends looks in the store for alerts that another process accepted, gave back or left behind |
| `TRAILGREP_DETECT_DELIVERY_CLAIM_SECONDS` | `60` | `15` to `3600` | How long the alerts a process holds stay its own without a sign of life from it |

A value outside the range is replaced by the nearest end of the range. A value that is
not a number is replaced by the default.

Keep the second time longer than the largest `timeout_seconds` of your sinks. A process
gives a sign of life between the attempts of a delivery and not during one attempt. With
a shorter time, a destination that takes that long to answer can get the same message
from two processes. Both messages then carry the same idempotency key.

## Resolve notifications

When an alert is closed in Trailgrep, sinks that support it tell the destination. PagerDuty
resolves the incident and Opsgenie closes the alert, both by the deduplication key of the
alert. Machine destinations receive the record again with the event `alert.resolved`.
Chat, ticket and email sinks have no such notion and skip the notification, with the
reason `resolve_not_supported`. Set `send_resolved: false` to turn it off for one sink.

It does not matter how the alert is closed: with `PATCH /v1/alerts/{id}`, with several
alerts in one `PATCH /v1/alerts`, by the `close_alert` step of a playbook, or by Trailgrep
itself when the condition behind one of its own alerts ends. The request that closes the
alert does not wait for the destination. The notification is queued and sent like the
alert itself, with the retries of the sink, and the delivery log of the alert gets one
record per sink with `action` set to `resolve`. A sink whose routing does not take the
alert skips the notification with the same reason as the alert. A notification that
waited when the server stopped or was killed is sent after the next start.

The [demo data](../getting-started/demo-data.md) is the one exception. Its alerts are
two weeks of history that no sink was sent, and the ones it closes while it is loaded
are closed without a notification.

The close and its notification are written to the metadata store together. A server that
is killed while an alert is being closed leaves the alert closed with its notification
waiting, or leaves the alert as it was. It never leaves a closed alert that no sink will
be told about.

A notification that waits is kept apart from the alerts that wait. During an upgrade a
server of an earlier version can share the data directory for a while. It does not know
such an entry and does not send it as an alert. A server of the new version sends the
notification once the older server has stopped.

A destination is told once for one alert. Closing an alert that is closed sends nothing.
When two requests close the same alert at the same moment, one notification is queued.
When an alert is reopened and closed again, a sink that was told the first time is not
told again, and a sink whose notification failed the first time is tried again. Reopening
an alert sends nothing.

### When a sink cannot take the notification

A sink cannot take a notification while its [rate limit](#rate-limits) is used up for
the minute, or while its [circuit](#circuit-breaker) is open. The notification is not
dropped then. It waits for that sink:

- Its delivery record says `queued`, with the reason `rate_limit` or `circuit_open`.
- Trailgrep offers it to the sink again every few seconds. It is sent when the limit has
  room again, or when the circuit lets a message through and the destination accepts it.
  The delivery log of the alert then gets a second record with the outcome.
- It is written to the metadata store, so a restart or a kill does not lose it. See
  [After a restart](#after-a-restart).
- A sink holds the notification of one alert once.

New alerts go first. While an alert storm uses up the limit of a sink minute after
minute, the alerts of each new minute take what the limit allows, and a notification
that waits is sent in the first minute that leaves room. It can wait as long as the
storm lasts.

A notification that waits is given up in three cases. Each gets a delivery record:

| What happened | Status | Reason |
|---|---|---|
| The sink was deleted | `failed` | `unknown_sink` |
| The alert was reopened | `skipped` | `alert_reopened` |
| The sink could not take it for 24 hours | `failed` | `hold_expired` |

The second case also holds for a notification that still waits in the queue: when its
alert is reopened before it is sent, it is not sent.

One environment variable sets the 24 hours. It is read once, when the process starts.

| Variable | Default | Range | Meaning |
|---|---|---|---|
| `TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS` | `86400` | `60` to `2592000` | How long a resolve notification waits for a sink that cannot take it |

A value outside the range is replaced by the nearest end of the range. A value that is
not a number is replaced by the default.

## Test alerts

**Send test alert** delivers a synthetic alert to one sink. It ignores routing, digests,
rate limits and the circuit breaker, and it retries once at most, so you get an answer
quickly.

A test alert is marked in three ways so that nobody acts on it: its title starts with
`[TEST]`, its rule ID is `trailgrep.test`, and machine destinations receive `"test": true`
with the event `alert.test`. Its text reads:

```text
[TEST] Test alert from Trailgrep

This is a test alert sent from the sink settings in Trailgrep. No action is needed.
```

## Delivery records

Every attempt produces one record. This is the record of one successful attempt to
PagerDuty:

```json
{
  "sink_id": "snk_01",
  "sink_name": "oncall",
  "sink_type": "pagerduty",
  "delivery_id": "829a71afa8f6da17890d2e592e566fa4",
  "time": "2026-12-20T10:05:00.000Z",
  "attempt": 1,
  "max_attempts": 4,
  "action": "trigger",
  "event": "alert.triggered",
  "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "status": "delivered",
  "will_retry": false,
  "http_status": 200,
  "latency_ms": 0,
  "error": null,
  "response_snippet": "{\"ok\":true}",
  "request": {"method": "POST", "url": "https://events.pagerduty.com/v2/enqueue", "bytes": 1371}
}
```

| Key | Meaning |
|---|---|
| `status` | `delivered` or `failed`. |
| `will_retry` | `true` on a failed attempt that is followed by another attempt. |
| `attempt`, `max_attempts` | Which attempt this is, and how many are allowed. |
| `http_status` | The response status, or `null` when no response arrived. For email it is the SMTP reply code. Syslog and object storage have no reply, so it is `200` when the bytes were written. |
| `latency_ms` | How long the attempt took. |
| `error` | Why the attempt failed, with secrets removed. |
| `response_snippet` | The first 500 characters of the response, with secrets removed. |
| `request` | The method, the URL with secrets removed, and the size of the body. |
| `retry_in_seconds` | Present when `will_retry` is `true`: the wait before the next attempt. |
| `delivery_id` | The idempotency key. It is the same for every attempt of one delivery. |
| `template_errors` | Present when a template of the rule failed and the default was used. |

A decision not to send also produces a record, with `attempt` set to `0`, a `status` and
a `reason`:

| Status | Reasons |
|---|---|
| `skipped` | `sink_disabled`, `staging_rule`, `suppressed`, `below_min_severity`, `no_included_tag`, `excluded_tag`, `rule_not_included`, `rule_excluded`, `resolve_not_supported` |
| `queued` | `digest`. For a resolve notification that waits for the sink: `rate_limit`, `circuit_open` |
| `rate_limited` | `rate_limit` |
| `circuit_open` | `circuit_open` |
| `duplicate` | `already_delivered` |
| `failed` | `invalid_sink_config`, `unknown_sink_type`, `url_not_allowed`, `build_error`, `invalid_detection` |

A failed delivery that was attempted has one of these reasons: `http_<status>`,
`transport_error` (nothing came back), `transport_refused` (retrying cannot help),
`url_not_allowed`, `retry_after_too_long` or `internal_error`.

An alert that was held for a digest, or held back for a rate-limit summary, was not
attempted on its own. When that message is not delivered, the alert gets a record with
the status `failed` and the reason `digest_failed` or `summary_failed`. See
[Digests](#digests) and [Rate limits](#rate-limits).

The reason `shutdown` says that the program stopped before the alert was delivered, and
that no further attempt was made. The server keeps a waiting alert in its store, and the
next process sends it. So the server writes `shutdown` in one case only: a rate limit
held the alert back, and the store could not write that down.

A program that uses these functions without the server's store has no such place. There
the record with `shutdown` is the last word on that alert for that sink, with the
attempts that were made. It is written for an alert in the queue, for the alert that is
being sent, for every alert held for a digest, and for every alert a rate limit held back
for a summary that did not go out. A rate limit remembers the first 200 alerts it holds
back by name. It counts the others, and the log says how many of them have no record.

## Security

A sink is configured by a user and then makes requests from inside your network, with
content taken from your logs. Trailgrep applies the following rules to every sink.

### Destination addresses

- A URL must use `https`. Set `allow_http: true` on a sink to permit plain `http` or
  unencrypted SMTP.
- A URL must not contain a user name or a password.
- A destination must not be a loopback, link-local, private, carrier-grade NAT, multicast
  or reserved address, and must not be a name such as `localhost` or a name that ends in
  `.local` or `.internal`. Set `allow_private: true` on a sink to permit these, for
  example for a syslog receiver or a webhook inside your network.
- A cloud metadata service, such as `169.254.169.254` or `metadata.google.internal`, is
  refused even with `allow_private`. No alert destination lives there, and its answers
  contain credentials.
- The check reads addresses in every spelling, including decimal, octal and hexadecimal
  forms and IPv4 addresses wrapped in IPv6.
- The host name is resolved and every address it resolves to must pass. The connection is
  then made to the address that was checked, so a name cannot pass the check and then
  resolve to another address. TLS still verifies the certificate against the name.
- A sink never follows a redirect.

```yaml
name: internal-syslog
type: syslog
config:
  host: syslog.corp.example.com
  port: 6514
  protocol: tls
allow_private: true
```

Give `allow_private` and `allow_http` only to people you would trust with network access
from the Trailgrep server. Both are off by default and are set per sink.

### Secrets

- Fields marked as secret on the sink pages are write-only. Reading a sink returns
  `[redacted]` in their place. For Slack, Teams, Tines and Torq the webhook URL itself is
  the secret.
- Secrets never appear in delivery records, in error messages or in the result of a test
  alert. Known secret values are removed, also in their URL-encoded and Base64 forms, and
  so is anything that looks like a credential, such as a bearer token that a destination
  echoes back in an error page.
- A logged URL has no query string. For sinks whose URL is the secret, the path is hidden
  as well.
- A sink reads at most 64 KB of a response and keeps 500 characters of it.

### Event data

Alert text is built from event data, and event data can be chosen by an attacker. A
value from an event is always escaped for the destination, so it cannot add formatting, a
link, a mention such as `@here`, an extra header or an extra field. See
[Alert formatting](alert-formatting.md#escaping) for what each destination receives.

### Signed webhooks

Set `hmac_secret` on a webhook sink and verify the signature in your receiver. The
signature covers a timestamp, which stops a recorded request from being replayed. See
[Webhook sink](sinks/webhook.md#verify-the-signature).

## For developers

The server delivers alerts with a few Python functions from `trailgrep.sinks`. This example
runs as shown. The `transport` function stands in for the network.

```python
from trailgrep.sinks import deliver, sample_detection, sample_rule
from trailgrep.sinks.delivery import DeliveryState
from trailgrep.sinks.model import Response


def transport(request):
    return Response(202, {}, b'{"status":"success"}')


sink = {
    "id": "snk_01",
    "name": "oncall",
    "type": "pagerduty",
    "config": {"routing_key": "0123456789abcdef0123456789abcdef"},
}
log = []
result = deliver(sample_detection(), sink, transport=transport, rule=sample_rule(),
                 state=DeliveryState(), log=log, now="2026-12-20T10:05:00Z")
print(result.status, result.http_status, len(result.attempts))
print(log[0]["request"]["url"])
```

```text
delivered 202 1
https://events.pagerduty.com/v2/enqueue
```

| Function | Use |
|---|---|
| `deliver(detection, sink, transport=None, sleep=None, now=None)` | Deliver one alert to one sink. It never raises; read `result.status`. Pass `rule=` so the rule's `alert` templates are used, and `log=` to store delivery records. |
| `resolve(detection, sink)` | Send the resolve notification. |
| `flush_due(sinks)` | Send digests and rate-limit summaries that are due. Call it every few seconds. |
| `send_test(sink)` | Deliver a marked test alert. |
| `validate_sink(sink)` | Check a sink before it is saved. Raises `SinkConfigError` that names the field. |
| `get_sink_type(name)`, `list_sink_types()` | The sink types and the schema of their settings, for a settings form. |
| `render_preview(rule, sample_detection, sink_type)` | What a rule's alert looks like for a sink type, without sending. |
| `check_alert_templates(alert)` | Find template mistakes in a rule's `alert` block. |

`deliver` waits between retries, so call it from a worker and not from rule evaluation.
A worker that can be stopped passes `halt=` to `deliver` and `flush_due`: a function that
returns true once the worker's time is over. After that no further attempt is made and
no further message is begun. A delivery that was waiting for its next attempt ends with
the status `failed`, the reason `shutdown` and the attempts it made.

A worker whose thread must not end passes `guard=True` as well. Then everything a
transport, a template or a sink type raises is a failed delivery, also a `SystemExit`.
Without `guard` only an `Exception` is, and anything else is raised to the caller, as an
interrupt of the caller should be. A digest or a summary that was on its way at that
moment is kept, and the next `flush_due` sends it as it was.

## Limits

- No sink was tested against its live service. The tests check the exact request each sink
  builds, and the delivery engine with a fake transport and a fake clock.
- Circuit breaker state, the count of a rate limit and duplicate state are kept in memory,
  per process. They start empty after a restart and are not shared between several
  Trailgrep processes. Alerts that wait to be sent are in the metadata store, and each is
  held by one process at a time. See [After a restart](#after-a-restart) and
  [With more than one process](#with-more-than-one-process).
- The functions of `trailgrep.sinks`, called without the server, hold alerts in the memory
  of the `DeliveryState` they are given. Only the server writes them to its store.
- A sink connects directly. HTTP proxies are not supported.
- An alert that fails for a sink after its retries is not retried later by the sink. It
  stays recorded in Trailgrep with its delivery records.
