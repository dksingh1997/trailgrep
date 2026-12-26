---
title: Insider and SaaS activity review
description: Review what one account did across Google Workspace, 1Password, Slack and Okta, compare it with its own past and with its peers, and decide whether the person or someone else was behind it.
order: 65
summary: Review one account across workspace, chat, password-manager and identity logs, against its own past and its peers.
persona: Security analyst
---

# Insider and SaaS activity review

## Who it is for

Security analysts and IT administrators who are asked to review what an account did in
the company's SaaS tools. The request comes from a manager, from the people team before
someone leaves, or from a vendor notice about an unusual sign-in.

## The problem

Each SaaS product keeps its own audit log, in its own console, with its own names for
the same person and its own retention. A review of one account means signing in to four
consoles, exporting four files and lining them up by hand. The questions are always the
same: what did this account do, is that different from what it did before, is it
different from what colleagues do, and was it the person or someone using their
account. This page answers those four questions for one account with one query each.

## Before you start

The steps run on the demo data, so you can repeat every one of them. Load it on an
install that has no data yet:

```bash
trailgrep demo
```

Then run each query on the search page, or with `trailgrep query "<query>" --start -14d`.
[Demo data](../getting-started/demo-data.md) describes what the demo holds.

> **Note** The results on this page come from the demo at its default size (about 200,000
> events over 14 days), loaded on 24 December 2026 into the stand-in search engine the
> tests use, with the clock set to 14:00 UTC on 20 December 2026. They were not produced
> by a real Quickwit node. The story has the same shape in every load. Its dates depend
> on when you load the demo, and counts of ordinary activity can differ.

### Run it yourself

With the demo loaded, these two show the account of this page before you type a query.

| Open | Where in the web app | Shows |
|---|---|---|
| Saved query `Demo: everything from the three intruder addresses` | **Library**, **Saved queries** | Events by source for the three outside addresses of the demo's stories. The rows for `203.0.113.201` are this page: 67 in Google Workspace, 35 in 1Password, 1 in Slack |
| Dashboard `Identity sign-ins`, panel **Actions** | **Dashboards**. Set **User** to `olivia.brown@example.com` | What the account did in Okta and Google Workspace over the period, with one `suspicious_login` and one `email_forwarding_out_of_domain` among the rows |

Through the API the same things are `GET /v1/saved-queries?q=Demo` and
`GET /v1/dashboards`. The names are the ones the demo stores. The panel was run in the
test process. The web app was not opened for this page.

## Steps

The starting fact: you are asked to review the account `olivia.brown@example.com`, which
belongs to the financial controller. All queries use the last 14 days.

### 1. Find which sources mention the account

Search for the address as a quoted bare word. You do not need to know which field holds
it in which source.

```query
"olivia.brown@example.com" | stats count() as events, dc(ecs.source.ip) as addresses, latest() as last_seen by _type
```

```text
_type             events  addresses  last_seen
1password:events  123     3          2026-12-20T10:41:17.591Z
google:workspace  369     21         2026-12-20T10:51:18.034Z
okta:system       231     3          2026-12-19T02:06:01.359Z
slack:audit       81      3          2026-12-20T10:34:00Z
```

Four sources. A bare word finds every event that mentions the account, including events
where a colleague shared a file with her. That is why Google Workspace shows 21
addresses.

### 2. Keep what the account itself did

The normalized field `ecs.user.email` holds the acting account in every source that
knows it.

```query
ecs.user.email=olivia.brown@example.com | stats count() as events by _type
```

```text
_type             events
1password:events  123
google:workspace  309
okta:system       228
slack:audit       81
```

The Google Workspace count drops from 369 to 309. The 60 events that fell away were
done by other people.

### 3. Compare the account with its own past

Pick an action that moves data. Drive downloads per day:

```query
_type=google:workspace id.applicationName=drive events.name=download actor.email=olivia.brown@example.com | timechart span=1d count() as downloads
```

```text
_time                 downloads
2026-12-15T00:00:00Z  1
2026-12-20T00:00:00Z  64
```

One download on one earlier day of the two weeks, then 64 in one day.

### 4. Compare the account with its peers

The same action for everyone, most active first:

```query
_type=google:workspace id.applicationName=drive events.name=download | stats count() as downloads by actor.email, ipAddress | sort -downloads | head 5
```

```text
actor.email               ipAddress       downloads
olivia.brown@example.com  203.0.113.201   64
daniel.kim@example.com    198.51.100.10   6
emma.larsen@example.com   198.51.100.10   6
jack.turner@example.com   198.51.100.129  6
laura.stein@example.com   198.51.100.127  6
```

The next person downloaded 6 files in two weeks. The same comparison for secrets shown or
copied in the password manager:

```query
_type=1password:events action=(reveal secure-copy) | stats dc(item_uuid) as items, count() as uses, dc(client.ip_address) as addresses by user.email | sort -items | head 5
```

```text
user.email                items  uses  addresses
olivia.brown@example.com  46     50    3
tomas.novak@example.com   17     22    2
leo.bianchi@example.com   15     16    2
yuki.sato@example.com     15     20    2
emma.larsen@example.com   14     17    2
```

More than twice as many items as anyone else, and from one address more than the others
use. Both tables put a new address next to the unusual volume. Follow the address.

### 5. See where the account signed in from

```query
_type=google:workspace id.applicationName=login actor.email=olivia.brown@example.com | stats count() by ipAddress, events.name
```

```text
ipAddress       events.name       count
198.51.100.10   login_success     12
198.51.100.10   logout            4
198.51.100.125  login_success     10
198.51.100.125  logout            1
203.0.113.201   login_success     1
203.0.113.201   suspicious_login  1
```

Two addresses carry the routine. The third has one successful sign-in, and Google
itself marked it suspicious. 1Password records the country of each sign-in:

```query
_type=1password:events target_user.email=olivia.brown@example.com | stats count() by location.country, client.ip_address
```

```text
location.country  client.ip_address  count
BR                203.0.113.201      1
US                198.51.100.10      12
US                198.51.100.125     8
```

Twenty sign-ins from the United States and one from Brazil, from the same third address.

### 6. See everything the new address did

```query
ecs.source.ip=203.0.113.201 | stats count() as events, earliest() as first_seen, latest() as last_seen by _type, ecs.user.name
```

```text
_type             ecs.user.name             events  first_seen            last_seen
1password:events  olivia.brown@example.com  35      2026-12-20T10:33:00Z  2026-12-20T10:41:17.591Z
google:workspace  olivia.brown@example.com  67      2026-12-20T10:30:00Z  2026-12-20T10:51:18.034Z
slack:audit       Olivia Brown              1       2026-12-20T10:34:00Z  2026-12-20T10:34:00Z
```

One account, three products, 21 minutes. No other account used this address. The Slack
row shows a limit of the normalized fields: Slack names the person, not the email
address, in `ecs.user.name`. Use `ecs.user.email` when you join people across sources.

### 7. Measure what was reached

Secrets, by address:

```query
_type=1password:events user.email=olivia.brown@example.com action=(reveal secure-copy) | stats dc(item_uuid) as items, count() as uses by client.ip_address, action
```

```text
client.ip_address  action       items  uses
198.51.100.10      reveal       2      2
198.51.100.10      secure-copy  4      4
198.51.100.125     reveal       3      3
198.51.100.125     secure-copy  7      7
203.0.113.201      reveal       22     22
203.0.113.201      secure-copy  12     12
```

In two weeks of routine work the account showed or copied a secret 16 times from its two
usual addresses. In about eight minutes the new address did so 34 times. Each of the
underlying events has the `item_uuid` and the `vault_uuid`, which gives you the list of
secrets to rotate.

Mail settings:

```query
_type=google:workspace events.name=email_forwarding_out_of_domain | table _time, actor.email, ipAddress
```

```text
_time                 actor.email               ipAddress
2026-12-20T10:40:10Z  olivia.brown@example.com  203.0.113.201
```

A forwarding rule to an outside address, set from the new address. The destination,
`olivia.brown.archive@mailbox.example`, is inside the event's `events` list; open the event
to read it. Forwarding keeps working after a password reset, so it has to be removed in
the Workspace admin console.

### 8. Decide, and record it

What the data says: the volume is far outside the account's past and its peers, all of
it comes from one address in another country that appears 20 minutes after a sign-in
from one of the two usual addresses, and two vendors flagged the session on their own.
That is an account used by someone else, not a person behaving badly. The same queries
would have shown the opposite just as clearly: unusual volume from the usual addresses
and the usual device is the person.

Seven shipped rules raised an alert for this activity in the demo:

| Rule | What it saw |
|---|---|
| `google-workspace.suspicious-login` | Google's own suspicious sign-in event |
| `cross.auth.sign-in-from-multiple-countries` | Sign-ins from Brazil and the United States |
| `onepassword.signin-from-distant-locations` | 1Password sign-ins from two countries within an hour |
| `slack.anomaly-session-takeover-signals` | Slack's anomaly event for a new network and address |
| `onepassword.item-reveal-burst` | 27 items revealed in ten minutes |
| `google-workspace.mail-forwarding-out-of-domain` | The forwarding rule |
| `google-workspace.drive-mass-download` | 53 Drive files downloaded in ten minutes |

Open a case, attach the alerts, pin the rows of step 7 and write the conclusion. See
[Cases](../triage/cases.md). If the review ends in an incident, continue with
[Incident response](incident-response.md).

### 9. Limit who can run a review like this

A review of a colleague is sensitive in itself. Two controls apply.

- **Data scope.** Give reviewers a role that reads only the indexes they need, and mask
  fields they should not see. A caller with a limited scope sees an alert or a case only
  when every event behind it is visible to them. See
  [Data scope](../admin/data-scope.md).
- **The audit index.** Every query is recorded with the caller and the query text. A
  person with `audit:read` can list who searched for what:

```query
_index=_audit action=query.run | table _time, actor.name, source, query.text
```

This last query was parsed and not run for this page: the test process has no `_audit`
index. [The audit index](../system-indexes/audit.md) shows its output.

## What you get

- One table per question, across four SaaS products, without opening their consoles.
- A baseline from the account's own history and from its peers, built by the query and
  not by a model.
- The list of secrets and files that were reached, with times and addresses.
- The persistence a password reset does not remove: the forwarding rule.
- A record of who ran the review.

## What it costs

Take identity, workspace, chat and password-manager audit logs that add up to 5 GB a
day, kept for a year.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB is the smallest row of the table in
  [Sizing](../getting-started/sizing.md)) and for storage. On the default `lean` index
  profile the index was 35.6% of the raw size on the one public CloudTrail data set that
  was measured, which makes about 650 GB for a year at this volume. SaaS audit logs were
  not measured.
- **Hosted list price**, for a service that does not exist yet: 5 GB a day, with the
  index in your own bucket, is $35.21 a month and $422.52 a year on the Startup plan.
  That is the base fee of $20 a month plus $0.10 per GB ingested. At this volume the
  base fee is more than half of the bill, and no GB is free.

The figures come from `GET /v1/usage/quote?gb_per_day=5`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

## Limits

- **Not run on a real engine.** The results above came from the stand-in engine. The
  queries have not been timed on a Quickwit node. See
  [Limits and status](../overview/limits.md).
- **Collectors were tested against recorded responses.** The pull collectors for Google
  Workspace, 1Password, Slack and Okta have not been run against live tenants.
- **Vendor plans.** Slack's Audit Logs API is available on Enterprise Grid only, and
  the 1Password Events API needs a Business account. Without the plan there is no log
  to collect.
- **Actions, not content.** An audit log says that a file was downloaded or a secret
  was shown. It does not hold the file or the secret, and it cannot say what the person
  did with it afterward.
- **No behavior model.** The baseline is a query you write. Nothing learns what is
  normal for a person, and nothing scores a person.
- **Identity across sources.** The join relies on the email address. A source that
  records only a display name or an internal id, or a person with two addresses, needs
  a lookup table.
- **Retention at the vendor.** A review can only go back as far as the logs you
  collected. Start collecting before you need them.
- **Not a legal process.** A case has no chain-of-custody record. Involve your legal
  and people teams before you review a named colleague, and follow your local law on
  employee monitoring.
