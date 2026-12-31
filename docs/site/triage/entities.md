---
title: Entities and timelines
description: Look up everything Trailgrep knows about a user, address, host, access key, domain, file hash or resource, across all sources, and follow its timeline.
order: 30
---

# Entities and timelines

An entity is a thing that appears in many logs under many field names: a user, an IP
address, a host, an access key, a domain, a file hash, a resource. The entity page collects it in
one place. Use it when an alert names a user or an address and you want to know what
else it did, in every source, without writing a query for each one.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/entities/ip/203.0.113.80 \
  -H "Authorization: Bearer $API_KEY"
```

The answer from the server code, after five Okta events from that address had been
ingested and three rules had fired. The daily activity series and the `risk` object
(see "Risk score" below) are left out:

```json
{
  "kind": "ip",
  "value": "203.0.113.80",
  "window": {"start": "2026-11-20T12:01:17Z", "end": "2026-12-20T12:01:17Z"},
  "first_seen_at": "2026-12-20T11:51:00Z",
  "first_seen_precision": "exact",
  "last_seen_at": "2026-12-20T11:56:00Z",
  "last_seen_precision": "exact",
  "first_seen_ever": "2026-12-20T11:51:00Z",
  "first_seen_ever_precision": "exact",
  "first_seen_ever_note": null,
  "last_seen_before_window": null,
  "last_seen_before_window_precision": null,
  "earlier_window": null,
  "events": 5,
  "events_7d": 5,
  "alerts_7d": 3,
  "alerts_7d_by_severity": {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0},
  "alerts_open": 2,
  "sources": [
    {"type": "okta:system", "events": 5,
     "first_seen_at": "2026-12-20T11:51:00Z", "first_seen_precision": "exact",
     "last_seen_at": "2026-12-20T11:56:00Z", "last_seen_precision": "exact"}
  ],
  "related": [
    {"kind": "user", "value": "alice@example.com", "events": 3,
     "last_seen_at": "2026-12-20T11:56:00Z", "roles": ["actor"]},
    {"kind": "user", "value": "bob@example.com", "events": 1,
     "last_seen_at": "2026-12-20T11:52:00Z", "roles": ["actor"]},
    {"kind": "user", "value": "carol@example.com", "events": 1,
     "last_seen_at": "2026-12-20T11:53:00Z", "roles": ["actor"]}
  ],
  "related_sample": {"events": 5, "matched": 5, "partial": false, "note": null},
  "enrichment": {
    "ip": {"version": 4, "scope": "documentation", "public": false,
           "summary": "an address reserved for documentation"},
    "geo": null,
    "threat_intel": []
  },
  "query": "(ecs.source.ip=\"203.0.113.80\" or ecs.destination.ip=\"203.0.113.80\")",
  "alerts": [
    {"id": "alr_01ma9n5v4rgb6d7nv0admnrgye", "severity": "critical", "status": "open",
     "title": "203.0.113.80: password guessing followed by an MFA factor change"}
  ],
  "cases": [],
  "notes": [],
  "tags": [],
  "watched": false,
  "partial": false,
  "partial_notes": {}
}
```

The real answer lists all three alerts, each with its rule, time and case.

## Kinds of entity

An entity is found through the normalized fields that every source type maps its own
fields to. That is why one page covers all sources.

| Kind | Fields searched | Role shown |
|---|---|---|
| `user` | `ecs.user.name`, `ecs.user.id`, `ecs.user.email` | actor |
| | `ecs.user.target.name` | target |
| `ip` | `ecs.source.ip` | source |
| | `ecs.destination.ip` | destination |
| | `ecs.related.ip`, every address an event names | related |
| `host` | `ecs.host.name`, `ecs.host.hostname`, and `ecs.resource.name` when the resource is a host, device or instance | host, resource |
| `access_key` | `ecs.user.access_key.id`, and `ecs.resource.name` when the resource is an access key | credential, resource |
| `domain` | `ecs.url.domain`, `ecs.dns.question.name`, and `ecs.resource.name` when the resource is a domain | requested, queried, resource |
| `hash` | `ecs.file.hash.sha256`, `.sha1`, `.md5` and the same under `ecs.process.hash` | file, process |
| `resource` | `ecs.resource.name` when the resource is not a host, an access key or a domain: a bucket, a role, a Kubernetes object as `namespace/name` | resource |

The `query` field of the page is the filter Trailgrep used. Copy it into the search page
to continue from there.

> **Note** Events from a custom source type appear on entity pages only when your
> transform steps fill the normalized fields. See
> [Custom sources](../ingestion/custom-sources.md).

An address is never a domain or a host. A web request sent to an address carries it in
the Host header, and the source writes the host of that header to `ecs.url.domain` and
its port to `ecs.url.port`. Such a value is listed once, as the `ip` entity
`198.51.100.25`.

A queried DNS name is stored in lower case and without the trailing dot, so
`WWW.Example.COM.` and `www.example.com` are one domain.

What three network and platform sources give:

| Source type | Entities | Not an entity |
|---|---|---|
| `zeek:dns` | The client and the resolver as `ip`, the queried name as `domain` | |
| `zeek:http` | The client and the server as `ip`, the host of the Host header as `domain` and `host`, the user name of the request as `user` | The user agent, and the port of the Host header |
| `k8s:audit` | The user as `user` (a service account by name and by uid), an impersonated user as `user` with the role target, every source address as `ip` (the client and the proxies in between), the object the request was about as `resource` | The user agent |

### What kind is this text

`GET /v1/entities/resolve?q=` tells you how Trailgrep reads a piece of text. `value` is
accepted as another name for `q`:

```json
{
  "q": "alice@example.com",
  "kind": "user",
  "value": "alice@example.com",
  "candidates": [
    {"kind": "user", "value": "alice@example.com", "reason": "an email address"},
    {"kind": "domain", "value": "example.com", "reason": "the domain of an email address"}
  ],
  "kinds": ["user", "ip", "host", "access_key", "domain", "hash"]
}
```

## What the page shows

| Part | Meaning |
|---|---|
| `events`, `first_seen_at`, `last_seen_at` | How often the value appeared in the window, and when first and last |
| `sources` | The same for each source type |
| `first_seen_ever` | When the value first appeared at all, before the window or in it |
| `last_seen_before_window`, `earlier_window` | Filled only when the window holds no event; see "The time range" below |
| `activity` | Events over time, by source type. One bucket an hour for windows up to two days, one a day beyond that |
| `events_7d` | Events in the last 7 days, whatever the window |
| `alerts_7d`, `alerts_7d_by_severity` | Alerts of the last 7 days that hold the value: the total, and the number for each severity |
| `alerts_open` | Alerts that hold the value and have the status `open`, whenever they fired |
| `risk` | The risk score from 0 to 100, its level and the lines it is the sum of; see "Risk score" below. Needs `alerts:read` |
| `related` | The entities that appear most often in the same events, with their role. Ranked from the newest 500 events; `related_sample` says how many events were read and how many matched |
| `enrichment` | For an address: its version and scope (public, private, loopback, documentation and so on), its location and network when a GeoIP table is loaded, and matches in threat-intelligence tables |
| `alerts` | Alerts whose group or sample events hold the value. Needs `alerts:read` |
| `cases` | Cases that hold those alerts. Needs `cases:read` |
| `notes`, `tags`, `watched` | What analysts recorded about the entity. Needs `cases:read` |
| `partial`, `partial_notes` | `partial` is `true` when at least one figure is less than the whole. `partial_notes` names each such field and says why |

`hidden` lists the parts that were left out because your role may not read them. Alerts
and cases on the page follow the same rules as the alert list; see
[Data scope](../admin/data-scope.md). The counts of alerts follow them too: an alert you
may not see is not counted.

Location and threat matches come from lookup tables; see
[GeoIP](../transform/geoip.md) and
[Threat intelligence](../transform/threat-intelligence.md).

### Where the numbers come from

`events`, `events_7d`, the events of each source, the first and last seen times and the
activity series are aggregations that the engine answers over every matching event, so
they are the same for ten events and for ten million. Rows are read for two things only:
the newest 500 events, from which related entities are ranked, and a page of the
timeline. The page is built from five queries (four with `start=all`), each run with
your permissions and your data scope.

A number that does not cover everything is never shown as the total. `partial` is
`true`, and `partial_notes` holds a sentence under the name of the field:

```json
{
  "partial": true,
  "partial_notes": {
    "alerts": "Only the newest 500 alerts were looked through; older alerts that name this entity are not listed or counted."
  }
}
```

| Field in `partial_notes` | When |
|---|---|
| `events`, `sources`, `activity`, `events_7d` | The engine could not aggregate and the read behind the count stopped at the scan limit, or the engine listed only its largest groups |
| `first_seen_at` | The time was read from activity counts that stopped at the scan limit |
| `alerts`, `cases` | More than 500 alerts or cases exist and only the newest 500 were looked through |
| `risk` | The last 7 days hold more than 2,000 alerts (`TRAILGREP_ENTITIES_RISK_ALERTS`) and the score was made from the newest 2,000 |

The page in the app prints each sentence where its number is: under the summary, the
activity chart, the sources, the related alerts and the related cases, and beside the
first seen time and the risk score. A count that is a lower bound reads "At least", and
a list of alerts or cases that was only looked through in part is not called empty.

A first or last seen time comes with a `..._precision`. `exact` is the time of an event.
`hour` and `day` are the start of the UTC hour or day the event fell in; they appear
when the engine does not answer the smallest and largest time by itself. Times are in
UTC, printed as the engine returns them: `2026-12-20T11:51:00Z`, with a fraction only
when the event has one.

## The time range

The page and the timeline look at the last 30 days unless you pass `start` and `end`.
Both take the forms the query API takes:

| Form | Example |
|---|---|
| RFC 3339 | `2026-12-01T00:00:00Z` |
| Seconds since 1970 | `1796083200` |
| Relative to now, in `s`, `m`, `h`, `d`, `w` or `y` | `-15m`, `-24h`, `-7d`, `-2w`, `-1y` |
| `now` | |
| `all`, for `start` only | Everything up to `end` |

```bash
curl "http://127.0.0.1:8280/v1/entities/ip/203.0.113.80?start=-1y" \
  -H "Authorization: Bearer $API_KEY"
```

A time in another form is refused with 400 `invalid_request` and `field` set to `start`
or `end`.

When the window holds no event, the page says when the value was last seen before it,
and gives a window of the same length that ends there. The same address, asked for 40
days later with the default window:

```json
{
  "window": {"start": "2026-12-30T12:01:17Z", "end": "2027-01-29T12:01:17Z"},
  "events": 0,
  "first_seen_at": null,
  "last_seen_at": null,
  "first_seen_ever": "2026-12-20T11:51:00Z",
  "first_seen_ever_precision": "exact",
  "first_seen_ever_note": null,
  "last_seen_before_window": "2026-12-20T11:56:00Z",
  "last_seen_before_window_precision": "exact",
  "earlier_window": {"start": "2026-11-20T11:56:01Z", "end": "2026-12-20T11:56:01Z"}
}
```

Pass `earlier_window` as `start` and `end` to open the page where the value was active.

`first_seen_ever` and `last_seen_before_window` come from one aggregate over all time
before the window. It is given 5 seconds. When it takes longer or fails, what it could
not find is `null`, `first_seen_ever_note` says why, and the rest of the page is not
affected.

## Timeline

The timeline lists the entity's events from every source, newest first:

```bash
curl "http://127.0.0.1:8280/v1/entities/ip/203.0.113.80/timeline?limit=2" \
  -H "Authorization: Bearer $API_KEY"
```

```json
{
  "kind": "ip",
  "value": "203.0.113.80",
  "items": [
    {
      "time": "2026-12-20T11:56:00Z",
      "source_type": "okta:system",
      "action": "user.mfa.factor.deactivate",
      "outcome": "success",
      "summary": "user.mfa.factor.deactivate by alice@example.com",
      "event_id": "b7ad0a961e5a907a",
      "index": "main",
      "role": "source",
      "entities": [{"kind": "user", "value": "alice@example.com", "role": "actor"}],
      "line": "2026-12-20T11:56:00Z okta:system user.mfa.factor.deactivate success user=alice@example.com"
    },
    {
      "time": "2026-12-20T11:54:00Z",
      "source_type": "okta:system",
      "action": "user.session.start",
      "outcome": "failure",
      "summary": "user.session.start by alice@example.com",
      "event_id": "0a341aee655b0809",
      "index": "main",
      "role": "source",
      "entities": [{"kind": "user", "value": "alice@example.com", "role": "actor"}],
      "line": "2026-12-20T11:54:00Z okta:system user.session.start failure user=alice@example.com"
    }
  ],
  "total": 5,
  "next": "eyJ0IjoiMjAyNi0xMi0yMFQxMTo1NDowMFoiLCJrIjpbIjBhMzQxYWVlNjU1YjA4MDkiXSwibiI6NX0",
  "window": {"start": "2026-11-20T12:01:17Z", "end": "2026-12-20T12:01:17Z"},
  "partial": false,
  "note": null
}
```

Each item is one event reduced to who, what and the outcome, in the same shape for
every source. `role` says how the entity took part, and `entities` lists the others in
the event, so you can move from the address to the user and on. `event_id` is the
event's `_id` and `index` is where it is stored; search for the id to see the full
event, or send both to pin the event to a [case](cases.md).

Pass `next` as `cursor` to read on. One page is one query. `limit` is at most 500.
`start` and `end` work as on the page.

`total` is the number of events in the window, counted by the engine. It is `null` when
the events were not counted; the number read so far is never given as the total. When a
read stops at the scan limit, `partial` is `true` and `note` says how many events were
read.

## Search entities

`GET /v1/entities` lists the entities of the last 7 days, the most active first.
`GET /v1/entities?q=alice` narrows the list to values that hold the text:

```json
{
  "items": [
    {
      "kind": "user",
      "value": "alice@example.com",
      "first_seen_at": "2026-12-20T11:51:00Z",
      "last_seen_at": "2026-12-20T11:56:00Z",
      "sources": ["okta:system"],
      "alerts_7d": 2,
      "events_7d": 3,
      "events": 3,
      "watched": false,
      "tags": [],
      "notes": 0,
      "events_exact": true
    }
  ],
  "total": 1,
  "next": null,
  "sort": "events",
  "min_risk": 0,
  "window": {"start": "2026-12-13T12:01:17Z", "end": "2026-12-20T12:01:17Z"},
  "sampled_events": 0,
  "partial": false,
  "capped": [],
  "notes": [],
  "queries": {"run": 22, "engine_requests": 66}
}
```

Each item also carries `risk`, left out above; see "Risk score" below.

The list is counted by the search engine over every event of the time range. It is not
a sample: an entity seen once, six days ago, is in it, and `events`, `first_seen_at` and
`last_seen_at` are exact for the range.

| Parameter | Meaning |
|---|---|
| `kind` | One kind only |
| `q` | Values that hold these words in this order. Every word is whole except the last, which may be the beginning of a word: `ali` and `alice` find `alice`, `smith@example` finds `alice.smith@example.com`, `203.63` finds `192.168.203.63`. A value that is exactly the text comes first, then values that begin with it |
| `start`, `end` | Another time range, in the forms described under the time range above |
| `sort` | `events` (the default), `alerts` (the entities with the most alerts in the last 7 days first) or `risk` (the highest risk score first; see "Sort and filter by risk" below) |
| `min_risk` | Only entities with at least this risk score, a whole number from 0 to 100 |
| `limit` | Entities per page, 50 unless you say otherwise, at most 500 |
| `cursor` | The `next` of the page before |
| `watched=true` | The watchlist instead of the list |

`alerts_7d` counts the alerts of the last 7 days that name the entity, among the alerts
your role may see. It is `null` without `alerts:read`. `events_7d` counts the events of
the last 7 days of the range.

### The search text

A word is a run of letters and digits; a dot, a dash, an at sign or a slash ends one, so
`alice.smith@example.com` is the four words `alice`, `smith`, `example`, `com`. The
search text is read the same way and must match whole words, in order and next to each
other, with one exception: the last word you typed may be the beginning of a word, so
the list narrows as you type.

| You type | Finds | Does not find |
|---|---|---|
| `ali` | `alice`, `alice.smith@example.com` | `natalie` |
| `smith@example` | `alice.smith@example.com` | `smith@corp.example.com` |
| `113.8` | `203.0.113.8`, `203.0.113.80` | `203.0.113.18`, `198.51.100.8` |
| `goog` | `www.google.com`, `googleapis.com` | `mygoogle.example` |

The middle or the end of a word does not match: `lic` and `oogle` find nothing. The
search engine keeps an index of words, not of their parts, and a search for a part
would have to read every event of the range. Letter case does not matter.

### How the list is made

Trailgrep asks the engine one question for each field that can hold an entity: the most
frequent values of the field in the time range, with how many events hold each, the
first and the last of them, and their source types. The answers are merged by entity. No
event is read, which is why the list of a range with millions of events answers as fast
as one with thousands. `queries` says how many questions were asked.

With a search text the question is asked of the events that hold those words anywhere,
and the values that do not hold them are dropped from the answer. An event that carries
a value carries its words, so the count of a value that is kept is still exact.

One list call writes one `entity.list` event to the [audit log](../admin/audit.md),
with the kind, the search text, the sort, the time range and the number of queries and
engine requests. The entity page writes one `entity.view` and a timeline page one
`entity.timeline`. The queries Trailgrep runs for itself to build them are not written one
by one.

The same entity can be in several fields. An address is the source of one event and the
destination of another, and those events are added up. A DNS lookup writes the queried
name to two fields of the same event; when two fields of one source type hold a value
with the same count, the same first time and the same last time, they are the same
events and are counted once. When the figures differ, Trailgrep counts the events of that
entity again with one exact query, for up to 25 entities of a page.

### When the list is partial

`partial` is `true` only when something was cut short. `capped` lists what, each as
`{"what", "kind", "field", "limit"}`, and `notes` says it in words:

| `what` | Meaning |
|---|---|
| `values` | The field holds more distinct values in the range than the 1,000 most frequent ones the engine lists. Rarer entities are missing, `total` is a lower bound, and a listed entity may lack the events it has in that field. Type a search text or shorten the range: the search text is applied by the engine, so it finds rare values too |
| `field` | The engine could not answer for this field. Entities seen only there are missing |
| `events` | More than 25 entities of the page had to be counted again. For the rest `events_exact` is `false` and `events` is an upper bound |
| `alerts_7d` | The week holds more than 2,000 alerts (`TRAILGREP_ENTITIES_RISK_ALERTS`, from 100 to 1,000,000); only the newest 2,000 were counted |
| `risk` | The risk window holds more alerts than that number; the scores were made from the newest ones and may be too low |
| `min_risk` | More than 1,000 entities pass `min_risk` in an order other than `risk`; the 1,000 with the highest scores are listed |
| `stored` | More than 20,000 entities have a note, a tag or the watch flag (`TRAILGREP_ENTITIES_STORED_SCAN`, from 1,000 to 1,000,000). The newest 20,000 of those records were read, and every watched one. An entity whose record is older is listed without its tags and notes, or not at all when it has no event in the range; its page shows them. The watch flag and the risk scores are complete |
| `sample` | See the warning below |

> **Warning** A role that masks fields gets the list another way. What such a role may
> see of a normalized field is decided event by event, which the engine cannot do, so
> Trailgrep reads the newest 1,000 matching events and counts those. `sampled_events` says
> how many were read. When the range holds more, `partial` is `true` and the figures
> cover the events read only. A field the role masks is not read at all, and a kind
> whose fields are all masked is not in the list.

`alerts_7d` and the risk scores are made from one pass over the newest alerts, at most
2,000 of them. `TRAILGREP_ENTITIES_RISK_ALERTS` changes that number, from 100 to
1,000,000. The list, the watchlist and the page make one such pass for each call, so a
larger number makes each of them slower in proportion when the week holds that many
alerts.

## Risk score

The risk score says how much the alerts of the last 7 days point at one entity. It is a
whole number from 0 to 100 with a level, and it comes with the lines it is the sum of,
so you can always see why an entity has the score it has. There is no model behind it
and nothing is stored: the score is worked out from the alert list each time it is
asked for, and the same alerts always give the same score.

`risk` is on the entity page, on every row of the list and on every row of the
watchlist:

| Field | Meaning |
|---|---|
| `score` | 0 to 100 |
| `level` | `none` (0), `low` (1 to 24), `medium` (25 to 49), `high` (50 to 74), `critical` (75 to 100). The thresholds are fixed |
| `reasons` | The lines of the sum. Each has `what` (`rule`, `tactics`, `watchlist` or `cap`), `points` (a whole number) and `text` (the line in words). The `points` add up to `score` exactly |
| `alerts` | How many alerts the score was made from |
| `window` | The time the score covers: `start`, `end` and `days` |
| `partial` | `true` when the window holds more than 2,000 alerts (`TRAILGREP_ENTITIES_RISK_ALERTS`) and only the newest 2,000 were read; the score may then be too low |

`risk` is `null` when your role may not read alerts.

### The formula

An alert counts for an entity when its group or one of its sample events holds the
value, as for `alerts_7d`, and when it was created in the window.

One alert is worth its severity weight multiplied by its state factor:

| Severity | Weight |
|---|---|
| `critical` | 40 |
| `high` | 20 |
| `medium` | 8 |
| `low` | 2 |
| `info` | 0 |

| State of the alert | Factor |
|---|---|
| `open` | 1 |
| `acknowledged` | 0.5 |
| Closed with the verdict `true_positive` | 0.25 |
| Closed without a verdict | 0.25 |
| Verdict `false_positive`, `benign` or `duplicate`, whatever the status | 0 |

The score is the sum of these lines:

1. **One line for each rule.** The alert of the rule that is worth most counts in full.
   The next 4 alerts of the same rule, in the order of their worth, count at 0.25 of
   their worth. Further alerts of that rule add nothing. Ten alerts of one rule
   therefore say less than two alerts of two rules.
2. **Tactics.** 10 for every ATT&CK tactic after the first among the alerts that are
   worth more than 0, at most 30. A tactic is read from a rule tag such as
   `attack.persistence`; a technique tag such as `attack.t1098` is not a tactic.
3. **Watchlist.** 10 when the entity is on the watchlist.

Each line is rounded to a whole number, halves up, before the lines are added. A sum
above 100 gets one more line, `cap`, with the negative number that brings it to 100.

### A worked example

The address `203.0.113.80` is on the watchlist and has five alerts in the window:

| Rule | Severity | State | Worth |
|---|---|---|---|
| Okta MFA factor change (`attack.persistence`) | critical | open | 40 x 1 = 40 |
| Okta password guessing (`attack.credential-access`) | high | open | 20 x 1 = 20 |
| Okta password guessing | high | acknowledged | 20 x 0.5 = 10 |
| Okta password guessing | high | acknowledged | 20 x 0.5 = 10 |
| Okta sign-in from a new country (`attack.initial-access`) | medium | closed as `false_positive` | 8 x 0 = 0 |

| Line | Sum | Points |
|---|---|---|
| Okta MFA factor change | 40 | 40 |
| Okta password guessing | 20 + 0.25 x 10 + 0.25 x 10 | 25 |
| Okta sign-in from a new country | 0 | 0 |
| Tactics: persistence and credential access. The false positive's tactic is not counted | 10 x (2 - 1) | 10 |
| Watchlist | 10 | 10 |
| Score | | 85, `critical` |

The server code answered this for the address. The `parts` of each rule line, one for
each alert that was counted, are left out except for one:

```json
{
  "score": 85,
  "level": "critical",
  "reasons": [
    {"what": "rule", "points": 40, "rule_id": "okta-mfa-factor-change",
     "rule_name": "Okta MFA factor change", "alerts": 1, "counted": 1,
     "parts": [
       {"alert_id": "alr_01ma9mndr8s046krfa51mfww4e", "severity": "critical",
        "state": "open", "weight": 40, "factor": 1, "share": 1, "value": 40}
     ],
     "text": "1 alert of rule Okta MFA factor change. The one worth most counts in full: critical, open, 40 x 1 = 40."},
    {"what": "rule", "points": 25, "rule_id": "okta-password-guessing",
     "rule_name": "Okta password guessing", "alerts": 3, "counted": 3,
     "text": "3 alerts of rule Okta password guessing. The one worth most counts in full: high, open, 20 x 1 = 20. The next 2 count at 0.25 of their worth: +5."},
    {"what": "rule", "points": 0, "rule_id": "okta-sign-in-new-country",
     "rule_name": "Okta sign-in from a new country", "alerts": 1, "counted": 1,
     "text": "1 alert of rule Okta sign-in from a new country. The one worth most counts in full: medium, false positive, 8 x 0 = 0."},
    {"what": "tactics", "points": 10, "tactics": ["persistence", "credential-access"],
     "text": "Its alerts are in 2 ATT&CK tactics (persistence, credential-access): 10 for each tactic after the first, at most 30."},
    {"what": "watchlist", "points": 10, "text": "It is on the watchlist."}
  ],
  "alerts": 5,
  "window": {"start": "2026-12-13T12:01:17Z", "end": "2026-12-20T12:01:17Z", "days": 7},
  "partial": false
}
```

In a part, `weight` is the severity weight, `factor` the state factor, `share` is 1 for
the alert that counts in full and 0.25 for a repeat, and `value` is the three
multiplied.

Closing the open critical alert as a true positive would make its line 10 and the score
55, `high`. Marking it a false positive would make its line 0, leave one tactic and so
no tactic line, and the score 35, `medium`.

### Sort and filter by risk

```bash
curl "http://127.0.0.1:8280/v1/entities?sort=risk&min_risk=50" \
  -H "Authorization: Bearer $API_KEY"
```

`sort=risk` puts the highest score first; entities with the same score are ordered by
the number of their alerts, then by kind and value. `min_risk` keeps the entities with
at least that score and works with every order. Both need `alerts:read`.

Only an entity that an alert of the window names, or one on the watchlist, can score
above 0. With `sort=risk`, or with a `min_risk` above 0, the list holds those entities
and no others: an entity with no alert and no watch flag has the score 0 and is not in
it. Their events are read by name, so the order is exact however rare an entity is in
the events, and an entity whose alerts are in the window while its events are outside
the time range of the list is still listed, with `events` 0.

The risk order is known before any event is read, so `sort=risk` reads events for the
entities of the page only. `min_risk` in another order has to read the events of every
entity that passes; when more than 1,000 pass, the 1,000 with the highest scores are
listed and `capped` names `min_risk`.

The score does not follow the time range of the list or of the page. It always covers
the last 7 days up to now, which is what makes it one number for one entity.

### Who sees which score

The score is made of the alerts you may see. Wherever an entity is shown to you, on the
list, on its page or on the watchlist, it has the same score. Another person can see
another score for the same entity:

- An alert outside your data scope gives no points and is not named in `reasons`. A
  person who may see it gets its points.
- The watchlist line needs `cases:read`, like the watch flag itself.
- Without `alerts:read` there is no score.

When you compare scores with a colleague, compare the `reasons` too.

### Change the weights

The numbers above are defaults. The setting `entity_risk` overrides them; it needs
`settings:write`. Name only what you change:

```bash
curl -X PUT http://127.0.0.1:8280/v1/settings/entity_risk \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"value": {"severity": {"high": 30}, "watchlist": 25, "window_days": 14}}'
```

| Key | Default | Accepted |
|---|---|---|
| `window_days` | 7 | A whole number from 1 to 90 |
| `severity` | `{"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}` | Each from 0 to 100 |
| `state` | `{"open": 1, "acknowledged": 0.5, "true_positive": 0.25, "closed": 0.25, "false_positive": 0, "benign": 0, "duplicate": 0}` | Each from 0 to 1. `closed` is a closed alert without a verdict |
| `repeat` | `{"factor": 0.25, "limit": 4}` | `factor` from 0 to 1; `limit`, how many repeats of a rule count, a whole number from 0 to 50 |
| `watchlist` | 10 | From 0 to 100 |
| `tactics` | `{"each": 10, "max": 30}` | Each from 0 to 100 |

A value the score could not use is refused with 400 and the name of the key, for
example `value.severity.high`, and the setting stays as it was. A new value is in force
on the next read. Deleting the setting brings the defaults back. The levels are not a
setting.

## Parameters that are not known

Every entity route refuses a query parameter or a body field it does not know, so a
misspelled name is not silently ignored. The error names it and lists what the route
accepts:

```bash
curl "http://127.0.0.1:8280/v1/entities/resolve?text=alice@example.com" \
  -H "Authorization: Bearer $API_KEY"
```

```json
{
  "error": {
    "code": "invalid_request",
    "message": "text is not a query parameter of this route; it accepts: q, value.",
    "field": "text",
    "accepted": ["q", "value"]
  }
}
```

## Notes, tags and the watchlist

What you learn about an entity outlives the alert that led you to it.

| Action | Call | Body |
|---|---|---|
| Add a note | `POST /v1/entities/{kind}/{value}/notes` | `{"text": "Seen in the December guessing case."}` |
| Remove a note | `DELETE /v1/entities/{kind}/{value}/notes/{note_id}` | |
| Set tags, watch or unwatch | `PATCH /v1/entities/{kind}/{value}` | `{"tags": ["hosting-provider"], "watched": true}` |
| List the watchlist | `GET /v1/entities?watched=true` | |

These calls need `cases:write`; there is no separate write permission for entities.
The next person who opens the page sees the notes and tags, whichever alert brought
them there.

The watchlist is a list for people: the entities your team wants to keep an eye on.
`GET /v1/entities?watched=true` answers all of it in one answer, every watched entity,
however many other entities have notes or tags.

The `alerts_7d` and the risk score of its rows are made from the same pass over the
alerts as those of the list. When the week holds more alerts than that pass reads, the
watchlist says so as the list does: `partial` is `true`, `capped` names `alerts_7d` or
`risk`, and `notes` holds the sentences, which the app prints above the rows. A
watchlist that is whole carries none of the three.

## Limits

- The watchlist does not raise alerts by itself. To be alerted when a watched value
  appears, put the values in a [lookup table](../transform/lookup-tables.md) and write a
  rule that matches it, as in the threat-intel example in
  [Rule types](../detections/rule-types.md).
- Entities are found by exact value. `Alice@example.com` and `alice@example.com` are two
  users unless the source type's mapping makes them one. There is no identity graph
  that joins a person's accounts across systems.
- **Names in other letter case.** Queried DNS names are stored in lower case. Other
  names are kept as the source wrote them: a page matches the value as written and its
  lower-case form, and the list merges the spellings of a domain, an address or a hash
  into one entity.
- **Events stored before a source changed.** Events keep the normalized fields they were
  stored with. An event stored when the Host header was copied with its port
  (`intranet.example.com:8080`), or before `ecs.user.access_key.id` and `ecs.related.ip`
  were written, is found under the old value or not at all until it is ingested again.
- **Access keys.** `ecs.user.access_key.id` holds the key or token a call was made with,
  for the sources that record one (CloudTrail, GuardDuty, Google Cloud audit logs,
  GitHub, Okta, Kubernetes, OpenAI). A source that does not record it has no access key
  entities.
- **Resources.** A resource is found by its name alone. Two buckets of the same name in
  two accounts, or two Kubernetes objects of the same name and namespace in two
  clusters, are one entity, with one set of notes and one risk score.
- The list ranks the 1,000 most frequent values of each field. See "When the list is
  partial" above for what that means on a system with more.
- An entity has no stored profile. The page is computed from events each time it is
  opened, which keeps it current and makes it only as fast as the queries behind it.
- **Risk score.** The score is a sum over alerts and nothing else. It does not look at
  events that raised no alert, it does not learn what is normal for an entity, and an
  alert of six days ago counts as much as one of today. It is made from at most the
  newest 2,000 alerts of the window, or the number set with
  `TRAILGREP_ENTITIES_RISK_ALERTS`; `partial` says when there were more. It has no
  history: yesterday's score is not kept. An alert names an entity by exact value, so
  two spellings of one user are two entities with two scores.
- A value is at most 1,024 characters. An entity keeps at most 500 notes of 20,000
  characters each and 50 tags.
- Notes, tags and the watch flag are visible to everyone with `cases:read`.
