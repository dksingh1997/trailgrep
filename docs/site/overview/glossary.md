---
title: Glossary
description: Look up the terms that the Trailgrep documentation, API and web app use, with one definition for each.
order: 10
---

# Glossary

These are the words Trailgrep uses for its own parts. The documentation, the API and the
web app use each of them with one meaning. Look a term up here when a page uses it
without explaining it.

Two terms are enough to read most pages: an **event** is one log record, and an
**index** is a named set of events that you search.

```query
_index=cloud _type=aws:cloudtrail eventName=ConsoleLogin
```

In this query `cloud` is an index, `aws:cloudtrail` is a source type, and the three
parts separated by spaces are terms joined by `and`.

## Data

| Term | Meaning |
|---|---|
| Security data lake | What Trailgrep is: the log files in object storage together with the index built from them. The files are the source of truth, and an index can be rebuilt from them. See [Security data lake](security-data-lake.md) |
| Raw logs | The files a source delivers to your bucket or folder. Trailgrep reads them and never changes or removes them |
| Event | One JSON object with a time. The unit that is indexed, searched and matched by rules |
| Field | A dotted path into an event, such as `userIdentity.arn` |
| Value | A string, number or boolean at a field. A field can have several values when the event contains an array |
| Reserved field | A field that ingest adds. Its name starts with an underscore: `_time`, `_type`, `_id`, `_file`, `_ingest_time` |
| Catch-all field | `_all`. Holds every value of the event so that a term with no field name can find it. Indexed, not returned |
| Token | A run of letters and digits inside a value, lowercased. The unit that `:` and bare terms match |
| Flattening | Turning a nested event into a map from field paths to values. The single definition of what a field contains |
| Normalized fields | The `ecs` object. A small set of fields with the same names in every source type |
| Index | A named set of events with its own retention and readers |
| Index profile | How much an index stores for search: `full`, `lean`, `compact` or `slim`. Chosen when the index is created and fixed after that |
| Built-in index | An index Trailgrep writes itself: `_detections`, `_audit`, `_usage` |
| Entity | A thing that events are about. One of six kinds: `user`, `ip`, `host`, `access_key`, `domain`, `hash` |
| Legal hold | A flag on an index that stops retention from deleting its events |
| Lookup table | A CSV file you upload, used to enrich events at ingest or join onto results in a query |

## Collecting

| Term | Meaning |
|---|---|
| Connection | One source set up in your deployment, for example "CloudTrail from this bucket". It combines the lower-level objects in this table and has its own health |
| Source | One connected stream of logs, for example the CloudTrail trail of one organization |
| Source type | The kind of log, which decides how it is parsed, timestamped and normalized. Stored in `_type`, for example `okta:system` |
| Storage account | A bucket or folder that Trailgrep may read, with the role or path used to reach it |
| Index rule | "Index the files under this prefix as this source type into this index", with format, compression and transform steps |
| Collect rule | A pull collector or a push receiver, which writes what it gets to object storage |
| Pull collector | A poller that fetches logs from a vendor API on a schedule |
| Push receiver | An HTTP endpoint that a vendor or a forwarder posts events to |
| Collect buffer | The files that collectors and receivers write, picked up afterward by an index rule. Its files are the landed objects, also called collected objects: gzip JSON lines in the object store of the deployment |
| Transform step | One operation applied to each record during ingest, such as renaming a field or calling a function |
| Backfill | Indexing objects that were written before an index rule existed |
| Quiet source | A connection that has sent nothing for longer than its expected cadence. Raises a system alert |

## Searching

| Term | Meaning |
|---|---|
| Query | A filter followed by optional pipeline stages. The time range is passed next to it |
| Filter | The part of a query that selects events |
| Term | One condition in a filter, such as `eventName=ConsoleLogin` |
| Bare term | A term with no field name. It is searched in every field |
| Pipeline stage | A step after a pipe character that turns events into a table or reshapes the table, such as `stats` or `sort` |
| Matcher | Trailgrep's own code that decides whether an event satisfies a filter. It defines what a query means, for search and for detections |
| Gateway | The part of Trailgrep that parses a query, applies your role, asks the engine and verifies the answer |
| Exact | The engine query returns precisely what the matcher would. Nothing needs to be re-checked |
| Pushdown | Running the first aggregation inside the engine, on column data, without fetching events |
| Scan | Fetching matching events and running the stages in Trailgrep's memory, when pushdown is not possible |
| Partial | A result flag: the scan stopped at `max_scan`, so only the newest events were considered |
| Approximate | A result flag: a distinct count or percentile is an estimate, or a grouped result was cut short |
| Context | The events around one event, within a few minutes, that share chosen field values |

## The engine

| Term | Meaning |
|---|---|
| Engine | The search engine that stores and searches the index. Trailgrep's built-in engine (`chunk`) is the default and Quickwit is the second provider. Trailgrep reaches it through one package. The other terms in this table are Quickwit's |
| Split | One immutable index file. Holds the inverted index, column data and stored events for a batch of events |
| Commit | The moment the engine publishes a split. Events become searchable then |
| Merge | Combining small splits into larger ones in the background |
| Fast field | A field stored by column, used for sorting, ranges and aggregations |
| Footer | The end of a split, which records where its parts are |
| Hot cache | A small block in the footer with what a searcher needs to open the split in one read |
| Pruning | Dropping splits from a query plan before reading them, by time range |
| Metastore | The engine's list of indexes and splits. A file on one machine, PostgreSQL in a cloud deployment |

## Detecting

| Term | Meaning |
|---|---|
| Detection rule | A YAML file with a query that should return nothing, a schedule, and what to send when it returns something |
| Streaming rule | A rule matched in the ingest workers, before events are indexed |
| Scheduled rule | A rule run as a query over its window, because its shape cannot be matched in a stream |
| Correlation rule | A rule that reads earlier detections and fires when several rules fired for the same entity |
| Window | How far back each evaluation of a rule looks |
| Every | How often a rule is evaluated |
| Bucket | The partial aggregates of one rule, one group and one minute of event time |
| Group | One distinct value of a rule's `group_by` fields. Each group alerts separately |
| Detection | A record that a rule fired: the rule, the group, the window, a count and sample events |
| Suppressed | A detection that repeats an earlier one inside the `dedup` period. Recorded, not delivered |
| Alert | A detection that was delivered, with a state: `open`, `acknowledged` or `closed` |
| Sink | A destination for alerts: Slack, PagerDuty, webhook, Jira, Teams or email |
| Staging | A rule status. The rule runs and records detections but delivers to no sink |
| Promotion | Moving a rule from `staging` to `active`. A separate permission from writing rules |
| Exception | A filter subtracted from a rule, with an author, a reason and an optional expiry |
| Rule pack | A set of rules shipped with the product that you install and update together |
| System alert | An alert about Trailgrep itself, such as `system.source.quiet` |
| Case | A group of alerts that belong to one investigation, with an owner, notes, tasks and a timeline |
| Playbook | A response action, such as calling a webhook, disabling a user or revoking a key. It runs only after a person approves |
| Backtest | Running a rule over past data to see what it would have raised |
| Late event | An event that is ingested well after its own `_time` |

## Access

| Term | Meaning |
|---|---|
| Permission | One thing a caller may do, named `resource:action`, such as `query:run` or `rules:promote` |
| Role | A set of permissions plus a data scope |
| Data scope | What a role may read: index patterns, an optional restriction filter and optional masked fields |
| Restriction filter | A filter that is and-ed onto every query a role runs, limiting which events it can see |
| Masked field | A field that is removed from every result for a role. That role cannot use the field in a query |
| API key | A credential that belongs to a user and carries some of that user's roles |
| Single sign-on | Signing in through your identity provider. Trailgrep supports OIDC |
| SCIM | The protocol an identity provider uses to create, change and disable users and groups in Trailgrep |
| Audit event | A record in the `_audit` index of who did what, with an action and an outcome |
| MCP server | The interface through which an AI agent calls Trailgrep's tools, using an API key |
| Metadata store | The SQLite file that holds users, roles, rules, alerts, cases, sinks and other configuration |

## Related pages

- [What Trailgrep is](index.md)
- [Security data lake](security-data-lake.md)
- [How it works](how-it-works.md)
- [Data model](data-model.md)
- [Security model](security-model.md)
- [Limits and status](limits.md)
