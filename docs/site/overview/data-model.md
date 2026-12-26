---
title: Data model
description: Learn what an event looks like after ingest, how field values and tokens are defined, and how indexes, source types and normalized fields fit together.
order: 6
---

# Data model

Everything in Trailgrep is an event: one JSON object with a time. Events are grouped into
indexes, each event has a source type, and each source type maps a few of its fields to
common names. Read this page when a query does not match what you expected. The answer
is usually in how values are flattened and split into tokens.

## The shortest example

The same person appears in several sources under different field names. A normalized
field finds them with one term:

```query
ecs.user.email=bob@example.com
| stats count() as events, values(ecs.event.action) as actions by _type
```

The result has one row per source type, with the actions that person took in each. The
source fields are still there when you need them:

```query
_type=okta:system actor.alternateId=bob@example.com outcome.result=FAILURE
```

## Events

Ingest keeps the fields of the source untouched and adds reserved fields. Reserved
fields start with an underscore.

| Field | Meaning |
|---|---|
| `_time` | When the event happened, as an RFC 3339 UTC string with millisecond precision |
| `_type` | The source type, for example `aws:cloudtrail`, `okta:system` or `github:audit` |
| `_id` | Sixteen hexadecimal characters derived from the object key and the event's position in the object. Stable when the object is ingested again |
| `_file` | The object key or path the event came from |
| `_ingest_time` | When ingest processed the event |
| `_all` | One entry per leaf value, used for search with no field name. Indexed, not returned |
| `ecs` | The normalized fields, described below |
| `_index` | Not stored. The name of the index, usable in a query to choose where to search |

A source field whose name starts with an underscore is renamed with a `src` prefix, so
it cannot collide with a reserved field. GitHub's `_document_id` becomes
`src_document_id`.

A full event after ingest is shown in [How it works](how-it-works.md).

## Field values

A field is addressed by a dotted path. What a path refers to is defined by one function,
which search, detections and ingest all share.

- Nested object keys join with a dot. `{"userIdentity": {"arn": "..."}}` is the field
  `userIdentity.arn`.
- Arrays add no path segment. Every element contributes a value to the same path. In an
  Okta event, `target.type` holds the type of every entry in the `target` list.
- A value is a string, a number or a boolean. Nulls, empty objects and empty arrays
  produce no value, so the field does not exist for that event.
- Booleans match as the strings `true` and `false`.

A term is true when at least one value of the field satisfies it. This Okta event has
two targets, a user and a group, and this query matches it because one of them is a
group named Production Admins:

```query
_type=okta:system eventType=group.user_membership.add target.displayName="Production Admins"
```

> **Note** Two terms on the same array field are tested independently. The query
> `target.type=User target.displayName="Production Admins"` also matches that event,
> even though the user and the display name belong to different list entries.

## Tokens

The `:` operator and bare terms match tokens, not substrings.

1. Text is lowercased.
2. A token is a run of letters and digits. Every other character is a boundary,
   including `_`, `.`, `-`, `/`, `:` and `@`.

| Value | Tokens |
|---|---|
| `deploy_bot` | `deploy`, `bot` |
| `198.51.100.24` | `198`, `51`, `100`, `24` |
| `aws-cli/2.15.30` | `aws`, `cli`, `2`, `15`, `30` |
| `alice@example.com` | `alice`, `example`, `com` |

A `:` term is true when its tokens appear next to each other, in order, inside one value
of the field. That gives these results against the user agent
`aws-cli/2.15.30 Python/3.11.8`:

| Query | Matches | Why |
|---|---|---|
| `userAgent:aws-cli` | Yes | Tokens `aws`, `cli` are adjacent |
| `userAgent:AWS` | Yes | `:` ignores case |
| `userAgent:aws-cl` | No | `cl` is not a whole token |
| `userAgent:aws-cl*` | Yes | The wildcard completes the token |
| `userAgent=aws-cli/2.15.30` | No | `=` compares the whole value |
| `userAgent=aws-cli*` | Yes | `=` with a wildcard matches the whole value as a pattern |

Use `=` when you mean "the value is exactly this". Use `:` when you mean "the value
contains this word or phrase". A bare term is `:` against every field at once.

Tokens longer than 255 bytes are not searchable inside a named field. See
[Limits and status](limits.md).

## Indexes

An index is a named set of events with its own retention. Index names are lowercase
letters, digits and hyphens, starting with a letter, up to 63 characters.

- A connection decides which events go into which index. The default is one index per
  source type.
- A role lists the indexes it may read.
- Retention is set per index and removes whole time ranges. A legal hold on an index
  stops deletion until the hold is removed.
- An index has a profile, `full`, `lean`, `compact` or `slim`, chosen when it is created and
  fixed after that. The profile sets how much is indexed. Results are the same on every
  profile, and some queries cost more on the smaller ones. See
  [Why queries are fast](fast-queries.md).
- A query searches every index your role may read, unless it names one or more with
  `_index=`. Naming the index is the cheapest way to make a query faster.

```query
_index=cloud _type=aws:cloudtrail errorCode=AccessDenied
| timechart span=1h count() by eventSource
```

How many indexes to create is a judgment call. Put data sets together when you search
them together and they share retention, readers and profile. Separate them when any of
those differs.

Three built-in indexes are created for you: `_detections` holds detection records,
`_audit` records who did what in Trailgrep, and `_usage` records bytes collected, ingested
and scanned. Their names start with an underscore, which the name of your own index
cannot. Reading them takes a permission, not an index pattern. See the
[Security model](security-model.md).

## Source types and connections

A source type says how one kind of log is recognized, parsed, timestamped and
normalized. Its id is stored in `_type`. An index can hold several source types.

A connection is one source set up in your deployment, for example "CloudTrail from
this bucket" or "Okta from this tenant". It ties a source type to where the events
come from and to the index they go into. Events arrive in one of four ways: files in
object storage, a vendor API that Trailgrep polls, HTTP push, or a stream.

Some of the source types in each category:

| Category | Examples |
|---|---|
| Cloud | `aws:cloudtrail`, `aws:guardduty`, `aws:config`, `aws:s3access`, `azure:activity`, `gcp:audit`, `k8s:audit` |
| Identity | `okta:system`, `entra:signin`, `entra:audit`, `duo:auth`, `google:workspace`, `1password:events`, `auth0:logs` |
| Code | `github:audit` |
| Endpoint | `crowdstrike:fdr`, `crowdstrike:events`, `sentinelone:threats`, `osquery:results`, `syslog:rfc5424` |
| Network | `aws:vpcflow`, `aws:waf`, `aws:route53resolver`, `aws:alb`, `cloudflare:http`, `zeek:conn`, `zeek:dns` |
| SaaS | `slack:audit`, `atlassian:audit`, `m365:audit` |
| Custom | `custom:json`, `custom:csv`, `custom:text` |

The catalog in the product lists every source type and how each one connects. Each
source type ships with sample events and a normalizing function, both covered by unit
tests. The pull collectors have been tested against recorded fixtures only, not against
live vendor accounts.

For logs that are not in the catalog, use `custom:json`, `custom:csv` or `custom:text`,
and add transform steps.

## Normalized fields

Each source type maps what it can into an `ecs` object, using field names from the
Elastic Common Schema. A source leaves a field out when it has no value for it.

| Field | Meaning |
|---|---|
| `ecs.event.action` | What happened, for example `CreateAccessKey` or `user.session.start` |
| `ecs.event.outcome` | `success`, `failure` or `unknown` |
| `ecs.event.provider` | The service that emitted the event, for example `iam.amazonaws.com` |
| `ecs.user.name` | The acting user or principal, at the lowest level available |
| `ecs.user.id` | A stable id of the acting principal: an ARN, an Okta id, a GitHub id |
| `ecs.user.email` | An email address, when the source has one |
| `ecs.user.target.name` | The user acted upon |
| `ecs.source.ip` | The client IP address |
| `ecs.source.geo.country_iso_code` | Two-letter country code, when the source or enrichment provides it |
| `ecs.source.port`, `ecs.destination.ip`, `ecs.destination.port` | The client port, and the address and port of the far end of a connection |
| `ecs.network.transport` | The transport protocol in lowercase: `tcp`, `udp`, `icmp` |
| `ecs.dns.question.name`, `ecs.dns.question.type`, `ecs.dns.response_code` | The name and record type that were queried, and the response code by name, such as `NXDOMAIN` |
| `ecs.url.domain`, `ecs.url.path` | The host name and path of a requested URL |
| `ecs.http.request.method`, `ecs.http.response.status_code` | The HTTP method in uppercase and the status code of the response |
| `ecs.user_agent.original` | The user agent string |
| `ecs.cloud.provider`, `ecs.cloud.account.id`, `ecs.cloud.region` | Cloud context |
| `ecs.resource.name`, `ecs.resource.type` | The main object acted upon. Not part of the Elastic Common Schema |
| `ecs.error.code`, `ecs.error.message` | Failure detail |

### The same fields in three sources

| Normalized field | CloudTrail | Okta System Log | GitHub audit log |
|---|---|---|---|
| `ecs.event.action` | `eventName` | `eventType` | `action` |
| `ecs.user.name` | Derived from `userIdentity` | `actor.alternateId` | `actor` |
| `ecs.user.email` | The session name, when it is an email address | `actor.alternateId` | `external_identity_nameid` |
| `ecs.user.target.name` | `requestParameters.userName` | The `target` entry of type `User` | `user` |
| `ecs.source.ip` | `sourceIPAddress` | `client.ipAddress` | `actor_ip` |
| `ecs.resource.name` | The first entry of `resources`, or a known request parameter | The first `target` entry that is not a user | `repo`, `repository`, `team` or `org` |
| `ecs.event.outcome` | `failure` when `errorCode` or `errorMessage` is present | From `outcome.result` | `failure` when the action name says failed, rejected or denied |

### What normalization does not do

- It does not make identities equal across sources. `alice` in CloudTrail,
  `alice@example.com` in Okta and `alice-example` in GitHub are three values of
  `ecs.user.name`. `ecs.user.email` lines up only where each source records an email.
  Use a lookup table to map identities when it does not.
- It does not cover every field. It maps the fields that investigations pivot on.
  Everything else stays under the source's own names.
- It does not replace the source fields. A rule written against `eventName` and one
  written against `ecs.event.action` both work.

## Entities

An entity is a thing that events are about. Trailgrep has six kinds: `user`, `ip`, `host`,
`access_key`, `domain` and `hash`. Entity values come from the normalized `ecs` fields,
which is why an entity page can show one address or one user across every source.

An entity page shows when the value was first and last seen, which sources mention it,
a timeline across all sources with the newest event first, and the alerts and cases
that involve it. The same timeline is available to AI agents as the `entity_timeline`
tool.

An entity is only as complete as normalization. Entity values come from `ecs` fields,
so an event whose source type does not map an address into `ecs.source.ip` can be
missing from the page for that address. A bare term finds it anyway:

```query
198.51.100.24
| stats count() as events, min(_time) as first_seen, max(_time) as last_seen by _type
```

## Lookup tables

A lookup table is a CSV file you upload, up to 200 MB. Use it to add context that is
not in the logs, such as the owner of an account or a list of known addresses.

```query
_type=aws:cloudtrail eventName=ConsoleLogin
| stats count() as sign_ins by recipientAccountId
| lookup aws_accounts account_id as recipientAccountId output owner, environment
```

The `lookup` stage is a left join. Here `account_id` is the key column in the table and
`recipientAccountId` is the column in the result. Rows with no match keep their values
and get no `owner`.
