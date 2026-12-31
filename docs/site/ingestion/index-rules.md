---
title: Index rules
description: Write an index rule that says which files under a prefix become events in which index, and preview it before you save it.
order: 20
---

# Index rules

An index rule says: read the files under this prefix as this source type and put the
events into this index. A [connection](connections.md) creates one for you, so most of
the time you edit the rule through the connection. Create an index rule on its own when
you want to [backfill](backfill.md) a prefix without reading it live.

## The shortest example

This rule reads gzip files of JSON lines under `app/`, takes the event time from the
field `ts` and renames `ip` to `source.ip`. It was sent to the server code with a local
folder as the bucket:

```bash
curl -X POST http://127.0.0.1:8280/v1/index-rules \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "App audit files",
    "source_type": "custom:json",
    "index": "app-audit",
    "storage_account_id": "sa_01ma9n5cg0v4sxxm1635hh3vj2",
    "prefix": "app/",
    "key_regex": "events-\\d+\\.json\\.gz$",
    "format": "jsonl",
    "compression": "gzip",
    "transforms": [
      {"type": "extract_timestamp", "fields": ["ts"]},
      {"type": "rename", "fields": {"ip": "source.ip"}}
    ]
  }'
```

The answer is the saved rule with an `id` that starts with `ir_`. After a backfill of
that rule, a file with two good lines and one broken line gives two events:

```query
_index=app-audit | table _time, user, action, source.ip, _id
```

```json
{
  "columns": ["_time", "user", "action", "source.ip", "_id"],
  "rows": [
    ["2026-12-20T11:41:00.000Z", "bob", "export", "203.0.113.9", "08fbc30599af20ff"],
    ["2026-12-20T11:40:00.000Z", "alice", "login", "198.51.100.7", "91b85e714155ea4d"]
  ]
}
```

## Fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | The name shown in lists. Unique among index rules |
| `source_type` | yes | An id from the catalog (`GET /v1/sources`). It supplies the defaults for the fields below and the mapping to common fields |
| `index` | yes | The index the events go to. Created with the `lean` profile when it does not exist. It cannot be changed later |
| `storage_account_id` | yes | The bucket or folder the files are in. `POST /v1/storage-accounts` creates one |
| `prefix` | no | Only objects whose key starts with this text are read. Empty means the whole bucket |
| `key_regex` | no | A regular expression searched for in each key. An object under the prefix whose key does not match is skipped. Defaults to the source type's own pattern |
| `format` | no | How records are cut out of a file. See [Formats and compression](formats.md). Defaults to the source type's format |
| `compression` | no | `none`, `gzip`, `zstd` or `auto`. Defaults to the source type's setting |
| `transforms` | no | A list of [transform steps](../transform/steps.md), run in order on each record |
| `enabled` | no | `true` or `false` |

### Prefix

The prefix is compared with the start of the object key, character by character. It is
not a pattern. `AWSLogs/111122223333/CloudTrail/` matches every region and day below it.
A narrow prefix makes listing and backfills faster, because Trailgrep never looks at keys
outside it.

### Key pattern

`key_regex` is a regular expression in Python syntax. It is searched anywhere in the key,
so anchor it with `$` to match the end. Use it to leave out objects that share a prefix
with your logs, such as digest files or manifests. An invalid pattern is refused when you
save the rule:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "`key_regex` is not a valid regular expression: missing ), unterminated subpattern at position 0. Leave it out to use the source type's own key pattern.",
    "field": "key_regex"
  }
}
```

### Steps

`transforms` holds the steps described in [Transform and enrich](../transform/index.md).
Your steps run first, in the order you list them. The source type's mapping, the
`normalize` step, runs last unless you place it in the list yourself. A mistake in a
step's options is found when you save the rule, and the message names the step by
position.

A rule saved through the API cannot run a `python` step and cannot read a file by path.
Those are allowed only for rules loaded from a trusted local file by an operator.

## Preview a rule

`POST /v1/index-rules/preview` shows how a rule parses the newest objects under its
prefix. Send `index_rule_id` for a saved rule, or the same fields as above for a draft.
Fields you send override the saved ones, so you can try a change without saving it.
`limit` sets how many events come back: 10 by default, 50 at most.

```bash
curl -X POST http://127.0.0.1:8280/v1/index-rules/preview \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"index_rule_id": "ir_01ma9n5cg04sssgs0bqxf22nsh", "limit": 2}'
```

The answer lists the files that were read, the events, and a summary. This is the
summary and the warning for the file above:

```json
{
  "files": [
    {"key": "app/2026/12/20/events-0001.json.gz", "size": 159, "events": 2, "bad_records": 1, "error": null}
  ],
  "summary": {
    "bad_records": 1,
    "dropped": 0,
    "missing_time": 0,
    "unparsed": 0,
    "step_errors": 0,
    "events": 2,
    "unknown_fields": []
  },
  "warnings": [
    "1 record could not be parsed as jsonl and would be skipped. Check the format."
  ]
}
```

Each event in `events` carries the raw record, the parsed fields, the normalized fields
and how its time was chosen, as shown in [Connections](connections.md).

The answer also has `scanned`, with `list_calls` and `truncated`. `truncated` is `true`
when Trailgrep did not see everything under the prefix while it looked for the newest
objects. A warning then says that newer objects than the ones shown may exist, or, when
none is shown, that objects that match may exist where it did not look.
[Connections](connections.md) says when that happens.

To test steps without a bucket, send `samples`: a list of JSON objects, or of text lines
as strings. The preview then ignores the prefix, the key pattern and the compression.

## Change or delete a rule

| Action | Call | Notes |
|---|---|---|
| List | `GET /v1/index-rules` | |
| Read | `GET /v1/index-rules/{id}` | |
| Change | `PUT /v1/index-rules/{id}` | Send the fields that change. Send `null` to go back to the source type's default |
| Delete | `DELETE /v1/index-rules/{id}` | Refused with 409 while a connection uses the rule; delete the connection instead |

A change applies to objects read after it. Events that are already indexed keep the
fields they were given. To apply new steps to old data, index the files again into a new
index with a backfill.

## Limits

- One rule writes to one index. To send parts of a prefix to different indexes, create
  one rule per part with a narrower prefix or key pattern.
- `index` cannot be changed on a saved rule. Create a new rule for the other index.
- Deleting a rule also deletes its backfills. The indexed events stay.
- Preview reads at most a few of the newest objects. A format problem in older files
  shows up as bad records during the backfill; see [Troubleshooting](troubleshooting.md).
