---
title: Rejected records
description: See the records a connection could not use, with the reason and the start of each record, and know what is kept, what is masked and how to read the data again.
order: 115
---

# Rejected records

A record that cannot be used is skipped and the rest of the file is indexed. The count
of such records is `bad_records`. A count says that something is wrong, not what. So
Trailgrep also keeps the last rejected records of each connection: where each one was, why
it was refused and the first bytes of it. Use the list to find a broken line, a wrong
format choice or a sender that posts something other than JSON.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/connections/con_01makw1x7nh1kzhbhcqwy6wg9p/rejects \
  -H "Authorization: Bearer $API_KEY"
```

This answer is from a run against the server code with a local folder as the bucket.
The file had four lines. Two were events. One line was cut off before its closing brace
and one was a JSON array. The connection has a `redact` step for email addresses, so the
address in the broken line is masked. The first item is shortened here; it has the same
fields as the second:

```json
{
  "items": [
    {
      "id": "2",
      "at": "2026-12-20T12:00:10Z",
      "reason": "not_an_object",
      "message": "The record is valid JSON but not an object, so it has no fields.",
      "line": 3,
      "text": "[\"2026-12-20T11:58:03Z\", \"logout\"]"
    },
    {
      "id": "1",
      "at": "2026-12-20T12:00:10Z",
      "reason": "invalid_json",
      "message": "The record is not valid JSON.",
      "count": 1,
      "object": "audit/2026-12-20.jsonl",
      "receiver": null,
      "line": 2,
      "offset": null,
      "record": null,
      "refused_by": "format:jsonl",
      "text": "{\"timestamp\": \"2026-12-20T11:58:02Z\", \"user\": \"[REDACTED]\", \"action\": \"login\"",
      "text_status": "masked",
      "truncated": false,
      "replay": {
        "per_record": false,
        "text": "Single records cannot be replayed. Correct the format or the transforms, then read the whole object again: create an index rule for the same prefix that writes to a new index (POST /v1/index-rules) and start a backfill of it (POST /v1/backfills). A backfill of this connection skips an object it has read; it reads it again only when the object gave no event at all."
      }
    }
  ],
  "next": null,
  "total": 2
}
```

The same connection in `GET /v1/connections` and `GET /v1/connections/{id}` carries a
summary:

```json
{
  "rejects": {
    "count_24h": 2,
    "last_at": "2026-12-20T12:00:10Z",
    "top_reasons": [
      {"reason": "invalid_json", "message": "The record is not valid JSON.", "count": 1},
      {"reason": "not_an_object", "message": "The record is valid JSON but not an object, so it has no fields.", "count": 1}
    ]
  }
}
```

## What is kept

| What happened | Reason code | Text kept |
|---|---|---|
| A line or value is not valid JSON, or is JSON [nested too deep](formats.md) | `invalid_json` | Yes |
| A JSON value is a number, a text or an array, not an object | `not_an_object` | Yes |
| A CSV row has more cells than the header | `csv_extra_cells` | Yes |
| The CSV reader cannot read a row | `csv_error` | Yes |
| The line parser of the source type cannot read a line | `line_not_parsed` | Yes |
| A pushed item is an empty JSON object | `empty_object` | Yes |
| A pushed item is larger than one event may be | `record_too_large` | Yes |
| A pushed item, a line a syslog listener took, an event of a poll or a record of a stream holds text that cannot be written as UTF-8 (half of a surrogate pair) or a value that cannot be written as JSON. It is left out and the other events of the request, the poll or the read are stored | `record_not_writable` | Yes |
| An object cannot be read to its end, for example a gzip file that was cut off | `object_unreadable` | No |
| The search engine refused events | `engine_rejected` | No |
| A push request was refused as a whole | `request_refused` | No |

Three of these have no record of their own:

- `object_unreadable` is one entry for the object. It is written once Trailgrep gives the
  object up, after three attempts. The events before the damage are indexed. `message`
  carries the error of the reader.
- `engine_rejected` is one entry for each minute and index. The search engine reports
  how many events of a request it refused, not which ones. `count` is that number.
- `request_refused` is one entry for each minute and cause, for a push request that was
  refused after its token was accepted: an empty body, a body that is not UTF-8, a body
  that is too large, or an HEC request with a bad event. `count` is the number of such
  requests and `message` is the answer the sender got. Nothing of the body is kept.

An event of a poll or of a stream that cannot be written has no file and no
receiver: `object`, `receiver`, `line` and `record` are `null`, and `refused_by` is
`buffer`. Its text is the event as JSON in plain ASCII, with what UTF-8 cannot hold as
a `\u` escape. The position of the poll, or of the stream, moves past it: the same
event would fail the same way on every try. An event that the vendor or the stream
gives a second time is kept once. Of one poll, or one run of a stream, the first 100
such events are kept with their text; the others are counted in one more entry.

These are not kept, because nothing was rejected:

- An event without a usable timestamp. It is indexed with a fallback time; see
  [Timestamps and event time](timestamps.md).
- A record on which a transform step failed. The step is skipped for that record and the
  event is indexed.
- A record that a `filter`, `drop`, `sample` or `dedupe` step removed on purpose.
- A push request with a missing or wrong token, or to a paused connection. It belongs to
  no connection, or was refused before it was read.
- A record refused by a backfill of an index rule that no connection uses.

## The fields of an entry

| Field | Meaning |
|---|---|
| `id` | The number of the entry. Newer entries have larger numbers |
| `at` | When the entry was made |
| `reason` | The reason code. Filter on it with `reason` |
| `message` | The reason in words |
| `count` | How many records the entry stands for. 1 for a single record |
| `object` | The object key, for a file. `null` for a pushed record |
| `receiver` | `http`, `hec_event` or `hec_raw` for a pushed record. `null` for a file |
| `line` | The line of the record in the object, from 1. For a CSV row with line breaks inside a cell, the line the row ends on |
| `offset` | Where damaged JSON starts in the decompressed text of the object, in characters from 0. Given by the formats that do not read line by line: `json_array`, `json_concat` and `cloudtrail`. A value of those formats that is not an object has neither `line` nor `offset` |
| `record` | The position of the item in the push request, from 1 |
| `refused_by` | What refused it: `format:jsonl` and the like, `parser:` with the source type, `receiver:` with the receiver, `buffer`, `reader` or `engine` |
| `text` | The start of the record as text, or `null` |
| `text_status` | Why `text` looks the way it does; see the next table |
| `truncated` | `true` when `text` is only the start of the record |
| `replay` | How to get the data in after the cause is fixed |

| `text_status` | Meaning |
|---|---|
| `stored` | The text is the record as it arrived |
| `masked` | The pattern masks of the connection were applied to the text |
| `withheld` | No text is kept, because the connection hides whole fields |
| `off` | No text is kept, because the connection has `keep_rejects` set to `false` |
| `hidden` | Text is kept, but your role may not read all of the connection's index |
| `none` | The entry has no record of its own |

A JSON value that is refused inside an array is written as compact JSON again, so its
spacing can differ from the file.

When a large file is read by several backfill workers, each worker reads a byte range.
`object` then ends in `#bytes=` with the range, and `line` counts from the start of
that range. See [Backfill](backfill.md).

## Filter and page

`reason` keeps the entries with one reason code. `limit` is the page size, 50 by default
and 500 at most. `next` in the answer is the `cursor` of the next page, or `null` on the
last page. `total` counts the entries that match, on all pages. The newest entry comes
first.

```bash
curl "http://127.0.0.1:8280/v1/connections/con_01makw1x7nh1kzhbhcqwy6wg9p/rejects?reason=invalid_json&limit=100" \
  -H "Authorization: Bearer $API_KEY"
```

An unknown reason code answers 400 and lists the codes in `error.allowed`. Reading the
list needs the permission `connections:read`.

## Masking

A rejected record can hold the same secrets as an event. An event goes through the
`redact` and `hash` steps of the connection. A record that did not parse has no fields,
so a step that names fields cannot be applied to it. Trailgrep does the following, before
anything is written to disk:

| The connection has | What is kept of the text |
|---|---|
| No `redact` or `hash` step | The text as it arrived |
| Only `redact` steps with `pattern` or `patterns` | The text with every match masked. The patterns run over the whole text. The `fields` and `when` of the step are ignored, which can only mask more |
| A `redact` step that replaces whole fields, or a `hash` step | No text. The entry still says where the record was and why it was refused |

Other steps are not applied. A `drop_fields` step does not remove anything from the kept
text. If a source carries data that must never be stored outside the index, set
`keep_rejects` to `false` on the connection:

```bash
curl -X PUT http://127.0.0.1:8280/v1/connections/con_01makw1x7nh1kzhbhcqwy6wg9p \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"keep_rejects": false}'
```

Entries are still made, without text, and the text of the entries that are already
there is removed. `keep_rejects` can also be sent when the connection is created. The
connection shows the setting as `keep_rejects`.

Three more rules:

- When you change the transforms of a connection, the kept text is masked again with the
  new steps. When you change the index rule behind it directly, the new masks are
  applied each time the list is read.
- The masks run over the first 16,384 characters of a record, and the 4,096 bytes that
  are kept are taken from the result. A secret that lies across the cut is masked like
  any other.
- `text` is shown only to a caller whose role may read the whole index of the
  connection: the index is in the role's data scope, without a row filter and without
  masked fields. Everyone else gets `null` and `text_status` `hidden`.

The text of a record is never written to the server log.

## Clear the list

Clearing needs the name of the connection in the body, like deleting the connection, and
the permission `connections:write`:

```bash
curl -X DELETE http://127.0.0.1:8280/v1/connections/con_01makw1x7nh1kzhbhcqwy6wg9p/rejects \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "App audit log"}'
```

```json
{"cleared": 2, "id": "con_01makw1x7nh1kzhbhcqwy6wg9p", "name": "App audit log"}
```

Without the name, or with another name, the answer is 400 with `error.reason`
`confirmation_required` or `confirmation_mismatch`, and `error.expected` is the body to
send. Deleting a connection deletes its list.

## Replay after a fix

There is no replay of single records. The kept text is cut and masked, and a record on
its own has lost what the file gave it: a CSV header, its position, its event id. Read
the data again as a whole instead:

- **A file in a bucket.** Correct the format or the transforms. Then follow "Reading
  files again on purpose" in [Replay and exactly-once](replay.md): create an index rule
  for the same prefix that writes to a new index, and start a
  [backfill](backfill.md) of it. A backfill of the same connection skips a file it has
  read. It reads a file again only when the file gave no event at all, which is what a
  file looks like that was read with the wrong format.
- **A pushed record.** Correct the sender and send the record again. See
  [HTTP push](http-push.md).
- **A record from a pull collector or a stream.** It was collected once and is not
  fetched again.

## Limits

| Limit | Value |
|---|---|
| Entries kept for one connection | 500. The 501st drops the oldest |
| Bytes kept of one record | 4,096, as UTF-8, cut at a character |
| Age of an entry | 7 days. Older entries are not shown, and are deleted within the hour |
| Records of one object, or of one push request, kept with their text | 100. The others become one entry for each reason, with `count` |

- `count_24h` and `top_reasons` count the records that the kept entries stand for, in
  the last 24 hours; `top_reasons` names at most three reasons. On a connection that
  rejects more than the list holds, `count_24h` is lower than `bad_records_24h` in
  [source health](source-health.md), which counts every record that could not be parsed.
- An object that is read a second time, after a search engine failure for example, does
  not add its records twice. A push request that is sent twice does.
- The masks see the first 16,384 characters of a record. Nothing after them is kept.
- The list is kept in the file `connections.db` in the data directory, next to the file
  state. It is not part of the index and is not searchable.
- This was verified against a local folder, the push receivers and a fake search engine
  in the project's tests. It was not run against a live bucket.
