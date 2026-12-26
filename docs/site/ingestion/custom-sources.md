---
title: Custom sources
description: Ingest logs that have no built-in source type by combining a custom source type with transform steps, and know when a source type in code is worth it.
order: 100
---

# Custom sources

The catalog covers common products. For everything else, such as your own application,
an appliance or an internal tool, use one of the three custom source types and shape the
events with transform steps. You need no code and no restart.

| Source type | Reads | Each record becomes |
|---|---|---|
| `custom:json` | JSON lines, a JSON array, or JSON objects one after another | The object's fields |
| `custom:csv` | CSV with a header row | One field per column, as text |
| `custom:text` | Lines of text | `{"message": "<the line>"}` |

`custom:json` can be connected by `s3` and by `push`. `custom:csv` and `custom:text`
connect by `s3`. The pages for [Custom JSON](sources/custom-json.md),
[Custom CSV](sources/custom-csv.md) and [Custom text](sources/custom-text.md) list the
setup steps.

## The shortest example

An SSH daemon writes lines like this one:

```text
Dec 20 10:47:19 bastion-01 sshd[20431]: Failed password for invalid user admin from 203.0.113.80 port 44321 ssh2
```

Four steps turn the line into fields, set the event time and use the common field
names:

```yaml
steps:
  - type: parse_regex
    field: message
    pattern: '^(?P<when>\w{3} +\d+ [\d:]+) (?P<host>\S+) sshd\[\d+\]: (?P<outcome>Accepted|Failed) (?P<method>\w+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)'
  - type: extract_timestamp
    fields: [when]
    format: "%b %d %H:%M:%S"
  - type: rename
    fields: {ip: source.ip, user: user.name, host: host.name}
  - type: drop_fields
    fields: [when]
```

Sent as the `transforms` of a `custom:text` rule to `POST /v1/index-rules/preview` with
the line as a sample, the server code returned this event:

```json
{
  "parsed": {
    "message": "Dec 20 10:47:19 bastion-01 sshd[20431]: Failed password for invalid user admin from 203.0.113.80 port 44321 ssh2",
    "outcome": "Failed",
    "method": "password",
    "source": {"ip": "203.0.113.80"},
    "user": {"name": "admin"},
    "host": {"name": "bastion-01"}
  },
  "timestamp": {
    "value": "2026-12-20T10:47:19.000Z",
    "source": "transform",
    "field": null,
    "explanation": "Set by an extract_timestamp step."
  },
  "dropped": false,
  "warnings": []
}
```

Once the preview looks right, save the same body with `POST /v1/connections` (with
`"method": "s3"` and a storage account) or `POST /v1/index-rules`.

## Work in this order

1. **Get the records out.** Choose the [format](formats.md). Use the preview with
   `samples` until one record is one event.
2. **Set the time.** `custom:json` tries the fields `timestamp`, `time`, `@timestamp`,
   `ts`, `eventTime` and `date`. `custom:csv` tries `timestamp`, `time`, `date` and
   `datetime`. `custom:text` has none. For anything else add an `extract_timestamp`
   step; see [Timestamps](timestamps.md).
3. **Parse text into fields.** Use `parse_regex`, `parse_grok`, `parse_kv`,
   `parse_syslog`, `parse_cef`, `parse_leef`, `parse_csv` or `parse_json_fields`. All are
   described in [Transform steps](../transform/steps.md).
4. **Use common field names.** Rename your fields to the names the shipped detection
   rules and dashboards read, such as `source.ip`, `user.name`, `host.name` and
   `event.action`. The [data model](../overview/data-model.md) lists them.
5. **Remove what must not be stored.** Use `redact`, `hash` and `drop_fields`; see
   [Redaction](../transform/redaction.md).
6. **Drop noise** with `drop` or `filter`. Dropped events are not counted as usage.

## Custom source or built-in source type

A custom source type has no mapping of its own: the `normalize` step does nothing for it,
and the detection rules that ship for a product do not match your events unless your
steps produce the fields those rules read. If your logs come from a product in the
catalog but in a different layout, start from the product's source type and adjust
`format`, `key_regex` and `transforms` in the index rule instead.

## A source type in code

A source type is a Python object registered in the package `trailgrep.sources`. Each
built-in one lives in its own module there and registers itself when the server starts.
A source type in code can do three things that steps cannot:

| Field of the source type | What it adds |
|---|---|
| `line_parser` | A parser that remembers earlier lines of the same file, for formats with a header line that names the columns |
| `unwrap` | Wrapper keys whose array holds the events, with the wrapper's other fields copied onto each event |
| `normalize` | A function that maps the event to the common fields in one place, shared by every index rule of that type |

The other fields are the id (`vendor:kind`), a title, a category, the connection
methods, the default format and compression, a key pattern, the timestamp fields, setup
text and sample events.

> **Note** Adding a source type means adding a module to the server's code and
> restarting it. There is no plug-in folder and no API for it. Modules in
> `trailgrep.sources` are the place to read for a model; `custom_text.py` is the smallest.

## Limits

- Steps run on one event at a time. A format in which one event spans several lines,
  such as a stack trace, cannot be joined by steps; write each event on one line at the
  source, or send JSON.
- `parse_regex` leaves text longer than its `max_chars` option unparsed.
- A `python` step is not accepted through the API. See [Index rules](index-rules.md).
- The catalog entry of a custom source type has no detection rules. Write your own; see
  [Writing a rule](../detections/writing-rules.md).
