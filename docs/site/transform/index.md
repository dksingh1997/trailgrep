---
title: Transform and enrich
description: Parse, reshape, redact and enrich events while they are ingested, and preview what your steps do before you save them.
order: 1
---

# Transform and enrich

Transform steps change events on their way into an index. Use them to parse a text line
into fields, to drop noise, to remove secrets and personal data before they are stored,
and to add context such as the owner of an address or whether it is on a threat list.
What a step does at ingest is done once, and every later query, detection rule and
dashboard sees the result.

## The shortest example

An index rule holds a list of steps. This one parses a `key=value` message, makes the
status a number, and drops everything that is not an error:

```yaml
steps:
  - type: parse_kv
    field: message
    remove_source: true
  - type: convert
    fields: {status: int}
  - type: drop
    expression: status < 400
inputs:
  - {message: user=alice status=503}
  - {message: user=bob status=200}
outputs:
  - {user: alice, status: 503}
  - null
```

The block shows the `steps`, the events that go in and the events that come out; `null`
is a dropped event. The examples on these pages are run by a test, so what you read is
what the code does.

## Where steps live

Steps belong to an index rule, the rule that says "index the files under this prefix as
this source type into this index". In the API the field is called `transforms`: a list of
step objects, each with a `type`.

- Steps run in the order you list them, once for each record the rule reads.
- The source type's own mapping (`normalize`) runs after your steps, so that it sees the
  fields you parsed and so that a `redact` step also covers the values the mapping copies.
  Put a `normalize` step in the list yourself to run it at another point.
- An index rule without steps runs `normalize` alone.

## What you can do

| To do this | Read |
|---|---|
| Look up a step and its options | [Transform steps](steps.md) |
| Write logic with branches in one step | [The transform language](script-language.md) |
| Add context from your own reference data | [Lookup tables](lookup-tables.md) |
| Mark events that touch known bad addresses, domains or files | [Threat intelligence](threat-intelligence.md) |
| Add country, city and network owner to an IP address | [GeoIP](geoip.md) |
| Keep secrets and personal data out of the index | [Redaction](redaction.md) |
| Know what each step costs | [Performance](performance.md) |

## Preview before you save

`preview_steps` runs steps over sample events and reports what each step did to each
event: the fields it added, removed and changed, whether it dropped the event, and
whether it turned one event into several. The samples are copied, never changed.

```python
import json

from trailgrep.ingest.transforms import preview_steps

steps = [
    {"type": "parse_kv", "field": "message", "remove_source": True},
    {"type": "convert", "fields": {"status": "int"}},
    {"type": "drop", "expression": "status < 400"},
]
samples = [{"message": "user=alice status=503"}, {"message": "user=bob status=200"}]
for entry in preview_steps(steps, samples):
    print("output:", json.dumps(entry["output"]))
    for step in entry["steps"]:
        print("  step %d %s: %s" % (step["step"], step["type"], json.dumps(step["changes"])))
```

```text
output: [{"user": "alice", "status": 503}]
  step 1 parse_kv: [{"event": 0, "added": {"user": "alice", "status": "503"}, "removed": {"message": "user=alice status=503"}, "changed": {}}]
  step 2 convert: [{"event": 0, "added": {}, "removed": {}, "changed": {"status": {"from": "503", "to": 503}}}]
  step 3 drop: [{"event": 0, "added": {}, "removed": {}, "changed": {}}]
output: []
  step 1 parse_kv: [{"event": 0, "added": {"user": "bob", "status": "200"}, "removed": {"message": "user=bob status=200"}, "changed": {}}]
  step 2 convert: [{"event": 0, "added": {}, "removed": {}, "changed": {"status": {"from": "200", "to": 200}}}]
  step 3 drop: [{"event": 0, "dropped": true}]
```

Each entry of the report has the `input`, the `output` events, `dropped`, and one item
per step:

| Key | Meaning |
|---|---|
| `step`, `type` | The step's position, from 1, and its type |
| `events_in`, `events_out` | How many events reached the step and how many left it |
| `changes` | One item per event that reached the step |
| `added`, `removed` | In a change: fields by dotted path, with their values |
| `changed` | In a change: fields by dotted path, with `from` and `to` |
| `dropped` | In a change: `true` when the step dropped the event |
| `fanned_out`, `children` | In a change: how many events the step made of one, and the difference for each |
| `error` | In a change: the step raised; the event continues unchanged |
| `skipped` | On the step: it has nothing to do, for example `normalize` without a mapping |

At most 100 sample events are previewed. `preview_steps` takes the same `allow_python`,
`tables` and `allow_files` arguments as `compile_steps` and refuses the same things.

## Safety

Events are written by whatever is being logged, and that can be an attacker. Steps are
built so that event data cannot stop ingest or reach outside the event:

- A step never raises because of an event. A value it cannot use stays as it is.
- Mistakes in a step's options are reported when the rule is saved, with the step and
  the option named.
- The [transform language](script-language.md) has no loops, no imports and no way to
  call Python. Each event has a time budget and size limits.
- `parse_xml` refuses documents that declare entities.
- Steps that reach outside the event are opt-in for the code that compiles them. A
  `python` step needs `allow_python=True`. A step that reads a file by `path` needs
  `allow_files`, which the API turns off. Rules saved through the API can use neither.

The limits:

- Regular expressions use a backtracking engine. `parse_regex`, `parse_grok` and your
  own `redact` patterns can be slow on text built to make them slow. The length limit
  `max_chars` bounds the cost; see [Performance](performance.md).
- `dedupe` and `sample` keep their state in one ingest process. They do not coordinate
  across ingest nodes.
- Time zones are `UTC` or a fixed offset. Zone names are not supported.
