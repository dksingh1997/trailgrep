---
title: Transform steps
description: Look up any transform step, the options it takes and a tested example of what it does to an event.
order: 2
---

# Transform steps

A transform step changes one event while it is being ingested. An index rule holds a
list of steps, and every record that the rule reads passes through them in order before
it is stored. This page is the reference: one section per step, with its options and an
example.

## How to read the examples

Each example is a YAML block with the `steps`, an `input` event and the `output` event.
`output: null` means the event was dropped. A list under `output` means the event became
several events. Examples that need a lookup table show its rows under `tables`. Examples
with `inputs` and `outputs` run several events through the same steps, one after
another.

A test (`tests/enrich/test_enrich_docs.py`) runs every example on this page and compares
the result with what is written here.

```yaml
steps:
  - type: add_field
    field: env
    value: prod
input: {host: web-1}
output: {host: web-1, env: prod}
```

## Rules that hold for every step

- A step is an object with a `type` and the options of that type. An option that the
  step does not know is an error, so a misspelled option never goes unnoticed.
- Field names are dotted paths. `user.name` is the `name` field inside the `user` object.
  Writing to a path creates the objects on the way.
- Names that start with `_` are reserved for Trailgrep (`_time`, `_type`, `_index`). A step
  cannot write to them. The exceptions are `extract_timestamp` and an assignment to
  `_time` in a `script`. A source field that starts with `_` reaches the steps renamed:
  `_raw` is `src_raw`.
- A step never fails because of what an event holds. A value that it cannot use stays as
  it is and the event moves on to the next step.
- A mistake in a step's options is found when the index rule is saved, not when events
  arrive. The error names the step by position and type, and the option:

```yaml
steps:
  - type: add_field
    field: env
    value: prod
  - type: convert
    fields: {status: integer}
error: "step 2 (convert): 'fields': unknown type 'integer' for status (use one of int, float, number, bool, string, timestamp)"
```

- When an index rule has steps, the source type's own `normalize` step runs after them,
  unless you place a `normalize` step in the list yourself. An index rule without steps
  runs `normalize` alone.

### The `when` option

Every step takes `when`, an [expression](script-language.md#expressions). The step runs
only for events where the expression is true. Other events pass through unchanged.

```yaml
steps:
  - type: add_field
    field: internal
    value: true
    when: 'cidrmatch("198.51.100.0/24", src)'
inputs:
  - {src: 198.51.100.7}
  - {src: 203.0.113.9}
outputs:
  - {src: 198.51.100.7, internal: true}
  - {src: 203.0.113.9}
```

## Steps by purpose

| Purpose | Steps |
|---|---|
| Shape fields | `add_field`, `add_metadata`, `rename`, `drop_fields`, `flatten`, `truncate`, `coalesce`, `convert`, `lowercase`, `uppercase`, `unroll_array` |
| Event time | `extract_timestamp` |
| Compute and decide | `set`, `filter`, `drop`, `sample`, `dedupe`, `script` |
| Parse text | `parse_json_fields`, `parse_kv`, `parse_regex`, `parse_grok`, `parse_csv`, `parse_syslog`, `parse_cef`, `parse_leef`, `parse_url`, `parse_xml` |
| Protect data | `redact`, `hash` |
| Enrich | `lookup`, `geoip`, `threat_intel`, `normalize`, `lookup_enrich` |
| Run your own code | `python` |

## Shape fields

### `add_field`

Sets a field to a fixed value.

| Option | Default | Meaning |
|---|---|---|
| `field` | required | The field to set |
| `value` | required | Any JSON value |
| `overwrite` | `true` | Set to `false` to keep a value the event already has |

```yaml
steps:
  - type: add_field
    field: env
    value: prod
  - type: add_field
    field: labels.team
    value: payments
    overwrite: false
input:
  host: web-1
  labels: {team: search}
output:
  host: web-1
  labels: {team: search}
  env: prod
```

### `add_metadata`

Stores where the event came from: the index rule's id and name, the target index and the
key of the object the event was read from.

| Option | Default | Meaning |
|---|---|---|
| `field` | `metadata` | Where to store the object |
| `include` | all four | Some of `rule_id`, `rule`, `index`, `key` |

```yaml
steps:
  - type: add_metadata
    field: origin
    include: [index, key]
metadata: {rule_id: r-7, rule: Firewall logs, index: network, key: fw/2026/12/20/a.json.gz}
input: {action: deny}
output:
  action: deny
  origin: {index: network, key: fw/2026/12/20/a.json.gz}
```

### `rename`

Moves values to new names. `fields` maps each old name to its new name. A field that the
event does not have is skipped.

```yaml
steps:
  - type: rename
    fields: {src: source.ip, usr: user.name}
input: {src: 198.51.100.7, usr: alice, bytes: 512}
output:
  bytes: 512
  source: {ip: 198.51.100.7}
  user: {name: alice}
```

### `drop_fields`

Removes the fields listed in `fields`.

```yaml
steps:
  - type: drop_fields
    fields: [debug, request.body]
input:
  debug: true
  request: {body: "...", path: /login}
output:
  request: {path: /login}
```

### `flatten`

Turns nested objects into top-level fields, joining the names. Arrays stay as they are.
A name that the event already has is kept, and the flattened value is left out.

| Option | Default | Meaning |
|---|---|---|
| `field` | the whole event | Flatten only the object in this field, in place |
| `separator` | `_` | Text between the joined names. It cannot contain a dot |
| `depth` | no limit | How many levels to flatten |

```yaml
steps:
  - type: flatten
input:
  user: {name: alice, geo: {country: NL}}
  tags: [a]
  n: 1
output:
  tags: [a]
  n: 1
  user_name: alice
  user_geo_country: NL
```

With `field`, only that object is flattened, and `depth: 1` stops after one level:

```yaml
steps:
  - type: flatten
    field: user
    separator: "-"
    depth: 1
input:
  user: {name: alice, geo: {country: {code: NL}}}
output:
  user:
    name: alice
    geo-country: {code: NL}
```

### `truncate`

Cuts text that is longer than `max_chars`. Text inside lists and objects under a listed
field is cut too. Numbers are not touched.

| Option | Default | Meaning |
|---|---|---|
| `fields` | required | A list of fields, or `"*"` for every field |
| `max_chars` | required | The longest text to keep, counted with the suffix |
| `suffix` | empty | Text that marks a cut value, for example `...` |

```yaml
steps:
  - type: truncate
    fields: [message]
    max_chars: 24
    suffix: "..."
input: {message: a very long message that goes on and on, short: ok}
output: {message: a very long message t..., short: ok}
```

### `coalesce`

Copies the first field that has a value to `target`. Null, empty text, an empty list and
an empty object do not count as a value.

| Option | Default | Meaning |
|---|---|---|
| `fields` | required | Fields to try, in order |
| `target` | required | Where the value goes |
| `default` | none | Used when no field has a value and `target` has none either |

```yaml
steps:
  - type: coalesce
    fields: [actor.email, userName, user]
    target: who
    default: unknown
inputs:
  - actor: {email: ""}
    userName: alice
  - {n: 1}
outputs:
  - actor: {email: ""}
    userName: alice
    who: alice
  - {n: 1, who: unknown}
```

### `convert`

Changes the type of fields. `fields` maps each field to a type.

| Type | Result |
|---|---|
| `int` | A whole number. Reads decimal and `0x` text, cuts the fraction of a decimal number, and keeps within 64 bits |
| `float` | A decimal number. `nan` and `inf` are refused |
| `number` | `int` for text without `.` or an exponent, otherwise `float` |
| `bool` | `true` for `true`, `yes`, `y`, `on`, `t`, `1`; `false` for `false`, `no`, `n`, `off`, `f`, `0` |
| `string` | Text. Lists and objects become compact JSON |
| `timestamp` | RFC 3339 text in UTC with milliseconds, from RFC 3339, RFC 2822 or an epoch number |

A list is converted element by element, and only when every element converts. `on_error`
decides what happens to a value that does not convert: `keep` (the default) leaves it as
it is, `remove` deletes the field.

```yaml
steps:
  - type: convert
    fields: {status: int, took: float, ok: bool, port: string, when: timestamp, size: int}
input: {status: "503", took: "0.25", ok: "yes", port: 443, when: 1797760800, size: 12 kB}
output:
  status: 503
  took: 0.25
  ok: true
  port: "443"
  when: "2026-12-20T10:00:00.000Z"
  size: 12 kB
```

### `lowercase`

Lowercases the text in `fields`. In a list, each text element is lowercased and other
elements are kept.

```yaml
steps:
  - type: lowercase
    fields: [user, tags]
input: {user: Alice@Example.COM, tags: [Prod, EU, 7]}
output: {user: alice@example.com, tags: [prod, eu, 7]}
```

### `uppercase`

Uppercases the text in `fields`, the same way.

```yaml
steps:
  - type: uppercase
    fields: [country]
input: {country: nl}
output: {country: NL}
```

### `unroll_array`

Turns one event that holds an array into one event per element. Each new event has the
element in place of the array. An event without the array, or with an empty one, passes
through unchanged.

| Option | Default | Meaning |
|---|---|---|
| `field` | required | The array |
| `target` | same as `field` | Where the element goes in each new event |
| `index_field` | none | A field that receives the element's position, from 0 |

```yaml
steps:
  - type: unroll_array
    field: ips
    target: ip
    index_field: position
input: {host: web-1, ips: [198.51.100.7, 203.0.113.9]}
output:
  - {host: web-1, ip: 198.51.100.7, position: 0}
  - {host: web-1, ip: 203.0.113.9, position: 1}
```

## Event time

### `extract_timestamp`

Sets the event time (`_time`) from the first of `fields` that holds a time. Without
`format`, it reads RFC 3339, RFC 2822 and epoch numbers in seconds, milliseconds,
microseconds or nanoseconds. An event without a readable time keeps the time it had.

| Option | Default | Meaning |
|---|---|---|
| `fields` | required | Fields to try, in order |
| `regex` | none | A pattern with one capture group that picks the time out of longer text |
| `format` | none | A `strptime` format such as `%d/%m/%Y %H:%M:%S`. Only this format is tried |
| `timezone` | `UTC` | For times without an offset: `UTC` or an offset such as `+05:30` |

Time zone names such as `Europe/Amsterdam` are not supported. Use an offset.

```yaml
steps:
  - type: extract_timestamp
    fields: [when]
    format: "%d/%m/%Y %H:%M:%S"
    timezone: "+05:30"
input: {when: 20/12/2026 15:30:00}
output: {when: 20/12/2026 15:30:00, _time: "2026-12-20T10:00:00.000Z"}
```

With `regex`, the time is taken out of a longer line:

```yaml
steps:
  - type: extract_timestamp
    fields: [line]
    regex: '^\[([^\]]+)\]'
input: {line: "[2026-12-20T10:00:00Z] started"}
output: {line: "[2026-12-20T10:00:00Z] started", _time: "2026-12-20T10:00:00.000Z"}
```

## Compute and decide

These steps take [expressions](script-language.md#expressions), the same expressions the
query language uses. In an expression a bare name is a field, text is in double quotes,
and `=` compares.

### `set`

Sets a field to the result of an expression.

| Option | Default | Meaning |
|---|---|---|
| `field` and `expression` | | One field and its expression |
| `fields` | | Several at once: a mapping from field to expression, evaluated in order |
| `if_null` | `skip` | What a null result does: `skip` leaves the field as it was, `remove` deletes it, `set` stores null |

Give `fields`, or `field` with `expression`, not both. A result larger than 1,048,576
characters is not stored.

```yaml
steps:
  - type: set
    fields:
      user.name: lower(actor)
      bytes_total: bytes_in + bytes_out
      domain: 'mvindex(split(actor, "@"), 1)'
input: {actor: Alice@Example.com, bytes_in: 100, bytes_out: 28}
output:
  actor: Alice@Example.com
  bytes_in: 100
  bytes_out: 28
  user: {name: alice@example.com}
  bytes_total: 128
  domain: Example.com
```

### `filter`

Keeps the event when the expression is true and drops it otherwise. An expression that
cannot be evaluated for an event keeps the event, so a mistake in a filter does not lose
data.

```yaml
steps:
  - type: filter
    expression: 'action = "deny" and dst_port < 1024'
inputs:
  - {action: deny, dst_port: 22}
  - {action: allow, dst_port: 22}
outputs:
  - {action: deny, dst_port: 22}
  - null
```

### `drop`

Drops the event when the expression is true. It is the opposite of `filter`, and an
expression that cannot be evaluated keeps the event here too.

```yaml
steps:
  - type: drop
    expression: 'level = "debug" or startswith(path, "/health")'
inputs:
  - {level: debug, path: /a}
  - {level: info, path: /login}
outputs:
  - null
  - {level: info, path: /login}
```

### `sample`

Keeps a share of the events and drops the rest.

| Option | Default | Meaning |
|---|---|---|
| `rate` | required | The share to keep, above 0 and at most 1 |
| `key` | none | A field. Events with the same value are all kept or all dropped |
| `keep_when` | none | An expression. Events where it is true are always kept |
| `seed` | none | A whole number that makes the random choice repeatable |

Without `key` the choice is random per event. With `key` the choice is a hash of the
value, so it is the same on every node and after a restart, and a session or a request
stays whole.

```yaml
steps:
  - type: sample
    rate: 0.25
    key: session
    keep_when: status >= 500
inputs:
  - {session: s-1, status: 200}
  - {session: s-3, status: 200}
  - {session: s-3, status: 503}
outputs:
  - {session: s-1, status: 200}
  - null
  - {session: s-3, status: 503}
```

### `dedupe`

Drops an event when an event with the same values in `fields` was seen less than
`window_seconds` earlier.

| Option | Default | Meaning |
|---|---|---|
| `fields` | required | The fields that make two events the same |
| `window_seconds` | required | How long a value is remembered |
| `max_keys` | `100000` | How many distinct values to remember, up to 10,000,000 |
| `time_field` | `_time` | The field that holds the event's time |

Time is the event's time, not the clock, so a backfill of old files dedupes the same way
as live data. An event that has none of the fields is never a duplicate.

The memory is per index rule and per ingest process. It is not shared between ingest
nodes and it is empty after a restart, so duplicates that arrive at different nodes are
not removed. When more than `max_keys` values are live, the oldest is forgotten.

```yaml
steps:
  - type: dedupe
    fields: [host, message]
    window_seconds: 60
inputs:
  - {_time: "2026-12-20T10:00:00Z", host: web-1, message: disk full}
  - {_time: "2026-12-20T10:00:30Z", host: web-1, message: disk full}
  - {_time: "2026-12-20T10:00:40Z", host: web-2, message: disk full}
  - {_time: "2026-12-20T10:01:30Z", host: web-1, message: disk full}
outputs:
  - {_time: "2026-12-20T10:00:00Z", host: web-1, message: disk full}
  - null
  - {_time: "2026-12-20T10:00:40Z", host: web-2, message: disk full}
  - {_time: "2026-12-20T10:01:30Z", host: web-1, message: disk full}
```

### `script`

Runs a short script in the [transform language](script-language.md) for logic that the
other steps do not cover: several assignments, branches, and drops in one place.

| Option | Default | Meaning |
|---|---|---|
| `source` | required | The script, at most 16,384 bytes and 1,000 statements |
| `max_ms` | `50` | Time budget per event in milliseconds |
| `on_error` | `keep` | An event that goes over a limit is kept unchanged (`keep`) or dropped (`drop`) |
| `error_field` | none | Where to write the reason on a kept event |

```yaml
steps:
  - type: script
    source: |
      user = lower(coalesce(actor.email, actor.name))
      if status >= 500 {
          severity = "high"
      } else if status >= 400 {
          severity = "medium"
      } else {
          severity = "low"
      }
      rename src_ip source.ip
      del debug, request.body
      drop if level == "debug"
inputs:
  - actor: {name: Alice}
    status: 404
    src_ip: 198.51.100.7
    debug: 1
    request: {body: x, path: /a}
    level: info
  - {level: debug}
outputs:
  - actor: {name: Alice}
    status: 404
    request: {path: /a}
    level: info
    user: alice
    severity: medium
    source: {ip: 198.51.100.7}
  - null
```

## Parse text

Every parse step except `parse_json_fields` takes these four options:

| Option | Default | Meaning |
|---|---|---|
| `field` | required | The text field to read |
| `target` | the top level of the event | The object that receives the parsed fields |
| `overwrite` | `false` | Replace fields that the event already has. By default the event's own fields win |
| `remove_source` | `false` | Remove `field` after a successful parse |

Text that does not parse leaves the event exactly as it was. Parsed values are text
unless a section says otherwise; use `convert` to make numbers of them. Without `target`,
a parsed name that starts with `_` is stored with `src` in front of it.

### `parse_json_fields`

Replaces text that holds a JSON object or array by the parsed value. `fields` is a list
of fields, or `"*"` for every text field in the event. Text that is not valid JSON is
left alone, and so is text that would make the event
[nest too deep](../ingestion/formats.md).

```yaml
steps:
  - type: parse_json_fields
    fields: [detail, note]
input:
  detail: '{"user": "alice", "roles": ["admin", "dev"]}'
  note: "{not json"
output:
  detail:
    user: alice
    roles: [admin, dev]
  note: "{not json"
```

### `parse_kv`

Reads `key=value` pairs. Values may be quoted. A key that occurs more than once collects
its values in a list. Words without a separator are skipped.

| Option | Default | Meaning |
|---|---|---|
| `pair_separator` | whitespace | Text between pairs |
| `value_separator` | `=` | Text between a key and its value |
| `prefix` | empty | Text put in front of every key |
| `max_pairs` | `1000` | Pairs read from one value, up to 100,000 |

```yaml
steps:
  - type: parse_kv
    field: message
    target: kv
input:
  message: user=alice action=login src=198.51.100.7 note="two words" retry=1 retry=2 done
output:
  message: user=alice action=login src=198.51.100.7 note="two words" retry=1 retry=2 done
  kv:
    user: alice
    action: login
    src: 198.51.100.7
    note: two words
    retry: ["1", "2"]
```

Other separators, and a prefix:

```yaml
steps:
  - type: parse_kv
    field: message
    pair_separator: ";"
    value_separator: ":"
    prefix: fw_
input: {message: "action:deny;proto:tcp;port:443"}
output: {message: "action:deny;proto:tcp;port:443", fw_action: deny, fw_proto: tcp, fw_port: "443"}
```

### `parse_regex`

Matches a regular expression and stores its named groups. Write a group as
`(?P<name>...)` or `(?<name>...)`. The pattern may match anywhere in the text; start it
with `^` to match from the beginning.

| Option | Default | Meaning |
|---|---|---|
| `pattern` | | One regular expression with at least one named group |
| `patterns` | | A list of them. The first that matches is used |
| `max_chars` | `8192` | Longer text is left unparsed, up to 1,048,576 |

```yaml
steps:
  - type: parse_regex
    field: message
    pattern: 'Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)'
input: {message: Accepted publickey for alice from 198.51.100.7 port 51234}
output:
  message: Accepted publickey for alice from 198.51.100.7 port 51234
  method: publickey
  user: alice
  ip: 198.51.100.7
```

> **Warning** Regular expressions here use Python's `re` engine, which backtracks. A
> pattern can take time that grows with the square of the text length, or worse, on text
> that almost matches. `max_chars` is the bound: text longer than that is not matched.
> See [Performance](performance.md#regular-expressions-and-hostile-input) for measured
> worst cases and how to write patterns that stay fast.

### `parse_grok`

Matches a grok pattern: a regular expression in which `%{NAME}` stands for a named
pattern, `%{NAME:field}` also stores what it matched in `field`, and `%{NAME:field:int}`
or `%{NAME:field:float}` stores it as a number.

| Option | Default | Meaning |
|---|---|---|
| `pattern` | | One grok pattern that stores at least one field |
| `patterns` | | A list of them. The first that matches is used |
| `definitions` | none | Your own named patterns: a mapping from name to pattern |
| `max_chars` | `8192` | Longer text is left unparsed, up to 1,048,576 |

```yaml
steps:
  - type: parse_grok
    field: message
    target: http
    pattern: "%{COMBINEDAPACHELOG}"
input:
  message: '203.0.113.9 - alice [20/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 5124 "https://example.com/" "Mozilla/5.0 (X11)"'
output:
  message: '203.0.113.9 - alice [20/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 5124 "https://example.com/" "Mozilla/5.0 (X11)"'
  http:
    client: 203.0.113.9
    ident: "-"
    user: alice
    timestamp: 20/Dec/2026:10:00:00 +0000
    method: GET
    request: /index.html
    http_version: "1.1"
    status: 200
    bytes: 5124
    referrer: https://example.com/
    user_agent: Mozilla/5.0 (X11)
```

Your own definitions can use the built-in patterns and each other:

```yaml
steps:
  - type: parse_grok
    field: message
    definitions:
      TICKET: '[A-Z]{2,5}-\d+'
    patterns:
      - "closed %{TICKET:ticket} by %{USER:who} in %{NUMBER:minutes:float} min"
      - "%{TICKET:ticket}"
inputs:
  - {message: closed OPS-17 by bob in 12.5 min}
  - {message: see SEC-9}
outputs:
  - {message: closed OPS-17 by bob in 12.5 min, ticket: OPS-17, who: bob, minutes: 12.5}
  - {message: see SEC-9, ticket: SEC-9}
```

The built-in patterns:

| Group | Names |
|---|---|
| Numbers and words | `INT`, `POSINT`, `NUMBER`, `WORD`, `NOTSPACE`, `SPACE`, `DATA`, `GREEDYDATA`, `QUOTEDSTRING`, `QS`, `UUID`, `LOGLEVEL` |
| Network | `IPV4`, `IPV6`, `IP`, `MAC`, `HOSTNAME`, `IPORHOST`, `HOSTPORT`, `USERNAME`, `USER`, `PROG`, `EMAILADDRESS`, `URIPATH`, `URIPARAM`, `URIPATHPARAM`, `URI`, `PATH` |
| Time | `YEAR`, `MONTHNUM`, `MONTHDAY`, `MONTH`, `DAY`, `HOUR`, `MINUTE`, `SECOND`, `TIME`, `ISO8601_TIMEZONE`, `TIMESTAMP_ISO8601`, `HTTPDATE`, `SYSLOGTIMESTAMP`, `DATESTAMP_RFC2822`, `EPOCH` |
| Whole lines | `COMMONAPACHELOG`, `COMBINEDAPACHELOG`, `COMMONLOG`, `COMBINEDLOG`, `NGINXACCESS`, `SYSLOGLINE` |

This set is smaller than the pattern libraries of other tools, and a pattern with the
same name is not guaranteed to match the same text. `WORD`, `INT`, `POSINT`, `NUMBER`,
`HOSTNAME`, `EMAILADDRESS` and `URI` match only where such a token can begin, not in the
middle of a run of the characters they are made of. For example `a%{WORD:rest}` does not
match `abc`. The same warning about backtracking applies as for `parse_regex`.

### `parse_csv`

Splits one line of delimited text into the named `columns`. Empty cells are left out.
Cells beyond the last column are ignored.

| Option | Default | Meaning |
|---|---|---|
| `columns` | required | Column names, in order |
| `delimiter` | `,` | One character |
| `quote` | `"` | One character. A doubled quote inside a quoted cell is one quote |
| `trim` | `true` | Remove spaces around each cell |

```yaml
steps:
  - type: parse_csv
    field: line
    target: row
    columns: [time, user, action, note]
input: {line: '2026-12-20T10:00:00Z,alice,login,"said hi, left"'}
output:
  line: '2026-12-20T10:00:00Z,alice,login,"said hi, left"'
  row: {time: "2026-12-20T10:00:00Z", user: alice, action: login, note: "said hi, left"}
```

### `parse_syslog`

Reads a syslog line in the RFC 5424 form or the older RFC 3164 form. It stores `priority`,
`facility`, `facility_name`, `severity`, `severity_name`, `version` (RFC 5424 only),
`timestamp`, `hostname`, `appname`, `procid`, `msgid`, `structured_data` and `message`,
leaving out what the line does not have.

| Option | Default | Meaning |
|---|---|---|
| `timezone` | `UTC` | For RFC 3164 times, which carry no offset: `UTC` or an offset such as `-08:00` |

```yaml
steps:
  - type: parse_syslog
    field: message
    target: syslog
    remove_source: true
input:
  message: '<34>1 2026-12-20T10:00:00.003Z web-1.example.com su 4242 ID47 [origin@32473 ip="198.51.100.7" user="alice"] su root failed for alice'
output:
  syslog:
    priority: 34
    facility: 4
    severity: 2
    facility_name: auth
    severity_name: critical
    version: 1
    timestamp: "2026-12-20T10:00:00.003Z"
    hostname: web-1.example.com
    appname: su
    procid: "4242"
    msgid: ID47
    structured_data:
      origin@32473: {ip: 198.51.100.7, user: alice}
    message: su root failed for alice
```

An RFC 3164 line has no year. The step uses the current year, or the year before when
that would put the time more than a day in the future. The `timestamp` is left out of
this example because it depends on the day the example runs:

```yaml
steps:
  - type: parse_syslog
    field: message
    target: syslog
input:
  message: "<38>Dec 20 10:00:00 web-1 sshd[4242]: Accepted publickey for alice"
output_contains:
  syslog:
    priority: 38
    facility_name: auth
    severity_name: info
    hostname: web-1
    appname: sshd
    procid: "4242"
    message: Accepted publickey for alice
```

### `parse_cef`

Reads a Common Event Format line. Anything before `CEF:`, such as a syslog header, is
skipped. It stores `version`, the six header fields and the `extensions`.

| Option | Default | Meaning |
|---|---|---|
| `labels` | `true` | Also store a labeled custom field under its label: `cs1Label=Rule cs1=block-outbound` adds `Rule: block-outbound` |

```yaml
steps:
  - type: parse_cef
    field: message
    target: cef
    remove_source: true
input:
  message: "CEF:0|Example Vendor|Edge Firewall|2.1|100|Connection blocked|7|src=198.51.100.7 dst=203.0.113.9 dpt=443 cs1Label=Rule cs1=block-outbound msg=Blocked by rule 12"
output:
  cef:
    version: 0
    device_vendor: Example Vendor
    device_product: Edge Firewall
    device_version: "2.1"
    device_event_class_id: "100"
    name: Connection blocked
    severity: "7"
    extensions:
      src: 198.51.100.7
      dst: 203.0.113.9
      dpt: "443"
      cs1Label: Rule
      cs1: block-outbound
      msg: Blocked by rule 12
      Rule: block-outbound
```

### `parse_leef`

Reads a Log Event Extended Format line, version 1.0 (attributes separated by tabs) or 2.0
(the separator is named in the header). It takes no options of its own.

```yaml
steps:
  - type: parse_leef
    field: message
    target: leef
    remove_source: true
input:
  message: "LEEF:2.0|Example Vendor|Proxy|4.2|blocked|^|src=198.51.100.7^dst=203.0.113.9^usrName=alice^sev=5"
output:
  leef:
    version: "2.0"
    vendor: Example Vendor
    product: Proxy
    product_version: "4.2"
    event_id: blocked
    attributes: {src: 198.51.100.7, dst: 203.0.113.9, usrName: alice, sev: "5"}
```

### `parse_url`

Splits a URL into `scheme`, `domain`, `port`, `username`, `path`, `extension`, `query`,
`params` and `fragment`. `target` is required. A password in the URL is never copied to
the parsed fields; it is still in the source field, so redact or remove that.

```yaml
steps:
  - type: parse_url
    field: url
    target: url_parts
    remove_source: true
input:
  url: "https://alice:secret@app.example.com:8443/reports/q4.pdf?team=payments&tag=a&tag=b#page=2"
output:
  url_parts:
    scheme: https
    domain: app.example.com
    port: 8443
    username: alice
    path: /reports/q4.pdf
    extension: pdf
    query: team=payments&tag=a&tag=b
    params:
      team: payments
      tag: [a, b]
    fragment: page=2
```

At most 100 query parameters are read. A URL longer than 65,536 characters, or text with
a space in it, is not parsed.

### `parse_xml`

Reads an XML document into an object named after the root element. Attributes and child
elements become fields, repeated elements become a list, and namespaces are dropped from
the names.

| Option | Default | Meaning |
|---|---|---|
| `named_data` | `true` | Store `<Data Name="x">v</Data>` as `x: v`, the form Windows event XML uses |
| `max_bytes` | `1048576` | Longer documents are not parsed |
| `max_depth` | `64` | Documents nested deeper are not parsed, up to 200 |

A document with a `DOCTYPE` or an entity declaration is not parsed at all. That is how
entity expansion is ruled out: no entity is ever defined, so none is expanded and nothing
outside the text is read.

```yaml
steps:
  - type: parse_xml
    field: xml
    target: win
    remove_source: true
input:
  xml: "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><Computer>ws-1.example.com</Computer></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='IpAddress'>198.51.100.7</Data></EventData></Event>"
output:
  win:
    Event:
      System: {EventID: "4624", Computer: ws-1.example.com}
      EventData: {TargetUserName: alice, IpAddress: 198.51.100.7}
```

## Protect data

[Redaction](redaction.md) explains when to use which mode. This is the option reference.

### `redact`

Replaces whole field values, or only the text that matches a pattern.

| Option | Default | Meaning |
|---|---|---|
| `fields` | every field | The fields to redact. Required when you give no pattern |
| `patterns` | none | Built-in patterns: `email`, `ipv4`, `credit_card`, `us_ssn`, `aws_access_key`, `jwt`, `bearer_token`, `password` |
| `pattern` | none | Your own regular expression, or a list of them. With a capture group, only group 1 is replaced |
| `mode` | `mask` | `mask`, `remove` or `hmac` |
| `mask` | `[REDACTED]` | The replacement text in mode `mask` |
| `keep_last` | `0` | In mode `mask`, keep this many trailing characters, never more than half the value |
| `key` or `key_env` | | In mode `hmac`, the secret, or the name of the environment variable that holds it. At least 16 bytes |
| `length` | `64` | In mode `hmac`, how many hex characters of the token to keep, 16 to 64 |
| `prefix` | empty | In mode `hmac`, text put in front of the token |

```yaml
steps:
  - type: redact
    patterns: [email, ipv4, credit_card, password]
input:
  message: alice@example.com paid with 4111 1111 1111 1111 from 198.51.100.7
  query: user=alice&password=hunter2
  order: 4111111111111112
output:
  message: "[REDACTED] paid with [REDACTED] from [REDACTED]"
  query: "user=alice&password=[REDACTED]"
  order: 4111111111111112
```

### `hash`

Replaces fields by a digest, or writes one digest of several fields to `target`. The
digest is not keyed. Use it for fingerprints and to shorten long values. To hide a value,
use `redact` with mode `hmac`.

| Option | Default | Meaning |
|---|---|---|
| `fields` | required | The fields to hash |
| `algorithm` | `sha256` | `md5`, `sha1`, `sha256` or `sha512` |
| `target` | none | Write one digest of all the fields here and keep the fields |
| `salt` | empty | Text hashed in front of every value |

```yaml
steps:
  - type: hash
    fields: [host, path]
    target: fingerprint
    algorithm: md5
input: {host: web-1, path: /login}
output: {host: web-1, path: /login, fingerprint: 2e33085cb2c4fd896ad9929d4098bd9e}
```

## Enrich

### `lookup`

Finds the row for a field's value in a [lookup table](lookup-tables.md) and copies the
row's columns into the event. An event without a match is not changed.

| Option | Default | Meaning |
|---|---|---|
| `table` | | The name of a lookup table. The step follows replacements of the table while ingest runs |
| `path` | | A CSV, JSON lines or MMDB file, read once. Not allowed in rules saved through the API |
| `field` | required | The event field that holds the key. For a list, the first element that matches is used |
| `column` | the table's key column | The table column to match |
| `match` | the table's key type | `exact`, `ci` (ignore case) or `cidr` (the most specific network that holds the address) |
| `target` | | The object that receives the row |
| `output` | every column but the key | A list of columns to copy under `target`, or a mapping from column to event field |
| `overwrite` | `false` | Replace fields that the event already has |

Give `table` or `path`, and `target` or a mapping in `output`. Values from CSV and JSON
lines tables are text.

```yaml
tables:
  assets:
    csv: |
      network,owner,env
      198.51.100.0/24,payments,prod
      198.51.100.64/26,payments-db,prod
steps:
  - type: lookup
    table: assets
    field: src
    match: cidr
    target: asset
inputs:
  - {src: 198.51.100.77}
  - {src: 198.51.100.7}
  - {src: 192.0.2.1}
outputs:
  - src: 198.51.100.77
    asset: {owner: payments-db, env: prod}
  - src: 198.51.100.7
    asset: {owner: payments, env: prod}
  - {src: 192.0.2.1}
```

A mapping in `output` sends each column to a field of its own:

```yaml
tables:
  users:
    csv: |
      login,team,manager
      alice,payments,carol
steps:
  - type: lookup
    table: users
    field: user
    match: ci
    output: {team: user_team, manager: escalate_to}
input: {user: ALICE}
output: {user: ALICE, user_team: payments, escalate_to: carol}
```

### `geoip`

Adds the country, city, location and network owner of an IP address from a MaxMind DB
lookup table that you supply. [GeoIP](geoip.md) lists the free databases and explains the
options.

```yaml
tables:
  geo:
    mmdb:
      203.0.113.0/24:
        country: {iso_code: AU, names: {en: Australia}}
        city: {names: {en: Sydney}}
        location: {latitude: -33.87, longitude: 151.21, time_zone: Australia/Sydney}
steps:
  - type: geoip
    table: geo
    field: client_ip
    target: client
inputs:
  - {client_ip: 203.0.113.9}
  - {client_ip: 10.1.2.3}
outputs:
  - client_ip: 203.0.113.9
    client:
      geo:
        country_iso_code: AU
        country_name: Australia
        city_name: Sydney
        location: {lat: -33.87, lon: 151.21}
        timezone: Australia/Sydney
  - {client_ip: 10.1.2.3}
```

### `threat_intel`

Marks events that mention a known bad address, domain, URL or file hash, using the
lookup tables that threat feeds write. [Threat intelligence](threat-intelligence.md)
covers the feeds and every option.

```yaml
tables:
  intel:
    key_type: cidr
    csv: |
      indicator,type,source,first_seen,last_seen,confidence,tags
      198.51.100.23,ip,Example feed,2026-12-01T00:00:00Z,2026-12-20T00:00:00Z,90,"botnet-c2,malware:Emotet"
steps:
  - type: threat_intel
    tables: [intel]
    fields: [dst_ip]
inputs:
  - {dst_ip: 198.51.100.23}
  - {dst_ip: 192.0.2.1}
outputs:
  - dst_ip: 198.51.100.23
    threat:
      indicator:
        value: 198.51.100.23
        type: ip
        source: Example feed
        first_seen: "2026-12-01T00:00:00Z"
        last_seen: "2026-12-20T00:00:00Z"
        confidence: 90
        tags: [botnet-c2, "malware:Emotet"]
        table: intel
        matched_field: dst_ip
        matched_value: 198.51.100.23
  - {dst_ip: 192.0.2.1}
```

### `normalize`

Runs the source type's mapping and stores the result under `ecs`, so that events from
different sources share field names. It takes no options. What it writes depends on the
source type; a source type without a mapping makes it do nothing. This example shows part
of what the `aws:cloudtrail` mapping writes:

```yaml
source_type: aws:cloudtrail
steps:
  - type: normalize
input:
  eventName: ConsoleLogin
  eventSource: signin.amazonaws.com
  sourceIPAddress: 198.51.100.7
  userIdentity: {type: IAMUser, userName: alice}
output_contains:
  eventName: ConsoleLogin
  ecs:
    event: {action: ConsoleLogin}
    user: {name: alice}
    source: {ip: 198.51.100.7}
```

### `lookup_enrich`

An older step that reads a CSV file by `path` once and stores the matching row under
`target`, replacing what was there. It matches exactly, on `column` (the first column by
default). It is kept so that existing rules continue to work. Use `lookup` in new rules:
it also reads named tables, matches networks and follows table updates. Like every step
that reads a file by path, it is refused in rules saved through the API.

```yaml
files:
  owners.csv: |
    host,owner,tier
    web-1,payments,gold
steps:
  - type: lookup_enrich
    path: owners.csv
    field: host
    target: owner
input: {host: web-1}
output:
  host: web-1
  owner: {owner: payments, tier: gold}
```

## Run your own code

### `python`

Calls a Python function with each event. The function returns the event, `None` to drop
it, or a list of events. `function` is `package.module:function`.

A `python` step runs arbitrary code with the permissions of the ingest process, so it is
off by default. `compile_steps` refuses it unless the caller passes `allow_python=True`.
Index rules saved through the API or the UI never get that, whatever the rule says.

> **Note** The ingest pipeline passes `allow_python=True` only for an index rule whose
> `trusted` field is true. Nothing sets that field for a rule saved through the API or
> the web app, and `trailgrep ingest` sets it to false. So a `python` step works only in
> code that builds the rule with `trusted=True`, or that calls `compile_steps` itself,
> as below. Prefer the [transform language](script-language.md), which needs no such
> permission.

```python
# file: trailgrep_docs_steps.py
def add_region_group(event):
    """Called once per event."""
    account = str(event.get("account", ""))
    event["region_group"] = "eu" if account.startswith("1111") else "other"
    return event
```

```python
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

steps = [{"type": "python", "function": "trailgrep_docs_steps:add_region_group"}]
try:
    compile_steps(steps)
except TransformError as error:
    print("refused:", str(error)[:55])

compiled = compile_steps(steps, allow_python=True)
print(apply_steps(compiled, {"account": "111122223333"}, {}))
```

```text
refused: step 1 (python): python steps run arbitrary code and ar
{'account': '111122223333', 'region_group': 'eu'}
```

An exception in your function is not caught by the step. The pipeline counts it, skips
the step for that event and continues.
