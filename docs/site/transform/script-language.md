---
title: The transform language
description: Write a script step that sets, renames and removes fields and drops events with conditions, and know exactly what a script can and cannot do.
order: 3
---

# The transform language

The transform language is a small script language for the `script` step. Use it when one
change depends on another: set a field from two others, choose a value by condition, and
drop the event, all in one place. A script works on one event at a time. It can read and
write that event's fields and call the built-in functions, and nothing else.

## The shortest example

```yaml
steps:
  - type: script
    source: |
      # normalize the user and grade the status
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

The [`script` step](steps.md#script) lists the step's options.

## Statements

| Statement | What it does |
|---|---|
| `field = expression` | Sets a field. A null result leaves the field as it was |
| `del a, b.c` | Removes fields |
| `rename old new` | Moves a value to a new name. `rename old to new` is the same |
| `drop` | Drops the event |
| `drop if expression` | Drops the event when the expression is true |
| `if expression { ... } else if expression { ... } else { ... }` | Runs the first block whose expression is true |
| `# text` | A comment, to the end of the line |

A statement ends at the end of the line or at `;`. An expression continues on the next
line when the line ends with an operator or inside parentheses. Braces are required
around the blocks of an `if`, and the opening brace is on the same line as the condition.

```yaml
steps:
  - type: script
    source: |
      a = 1; b = 2          # two statements on one line
      total = a +
          b
      if total > 2 { size = "big" } else { size = "small" }
input: {}
output: {a: 1, b: 2, total: 3, size: big}
```

Field names are dotted paths, as in every step. A name with other characters goes in
backticks: `` `odd name` ``. A script cannot write to names that start with `_`. The one
exception is an assignment to `_time`, which sets the event time. The value is read as a
time the way [`extract_timestamp`](steps.md#extract-timestamp) reads it, and a value that
is not a time leaves `_time` as it was:

```yaml
steps:
  - type: script
    source: "_time = started_at"
inputs:
  - {started_at: 1797760800, _time: "2026-12-24T00:00:00.000Z"}
  - {started_at: soon, _time: "2026-12-24T00:00:00.000Z"}
outputs:
  - {started_at: 1797760800, _time: "2026-12-20T10:00:00.000Z"}
  - {started_at: soon, _time: "2026-12-24T00:00:00.000Z"}
```

`drop` stops the script. Statements after it do not run for that event:

```yaml
steps:
  - type: script
    source: |
      drop if level == "debug"
      if startswith(path, "/health") { drop }
      kept = true
inputs:
  - {level: debug}
  - {level: info, path: /health/live}
  - {level: info, path: /login}
outputs:
  - null
  - null
  - {level: info, path: /login, kept: true}
```

## Expressions

Expressions are the expressions of the query language. The same syntax is used by the
`set`, `filter`, `drop` and `sample` steps and by the `when` option of every step.

| Element | Syntax |
|---|---|
| Field | A bare name: `status`, `user.name`, `` `odd name` `` |
| Text | Double quotes: `"high"` |
| Number, truth value, null | `200`, `0.5`, `true`, `false`, `null` |
| Arithmetic | `+`, `-`, `*`, `/`, `%` on numbers |
| Comparison | `=` or `==`, `!=`, `<`, `<=`, `>`, `>=` |
| Logic | `and`, `or`, `not`, parentheses |
| Regular expression | `/pattern/flags`, with flags from `i`, `m`, `s`, `x`, or a text |
| Function call | `lower(user)` |

Rules that differ from a general-purpose language:

- A field that the event does not have is null. Arithmetic with null is null, and a
  comparison with null is false. A division by zero is null.
- `+` adds numbers. It does not join text. Use `concat`.
- A field that holds a list gives its first value. `mvcount`, `mvjoin` and `mvindex` see
  the whole list. To move or copy a whole list, use `rename` or the `coalesce` step.
- `name:value` is a search term, as in a query: it is true when the field `name` has that
  value.

```yaml
steps:
  - type: script
    source: |
      joined = concat("x", "y", 1)
      plus = "x" + "y"
      none = missing + 1
      is_one = missing = 1
      half = 7 / 2
      rest = 7 % 3
      tool = match(agent, /curl|wget/i)
      write = in(method, "PUT", "POST", "DELETE")
      first = ips
      count = mvcount(ips)
      all = mvjoin(ips, ",")
input: {agent: Curl/8.4, method: POST, ips: [198.51.100.7, 203.0.113.9]}
output:
  agent: Curl/8.4
  method: POST
  ips: [198.51.100.7, 203.0.113.9]
  joined: xy1
  is_one: false
  half: 3.5
  rest: 1
  tool: true
  write: true
  first: 198.51.100.7
  count: 2
  all: 198.51.100.7,203.0.113.9
```

### Functions

| Group | Functions |
|---|---|
| Choice | `if(c, a, b)`, `case(c1, v1, c2, v2, ..., default)`, `coalesce(a, ...)`, `isnull(x)`, `in(x, a, b, ...)` |
| Text | `lower(s)`, `upper(s)`, `trim(s)`, `len(s)`, `concat(a, ...)`, `substr(s, start, length)`, `split(s, sep)`, `contains(s, sub)`, `startswith(s, p)`, `endswith(s, p)` |
| Regular expressions | `match(s, re)`, `extract(s, re)` (the first capture group), `replace(s, re, repl)`, `replace_first(s, re, repl)` |
| Numbers | `tonumber(x)`, `tostring(x)`, `round(x, n)`, `abs(x)`, `floor(x)`, `ceil(x)` |
| Encoding and hashes | `urlencode(s)`, `urldecode(s)`, `base64_decode(s)`, `json_extract(s, "a.b")`, `sha256(s)`, `md5(s)`, `entropy(s)` |
| Lists | `mvcount(f)`, `mvjoin(f, sep)`, `mvindex(f, i)` |
| Network | `cidrmatch(cidr, ip)`, `is_private_ip(ip)` |
| Time | `now()`, `strftime(t, format)`, `time_bucket(t, "5m")`, `to_epoch(t)` |

```yaml
steps:
  - type: script
    source: |
      kind = case(status >= 500, "server", status >= 400, "client", "ok")
      internal = is_private_ip(src) or cidrmatch("198.51.100.0/24", src)
      host = extract(url, "^https?://([^/:]+)")
      words = split(tags, ",")
      short = substr(sha256(user), 0, 12)
      day = strftime(seen, "%Y-%m-%d")
      bucket = time_bucket(seen, "5m")
input:
  status: 404
  src: 198.51.100.7
  url: https://app.example.com/login
  tags: a,b,c
  user: alice
  seen: "2026-12-20T10:03:20.000Z"
output:
  status: 404
  src: 198.51.100.7
  url: https://app.example.com/login
  tags: a,b,c
  user: alice
  seen: "2026-12-20T10:03:20.000Z"
  kind: client
  internal: true
  host: app.example.com
  words: [a, b, c]
  short: 2bd806c97f0e
  day: "2026-12-20"
  bucket: "2026-12-20T10:00:00Z"
```

Query features that need a running query are refused in a transform: `$name` bindings,
subqueries and `lookuptable(...)` sets. Use the [`lookup` step](steps.md#lookup) instead.

## What a script cannot do

The language has no loops, no function definitions, no imports, no indexing and no
attribute access. A dotted name is a field of the event and nothing else. The only things
a script can call are the functions in the table above. There is no way to name a Python
object, a file, the network or the environment.

These are refused when the index rule is saved. Each error gives the line and column:

```yaml
steps:
  - type: script
    source: "import os"
error: "step 1 (script): line 1, column 8: expected `=` after the field name import, found `os`"
```

```yaml
steps:
  - type: script
    source: "x = open(path)"
error: "step 1 (script): line 1, column 5: unknown function `open`"
```

```yaml
steps:
  - type: script
    source: 'x = "".__class__'
error: "step 1 (script): line 1, column 7: unexpected character `.`"
```

```yaml
steps:
  - type: script
    source: "x = items[0]"
error: "step 1 (script): line 1, column 10: unexpected character `[`"
```

```yaml
steps:
  - type: script
    source: '_index = "other"'
error: "step 1 (script): line 1, column 1: _index: names starting with _ are reserved (a script may only assign to _time)"
```

A word such as `import` or `for` is not special. `for = 1` sets a field named `for`, and
`x = os.environ` reads the field `environ` inside the field `os` of the event, which is
null unless the event has it.

## Limits

Without loops, each statement runs at most once per event, so the work a script does is
bounded by its length. These limits apply on top of that:

| Limit | Value | When it is checked |
|---|---|---|
| Script size | 16,384 bytes | When the rule is saved |
| Statements | 1,000 | When the rule is saved |
| Nested `if` blocks | 16 deep | When the rule is saved |
| Expression length | 8,192 characters | When the rule is saved |
| Time per event | `max_ms`, 50 ms by default | Between statements |
| One value a script writes | 1,048,576 bytes | When it is written |
| Everything a script writes to one event | 4,194,304 bytes | When it is written |

When a script goes over a time or size limit for an event, every change it made to that
event is undone. The event continues unchanged, or is dropped when the step has
`on_error: drop`. With `error_field`, the reason is written to the kept event:

```yaml
steps:
  - type: script
    error_field: script_error
    source: |
      a = "xxxxxxxxxxxxxxxx"
      b = replace(a, "x", a)          # 256 characters
      c = replace(b, "x", "xxxxx")    # 1,280 characters
      d = replace(c, "x", c)          # 1,638,400 characters
      done = true
input: {keep: 1}
output: {keep: 1, script_error: a value written to d is larger than 1048576 bytes}
```

A function does not make a text longer than `TRAILGREP_QUERY_MAX_VALUE_CHARS`
(1,048,576 characters unless it is set) and gives null in its place. A search reads the
null. A script stops, as above, at an assignment that is left without a value because
of it. An expression that has an answer for the null, such as `coalesce(..., "none")`,
is written as usual.

What the limits do not cover:

- The time budget is checked between statements. One function call is not interrupted.
  A regular expression that you write in `match`, `extract` or `replace` can backtrack
  for a long time on text built for that, and the budget does not stop it. Keep such
  patterns simple and anchored; see [Performance](performance.md).
- An expression whose result could be larger than 64 MiB for the event at hand is not
  evaluated at all, and the assignment is skipped like a null result. The estimate is an
  upper bound, so `replace` with a field as the replacement can be skipped on a very
  large event even when the real result would be small.

## Errors

A script that cannot be compiled is refused with the position of the mistake. Lines and
columns start at 1.

```yaml
steps:
  - type: script
    source: |
      user = lower(actor)
      if status >= 500
          severity = "high"
error: "step 1 (script): line 2, column 17: expected `{` after the condition, found the end of the line"
```

```yaml
steps:
  - type: script
    source: "a = 1 b = 2"
error: "step 1 (script): line 1, column 7: expected an operator or the end of the expression, found `b`"
```

A statement that fails for one event does not stop the script. An expression that cannot
be evaluated gives null, and the assignment is skipped.
