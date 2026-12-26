---
title: Performance
description: See what each transform step costs per event, how the numbers were measured, and how to keep parse patterns fast on text that an attacker controls.
order: 8
---

# Performance

Every step in an index rule runs once per event, so the cost of a step is paid for every
event the rule ingests. This page gives the measured cost of each step type, so that you
can see which steps matter for your ingest rate and which do not. It also shows what a
single event can cost when its text is written to make a pattern slow.

## How the numbers were measured

The numbers come from `tests/enrich/test_enrich_bench.py`. Run it yourself to get the
numbers for your machine:

```bash
TRAILGREP_BENCH_OUT=/tmp/bench.json /usr/bin/python3 -m pytest tests/enrich/test_enrich_bench.py -s
```

- Machine: Apple M4 Pro, 14 cores, 48 GB of memory, macOS 15.8.2. Python is CPython
  3.9.6 for arm64. Measured on 2026-12-24.
- One process, one thread. These are per-core numbers.
- Each step is compiled once and then called on fresh copies of one test event for at
  least 0.12 seconds. The event is a cloud audit record with 26 text values, among them a
  web access line, a syslog line, a CEF line, a URL and a small XML document.
- The time to copy the event is not in a step's number. It is listed at the end of the
  table for comparison.
- Only the step is measured. Reading, decompressing and decoding a file, and writing
  events to the index, cost more than most steps and are not in these numbers. A step's
  cost adds to them.

The numbers vary by about 10 percent between runs. Read them as orders of magnitude.

## Cost of each step

| Step | Events per second | Microseconds per event |
|---|---|---|
| `add_field` | 5,510,000 | 0.2 |
| `add_metadata` | 3,750,000 | 0.3 |
| `rename` | 802,000 | 1.2 |
| `drop_fields` | 2,140,000 | 0.5 |
| `extract_timestamp` | 3,760,000 | 0.3 |
| `unroll_array`, 3 elements | 148,000 | 6.8 |
| `flatten` | 360,000 | 2.8 |
| `truncate` | 1,140,000 | 0.9 |
| `coalesce` | 1,260,000 | 0.8 |
| `convert` | 771,000 | 1.3 |
| `lowercase` | 1,350,000 | 0.7 |
| `set` | 483,000 | 2.1 |
| `filter` | 587,000 | 1.7 |
| `drop` | 1,490,000 | 0.7 |
| `when` on an `add_field` step | 1,450,000 | 0.7 |
| `sample` with a key | 1,460,000 | 0.7 |
| `dedupe` | 802,000 | 1.2 |
| `script`, 5 statements | 132,000 | 7.6 |
| `parse_json_fields` | 621,000 | 1.6 |
| `parse_kv`, 6 pairs | 118,000 | 8.5 |
| `parse_regex`, 3 groups | 611,000 | 1.6 |
| `parse_grok`, `%{COMBINEDAPACHELOG}` | 159,000 | 6.3 |
| `parse_csv`, 5 columns | 422,000 | 2.4 |
| `parse_syslog` | 93,900 | 10.7 |
| `parse_cef` | 77,800 | 12.9 |
| `parse_leef` | 157,000 | 6.4 |
| `parse_url` | 129,000 | 7.8 |
| `parse_xml` | 111,000 | 9.0 |
| `redact`, 2 fields, mode `mask` | 915,000 | 1.1 |
| `redact`, 2 fields, mode `hmac` | 311,000 | 3.2 |
| `redact`, 2 built-in patterns in 1 field | 143,000 | 7.0 |
| `redact`, 8 built-in patterns in every field | 6,980 | 143.3 |
| `hash` | 1,340,000 | 0.7 |
| `lookup`, exact match, table of 50,000 rows | 499,000 | 2.0 |
| `lookup`, `cidr` match, table of 20,000 networks | 310,000 | 3.2 |
| `geoip`, address in the cache | 380,000 | 2.6 |
| `geoip`, cache off | 49,400 | 20.2 |
| `threat_intel`, 2 fields, table of 100,000 indicators | 183,000 | 5.5 |
| Copying the test event, for comparison | 55,400 | 18.1 |

`uppercase` is the same code as `lowercase`. `normalize`, `lookup_enrich` and `python` are
not in the table: `normalize` and `python` cost whatever the source type's mapping or
your function costs, and `lookup_enrich` is one dictionary lookup.

[GeoIP](geoip.md#cost-per-event) breaks the cost of a `geoip` step down further.

## What the numbers mean for you

- Steps that touch a few named fields cost about a microsecond. A rule can have many of
  them before they add up to the cost of copying the event once.
- Parse steps cost 2 to 13 microseconds for a line of ordinary length. One parse step per
  event is normal. Avoid parsing the same text twice with two steps when one pattern can
  do it.
- Redaction with patterns over the whole event is the expensive case: every pattern runs
  over every text value. In the measurement that is 8 patterns over 26 values, 143
  microseconds. Name the `fields` that can hold the data, and list only the patterns you
  need. With 2 patterns on 1 field, the cost is 7 microseconds.
- The size of a lookup table does not change the cost of a lookup. It changes the memory
  the table takes and the time to load it.
- A `script` costs about as much as the steps it replaces. Five statements cost 7.6
  microseconds.

## Regular expressions and hostile input

Log text is written by whatever is being logged, and part of it is often chosen by an
attacker: a URL, a user agent, a user name. `parse_regex`, `parse_grok` and your own
`redact` patterns use Python's `re` engine, which backtracks. When a pattern can start
matching at many positions and fails late at each of them, the time grows with the
square of the length of the text.

These are single events, measured by the same benchmark:

| Step and text | Time for one event |
|---|---|
| `parse_grok` with `%{NOTSPACE:x} end`, 8,192 dashes | 225.6 milliseconds |
| `parse_grok` with `%{URIPATHPARAM:x} end`, 8,192 slashes | 768.6 milliseconds |
| `parse_regex` with `(?P<w>\w+) end`, 8,192 letters | 248.8 milliseconds |
| `parse_grok` with `^%{NOTSPACE:x} end`, 8,192 dashes | 74.9 microseconds |
| `parse_grok` with `%{COMBINEDAPACHELOG}`, 8,192 characters of `a.a.a.` | 719.2 microseconds |
| `parse_grok` with `%{NOTSPACE:x} end`, 1,000,000 dashes | 0.4 microseconds, not parsed |
| `redact` with all 8 built-in patterns, 100,000 characters of `a@a.` | 18.1 milliseconds |
| `redact` with all 8 built-in patterns, 100,000 digits and spaces | 8.6 milliseconds |

The first three rows are the problem. A pattern that begins with a token that matches
almost anything, and that is followed by text that is not there, is tried from every
position. At the default limit of 8,192 characters, one such event costs a quarter of a
second or more, which is the cost of tens of thousands of ordinary events.

What Trailgrep does about it:

- `parse_regex` and `parse_grok` leave text longer than `max_chars` unparsed. The default
  is 8,192 characters. This bounds the worst case; it does not remove it. Raise the limit
  only for patterns that you have anchored.
- The built-in grok patterns `WORD`, `INT`, `POSINT`, `NUMBER`, `HOSTNAME`,
  `EMAILADDRESS` and `URI` match only where such a token can begin, so a long run of
  letters, digits or dotted names is tried once and not from every position in it. The
  whole-line patterns are tested to take time in proportion to the text.
- The built-in `redact` patterns take time in proportion to the text. A test runs them
  on 31 kinds of repeated text and compares the time for 50,000 and 400,000 characters.
- `parse_kv`, `parse_csv`, `parse_syslog`, `parse_cef`, `parse_leef`, `parse_url`,
  `parse_xml` and `parse_json_fields` take time in proportion to the text. A test
  compares the time for 30,000 and 240,000 characters of 24 kinds of repeated text.

What you can do:

- Start a pattern for a whole line with `^`. The fourth row is the first row with `^` in
  front: 3,000 times faster on the same text, because the pattern is tried once.
- Begin a pattern with something specific, such as a timestamp, an address or a fixed
  word, and not with `NOTSPACE`, `DATA`, `GREEDYDATA`, `URIPATH` or `.*`.
- Avoid a repeated group that contains a repetition, such as `(\w+\s?)+`. On some text
  it takes time that doubles with every added character, and `max_chars` is then no
  protection at all.
- Use a `when` condition to run an expensive parse step only on the events that need it.

What is not covered:

- Your own patterns in `redact`, and the regular expressions that you pass to `match`,
  `extract` and `replace` in expressions, have no length limit.
- A regular expression cannot be interrupted once it runs. The time budget of a `script`
  step is checked between statements, not inside a function call.

## Memory

- A CSV or JSON lines lookup table is held as rows in memory, in every ingest process
  that uses it. A MaxMind DB is held as the bytes of the file.
- `dedupe` remembers up to `max_keys` values, 100,000 by default, at 16 bytes of key each
  plus the bookkeeping of the dictionary.
- The `geoip` cache holds results for 10,000 addresses by default.
- A `script` may write at most 1 MiB per value and 4 MiB per event. A `set` step does not
  store a result larger than 1,048,576 characters.
