---
title: Formats and compression
description: Choose the file format and compression for an index rule, and know what Trailgrep does with a record it cannot parse.
order: 30
---

# Formats and compression

The format says how records are cut out of a file. The compression says how the file was
packed. Every source type in the catalog sets both, so you choose them only for a custom
source or for a file layout that differs from the vendor's default. Both are fields of an
[index rule](index-rules.md).

## The shortest example

Leave both fields out, or set them to `auto`, and Trailgrep looks at the first bytes of each
object:

```json
{
  "name": "App audit files",
  "source_type": "custom:json",
  "index": "app-audit",
  "storage_account_id": "sa_01ma9n5cg0v4sxxm1635hh3vj2",
  "prefix": "app/",
  "format": "auto",
  "compression": "auto"
}
```

## Formats

The examples in this table were run through the parser. The right column is what came
out.

| `format` | A file looks like | Records |
|---|---|---|
| `jsonl` | One JSON object per line. Blank lines are ignored | `{"a":1}` and `{"a":2}` on two lines give two records |
| `json_array` | One top-level array of objects: `[{"a":1},{"a":2}]` | Two records, read element by element |
| `json_concat` | JSON objects one after another, on one line or pretty-printed: `{"a":1}{"a":2}` | Two records |
| `cloudtrail` | `{"Records":[{...},{...}]}`, one or more such wrappers | One record per element of `Records`. Objects that are not wrapped pass through as they are |
| `csv` | Comma-separated values. The first row names the fields | One record per row. Every value stays text |
| `text` | Lines of text | One record per non-empty line: `{"message": "<the line>"}` |
| `parquet` | An Apache Parquet file | One record per row |
| `auto` | Any of the above | See below |

All parsers read the file in chunks, so memory use does not grow with the file.

### How `auto` chooses

`auto` reads the first 64 KiB of the object after decompression and decides once for the
whole object:

1. The bytes start with `PAR1`, or the key ends in `.parquet`: `parquet`.
2. The key ends in `.csv`, with or without a compression suffix: `csv`.
3. The text opens with `[` followed by an object: `json_array`.
4. The text opens with `{"Records": [`: `cloudtrail`.
5. The first line is a complete JSON object: `jsonl`.
6. The text opens with `{` but the first line is not a complete object: `json_concat`.
7. Anything else: `text`.

An array whose first element is not an object, such as `[1, 2, {"a":1}]`, is read as
text. Set the format by hand when `auto` picks the wrong one; the
[preview](index-rules.md) shows what was chosen.

### Wrapped records

Some vendors wrap their events in an outer object, as CloudTrail does with `Records`. A
source type can name the wrapper keys to open, and it can supply its own line parser for
a text format such as an access log. Both belong to the source type, not to the index
rule. See [Custom sources](custom-sources.md).

## Compression

| `compression` | Meaning |
|---|---|
| `none` | The object is read as it is |
| `gzip` | Gzip, including files made of several gzip members |
| `zstd` | Zstandard |
| `auto` | Gzip when the object starts with the bytes `1f 8b`, Zstandard when it starts with `28 b5 2f fd`, otherwise none |

`auto` looks at the bytes, not at the file name, so a `.gz` file that is not compressed
is still read correctly.

## Records that cannot be parsed

A record that cannot be parsed is counted and skipped. It never stops the file. The
count is `bad_records` in the preview, in the backfill progress and in the file state
(see [Replay and exactly-once](replay.md)). The last such records of a connection are
kept with the reason, the line and the start of each one; see
[Rejected records](rejected-records.md).

| Format | What counts as a bad record |
|---|---|
| `jsonl` | A line that is not a JSON object |
| `json_array`, `json_concat`, `cloudtrail` | A value that is not an object, or damaged JSON between two records |
| `csv` | A row with more cells than the header. A row with fewer cells leaves the missing fields out |
| Any JSON format | A single record larger than 64 MiB |
| Any JSON format | A record nested more than 128 levels deep |

Depth counts objects and arrays: `{"a": [1]}` is two levels deep. The limit is the same
on every Python version. `TRAILGREP_JSON_MAX_DEPTH` sets another one, from 8 to 512; a
value outside that range is brought into it. The same limit holds for the events of
[HTTP push](http-push.md), the Splunk HEC and Elasticsearch bulk endpoints, the records
of a stream, and JSON text that a transform step parses.

A record that is too deep is skipped alone when it nests no more than 512 levels: the
records beside it are read, also when they are on the same line. A deeper one is
handled like damaged JSON, and reading resumes on the next line.

A file that opens with a JSON array is read to its end, not to the `]` that closes the
array. What follows is read the same way: another array (the pages of an API saved one
after another, or a second file appended to the first), objects on lines of their own,
or text that is neither, which is counted as bad records. A file is never marked done
while a part of it was neither ingested nor counted.

Three more rules apply to every format:

- `NaN` and `Infinity` are not JSON. They are stored as `null`. So is a number too
  large for a 64-bit float, such as `1e999`: it would read as infinity. A whole number
  beyond the largest float (more than 309 digits, say) is stored as `null` as well, in
  a file and in an event that is pushed: no sum or average could use it.
- A field of the source whose name starts with `_` is renamed with the prefix `src`, so
  `_raw` becomes `src_raw`. Names that start with `_` are reserved for Trailgrep.
- A file that ends in the middle of a compressed stream is an error for that object, not
  a bad record. The object is marked `failed` and tried again. See
  [Troubleshooting](troubleshooting.md).

## Limits

- Zstandard needs the `zstandard` Python package and Parquet needs `pyarrow`. Neither is
  installed with the server. Without the package, an object in that format fails with a
  message that names the package. This was verified for the failure; reading real
  Zstandard and Parquet files was not run here.
- CSV values stay text. Use a `convert` [transform step](../transform/steps.md) to make
  numbers.
- One format applies to one index rule. For a prefix with mixed formats use `auto`, or
  one rule per format with a key pattern.
- XML and binary formats other than Parquet are not read. Parse XML that arrives inside
  a text field with the `parse_xml` step.
