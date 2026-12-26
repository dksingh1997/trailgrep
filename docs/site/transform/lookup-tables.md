---
title: Lookup tables
description: Keep reference data such as asset owners, user directories and IP ranges in lookup tables, and match events against them at ingest and in queries.
order: 4
---

# Lookup tables

A lookup table is reference data that events are matched against: who owns a network,
which team a user is on, which addresses are on a blocklist. Use a table when the context
lives outside the logs and changes on its own schedule. At ingest, the `lookup`, `geoip`
and `threat_intel` steps copy matching rows into events. In a query, the `lookup` stage
and `lookuptable("name")` use the same tables.

## The shortest example

This creates a table from CSV text, keyed by network, and looks up two addresses. The
most specific network that holds the address wins.

```python
from trailgrep.enrich.tables import LookupTableStore

store = LookupTableStore("lookups")
info = store.put(
    "assets",
    b"network,owner,env\n198.51.100.0/24,payments,prod\n198.51.100.64/26,payments-db,prod\n",
    key_column="network",
    key_type="cidr",
    description="Who owns which network",
)
print(info.name, info.kind, info.rows, info.columns, info.key_column, info.key_type)

table = store.get("assets")
print(table.lookup("198.51.100.77"))
print(table.lookup("198.51.100.7"))
print(table.lookup("192.0.2.1"))
```

```text
assets csv 2 ['network', 'owner', 'env'] network cidr
{'network': '198.51.100.64/26', 'owner': 'payments-db', 'env': 'prod'}
{'network': '198.51.100.0/24', 'owner': 'payments', 'env': 'prod'}
None
```

A `lookup` step then adds the owner to every event while it is ingested:

```yaml
tables:
  assets:
    key_type: cidr
    csv: |
      network,owner,env
      198.51.100.0/24,payments,prod
      198.51.100.64/26,payments-db,prod
steps:
  - type: lookup
    table: assets
    field: src
    target: asset
input: {src: 198.51.100.77, action: deny}
output:
  src: 198.51.100.77
  action: deny
  asset: {owner: payments-db, env: prod}
```

## Kinds of table

| Kind | File | Rows |
|---|---|---|
| `csv` | A header row, then one row per line | Every value is text. Empty cells are left out of the row |
| `jsonl` | One JSON object per line | Every value is text. A nested object becomes dotted column names, such as `contact.email` |
| `mmdb` | A MaxMind DB file | Keyed by network. Records keep their structure. See [GeoIP](geoip.md) |

The kind is worked out from the content when you do not give it. A file can be at most
200 MB by default. A table is loaded into memory when it is first used, so its size
counts against the memory of the ingest process.

## Key types

The key column is the column that `lookup` matches. It is the first column unless you
name another with `key_column`.

| Key type | Matches |
|---|---|
| `exact` | The same text. This is the default |
| `ci` | The same text, ignoring case |
| `cidr` | The key column holds IP addresses or networks, IPv4 or IPv6. An address matches the most specific network that holds it. Keys that are not addresses, such as domain names or file hashes, match as text, ignoring case |

When a key occurs in more than one row, the first row wins.

```python
from trailgrep.enrich.tables import LookupTableStore

store = LookupTableStore("lookups")
store.put(
    "users",
    b'{"login": "alice", "team": "payments", "contact": {"email": "alice@example.com"}}\n'
    b'{"login": "bob", "team": "search"}\n',
    key_type="ci",
)
print(store.info("users").columns)
print(store.get("users").lookup("ALICE"))
```

```text
['login', 'team', 'contact.email']
{'login': 'alice', 'team': 'payments', 'contact.email': 'alice@example.com'}
```

## Where tables are kept

A `LookupTableStore` keeps tables in a directory, one folder per table, with the file you
uploaded and a `meta.json` that describes it. The server keeps its tables in the
`lookups` folder of the data directory. Steps read from the same place by default:
`$TRAILGREP_LOOKUP_DIR` when it is set, otherwise `$TRAILGREP_DATA_DIR/lookups`, otherwise
`./trailgrep-data/lookups`.

Because a store is only files, the directory can be a local disk, a network mount or a
folder that you sync from object storage.

## Manage tables

| Call | What it does |
|---|---|
| `store.put(name, file, kind, key_column, key_type, description)` | Creates or replaces a table. `file` is a path, bytes or an open binary file. Options that you leave out keep their current values when the table exists |
| `store.get(name)` | Returns the table, with `lookup(key)` and `rows()` |
| `store.info(name)` | Returns the metadata: `name`, `kind`, `columns`, `rows`, `size`, `checksum` (SHA-256), `updated`, `key_column`, `key_type`, `version`, `description` |
| `store.list()` | Returns the metadata of every table, sorted by name |
| `store.exists(name)` | Says whether the table exists |
| `store.delete(name)` | Removes the table. Returns whether there was one |

A table name is 1 to 64 letters, digits, `_` or `-`, and starts with a letter or digit.

```python
from trailgrep.enrich.tables import LookupTableError, LookupTableStore

store = LookupTableStore("lookups")
store.put("assets", b"network,owner\n198.51.100.0/24,payments\n", key_type="cidr")
print([(item.name, item.rows, item.key_type) for item in store.list()])
print(list(store.get("assets").rows()))
try:
    store.put("assets", b"")
except LookupTableError as error:
    print("refused:", error)
print(store.info("assets").rows)
print(store.delete("assets"), store.exists("assets"))
```

```text
[('assets', 1, 'cidr')]
[{'network': '198.51.100.0/24', 'owner': 'payments'}]
refused: lookup table assets: the file is empty
1
True False
```

The server also manages lookup tables through its API (`/v1/lookup-tables`) and keeps
them in the same folder. That API is not covered on this page and the examples here were
not run against it.

### Replacing a table

Replacing a table is atomic. The new file is written beside the old one and checked, and
then the metadata is switched with one rename. A reader gets the old table or the new
one, never a mixture. A file that cannot be read as a table is refused and the existing
table stays as it was, as the example above shows.

A step that names a table with `table` follows replacements while ingest runs. It asks
the store at most once every 30 seconds, so a new version is in use within about 30
seconds. If the table is deleted or the new file becomes unreadable, the step continues
with the last version it loaded. A step that names a file with `path` reads it once,
when the index rule is compiled.

## Use a table at ingest

| Step | Table it needs |
|---|---|
| [`lookup`](steps.md#lookup) | Any table |
| [`geoip`](geoip.md) | An `mmdb` table, or a `csv` or `jsonl` table with key type `cidr` |
| [`threat_intel`](threat-intelligence.md) | A `csv` or `jsonl` table of indicators, such as the ones threat feeds write |

A step checks its table when the index rule is saved. A missing table, a missing column
and a table of the wrong kind are reported then, with the folder the tables are read
from:

```yaml
steps:
  - type: lookup
    table: assets
    field: src
    target: asset
    output: [owner, cost_center]
tables:
  assets:
    csv: |
      network,owner
      198.51.100.0/24,payments
error: "step 1 (lookup): 'output': the table has no column 'cost_center' (it has: network, owner)"
```

## Use a table in a query

The `lookup` stage adds columns from a table to each result row. Here `network` is the
table's column, `src` is the event's field, and `output` picks the columns to add:

```query
* | lookup assets network as src output owner, env
```

`lookuptable("name")` turns a table into rows that you can join with. An inner join
keeps only the events that have a row in the table:

```query
* | join type=inner lookuptable("assets") on src = network
```

A table with key type `cidr` matches addresses inside its networks in both forms. This
program runs the two queries over two events with the query engine:

```python
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.query.parser import parse
from trailgrep.query.stages import run_stages

store = LookupTableStore("lookups")
store.put("assets", b"network,owner,env\n198.51.100.0/24,payments,prod\n", key_type="cidr")
events = [{"src": "198.51.100.7", "user": "alice"}, {"src": "192.0.2.1", "user": "bob"}]

for query in (
    "* | lookup assets network as src output owner, env",
    '* | join type=inner lookuptable("assets") on src = network',
):
    result = run_stages([dict(event) for event in events], parse(query).stages, store.lookups())
    print(query)
    for event in result.events:
        print("  ", event)
```

```text
* | lookup assets network as src output owner, env
   {'src': '198.51.100.7', 'user': 'alice', 'owner': 'payments', 'env': 'prod'}
   {'src': '192.0.2.1', 'user': 'bob'}
* | join type=inner lookuptable("assets") on src = network
   {'src': '198.51.100.7', 'user': 'alice', 'owner': 'payments', 'env': 'prod'}
```

## Limits

- Values in `csv` and `jsonl` tables are text. Convert after the lookup when you need a
  number.
- A table is held in memory as a whole: `csv` and `jsonl` tables as rows, an `mmdb`
  table as the bytes of the file. No table is read from disk row by row.
- One key gives one row. A table cannot return several rows for one key at ingest.
- Changes reach running ingest within about 30 seconds, not at once.
