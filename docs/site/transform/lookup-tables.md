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
uploaded and a `meta.json` that describes it. Beside the folders there is one empty file,
`.lock`, which a program locks while it changes a table. The server keeps its tables in the
`lookups` folder of the data directory. Steps read from the same place by default:
`$TRAILGREP_LOOKUP_DIR` when it is set, otherwise `$TRAILGREP_DATA_DIR/lookups`, otherwise
`./trailgrep-data/lookups`.

Because a store is only files, the directory can be a local disk, a network mount or a
folder that you sync from object storage. Programs that write to the same directory
must be able to lock a file in it. On a mount that has no file locks, a write is refused
with a message that says so; reading needs no lock. On a system that has no file locks at
all, such as Windows, writers take turns only inside one program. Let only one program
at a time write to the directory there.

## Manage tables

| Call | What it does |
|---|---|
| `store.put(name, file, kind, key_column, key_type, description)` | Creates or replaces a table. `file` is a path, bytes or an open binary file. Options that you leave out keep their current values when the table exists |
| `store.update(name, key_column, key_type, description)` | Changes options of a table and leaves its content. Options that you leave out keep their values |
| `store.get(name)` | Returns the table, with `lookup(key)` and `rows()` |
| `store.open(name)` | Returns the metadata and the uploaded file, open for reading. The two are of one version, and the file stays readable when the table is replaced or deleted afterwards. Close the file when you are done |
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

Any number of threads and programs can read and write the same directory at the same
time.

- Writers take turns. A `put`, an `update` and a `delete` each hold the lock of the
  directory while they switch a table. The upload is copied and checked before that,
  so a large file keeps nobody waiting. The options that a `put` keeps are those of the
  table it replaces when its turn comes.
- A writer does not wait for its turn without end. If the lock is not free within
  `TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS`, the call raises `LookupTableBusy`. Nothing was
  changed and nothing is left behind, so make the same call again. The default is 30
  seconds. You can set it from 0, which means not to wait at all, to 3600. A program
  reads the setting once, when it starts. The lock is held only for the switch, which
  takes a moment, so a writer that runs out of time has met one that is stuck or a
  directory that answers very slowly.
- Readers do not wait for writers and never fail because a table is being replaced. If
  a table is replaced several times while a reader is opening it, the reader reads the
  newest version.
- A reader of a table that is deleted at that moment gets `no lookup table named ...`.
- The file of the version before the current one stays on disk. Putting the content
  that a table already has keeps it too.
- A `delete` leaves an upload to the same table that is still under way alone. When
  that upload finishes, the table exists again with the new content.
- The copy of an upload that a writer left behind when it died is removed by the next
  writer of that table. A writer that is alive holds a lock on its copy, so it is
  never taken for dead, however slow it is. Writers inside one program know each
  other's copies without that lock. A copy that nobody holds a lock on is
  removed when it was last written more than `TRAILGREP_LOOKUP_WRITER_SILENT_SECONDS`
  ago. The default is 3600 seconds. You can set it from 60 to 2592000, which is 30
  days. A program reads the setting once, when it starts. The time decides only for a
  writer that holds no lock on its copy, which is a server of an earlier release
  during an upgrade. While such a server writes to the directory, do not set the time
  below what it needs to check its largest table.
- A writer that makes its new content from the table it read (rows added to it, a feed
  merged into it) passes `replaces`, the `version` of the table it read, or `None` when
  there was none: `store.put(name, file, replaces=version)`. If another writer has
  replaced the table in the meantime, the `put` raises `LookupTableChanged` and changes
  nothing. Read the table again and make the change from what is there now. A threat
  feed refresh does this, so it does not write over rows that were added while the feed
  was being fetched.

If someone removes a table's file by hand, the next read fails at once with
`lookup table ...: its data file is missing`. Upload the table again to repair it.

`store.path(name)` returns where the file of the current version is. Use it to show the
place. To read the file, use `store.open(name)`: after two replacements or a delete the
file at that path is gone.

The server's API takes one more lock above this one. Every change of a table through
`/v1/lookup-tables` first takes the gate of that table, a lock file in `.gates` of the
same directory (see [Running more than one process](../operations/running-more-than-one.md)),
and then calls the store, which takes `.lock` for the moment of the switch. The gate is
always taken first, and the store never asks for a gate, so the two cannot block each
other. A threat feed and a program of your own that uses the store take only `.lock`.
Readers take neither lock.

A request to the API that does not get `.lock` in time is answered with 503
`lookup_table_busy`, as one that does not get its gate in time is: nothing was changed,
so send it again. A threat feed that does not get it in time has failed that refresh
with the reason, its table is as it was, and it is fetched again in the next round.

The server keeps the key column, the key type and the description of a table in two
places. Its own record of the table holds them for the API and for queries. The
table's folder holds them for the steps that run at ingest. The server keeps the two
equal:

- A change of these options through the API writes the folder first and the record
  after it. If the record cannot be written, the request is answered with 409
  `lookup_table_changed` and the folder gets the options of the record back.
- If a server stops between the two, or a program of your own changes the options
  with `store.update` or `store.put`, the record takes the options of the folder the
  next time the server looks at the table files. It looks when it starts, every 60
  seconds, and after each refresh of a threat feed. A threat feed writes its own
  three options at every refresh, so options that you set on a feed's table through
  the API last until the feed is refreshed.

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
