---
title: Search engines
description: Choose which search engine stores and searches the events, know the contract every engine provider follows, plug in a provider of your own, and see what is still tuned to Quickwit.
order: 6
---

# Search engines

Trailgrep keeps events in a search engine and asks it to search them. Which engine
that is, is a setting. Trailgrep's built-in engine (`chunk`) is the default and needs no
engine process. Quickwit is the second engine. It is kept for now as the reference the
benchmarks compare the built-in engine with, and as a stand-in for a deployment that
wants a separate search service. A provider of your own can be named without changing
Trailgrep. This page says where the line between Trailgrep and the engine runs, what an
engine must do, how to select one, and, plainly, what outside that line is still tuned
to Quickwit.

## The shortest example

Name the engine and, when it is not at the usual address, where it listens:

```bash
export TRAILGREP_ENGINE=quickwit
export TRAILGREP_ENGINE_URL=http://127.0.0.1:7280
trailgrep config show
```

The first lines of the output, with the data directory and the columns shortened:

```text
SETTING                          VALUE                                FROM
data_dir                         /var/lib/trailgrep                   default
engine                           quickwit                             TRAILGREP_ENGINE
engine_url                       http://127.0.0.1:7280                TRAILGREP_ENGINE_URL
engine_index_prefix              trailgrep-                           default
```

With neither variable set the engine is the built-in one, and its indexes are in the
folder `chunks` in the data directory. A name Trailgrep does not know stops the start
with one line:

```text
Trailgrep cannot start. engine (TRAILGREP_ENGINE) is not usable ('elasticsearch'): unknown search engine provider 'elasticsearch'. Known providers: chunk, quickwit. A provider of your own is written as package.module:Class.
```

## The boundary

Everything that knows which engine is in use lives in one package,
`src/trailgrep/engine`:

| File | What it holds |
|---|---|
| `contract.py` | What any engine must do (`Engine`), the one error it raises (`EngineError`), how indexes are named, and what an index can answer on its own (`IndexCaps`) |
| `registry.py` | The providers by name and `open_engine`, which picks one from the settings |
| `chunk/` | The built-in engine, which is part of Trailgrep and keeps its indexes in a folder or in a bucket. It is imported only when it is selected |
| `quickwit.py` | The Quickwit provider |
| `fake.py` | The in-memory engine the tests use |

The rest of Trailgrep gets its engine in one way and then uses only the methods of
the contract:

```python
from trailgrep.engine import open_engine

engine = open_engine(config["engine"], config["engine_url"])
```

Two tests keep the line where it is. `tests/engine/test_engine_boundary.py` fails when
a module outside the package imports a provider module or names a provider class, and
it compares every engine, method by method, with the contract.
`tests/engine/test_engine_registry.py` covers how a provider is chosen.

## The contract

A provider is a class whose objects have these methods. `name` is always a Trailgrep
index name such as `aws-cloudtrail`; the provider puts the deployment's index prefix
before it and never touches an index of another prefix. Times are epoch seconds, the
start included and the end not. Every failure is an `EngineError` whose `status` is
404 for a missing index, 400 for a request the engine cannot read, and empty when the
engine could not be reached at all.

| Method | What it must do |
|---|---|
| `search(indexes, body, start, end)` | Run an Elasticsearch-style search body over the indexes, restricted to events whose `_time` is in the range, and return the Elasticsearch-style response: `hits.total.value`, `hits.hits` with `_source` and `sort`, and `aggregations` |
| `snapshot()` | Return a context manager for the calls that belong to one query. Inside it the engine may answer from one look at its indexes and not look again for each call. Optional |
| `list_indexes()` | Return the names of this deployment's indexes, sorted, without the prefix |
| `health()` | Return true when the engine answers, false when it does not, within a few seconds and without raising |
| `index_exists(name)` | Say whether the index exists |
| `index_uid(name)` | Return a text that is different for every time an index was created under this name, or nothing when the engine cannot tell. An ingest job uses it to see that the index it wrote its progress down for is still the same one. Optional |
| `index_origins(name)` | Return the indexes this one is a copy of, nearest first, each with the text `index_uid` gave for it in its own engine and the moment up to which its events are here; an empty list for an index that was not copied. An ingest job uses it to see that what it wrote down for the index the events were copied from is true of the copy as well. Optional |
| `set_index_origins(name, origins)` | Keep what `index_origins` answers from now on. `trailgrep engine move` calls it for an index that verified, and nothing else does. Optional, and there when `index_origins` is |
| `create_index(name, commit_timeout_secs, retention_days, exist_ok, profile)` | Create the index with the mapping events need. Leave an existing index alone when `exist_ok` is true |
| `index_caps(name)` | Say what the index can answer without a row check. The query compiler sends the engine only what this allows |
| `field_types(indexes, fields, start, end)` | Say which kinds of value each field holds in the range, from index metadata and not by reading events. Optional |
| `delete_index(name, missing_ok)` | Remove the index and its events |
| `describe(name)` | Return the event count, the size on disk and the oldest and newest event time, without a search. Optional |
| `ingest(name, events, commit, retries)` | Store the events and return how many were taken and how many refused (`ingested`, `rejected`). Retry while the engine pushes back. `commit` says whether to return at once, when the events are searchable, or to make them searchable now. When the call fails after the engine took a part of it, the error can say how many events from the first on are settled (`accepted`) and how many of those were refused for good (`rejected`) |
| `retention(name)` | Return the days the engine keeps events, or nothing when it keeps them for ever |
| `set_retention(name, days)` | Change that on an existing index and return what the engine holds afterwards |
| `apply_retention(name, now)` | Remove the events that are older than the retention period and return how many went. Only for an engine that does not remove old events by itself. Optional |
| `legal_hold(name)` | Return the mark of a legal hold that is kept with the index itself, or nothing. Optional |
| `set_legal_hold(name, mark)` | Keep the mark with the index, or remove it; while it is there the engine removes nothing from the index. Optional |
| `delete_matching(name, query, start, end)` | Queue the removal of every stored event that matches the delete query text, and return the number of the task |
| `delete_tasks(name)` | List the delete tasks of the index, oldest first |
| `splits(name)` | List the parts of the index with the number of the last delete task each has had, so that a deletion can be seen to finish |
| `count_delete_query(name, query, start, end, within)` | Count what a delete with this text would remove now, read by the same parser the delete uses |
| `commit_timeout(name)` | Return the seconds the engine may hold an accepted event before a search finds it |

A provider also carries two attributes. `name` is the provider's name, shown in
`GET /v1/status` under `engine.provider` and in the search engine health check.
`process_safe` is true when a copy of the object works in another process; a backfill
then parses in worker processes, and uses threads when it is false or missing.

The optional methods may be left out. Without `describe`, the index list and the
health page count events with a search and show no size on disk. Without
`field_types`, the query compiler assumes a field may hold any kind of value and
checks more rows itself. Without `apply_retention`, the removal of old events is left
to the engine, which is right for Quickwit. Without `legal_hold` and `set_legal_hold`
a legal hold is known to the store of the server alone: a hold that was placed after
a backup is not known after a restore of that backup
(see [Backup and restore](backup-and-restore.md)). Without `snapshot`, every call of a query
asks the engine as it is at that moment, which costs nothing where the engine is one
connection away; the built-in engine has it for an index in a bucket, where each look is
a request. Without `index_uid`, or when it returns nothing, an ingest job trusts what
it wrote down about an index for as long as an index of that name exists. Without
`index_origins` and `set_index_origins`, `trailgrep engine move` keeps in the data
directory which index a copy was made from, and an ingest job that works with
another data directory sends the copy every file again; Quickwit has neither. The
docstrings in `contract.py` are the full text of each guarantee: arguments, the shape
of the answer and the errors.

The ingest runner holds a provider to its answer. `ingested` and `rejected` have to
add up to the number of events that were sent. An answer that does not, such as an
empty one or one that counts more than was sent, is taken as a failed request
(`EngineAnswerError`): nothing is written down as done, and the events are sent again.
When `ingest` fails and its error carries `accepted`, the runner sends the events
again from the one after those. When the error carries none, it sends all of them
again.

## Select a provider

| Where | How | Default |
|---|---|---|
| Setting in the configuration file | `engine: quickwit` | `chunk` |
| Environment variable | `TRAILGREP_ENGINE=quickwit` | `chunk` |
| Flag of the server | `python3 -m trailgrep.server serve --engine quickwit` | `chunk` |
| Flag of the `trailgrep` command | `trailgrep --engine quickwit doctor` | `chunk` |

The address is the setting `engine_url`, the variable `TRAILGREP_ENGINE_URL` or the flag
`--engine-url`. When it is not set, it is the usual address of the engine that is
selected:

| Provider | Engine | Address when none is given |
|---|---|---|
| `chunk` | The built-in engine, inside the Trailgrep process | The folder `chunks` in the data directory |
| `quickwit` | Quickwit 0.9.3 | `http://127.0.0.1:7280` |

The built-in engine is not a service, so its address is not an `http://` URL. It is a
folder, or a bucket written as `s3://bucket/prefix`, `gs://bucket/prefix` or
`az://container/prefix`. [The chunk engine](chunk-engine.md) says what it stores there
and when to choose it.

The address of a service with no engine named is refused at the start. Setting
`TRAILGREP_ENGINE_URL` to an `http://` address is not enough to select Quickwit: the
message says to name the engine as well, with `TRAILGREP_ENGINE=quickwit`.

A flag wins over the environment, and the environment over the file, as for every
[server setting](configuration.md). The `trailgrep` command reads the engine and its
address from its own flags and the environment, not from the configuration file.
`trailgrep serve` hands the server only the flags you gave it, so the server's
environment and its configuration file decide the rest. The index prefix (`TRAILGREP_ENGINE_INDEX_PREFIX`) works the same way with every provider.

Selecting another engine does not move data. An engine that is new to a deployment is
empty. [Move to another search engine](move-engines.md) copies the indexes across,
and [The chunk engine](chunk-engine.md) says what the built-in engine needs.

## Plug in your own provider

Write a class that takes the address and has the methods of the contract, and name it
by its import path, the module and the class with a colon between them:

```python
from trailgrep.engine import EngineError, engine_index_id


class AcmeEngine(object):
    name = "acme"
    process_safe = True
    default_url = "https://acme-search.example.com"

    def __init__(self, url, timeout=60.0):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def list_indexes(self):
        ...
```

```bash
export TRAILGREP_ENGINE=acme_search.provider:AcmeEngine
export TRAILGREP_ENGINE_URL=https://acme-search.example.com
```

The module has to be importable where the server, its ingest worker processes and
the `trailgrep` command run. Nothing in Trailgrep is edited. `default_url` on the class
is optional: with it, the address may be left out. When the module cannot be imported
the server does not start, and says which module and why:

```text
Trailgrep cannot start: the search engine provider acme_search.provider:AcmeEngine cannot be used: its module acme_search.provider could not be imported (ModuleNotFoundError: No module named 'acme_search'). Check that it is installed where Trailgrep runs, or choose another provider with TRAILGREP_ENGINE. Known providers: chunk, quickwit.
```

A provider can also be given a short name from Python, before the engine is opened:

```python
from trailgrep.engine import open_engine, register_provider

register_provider("acme", "acme_search.provider:AcmeEngine",
                  "https://acme-search.example.com", title="Acme Search")
engine = open_engine("acme", timeout=10)
```

`open_engine` passes extra keyword arguments, here `timeout`, to the class. To check a
provider against the contract, run the comparison the tests use:
`tests/engine/test_engine_boundary.py` shows it for the two shipped engines and the
in-memory engine of the tests.

## What a new provider has to match

The methods are the smaller part of the work. Several parts of Trailgrep outside the
engine package were written against measured behaviour of Quickwit 0.9.3. A new
provider has to behave the same way in each of them, or the part has to learn the
difference. None of this is hidden by the contract yet.

| Where | What is tuned to Quickwit | What a provider has to match |
|---|---|---|
| `src/trailgrep/query/enginefilter.py` | The query compiler turns a filter into a search body and decides whether the engine's answer is exact or needs a row check. It relies on measured facts: numbers and booleans are stored as typed values without tokens, a string in date form is stored as an instant, which wildcard and range forms work, and that a range bound of 255 bytes or more must not be sent | The same answers for the same search body, or a compiler path of its own. A provider that answers differently returns wrong results without an error |
| `src/trailgrep/query/pushdown.py` | Aggregations sent to the engine. The `min` and `max` of `_time` come back as nanoseconds since the epoch as a float, at millisecond precision | The same aggregation names, bucket shapes and number forms |
| `src/trailgrep/core/tokenize.py` | The tokenizer repeats Quickwit's `default` tokenizer: runs of letters and digits, lowercased, and tokens of 255 bytes or more dropped. Detection and row checks use it to agree with the engine | A text analyzer that cuts and drops tokens the same way |
| `src/trailgrep/lifecycle/querytext.py` | A deletion is written in Quickwit's query language, and the time range goes into the text because Quickwit applies a delete task's own range to splits, not to events | `delete_matching` and `count_delete_query` that read this text, with the same meaning |
| `src/trailgrep/core/flatten.py` | Which strings the engine stores as a date, and the rule that a string of 255 bytes or more has no value column and is listed in the `_long` field | The same date recognition and the same treatment of long values, or `index_caps` that says otherwise |
| `describe`, `splits`, `delete_tasks` | The answers carry Quickwit's names: `num_published_docs`, `size_published_splits`, `delete_opstamp` | The same keys, filled from whatever the engine has |
| Index profiles | `full`, `lean`, `compact` and `slim` describe how a Quickwit index is mapped | Indexes that can answer what the profile promises, or `index_caps` that reports less |
| `tests/query/test_query_engine_live.py` and the other tests marked `integration` | They compare a live engine with the in-memory one, form by form. They open the engine through `open_engine`, so they run against the provider that `TRAILGREP_ENGINE` names. Some still read Quickwit's own index settings | Passing them is the proof that a provider matches |

## Limits

- One deployment uses one engine. There is no setting that sends some indexes to one
  engine and the rest to another.
- Changing `engine` does not copy or convert anything. The indexes of the old engine
  stay where they are.
- The provider is chosen when the process starts. Changing the setting needs a
  restart of the server and of anything else that runs with it.
- A provider named by its import path is loaded with the rights of the server
  process. Name only code you trust.
- The benchmark harness under `bench/` takes the provider from `TRAILGREP_ENGINE`; it
  has no flag for it, and its figures were measured on Quickwit.
- The table in "What a new provider has to match" is a list of known couplings, found
  by reading the code. It is not a guarantee that there are no others.
