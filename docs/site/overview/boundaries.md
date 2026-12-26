---
title: Boundaries and plug points
description: See which part of Trailgrep knows about which, where one implementation can be swapped for another, and what is not swappable yet.
order: 5
---

# Boundaries and plug points

Trailgrep is built from parts that meet at a small number of boundaries. This page shows
those boundaries, lists every place where you can swap one implementation for another or
add your own, and says plainly which parts have only one implementation today. Read it
before you change the search engine, add a log source Trailgrep does not ship, or decide
how much of Trailgrep you depend on.

## The layers

```text
 clients        web app · command line · Python SDK · MCP server · your own scripts
 ───────────────────────────────────────────────────────────────────────────────────
                                     REST API (/v1)
 ───────────────────────────────────────────────────────────────────────────────────
 services       connections · detections · alerts and cases · reports · lifecycle ·
                health · access control
 ───────────────────────────────────────────────────────────────────────────────────
 pipeline       collectors ─► intake protocols ─► ingest ─► engine
                              (decode, parse, normalize, enrich)
                query language ─► compiler ─► engine ─► row check
 ───────────────────────────────────────────────────────────────────────────────────
 foundations    engine contract · metadata store · source types · alert destinations ·
                object stores · shared helpers
```

Three rules keep the layers apart:

1. **The API is the way in.** The web app and the Python SDK reach the server only
   through `/v1`, so anything they do, your own script can do. The command line and the
   MCP server call the same routes and services, over HTTP or in process, and the command
   line adds a few operator commands that work on the data directory and the engine
   directly (backup, `doctor`, moving between engines).
2. **Only one package talks to the search engine.** Every request to the engine is made
   in `trailgrep.engine`. The rest of the code holds an engine object and calls the
   methods of the engine contract.
3. **The foundations know nothing of what is built on them.** A parser does not import
   the pipeline, the pipeline does not import the engine (it is handed one), and the
   metadata store does not import the services that use it.

Tests hold these rules. `tests/core/test_core_layering.py` reads every import in the
code and fails when a foundation package starts to import a package above it, or when a
new package starts to import the engine. `tests/engine/test_engine_boundary.py` fails
when code outside `trailgrep.engine` names an engine implementation.

## Plug points

A plug point is a place with a stated interface and more than one possible
implementation. "Plugin" in the last column means your own module, loaded at start, with
no change to Trailgrep's files. See [Plugins](../operations/plugins.md).

| Part | What an implementation must do | Shipped | Add your own |
|---|---|---|---|
| Search engine | The methods of the engine contract: create, ingest, search, describe, delete, retention. There are twenty, five of them optional | Trailgrep's built-in engine (`chunk`, the default) and Quickwit | The `engine` setting picks one. A plugin or a `module:Class` name adds one. See [Search engines](../operations/search-engines.md) |
| Log collection | Speak one of the intake protocols, or write files to a bucket | Recipes for open-source collectors, per source type | Any shipper that speaks Splunk HEC, OpenTelemetry logs, the Elastic bulk API, syslog or HTTP. See [Open-source collectors](../ingestion/open-source-collectors.md) |
| Source type | Say how the logs arrive and map an event to the common fields | 81 | Plugin |
| API pull | `poll(cursor)` returns events and the next cursor | 32 | Plugin |
| Object store | `list`, `open`, `put`, `exists`, `delete` | Local folder, S3, Google Cloud Storage, Azure Blob Storage | Plugin, under a URL scheme of its own |
| Transform step | Take the step as a connection writes it, return a function of the event | 36 | Plugin |
| Alert destination | Build the request for one alert | 14 | Plugin |
| Response action | `run` with the action's parameters | 28 | Plugin |
| Detection rules | Rule files in a pack folder | 24 packs | Your own folder (`TRAILGREP_RULES_DIR`), or rules created through the API |
| Compliance packs | A pack file that maps controls to evidence queries | 8 | Your own folder (`TRAILGREP_COMPLIANCE_DIR`) |
| Lookup tables and threat feeds | Data, not code | 6 tables, 3 feeds | Upload a table or add a feed through the API |
| Client | Call `/v1` | Web app, command line, Python SDK, MCP server | Anything that speaks HTTP. The API is described in OpenAPI |

## Moving between search engines

The logs stay in your object storage, and everything that is not an event (rules,
alerts, cases, users, connections) is in the metadata store. So the engine holds only an
index that can be rebuilt. Changing the engine is two settings and one of two ways to
fill the new one:

- Copy the indexes with `trailgrep engine move`, which reads every index through the
  contract, writes it to the other engine and compares the counts and the events. See
  [Move to another search engine](../operations/move-engines.md).
- Start empty on the new engine and read the logs again from the bucket with a backfill.

Going back is the same two settings. The move only reads the engine in use, so it is
still complete when you return to it.

There is no button for this in the web app. The move is one command, and the switch is
two settings and a restart, because the engine is chosen when the server starts.

## Parts with one implementation

These parts meet the rest of the code at a clear place, and have one implementation that
cannot be replaced without changing Trailgrep.

| Part | Today | What replacing it would take |
|---|---|---|
| Metadata store | SQLite files in the data directory, used directly by about twenty packages through one `Store` class | A second class with the same methods. The methods are the boundary; nothing outside the package writes SQL |
| Sign-in | Password, OIDC single sign-on, SCIM and a second factor are separate services wired together in the server | A common interface for sign-in methods. OIDC already covers most identity providers |
| Stream readers | Kafka and Kinesis, chosen by the `kind` of a connection | A table of kinds. Other queues can reach Trailgrep today through a collector that reads the queue and sends to an intake protocol |
| Intake protocols | Five, each a set of routes | A new route module. A new protocol is rare; a new shipper is not, and needs none |
| AI analyst | Two ways to run it, both with the same model vendor | A second implementation of the `Backend` interface |

## What still leans on Quickwit

The engine boundary is real, and it is not the whole story. Three things outside
`trailgrep.engine` were written against measured behavior of Quickwit, and a
new engine has to give the same answers or say that it cannot:

- **The filter compiler** (`trailgrep.query`) produces an Elasticsearch-style query and
  knows, case by case, when the engine's answer is exact and when rows must be checked.
  An engine says what its indexes can answer through its capabilities, and the compiler
  checks rows for the rest. That is how a second engine stays correct before it is fast.
- **Tokens.** Search and detection split text into tokens the same way the engine does.
  An engine has to index with the same rule.
- **Delete requests** are written as query text in a small fixed set of forms.

[Search engines](../operations/search-engines.md) lists what a new engine has to match,
and what was checked against a live cluster for each shipped one.

## Limits

- A plugin is trusted code inside the server. There is no sandbox for it.
- The upper layers (the API, the server and the services) import each other freely. They
  are one program, not separate services, and are not plug points.
- A rule pack folder and a compliance pack folder are each one folder, not a list.
