---
title: Plugins
description: Add your own source type, alert destination, API pull, object store, transform step or search engine to a deployment without changing Trailgrep's code.
order: 46
---

# Plugins

A plugin is a Python module of your own that adds parts to a deployment: a parser for a
log format Trailgrep does not ship, an alert destination for a tool only you run, a
search engine. You name the module in the configuration, Trailgrep imports it when it
starts, and the parts it registers behave like the shipped ones. Nothing in Trailgrep's
own files changes, so an upgrade does not undo your work.

Use a plugin when a part is specific to you. When it would help others, send it as a
change to Trailgrep instead.

## The shortest example

This module adds a source type. Save it as `acme_trailgrep.py` in a folder that is on the
Python path of the server.

```python
from trailgrep.sources import SourceType, register


def setup():
    register(SourceType(
        id="acme:app", title="Acme app", category="saas", connection=("push",),
        normalize=lambda event: {"event": {"action": event.get("what")}}))
```

Name it in the environment, or in the configuration file under `plugins`:

```bash
export PYTHONPATH=/opt/trailgrep-plugins
export TRAILGREP_PLUGINS=acme_trailgrep
trailgrep serve
```

```yaml
plugins:
  - acme_trailgrep
```

The server log says `plugin loaded: acme_trailgrep`, the start-up lines list it under
`Plugins`, and `acme:app` is in the source catalog (`GET /v1/sources`) next to the shipped
source types.

## What a plugin can add

A plugin calls one register function for each part. Every function below is part of the
public interface.

| Part | Register with | What you write |
|---|---|---|
| Source type and parser | `trailgrep.sources.register(SourceType(...))` | An id, how the logs arrive, and a `normalize` function that maps an event to the common fields |
| Alert destination | `trailgrep.sinks.register(a SinkType)` | A subclass of `SinkType` with its form fields and `build_request` |
| Response action | `trailgrep.respond.actions.register(an Action)` | A subclass of `Action` with its parameters and `run` |
| API pull | `trailgrep.collect.registry.register_collector(cls)` | A subclass of `Collector` with `source_type` and `poll(cursor)` |
| Object store | `trailgrep.objstore.register_scheme("scheme", factory)` | A function that takes the URL and returns an object with `list`, `open`, `put`, `exists` and `delete` |
| Transform step | `trailgrep.ingest.transforms.register_step(name, builder)` | A function `builder(spec, context)` that takes the step as it is written in a connection and returns a function of `(event, metadata)` |
| Search engine | `trailgrep.engine.register_provider(name, target, default_url)` | A class with the methods of the engine contract. See [Search engines](search-engines.md) |
| Kind of stored record | `trailgrep.store.kinds.register(KindSpec(...))` | The fields of a record your plugin keeps in the metadata store |

A plugin can register several parts. The test `tests/core/test_core_plugins.py` loads one
module that adds a source type, an alert destination, an API pull, an object store and a
transform step, and checks each of them.

Shipped parts keep their meaning. A plugin cannot replace a built-in object store scheme
(`file`, `s3`, `gs`, `az`) or a shipped transform step, so that a connection means the same
on every deployment. It can replace the API pull of a source type and an alert
destination, because those are named by you.

## How plugins are named and loaded

`plugins` is a setting like the others on the [Configuration](configuration.md) page:

| Where | Form |
|---|---|
| Environment | `TRAILGREP_PLUGINS`, names separated by commas |
| Configuration file | `plugins:` with a list of names, or one string with commas between them |

When both are set the environment wins, as it does for every setting. A name that appears
twice is loaded once.

A name is `package.module` or `package.module:function`:

- With a function, Trailgrep imports the module and calls that function with no arguments.
- Without one, Trailgrep imports the module and calls its `setup()` when it has one. A
  module that registers its parts at the top level needs no `setup`.

Plugins load in the order they are named, once per process, before any other setting is
checked. So a plugin can add what another setting names, for example an object store
scheme for `objstore_url` or a short name for `engine`. Three kinds of process load them:

- **The server**, when it starts. Its start-up lines list them under `Plugins`.
- **Each ingest worker process**, with the same names as the server that started it.
- **The command line**, which reads `TRAILGREP_PLUGINS` only. It does not read the
  server's configuration file.

All three must load the same plugins, which is why the environment variable is the
simplest place to name them. `python3 -m trailgrep.server check` loads them too and
reports one that fails, without starting the server.

## When a plugin does not load

A plugin that cannot be loaded stops the start. The message names the plugin and the
reason:

```text
Trailgrep cannot start. the plugin acme_trailgrep could not be imported: ModuleNotFoundError: No module named 'acme_trailgrep'. Its module must be on the Python path of this process.
```

This is on purpose. A deployment that starts without its parser or its alert destination,
and says nothing, drops events or alerts until someone notices.

## Security

A plugin is code that runs inside the server, with everything the server can reach: the
metadata store, the secrets key, the engine. Treat a plugin as you treat the server
itself.

- Plugins are named only in the configuration file and the environment. No API request,
  no role and no setting in the web app can add one.
- Keep the plugin folder writable only by the account that installs the server.
- A name that is not a module name, such as a path to a file, is refused before
  anything is imported.

## Limits

- There is no packaging format and no marketplace. A plugin is a module on the Python
  path.
- A plugin is not isolated. An exception at import stops the start; an exception later is
  handled like one in a shipped part of the same kind.
- These parts cannot be added by a plugin today: a sign-in method, a stream reader other
  than Kafka and Kinesis, an intake protocol, a backend for the metadata store, and a
  model provider for the AI analyst. See [Boundaries and plug points](../overview/boundaries.md)
  for what each of those takes.
