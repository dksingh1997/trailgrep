"""The search engine boundary. See docs/site/operations/search-engines.md.

Everything that knows which search engine stores the events lives in this package, and
the rest of Trailgrep reaches it in one way:

    from trailgrep.engine import open_engine
    engine = open_engine(config["engine"], config["engine_url"])

The parts:

    contract.py    what any engine must do (`Engine`), the error it raises
                   (`EngineError`), index names and index capabilities
    registry.py    the providers by name, and `open_engine`, which picks one from the
                   configuration (`TRAILGREP_ENGINE`)
    chunk/         Trailgrep's own provider, the default: events in compressed chunks
                   in a folder or a bucket, with a small token index; imported only
                   when it is selected
    quickwit.py    the Quickwit provider
    fake.py        the in-memory engine the tests use

Code outside this package imports from `trailgrep.engine` and never from a provider
module, and it never names a provider class: `tests/engine/test_engine_boundary.py` fails
when it does. The names below are what this package has always offered, so existing
imports keep working. See docs/spec/event-model.md, sections 5 and 6, for the index
layout.
"""

from __future__ import annotations

import os

from .contract import (CAPS_CACHE_SECONDS, DEFAULT_INDEX_PREFIX, DEFAULT_PROFILE, FIELD_KINDS,
                       INDEX_NAME, MAX_BATCH_BYTES, MAX_PAGE, OPTIONAL_METHODS, PREFIX_VARIABLE,
                       PROFILES, SLIM_COLUMNS, Engine, EngineError, IndexCaps, batches, caps_for,
                       caps_from, engine_index_id, field_kinds, has_column, index_prefix_from,
                       one_view, weakest_caps, with_time_range)
from .quickwit import QuickwitEngine, caps_of_config, index_config, retention_days_of
from .registry import (BUILT_IN, DEFAULT_PROVIDER, PROVIDER_VARIABLE, URL_VARIABLE,
                       ProviderError, address_kind, default_url, is_service, open_engine,
                       provider_names, provider_title, register_provider, resolve_provider,
                       unnamed_service, unregister_provider)

__all__ = [
    # the contract
    "Engine", "EngineError", "IndexCaps", "OPTIONAL_METHODS", "PROFILES", "DEFAULT_PROFILE",
    "FIELD_KINDS", "SLIM_COLUMNS", "caps_for", "caps_from", "weakest_caps", "field_kinds",
    "has_column", "one_view",
    # index names
    "INDEX_PREFIX", "DEFAULT_INDEX_PREFIX", "PREFIX_VARIABLE", "INDEX_NAME",
    "index_prefix_from", "engine_index_id",
    # choosing a provider
    "open_engine", "provider_names", "provider_title", "default_url", "address_kind",
    "register_provider", "unregister_provider", "resolve_provider", "ProviderError",
    "PROVIDER_VARIABLE", "URL_VARIABLE", "DEFAULT_PROVIDER", "BUILT_IN", "is_service",
    "unnamed_service",
    # helpers and limits for providers
    "with_time_range", "batches", "MAX_BATCH_BYTES", "MAX_PAGE", "CAPS_CACHE_SECONDS",
    # the Quickwit provider, importable from here as it always was
    "QuickwitEngine", "index_config", "caps_of_config", "retention_days_of",
]

#: The prefix of this deployment's index names in the engine. It is read from the
#: environment here, every time this package is imported, and not taken from
#: `contract`: a malformed value then stops the import of the package with the
#: variable's own message even when a part of the package is already loaded.
INDEX_PREFIX = index_prefix_from(os.environ)
