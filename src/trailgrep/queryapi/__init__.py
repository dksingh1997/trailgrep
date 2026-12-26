"""What the query-facing REST endpoints do, without HTTP.

    from trailgrep.queryapi import service
    api = service.get(app)                 # the long-lived object: caches and job workers
    api.catalogue.get(app, request, "cloudtrail", "-24h", "now")

Modules:

- `timerange`: `start`/`end` as RFC 3339, relative (`-15m`, `-2w`, `-1y`, `now`), epoch
  seconds, or `all` for a start with no lower bound.
- `fields`: the field catalogue of an index, from a sample. Other features reuse it.
- `suggest`, `vocabulary`: autocomplete for the search box.
- `histogram`: event counts over time and the choice of bucket size.
- `export`: CSV and JSON lines, paged.
- `context`: the events around one event.
- `jobs`: background queries.
- `indexes`: index management.
- `saved`: saved queries and each caller's query history.

Every read of events goes through `app.query`, so the caller's data scope always holds.
The route modules are `trailgrep.api.routes.query`, `indexes` and `saved`.
"""

from .errors import QueryApiError

__all__ = ["QueryApiError"]
