"""Lookup tables: reference data that queries, rules and enrichment match events against.

    from trailgrep.lookups import LookupService, LookupsError

The long-lived object is the `lookups` service (`trailgrep.lookups.service`). It is also the
`lookups` mapping `trailgrep.query.execute` and `run_stages` take. See docs/spec/api.md
("Library and admin") and docs/spec/query-language.md (`lookup`, `join`, `in <table>`).
"""

from .errors import LookupsError
from .service import LookupService
from .table import LookupTable, TableCache

__all__ = ["LookupService", "LookupTable", "LookupsError", "TableCache"]
