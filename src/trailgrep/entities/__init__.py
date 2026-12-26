"""Entities: users, addresses, hosts, access keys, domains and file hashes.

    from trailgrep.entities import EntityService, FIELD_MAP, match_filter, resolve

`fields.py` holds the one table that says which normalised field holds which kind.
`quoting.py` turns a value into query text safely. `manager.py` builds search results,
entity pages and timelines from queries run as the caller. `listing.py` ranks the list
from the engine's aggregations. `risk.py` is the risk score: a sum over the alerts a
caller may see, with the lines it is made of. See docs/spec/product.md, section 6.
"""

from .alerts import alert_entities, alert_summary, alert_time, sorted_entities
from .enrich import enrich, ip_scope, lookups_view
from .fields import (FIELD_MAP, KIND_LABELS, KINDS, Entity, FieldRef, entities_of_event,
                     entities_of_events, kind_of_field)
from .manager import EntityService, resolve_window
from .quoting import (HiddenError, check_kind, check_value, exists_filter, match_filter,
                      quote, search_filter)
from .resolve import Candidate, clean, resolve

__all__ = [
    "EntityService", "FIELD_MAP", "KINDS", "KIND_LABELS", "FieldRef", "Entity",
    "entities_of_event", "entities_of_events", "kind_of_field", "quote", "match_filter",
    "exists_filter", "search_filter", "check_kind", "check_value", "HiddenError",
    "resolve", "clean", "Candidate", "enrich", "ip_scope", "lookups_view", "alert_entities",
    "alert_summary", "alert_time", "sorted_entities", "resolve_window",
]
