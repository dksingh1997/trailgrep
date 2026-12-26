"""Metadata store: SQLite tables for every resource, secrets, audit outbox, usage.

    from trailgrep.store import Store
    store = Store("/var/lib/trailgrep/trailgrep.db")
"""

from .errors import (BusyError, DuplicateError, MigrationError, NotFoundError, SecretError,
                     SecretKeyMissingError, StoreError, UnknownKindError, ValidationError,
                     VersionConflictError)
from .kinds import KINDS, KindSpec, kind_names, kind_spec, register
from .records import Page, Record, new_id, parse_timestamp, timestamp
from .secrets import REDACTED, SecretBox, SecretPolicy, is_marker
from .store import Store
from .usage import USAGE_METRICS
from .validators import add_guard, add_validator

__all__ = [
    "Store", "Record", "Page", "KindSpec", "KINDS", "kind_names", "kind_spec", "register",
    "add_validator", "add_guard", "new_id", "timestamp", "parse_timestamp",
    "SecretBox", "SecretPolicy", "REDACTED", "is_marker", "USAGE_METRICS",
    "StoreError", "BusyError", "ValidationError", "NotFoundError", "VersionConflictError",
    "DuplicateError", "UnknownKindError", "SecretError", "SecretKeyMissingError",
    "MigrationError",
]
