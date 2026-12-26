"""The built-in indexes: `_audit`, `_usage` and `_detections`.

    from trailgrep.sysindex import resolve_index, usage_summary, estimate_cost

    resolve_index("_audit")              # SystemIndex(index="audit", permission="audit:read", ...)
    usage_summary(store, "2026-12-01", "2026-12-31", by="index")
    estimate_cost(rows, {"full": {"30d": "0.50"}})

The long-lived writer is the `sysindex` service (`trailgrep.sysindex.service`). See
docs/spec/server.md section 5 and docs/site/system-indexes/.
"""

from .events import (audit_event, detection_event, sample_events, stable_id, usage_event)
from .names import (AUDIT, AUDIT_TYPE, DETECTION_TYPE, DETECTIONS, RESERVED_INDEX_NAMES,
                    SYSTEM_INDEXES, USAGE, USAGE_TYPE, SystemIndex, is_system_index,
                    resolve_index, system_index_names)
from .usage import (BYTES_PER_GB, HOSTED_INDEX_PER_GB_MONTH, LIST_PRICE_TABLE, UsageError,
                    base_fee, estimate_cost, estimate_months, free_allowance_bytes,
                    hosted_index_rate, months_between, quote, read_price_table,
                    retention_tier, storage_months, usage_summary)
from .writer import Writer

__all__ = [
    "AUDIT", "AUDIT_TYPE", "BYTES_PER_GB", "DETECTIONS", "DETECTION_TYPE", "LIST_PRICE_TABLE",
    "base_fee", "estimate_months", "free_allowance_bytes", "months_between",
    "RESERVED_INDEX_NAMES", "SYSTEM_INDEXES", "SystemIndex", "USAGE", "USAGE_TYPE",
    "UsageError", "Writer", "audit_event", "detection_event", "estimate_cost",
    "is_system_index", "read_price_table", "resolve_index", "retention_tier",
    "sample_events", "stable_id", "system_index_names", "usage_event", "usage_summary",
    "HOSTED_INDEX_PER_GB_MONTH", "hosted_index_rate", "quote", "storage_months",
]
