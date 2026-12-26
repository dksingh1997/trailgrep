"""Cases: one record per investigation, with alerts, notes, tasks, pins and a timeline.

    from trailgrep.cases import CaseManager, export_markdown, export_json

See docs/spec/product.md, section 6. `manager.py` holds the rules, `timeline.py` merges
what happened into one list, `export.py` writes the post-incident document,
`evidence.py` fingerprints a pinned event, `metrics.py` counts cases over a period and
`pins.py` says who may see a pin.
"""

from .evidence import canonical_json, event_sha256
from .export import FORMAT, export_document, export_json, export_markdown
from .manager import CaseConflict, CaseManager, who
from .metrics import case_metrics
from .timeline import build_timeline

__all__ = ["CaseManager", "CaseConflict", "who", "build_timeline", "export_markdown",
           "export_json", "export_document", "FORMAT", "case_metrics", "event_sha256",
           "canonical_json"]
