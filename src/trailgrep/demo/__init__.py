"""Demo data: a small fictional company's security logs, ready to explore.

`generate` writes the raw log objects only. `seed` fills a Trailgrep installation with them:
connections, indexes, rules, alerts and cases. `unseed` takes all of it out again and
`status` says whether the demo is there. `python3 -m trailgrep.demo --out <dir>` writes the
log files for use elsewhere.
"""

from .logs import SOURCES, generate
from .workspace import DemoError, data_dir, seed, status, unseed

__all__ = ["SOURCES", "DemoError", "data_dir", "generate", "seed", "status", "unseed"]
