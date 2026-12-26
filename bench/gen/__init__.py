"""Seeded synthetic log generator: AWS CloudTrail, Okta System Log and GitHub audit log.

    /usr/bin/python3 -m bench.gen --out /tmp/trailgrep-data --gb 1 --days 7 --seed 1 --workers 8

Files are written the way the vendors deliver them:

    AWSLogs/<account>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/<account>_CloudTrail_<region>_<time>_<id>.json.gz
    okta/<yyyy>/<mm>/<dd>/okta-system-log-1-<time>-<uuid>.json.gz        (gzipped NDJSON)
    github/<yyyy>/<mm>/<dd>/github-audit-log-<time>-<uuid>.json.gz       (gzipped NDJSON)

plus `manifest.json`, `answer_key.json` and `world.json` at the top of the output folder.
The same seed and options always give byte-identical output, whatever `--workers` is.
"""

from __future__ import annotations

from .run import DEFAULT_END, Options, answer_key, build_sources, generate, plan
from .scenarios import SCENARIOS, build_scenarios
from .world import World, build_world

__all__ = [
    "DEFAULT_END",
    "Options",
    "SCENARIOS",
    "World",
    "answer_key",
    "build_scenarios",
    "build_sources",
    "build_world",
    "generate",
    "plan",
]
