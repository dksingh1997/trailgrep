"""Write the demo's raw log objects.

`generate(out_dir, ...)` makes Example Corp's week: background activity in every source
with a working-day rhythm, plus the attack stories of `trailgrep.demo.stories`. The same
`seed`, `now`, `days` and `events` always give the same files, byte for byte.

Each source module of this package describes one source type: its `SOURCE` id, its
`SHARE` of the event budget, the `PREFIX` its objects are stored under,
`background(world, rng, period, total)` and `write(world, out, records)`.
"""

from __future__ import annotations

import random
import time
from typing import Any, Callable, Dict, Optional

from . import flow, github, google, kube, okta, onepassword, osquery, slack, stories, trail, zeek
from .objects import Output, Period, Raw, iso
from .world import World

MODULES = (trail, flow, okta, github, google, kube, zeek, slack, onepassword, osquery)
SOURCES = tuple(module.SOURCE for module in MODULES)
#: The key layout of a source that Trailgrep reads through an API: its buffer objects.
BUFFERED = (okta.SOURCE, google.SOURCE, slack.SOURCE, onepassword.SOURCE)
MIN_EVENTS = 2000


DAYS = 14


def plan(now: Optional[float], days: float, seed: Any) -> Any:
    """`(world, period, stories)` for the given inputs, without writing anything."""
    period = Period(time.time() if now is None else float(now), days)
    world = World(seed)
    return world, period, stories.build(world, random.Random("%s/stories" % (seed,)), period)


def generate(out_dir: str, days: float = DAYS, events: int = 200000,
             now: Optional[float] = None,
             seed: Any = 1,
             progress: Optional[Callable[[Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
    """Write the objects below `out_dir` and return what was written.

    events: about how many events to make in total. The stories are always complete; the
        background fills the rest, and never drops below a small floor.
    progress: called with `{"stage": "generate", "source", "done", "total", "events"}`
        after each source.

    Returns `{"seed", "start", "end", "days", "events", "sources": {source: events},
    "malformed": {source: lines}, "prefixes": {source: prefix}, "files": [...],
    "stories": [...]}`. `malformed` counts the lines a reader cannot use, which one
    source has a few of on purpose; they are not events.
    """
    world, period, told = plan(now, days, seed)
    out = Output(out_dir, limit=period.end)
    everyday = stories.routine(world, random.Random("%s/routine" % (seed,)), period)
    in_stories = sum(len(records) for story in told for records in story.records.values())
    budget = max(MIN_EVENTS, int(events) - in_stories)
    counts: Dict[str, int] = {}
    malformed: Dict[str, int] = {}
    for done, module in enumerate(MODULES):
        rng = random.Random("%s/%s" % (seed, module.SOURCE))
        records = module.background(world, rng, period, int(budget * module.SHARE))
        for story in told:
            records.extend(story.records.get(module.SOURCE, ()))
        records.extend(everyday.get(module.SOURCE, ()))
        records = [pair for pair in records if period.start <= pair[0] < period.end]
        records.sort(key=lambda pair: pair[0])
        module.write(world, out, records)
        bad = sum(1 for _, record in records if isinstance(record, Raw))
        counts[module.SOURCE] = len(records) - bad
        if bad:
            malformed[module.SOURCE] = bad
        if progress is not None:
            progress({"stage": "generate", "source": module.SOURCE, "done": done + 1,
                      "total": len(MODULES), "events": counts[module.SOURCE]})
    return {"seed": seed, "start": iso(period.start), "end": iso(period.end), "days": days,
            "events": sum(counts.values()), "sources": counts, "malformed": malformed,
            "prefixes": {module.SOURCE: module.PREFIX for module in MODULES},
            "files": out.files, "stories": [story.view() for story in told]}


def reader_options(source: str) -> Dict[str, Any]:
    """How an index rule reads this source's demo objects, where that differs from the
    source type's own defaults: the buffer layout of an API source, and gzip for the two
    sources whose type does not name a compression."""
    if source in BUFFERED:
        return {"key_regex": r"\.ndjson\.gz$", "format": "jsonl", "compression": "gzip"}
    if source in (kube.SOURCE, osquery.SOURCE):
        return {"key_regex": r"\.gz$", "compression": "gzip"}
    return {}
