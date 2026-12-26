"""`trailgrep tail`: follow the events that match a filter, as they are ingested.

    trailgrep tail '<filter>' [--index NAME] [--last N] [--start TIME] [--fields A,B]
                           [--count N] [--for DURATION]

The command asks `POST /v1/query/tail` again and again with the cursor of the answer
before, and waits between two calls as long as the server says (`poll_after_ms`). Each
event is printed once, in the order it was ingested, on one line:

    2026-12-24T09:59:00Z  main  custom:json  msg="hello 0" team=a

(`_id` and `_ingest_time` are left out of the line.) With `--json` each event is one
line of JSON, whole. The command ends on Ctrl-C (exit status
0), after `--count` events or after `--for` a while.
"""

import json
import re
from typing import Any, Dict, List, Optional

from .. import output
from ..context import Context
from ..errors import UsageError
from ..parser import leaf
from ..times import TIME_HELP, resolve_time

LAST = 10            # events shown first
MOST = 500           # the most one call returns
_DURATION = re.compile(r"^\s*([0-9]+)\s*([smhd]?)\s*$")
_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
_LEAD = ("_time", "_index", "_type")
_QUIET = ("_all", "_id", "_ingest_time")     # not on a line; --fields and --json show them
_BARE = re.compile(r"^[^\s\"'=]+$")


def register_tail(commands: Any, common: Any, add_index: Any) -> None:
    tail = leaf(commands, common, "tail", run_tail,
                "Follow the events that match a filter as they arrive",
                epilog="The filter has no stages: nothing after a |. Events appear some "
                       "seconds after they were ingested, when the search engine has "
                       "made them searchable. Stop with Ctrl-C.")
    tail.add_argument("text", metavar="filter",
                      help="which events, in quotes; '*' for every event")
    add_index(tail)
    tail.add_argument("--last", type=int, default=LAST, metavar="N",
                      help="show this many of the newest events first (default %d, 0 for "
                           "none, at most %d)" % (LAST, MOST))
    tail.add_argument("--start", metavar="TIME",
                      help="leave out events whose own time is older than this: %s"
                           % TIME_HELP)
    tail.add_argument("--fields", metavar="A,B",
                      help="the event fields to print, in order (default: all)")
    tail.add_argument("--count", type=int, metavar="N",
                      help="stop after this many events")
    tail.add_argument("--for", dest="duration", metavar="DURATION",
                      help="stop after this long: seconds, or 30s, 5m, 1h")


def _seconds(text: Optional[str]) -> Optional[float]:
    if text is None:
        return None
    found = _DURATION.match(text)
    if not found or int(found.group(1)) < 1:
        raise UsageError("--for: %r is not a duration. Write seconds or 30s, 5m, 1h." % text)
    return float(int(found.group(1)) * _SECONDS[found.group(2)])


def _word(value: Any) -> str:
    text = output.cell(value, 200)
    return text if _BARE.match(text) else json.dumps(text, ensure_ascii=False)


def line(event: Dict[str, Any], fields: Optional[List[str]] = None) -> str:
    """One event as one line: time, index and source type, then `name=value` for the
    rest apart from `_id` and `_ingest_time` (or the values of `fields` only)."""
    flat = output.flatten(event)
    if fields:
        return "  ".join(output.cell(flat.get(name), 200) for name in fields)
    lead = [output.cell(flat.get(name), 60) for name in _LEAD if flat.get(name) is not None]
    rest = ["%s=%s" % (name, _word(value)) for name, value in flat.items()
            if name not in _LEAD and name not in _QUIET and not name.startswith("_all.")
            and value is not None]
    return "  ".join(lead + [" ".join(rest)] if rest else lead)


def run_tail(ctx: Context) -> None:
    from .search import _indexes
    args = ctx.args
    text = ctx.read_stdin() if args.text == "-" else args.text
    if not text.strip():
        raise UsageError("Write a filter to follow, for example: trailgrep tail "
                         "'eventName=ConsoleLogin', or '*' for every event.")
    if not 0 <= args.last <= MOST:
        raise UsageError("--last must be between 0 and %d." % MOST)
    if args.count is not None and args.count < 1:
        raise UsageError("--count must be 1 or more.")
    limit_seconds = _seconds(args.duration)
    start = resolve_time(args.start, ctx.now, "--start") if args.start else None
    fields = [name.strip() for name in (args.fields or "").split(",") if name.strip()] or None
    index = _indexes(ctx)
    client = ctx.client()

    shown, waited, said = 0, 0.0, set()   # type: ignore[var-annotated]
    stopped = ""
    answer = client.query.tail(text, limit=max(1, args.last), start=start, index=index)
    first = True
    try:
        while True:
            items = answer.get("items") or []
            if first and args.last == 0:
                items = []        # the first call only places the cursor
            first = False
            for event in items:
                ctx.write(json.dumps(event, ensure_ascii=False, default=str) if ctx.json
                          else line(event, fields))
                shown += 1
                if args.count is not None and shown >= args.count:
                    break
            flush = getattr(ctx.stdout, "flush", None)
            if callable(flush):
                flush()
            _remarks(ctx, answer, said)
            if args.count is not None and shown >= args.count:
                stopped = " (--count)"
                break
            pause = max(0.05, float(answer.get("poll_after_ms") or 2000) / 1000.0)
            if limit_seconds is not None and waited + pause > limit_seconds:
                stopped = " (--for)"
                break
            ctx.deps.sleep(pause)
            waited += pause
            answer = client.query.tail(text, after=answer.get("next"),
                                       limit=MOST if args.count is None
                                       else min(MOST, args.count - shown),
                                       start=start, index=index)
    except KeyboardInterrupt:
        pass
    ctx.note("Stopped after %d event%s%s." % (shown, "" if shown == 1 else "s", stopped))


def _remarks(ctx: Context, answer: Dict[str, Any], said: Any) -> None:
    """What the server said about one answer, each remark once in a row."""
    if answer.get("reset"):
        ctx.note("The tail fell too far behind and began again at the newest events; a "
                 "search finds what lies between.")
    if answer.get("skipped"):
        ctx.note("%s events were left out: more arrived in one second than one call "
                 "reads. A search finds them." % answer["skipped"])
    notes = [str(note) for note in (answer.get("meta") or {}).get("notes") or []]
    for note in notes:
        if note not in said:
            ctx.note(note)
    said.clear()
    said.update(notes)
