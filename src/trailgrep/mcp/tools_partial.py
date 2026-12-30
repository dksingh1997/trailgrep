"""What a tool says when its answer is made from part of the data. No tool is defined here.

One rule holds for every tool. An answer is computed over everything that matches: the
engine is asked for the aggregate, or a list is read to its end within a bound that is a
setting. When that cannot be done, the answer says so in a field and in words an agent
reads, with the marks the server itself uses for a query (`trailgrep.query.Result`):

- `partial`: a number or a list was made from part of the events or the records. It is
  true, or a sentence that says which part and why.
- `complete: false`, with `note` and, when the number is known, `rows_left_out`: a kept
  result holds fewer rows than its query produced.
- `<name>_exact: false`: the number `<name>` is a lower bound.
- `more`, or `<list>_not_listed`: a list is the head of a longer one.

    result = ctx.query(text, start, end)
    if is_partial(result): ...                 # the scan limit stopped a read
    if not counted(result.meta): ...           # `matched` is not the number that match
    events, problem = oldest(ctx, text, start, end, 5)   # the five oldest, or why not
"""

import os
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.query.predicate import rfc3339_micros
from trailgrep.query.stages import oldest_first_key

from .common import records
from .render import clip

__all__ = ["env_int", "is_partial", "counted", "scan_note", "SCAN_STOPPED", "edge", "oldest",
           "cut_lists", "events_left_out"]

#: What a result says when a read stopped at the scan limit.
SCAN_STOPPED = ("The scan limit stopped the query early, so counts are a lower bound. "
                "Narrow the time range or add filter terms.")


def env_int(name: str, default: int, low: int, high: int) -> int:
    """The whole number in the environment variable `name`, held to `low`..`high`; the
    default when it is not set or is no number."""
    text = os.environ.get(name, "").strip()
    try:
        found = int(text) if text else default
    except ValueError:
        found = default
    return max(low, min(found, high))


def _meta(result: Any) -> Dict[str, Any]:
    meta = result if isinstance(result, dict) else getattr(result, "meta", None)
    return meta if isinstance(meta, dict) else {}


def is_partial(result: Any) -> bool:
    """Whether a result (or its meta) was made from part of the matching events: a read
    stopped at the scan limit, or the engine cut a list short."""
    return bool(_meta(result).get("partial"))


def counted(meta: Any) -> bool:
    """Whether `matched` is the number of events that match. It is the number read so
    far when a read stopped early, and when the filter is checked event by event and
    events were left unread (`trailgrep.query.Result`)."""
    meta = _meta(meta)
    if meta.get("partial"):
        return False
    return not (meta.get("more") and meta.get("exact") is False)


def scan_note(result: Any) -> Optional[str]:
    """The server's own sentence about a read that stopped early, when it gave one."""
    for note in _meta(result).get("notes") or []:
        if "scan limit" in str(note) or "result covers" in str(note):
            return clip(str(note), 300)
    return None


def events_left_out(meta: Any, kept: int, most: int) -> Dict[str, Any]:
    """What a result of events that holds fewer than its query gives says about itself;
    nothing when it holds them all. `kept` events are held and `most` is as many as one
    read keeps.

    The server says that events remain (`more`), and the number is given only when the
    server counted the events the query gives: not when the filter is checked event by
    event and the read stopped with events left, not when a read stopped at the scan
    limit, and not when the query has stages (`staged`: the count is then of the events
    before them). Then `matched` is a lower bound at best and is called one.
    """
    meta = _meta(meta)
    matched = meta.get("matched")
    known = isinstance(matched, int) and not isinstance(matched, bool)
    if "more" in meta:
        cut = bool(meta["more"]) or bool(meta.get("partial"))
    else:  # a result that was not made by the executor: its count is all there is to go by
        cut = bool(meta.get("partial")) or (kept >= most and known and matched > kept)
    if not cut:
        return {}  # the query asked for no more (a head, a dedup), or these are all
    if known and matched > kept and counted(meta) and not meta.get("staged"):
        return {"complete": False, "rows_left_out": matched - kept,
                "note": "%d events matched; the newest %d are kept for paging. Aggregate "
                        "with stats, or narrow the range, to see them all." % (matched, kept)}
    if meta.get("staged"):
        why = ("the server counts the events before the stages of the query, not the "
               "events the stages give")
    elif meta.get("partial"):
        why = "the scan limit stopped the read"
    else:
        why = ("the filter is checked event by event and the read stopped when it had "
               "these")
    least = " (at least %d)" % matched \
        if known and matched > kept and not meta.get("staged") else ""
    return {"complete": False,
            "note": "More events match than the %d kept for paging%s; how many is not "
                    "known, because %s. Count them with `| stats count()`, aggregate with "
                    "stats, or narrow the range, to see them all." % (kept, least, why)}


def edge(rows: Any, name: str, pick: Any) -> Optional[str]:
    """The earliest (`pick` is `min`) or latest (`max`) of the rows' `name`, by the
    instant and as the engine printed it. The engine cuts a fraction after its last
    digit that is not zero, so as text a whole second reads later than its fractions."""
    timed = [(micros, text) for micros, text in
             ((rfc3339_micros(text), text) for text in
              (str(row.get(name)) for row in rows if row.get(name)))
             if micros is not None]
    return pick(timed)[1] if timed else None


def _sorted_head(ctx: Any, text: str, start: Any, end: Any, count: int) -> Any:
    return ctx.query("%s | sort _time | head %d" % (text.strip() or "*", count), start, end,
                     limit=count)


def oldest(ctx: Any, text: str, start: Optional[int], end: Optional[int], count: int
           ) -> Tuple[List[Dict[str, Any]], Optional[str], bool]:
    """`(events, problem, more)`: the `count` oldest events that match the filter `text`
    in `[start, end)`, oldest first. `problem` is None when they are the oldest, else a
    sentence that says why they may not be. `more` says that the server returned fewer
    events than the read asked for (its own limit for the caller).

    The engine hands events out newest first, so the oldest are found by sorting what a
    read returns, and a read that stopped at the scan limit sorted the newest events
    only. Then the range is narrowed from its start, a few seconds at first, until the
    engine's count says it holds `count` events, and that range is sorted. What is
    still cut after that (more events in the narrowed range than one read holds) is
    said, never passed over.
    """
    result = _sorted_head(ctx, text, start, end, count)
    if not is_partial(result):
        return _oldest_first(result, count), None, bool(_meta(result).get("more"))
    if start is None or end is None:
        return _oldest_first(result, count), _not_oldest(result), True
    width, last = 1, None
    while start + width < end:
        tally = ctx.query("%s | stats count() as events" % (text.strip() or "*"), start,
                          start + width, limit=1)
        rows = records(tally)
        found = rows[0].get("events") if rows else 0
        if isinstance(found, int) and found >= count:
            last = start + width  # a lower bound is enough: the events are in there
            break
        if is_partial(tally):
            break  # the count itself stopped early: nothing shows where the events are
        width *= 4
    if last is None:
        return _oldest_first(result, count), _not_oldest(result), True
    narrowed = _sorted_head(ctx, text, start, last, count)
    if is_partial(narrowed):
        return _oldest_first(narrowed, count), _not_oldest(narrowed), True
    # The range holds more than the scan limit, so more than `count`: there are more.
    return _oldest_first(narrowed, count), None, True


def _oldest_first(result: Any, count: int) -> List[Dict[str, Any]]:
    return sorted(records(result), key=oldest_first_key)[:count]


def _not_oldest(result: Any) -> str:
    said = scan_note(result)
    return ("More events match in this range than one read may sort, so these are the "
            "oldest of the newest events read, not the oldest of all. Narrow the range.%s"
            % (" The server says: %s" % said if said else ""))


def cut_lists(out: Dict[str, Any], **lists: Any) -> None:
    """Say which lists of a record are shown in part. Each argument is
    `(shown, total, which)`, for example `notes=(10, 15, "the newest")`; the ones that
    are whole add nothing. `not_all_shown` then holds one sentence a list."""
    said = []
    for name in sorted(lists):
        shown, total, which = lists[name]
        if total > shown:
            said.append("%s: %s %d of %d" % (name, which, shown, total))
    if said:
        out["not_all_shown"] = said
