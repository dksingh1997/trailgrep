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
           "cut_lists", "events_left_out", "NARROW_QUERIES", "NARROW_QUERIES_VARIABLE"]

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
    events were left unread (`trailgrep.query.Result`). A read that a `head` stopped
    has no `matched` at all: the number it had found is `at_least`."""
    meta = _meta(meta)
    if meta.get("partial") or (meta.get("matched") is None and "at_least" in meta):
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


#: The setting that bounds the counts one call asks for to find the first events of a
#: range that one read cannot sort (`oldest`).
NARROW_QUERIES_VARIABLE = "TRAILGREP_MCP_NARROW_QUERIES"


def _narrow_queries() -> int:
    """`TRAILGREP_MCP_NARROW_QUERIES`, read once when the program starts: from 0 to 500.
    With 0 no range is narrowed. The first events of a range of 30 days are found with
    32 counts at most, and of 50 years with 46."""
    return env_int(NARROW_QUERIES_VARIABLE, 64, 0, 500)


NARROW_QUERIES = _narrow_queries()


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
    only. Then the range is narrowed from its start (`_narrowed`) and the narrower range
    is sorted. What is still cut after that is said, never passed over: the range ends
    in one second that no read can sort, or the first events were not reached within
    the counts one call may ask for (`NARROW_QUERIES`).
    """
    result = _sorted_head(ctx, text, start, end, count)
    if not is_partial(result):
        return _oldest_first(result, count), None, bool(_meta(result).get("more"))
    if start is None or end is None:
        return _oldest_first(result, count), _not_oldest(result), True
    narrowed, why = _narrowed(ctx, text, int(start), int(end), count,
                              _meta(result).get("scanned"))
    if narrowed is None:
        return _oldest_first(result, count), _not_oldest(result, why), True
    # The range holds more than the scan limit, so more than `count`: there are more.
    return _oldest_first(narrowed, count), None, True


def _narrowed(ctx: Any, text: str, start: int, end: int, count: int, sorted_before: Any
              ) -> Tuple[Any, str]:
    """`(result, why)`: a read, not cut, of a range from `start` that holds the `count`
    oldest events of `[start, end)`, which one read could not sort; or None and why no
    such read was made. `sorted_before` is the number of events the cut read had read.

    The search is for the shortest range from `start` that is not known to hold fewer
    than `count` events: every shorter one was counted whole and held fewer, so its
    events are the oldest of the range and one read of it has the best chance to hold
    them all. A count of a range says one of three things:

    - it is whole and below `count`: the range is too short;
    - it is `count` or more (a lower bound is enough): the events are in there;
    - it stopped early below `count` (the server counts the events it reads itself and
      read the newest ones only): the older events of the range were not looked at, so
      the range is too long to tell, and a shorter one is tried.

    The first says so of every shorter range and the other two of none, so the place
    where they meet is found with few counts: ranges that grow by fours from one second
    until one is not too short, and then halves of what lies between the last two. A
    range whose count is whole and no larger than what a read had sorted is read at
    once, once; otherwise the range the search ends at is read. The reads decide: only
    one that is not cut is returned.
    """
    filter_text = text.strip() or "*"
    low, high = start, end  # too short up to `low`; `[start, high)` is not
    width, growing, asked, tried, cut_at = 1, True, 0, False, end
    while high - low > 1 and asked < NARROW_QUERIES:
        if growing and start + width < high:
            point = start + width
            width *= 4
        else:
            growing = False
            point = low + (high - low) // 2
        asked += 1
        tally = ctx.query("%s | stats count() as events" % filter_text, start, point, limit=1)
        rows = records(tally)
        found = rows[0].get("events") if rows else 0
        if not isinstance(found, int) or isinstance(found, bool):
            found = 0
        whole = not is_partial(tally)
        if whole and found < count:
            low = point
            continue
        high, growing = point, False
        fits = not isinstance(sorted_before, int) or isinstance(sorted_before, bool) \
            or found <= sorted_before
        if whole and fits and not tried:
            tried = True
            read = _sorted_head(ctx, text, start, point, count)
            if not is_partial(read):
                return read, ""
            cut_at = point
    if high < cut_at:
        read = _sorted_head(ctx, text, start, high, count)
        if not is_partial(read):
            return read, ""
    if high - low > 1:  # the counts of one call ran out, or none is allowed
        if not asked:
            return None, ""
        return None, ("Its first events were not reached by counting %d narrower ranges, "
                      "which is as many as one call counts. Narrow the range." % asked)
    # `[start, low)` was counted whole and is too short, and one second more was read
    # and cut (the read that came here when `high` is the end of the range).
    if low == start:
        return None, ("The range cannot be narrowed further: the second from %s alone "
                      "holds more events than one read may sort. Add filter terms."
                      % ctx.stamp(low))
    return None, ("Narrowing the range does not help: %s before %s, and with the second "
                  "that follows there are more events than one read may sort. Add filter "
                  "terms." % ("none matches" if count == 1 else "fewer than %d match" % count,
                              ctx.stamp(low)))


def _oldest_first(result: Any, count: int) -> List[Dict[str, Any]]:
    return sorted(records(result), key=oldest_first_key)[:count]


def _not_oldest(result: Any, why: str = "") -> str:
    said = scan_note(result)
    return ("More events match in this range than one read may sort, so these are the "
            "oldest of the newest events read, not the oldest of all. %s%s"
            % (why or "Narrow the range.", " The server says: %s" % said if said else ""))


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
