"""Move the indexes of a deployment from one engine to another.

    plan = plan_move(source, target)            # what a move would do; reads only
    report = move_all(source, target)           # copy every index, then verify each one
    report["ok"]                                # True when every index verified

`source` and `target` are two engine objects (`trailgrep.engine.open_engine`). Only the
methods every engine has are used, so a move works between any two providers. On the
source only reading methods are called (`list_indexes`, `search`, `index_caps`,
`retention`, `commit_timeout`, and `index_uid` and `index_origins` where it has them):
nothing on it is deleted or changed, and going back is a matter of pointing the server
at it again.

How one index is moved (`move_index`):

1. Its settings are read from the source: the profile (`index_caps`), the retention in
   days (`retention`) and the commit timeout (`commit_timeout`). The index is created on
   the target with the same three.
2. The source is asked how many events each UTC day holds (one `date_histogram` on
   `_time`). The events are then copied one day at a time. Inside a day they are read in
   pages, newest first, with the sort the query layer uses (`_time`, then `_shard_doc`
   to break ties) and `search_after` with the sort values of the last hit, so no event
   is skipped or read twice however many share a timestamp. One page is held in memory
   at a time.
3. Each page is sent to the target with `ingest`.
4. The target is counted until the number stops rising, and then the counts are
   compared: the total, and the number of events on each day. Any difference is in the
   report and makes `ok` false.
5. Equal counts do not say that the events are the same: a target can hold other
   events in the same numbers, or miss one event and hold another twice. So when the
   counts agree, the events themselves are compared, day by day (`_identity`): every
   event of the day is read on both sides, each gives a number, and the numbers of a
   day are added up. A day whose count or sum differs is named in the report
   (`content_differences`) and makes `ok` false. A sum, unlike an exclusive or, does
   not cancel an event that is there twice.
6. Copying takes a while, and the source may not have stood still: the server that
   should have been stopped, or another writer, may have sent it an event on a day
   that was read already, which is then in neither the copy nor the count of step 2.
   So what is said of an index is said of the source as it is at the end. Every span
   that was read from the source is read once more and must give the same number as
   the first time (a count alone would not do: one event that arrives while another
   is deleted leaves it as it was), and the index is counted again by day
   (`_source_changes`). When every index is done, each one that verified is counted a
   last time, and with no names given the indexes are listed again (`_last_look`,
   `_appeared`). A source that changed is named in the report (`source_changes`, and a
   sentence in `differences`) and makes `ok` false; an index that was made meanwhile
   gets a report with the status `new`.

What the comparison costs. The source is read twice: the numbers of its events are
taken while they are copied, and once more after the copy (step 6). The target is read
once in full after the copy. An index that is already on the target is read in full on
both sides, once; that is the price of saying "verified" for it. When the counts
differ nothing more is read: the index has failed already.

What step 6 cannot see. No engine gives a view of an index that stands still while it
is read, so between the second reading of a day and the last count there is a time in
which one event that arrives on that day while another of that day is deleted changes
no number that is looked at again. Anything else that happens before the last count is
seen, and what happens after it happens after the move.

An answer that is not whole. An engine can say that an answer leaves out events that
are stored: the built-in one does when segments of new events have no receipt, or when
it could not tell whether they have (`_whole`). Such an answer is not counted and not
copied from, on either side: the index gets the status `failed` and what the engine
said, and nothing more of it is written.

What a copied event is. A search hit holds the event as the engine stores it: every
field, with `_time`, `_type`, `_id`, `_file`, `_ingest_time` and `_long`. It does not
hold `_all`, the text a bare search term looks in, because no engine stores that field.
`ingest` sends an event as it is and derives nothing, so `_all` is built again here from
the stored event with the function ingest uses (`trailgrep.core.flatten.all_values`).
Everything else passes through unchanged. One thing cannot be brought back: a timestamp
in a field that was written in another spelling than the engine stores it in (with an
offset such as `+05:30`, or with trailing zeros in the fraction) is found on the target
by a bare search for the stored spelling only, because the spelling as written is not in
the stored event. Searches on the field itself are not affected.

Running it twice is safe. A day whose count on the target already equals the source,
and whose events are the same ones (step 5, made before anything is written), is not
copied again, so an index that was moved is skipped and a move that stopped between
two days goes on where it stopped. When a day on the target holds some events but not
the same number, or the same number of other events, the copy cannot be completed
without making duplicates or leaving foreign events in: the index is reported as
`differs`, the days are named, and nothing is written and nothing is deleted. What to
do with it is for the person who runs the move; `force` deletes the index on the
target and copies it whole.

What the copy is told. An index on the target is another index than the one on the
source: the engines give them different identities (`Engine.index_uid`), and whoever
wrote down how far it had got with the source (`trailgrep ingest` does, for each file)
would take the copy for an index that has none of it and send everything again. So an
index that verified is told where it came from (`_hand_on`): the identity of the source
index, and the moment the move started to read it, which is what the copy holds. A
source that makes events searchable only after its commit timeout is taken to hold, at
that moment, what it was given up to one commit timeout earlier. What the source was
told about its own origins is handed on behind that. An index that did not verify is
told nothing. A target with no place for it (`set_index_origins`) leaves it to the
caller: the report carries `origins`, `origins_kept` and `target_uid`.

The same engine under two addresses. Deleting on the target would then delete on the
source. Before anything is copied, and before `force` deletes anything, a small empty
index with a random name is created on the target, the source is asked whether it has
it, and it is deleted again (`same_engine`). When the source has it, the move stops.
"""

import calendar
import hashlib
import json
import re
import time
import uuid
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import MAX_PAGE, PROFILES, EngineError
from ..core.flatten import ALL_FIELD, LONG_FIELD, all_values, long_value_paths
from ..core.timeutil import parse_rfc3339

__all__ = ["plan_move", "move_index", "move_all", "target_document", "count_documents",
           "same_engine", "MoveError", "PAGE", "SORT"]

#: Events read from the source, and sent to the target, in one request.
PAGE = 2000
#: The sort of a whole-index read: the one the query layer pages with (see
#: `trailgrep.query.execute`). `_shard_doc` breaks ties between equal timestamps.
SORT = [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]
_DAY = 86400
_EVERYTHING = {"match_all": {}}  # type: Dict[str, Any]
#: The numbers that stand for the events of a day are added up modulo this prime
#: (2**255 - 19).
_PRIME = (1 << 255) - 19
#: Fields the move builds itself (`target_document`): no part of what an event is.
_BUILT = (ALL_FIELD, LONG_FIELD)
#: How a text that is a timestamp begins: a date, any one character, a time with seconds.
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}.[0-9]{2}:[0-9]{2}:[0-9]{2}", re.DOTALL)
#: A span of time an index is read in: `(start, end)` in epoch seconds, None for open.
Slice = Tuple[Optional[int], Optional[int]]

Progress = Callable[[str, int, int], Any]


class MoveError(RuntimeError):
    """The move cannot be done as asked. The message says why in one sentence."""


# --------------------------------------------------------------------------- reading


def _whole(response: Any, name: str) -> Any:
    """The answer of a search, when the engine says that it holds every event of the
    index it was asked for; EngineError when it says that it does not.

    The built-in engine marks an answer `partial` and `unacknowledged` when segments
    of new events are stored without a receipt, or when it could not tell whether
    they have one (`ChunkEngine.search`). The events of such a segment are in neither
    the pages nor the counts, so a copy made from them was called verified without
    events that the source had acknowledged."""
    if isinstance(response, dict) and (response.get("unacknowledged")
                                       or response.get("partial")):
        raise EngineError(
            "the engine said that its answer leaves out events that are stored in the "
            "index %s: segments of it have no receipt, or the engine could not tell "
            "whether they have. `trailgrep engine verify` names them. A copy made now "
            "could miss their events" % (name,), status=503)
    return response


def _total(response: Any) -> int:
    total = ((response or {}).get("hits") or {}).get("total")
    if isinstance(total, dict):
        total = total.get("value")
    return int(total or 0)


def count_documents(engine: Any, name: str) -> int:
    """How many events the index holds now."""
    return _total(_whole(engine.search([name], {"size": 0, "track_total_hits": True,
                                                "query": _EVERYTHING}), name))


def _census(engine: Any, name: str, by_day: bool = False
            ) -> Tuple[int, Optional[Dict[int, int]]]:
    """How many events the index holds, and how many on each UTC day:
    `(total, {first second of the day: events})`. Days without events are left out.

    The days are None when the engine cannot give them (the histogram is refused, for
    example because two events are too many days apart) or when they do not add up to
    the total. The index is then copied and compared as one piece.

    by_day: the engine gave the days before, so a histogram that it refuses now is an
    error and not an engine that has none: what it raises is raised here."""
    body = {"size": 0, "track_total_hits": True, "query": _EVERYTHING,
            "aggs": {"days": {"date_histogram": {"field": "_time", "fixed_interval": "1d"}}}}
    try:
        found = _whole(engine.search([name], body), name)
    except EngineError:
        if by_day:
            raise
        return count_documents(engine, name), None
    total = _total(found)
    days = {}  # type: Dict[int, int]
    buckets = ((found.get("aggregations") or {}).get("days") or {}).get("buckets") or []
    for bucket in buckets:
        events = int(bucket.get("doc_count") or 0)
        if events:
            days[int(bucket["key"]) // 1000] = events
    if sum(days.values()) != total:
        return total, None
    return total, days


def _settings(engine: Any, name: str) -> Dict[str, Any]:
    """The settings `create_index` takes, read from an index."""
    caps = engine.index_caps(name)
    return {"profile": caps.profile,
            "retention_days": engine.retention(name),
            "commit_timeout_secs": max(1, int(round(float(engine.commit_timeout(name))))),
            "long_paths": bool(getattr(caps, "long_paths", True))}


def _pages(engine: Any, name: str, start: Optional[int], end: Optional[int],
           size: int) -> Iterator[List[Dict[str, Any]]]:
    """The stored events of `[start, end)` of an index, a page at a time, each once.

    The next page starts after the sort values of the last hit. An engine that gives
    back one sort value resumes after a timestamp and not after an event, so for such
    an engine the events of the last timestamp of a full page are held back and read
    again with the next page."""
    after = None  # type: Any
    while True:
        body = {"query": _EVERYTHING, "size": size, "sort": SORT}  # type: Dict[str, Any]
        if after is not None:
            body["search_after"] = after
        hits = ((_whole(engine.search([name], body, start, end), name) or {}).get("hits")
                or {}).get("hits") or []
        if len(hits) < size:
            if hits:
                yield [hit["_source"] for hit in hits]
            return
        last = hits[-1].get("sort")
        if not isinstance(last, list) or not last:
            raise MoveError("the engine returned no sort values for the index %s, so it "
                            "cannot be read past the first %d events" % (name, size))
        if len(last) < 2:
            keep = len(hits)
            while keep > 0 and hits[keep - 1].get("sort") == last:
                keep -= 1
            if keep == 0:
                if size < MAX_PAGE:
                    size = MAX_PAGE
                    continue  # ask again for a page that can hold the whole timestamp
                raise MoveError("more than %d events of the index %s share one timestamp "
                                "and the engine cannot page inside a timestamp"
                                % (MAX_PAGE, name))
            hits = hits[:keep]
            last = hits[-1].get("sort")
        yield [hit["_source"] for hit in hits]
        after = last


def target_document(stored: Dict[str, Any], derive_long: bool = False) -> Dict[str, Any]:
    """The event to ingest into the target for an event read from the source.

    stored: the `_source` of a search hit.
    derive_long: build `_long` (the fields that hold a string of 255 bytes or more)
        when the event has none. Set for a source index that was made before `_long`
        existed: the index on the target has the field, and the query layer relies on
        it there.

    `_all` is built again, because the engine does not store it; see the module
    docstring. Everything else is the stored event."""
    event = dict(stored)
    event.pop(ALL_FIELD, None)
    event[ALL_FIELD] = all_values(event)
    if derive_long and LONG_FIELD not in event:
        paths = long_value_paths(event)
        if paths:
            event[LONG_FIELD] = paths
    return event


# --------------------------------------------------------------------------- comparing


def _second(value: Any) -> Optional[int]:
    """The whole second (epoch) of a timestamp written as RFC 3339, in whatever
    spelling; None for anything else."""
    try:
        return calendar.timegm(parse_rfc3339(value).utctimetuple())
    except (ValueError, OverflowError, AttributeError, TypeError):
        return None


def _plain(value: Any) -> Any:
    """A value of an event in a form that does not depend on the engine it is read
    from. Engines hand the same value back in different spellings. A text that is a
    timestamp, in any field, comes back from some as its instant in UTC, written their
    way and, when it is centuries from now, wrapped into the range they can hold: such
    a text becomes `@time` and is not compared. A number that is whole may come back
    with or without a fraction: it becomes the whole number."""
    if isinstance(value, dict):
        return dict((str(key), _plain(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, str):
        return "@time" if _STAMP.match(value) else value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _identity(stored: Dict[str, Any]) -> bytes:
    """What makes a stored event the same event on another engine.

    An event with an `_id` is that id and the second of its `_time`. The id names the
    record the event was made from (the object and the place in it), it is copied as it
    is, and an engine does not respell it; the fields of the event are left out because
    engines do respell those (see `_plain`), which would make a good copy look wrong.
    The price: a copy whose `_id` and time are right and whose other fields are not is
    taken for the same event.

    An event without an `_id` is the second of its `_time` and all of its fields in the
    form `_plain` gives them, without the ones the move builds itself (`_all`,
    `_long`)."""
    second = _second(stored.get("_time"))
    moment = stored.get("_time") if second is None else second
    ident = stored.get("_id")
    if isinstance(ident, str) and ident:
        text = "id\n%s\n%s" % (ident, moment)
    else:
        kept = dict((key, value) for key, value in stored.items() if key not in _BUILT)
        text = "event\n%s\n%s" % (moment, json.dumps(
            _plain(kept), sort_keys=True, separators=(",", ":"), default=str))
    return text.encode("utf-8", "backslashreplace")


def _tally(events: Iterable[Dict[str, Any]], held: Tuple[int, int] = (0, 0)
           ) -> Tuple[int, int]:
    """`(how many, which)` for stored events, added to `held`: their number, and the sum
    modulo `_PRIME` of a number made from the identity of each (SHA-256). Two sets of
    events with the same tally are the same events, each as many times: a sum, unlike
    an exclusive or, does not let an event that is there twice cancel out, and with
    the count beside it an event left out cannot be made up for by another one
    doubled."""
    count, total = held
    for stored in events:
        count += 1
        total = (total + int.from_bytes(hashlib.sha256(_identity(stored)).digest(),
                                        "big")) % _PRIME
    return count, total


def _slices(days: Optional[Dict[int, int]],
            only: Optional[Iterable[int]] = None) -> List[Slice]:
    """The spans an index is read in: one for each day that holds events (or for each
    day of `only`), oldest first; one for everything when the days are not known."""
    if days is None:
        return [(None, None)]
    return [(day, day + _DAY) for day in sorted(days if only is None else only)]


def _read_tally(engine: Any, name: str, span: Slice, size: int) -> Tuple[int, int]:
    """The tally of the events of one span of an index, read a page at a time."""
    found = (0, 0)
    for page in _pages(engine, name, span[0], span[1], size):
        found = _tally(page, found)
    return found


def _unlike(tallies: Dict[Slice, Tuple[int, int]], target: Any, name: str,
            size: int) -> List[Dict[str, Any]]:
    """Read the target span by span and return the spans whose events are not the ones
    `tallies` (span -> tally of the source) stands for, oldest first:
    `[{"day", "source", "target"}]` with the day as `2026-12-20` (None for an index
    compared as one piece) and the number of events read on each side."""
    found = []
    for span in sorted(tallies, key=lambda item: item[0] or 0):
        ours, theirs = tallies[span], _read_tally(target, name, span, size)
        if ours != theirs:
            found.append({"day": None if span[0] is None else _day_name(span[0]),
                          "source": ours[0], "target": theirs[0]})
    return found


def _unlike_words(rows: List[Dict[str, Any]]) -> str:
    """One sentence, without its full stop, for the days `_unlike` found."""
    days = [row["day"] for row in rows if row["day"] is not None]
    if not days:
        return ("the target holds other events than the source, although the counts are "
                "equal")
    named = ", ".join(days[:5]) + (" and %d more" % (len(days) - 5) if len(days) > 5 else "")
    return ("%d day%s of the target hold%s other events than the source, although the "
            "counts are equal (%s)" % (len(days), "" if len(days) == 1 else "s",
                                       "s" if len(days) == 1 else "", named))


# --------------------------------------------------------------------------- deciding


def _day_name(day: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(day))


def _day_differences(days: Optional[Dict[int, int]],
                     other: Optional[Dict[int, int]]) -> List[Dict[str, Any]]:
    """The days whose counts differ, oldest first; empty when either side has no days."""
    if days is None or other is None:
        return []
    return [{"day": _day_name(day), "source": days.get(day, 0), "target": other.get(day, 0)}
            for day in sorted(set(days) | set(other)) if days.get(day, 0) != other.get(day, 0)]


def _decide(total: int, days: Optional[Dict[int, int]], held: int,
            held_days: Optional[Dict[int, int]]) -> Tuple[str, Optional[List[int]], str]:
    """What to do with an index the target already has: `(action, days to copy, why)`.

    action: `skip` (the counts match), `copy` (the target is empty), `resume` (some
    days are there in full and the others are missing) or `differs` (a day is there in
    part, or the target holds something the source does not). The days to copy are None
    when the index is copied as one piece."""
    if days is None or held_days is None:
        if held == total:
            return "skip", [], ""
        if held == 0:
            return "copy", None, ""
        return "differs", [], ("the target holds %d events and the source %d, and the "
                               "counts per day could not be read" % (held, total))
    wrong = [row for row in _day_differences(days, held_days) if row["target"] != 0]
    if wrong:
        first = wrong[0]
        return "differs", [], (
            "%d day%s of the target hold%s a different number of events than the source "
            "(%s: source %d, target %d)" % (len(wrong), "" if len(wrong) == 1 else "s",
                                            "s" if len(wrong) == 1 else "", first["day"],
                                            first["source"], first["target"]))
    todo = sorted(day for day in days if held_days.get(day, 0) == 0)
    if not todo:
        return "skip", [], ""
    return ("copy" if held == 0 else "resume"), todo, ""


def _entry(source: Any, target: Any, name: str) -> Dict[str, Any]:
    total, days = _census(source, name)
    settings = _settings(source, name)
    entry = {"index": name, "documents": total, "profile": settings["profile"],
             "retention_days": settings["retention_days"],
             "commit_timeout_secs": settings["commit_timeout_secs"],
             "on_target": False, "target_documents": None, "action": "copy",
             "reason": ""}  # type: Dict[str, Any]
    if target.index_exists(name):
        held, held_days = _census(target, name)
        entry["on_target"] = True
        entry["target_documents"] = held
        have = target.index_caps(name).profile
        if have != settings["profile"]:
            entry["action"] = "differs"
            entry["reason"] = ("the index has the profile %s on the target and %s on the "
                               "source" % (have, settings["profile"]))
        else:
            entry["action"], _, entry["reason"] = _decide(total, days, held, held_days)
    return entry


def _names(source: Any, names: Optional[Sequence[str]]) -> List[str]:
    have = list(source.list_indexes())
    if not names:
        return have
    unknown = [name for name in names if name not in have]
    if unknown:
        raise MoveError("the source engine has no index named %s. It has: %s"
                        % (", ".join(unknown), ", ".join(have) or "none"))
    return list(dict.fromkeys(names))


def plan_move(source: Any, target: Any,
              names: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    """What a move would do, one entry per index of this deployment on the source (or
    per name in `names`). Nothing is written anywhere.

    Each entry: `index`, `documents`, `profile`, `retention_days` (None: kept for
    ever), `commit_timeout_secs`, `on_target` (the target has an index of this name),
    `target_documents` (None when it has not), `action` (`copy`, `skip`, `resume` or
    `differs`, see `_decide`) and `reason` (why it differs, else empty).

    A plan is made from counts alone and verifies nothing: `skip` and `resume` say that
    the counts of the target fit. The move itself then reads the events of those days
    on both sides, and reports the index as `differs` when they are not the same."""
    return [_entry(source, target, name) for name in _names(source, names)]


# --------------------------------------------------------------------------- moving


def _create(target: Any, name: str, settings: Dict[str, Any]) -> None:
    if settings["profile"] not in PROFILES:
        raise MoveError("the index %s has settings that are none of the profiles %s, so "
                        "it cannot be created again with the same settings"
                        % (name, ", ".join(PROFILES)))
    target.create_index(name, commit_timeout_secs=settings["commit_timeout_secs"],
                        retention_days=settings["retention_days"], exist_ok=False,
                        profile=settings["profile"])


_SAME = ("the source and the target are the same engine: an index made on the target "
         "showed up on the source. Nothing was copied or deleted")


def same_engine(source: Any, target: Any) -> bool:
    """True when both objects reach one engine and one deployment in it, whatever their
    addresses say. An empty index with a random name is created on the target, looked
    for on the source, and deleted again."""
    if source is target:
        return True
    name = "move-check-%s" % uuid.uuid4().hex[:12]
    target.create_index(name, exist_ok=False)
    try:
        return bool(source.index_exists(name))
    finally:
        target.delete_index(name)


def _settle(target: Any, name: str, expected: int, quiet: float,
            sleep: Callable[[float], Any]) -> None:
    """Wait until the target holds `expected` events. An engine makes ingested events
    searchable a while after it accepts them, so the count is asked again for as long
    as it keeps rising, and the wait ends when it has stood still for `quiet` seconds.
    The seconds are the ones slept, so a caller that passes its own `sleep` decides how
    long this really takes."""
    seen = count_documents(target, name)
    still = 0.0
    while seen < expected and still < quiet:
        step = min(1.0, quiet - still)
        sleep(step)
        still += step
        now = count_documents(target, name)
        if now != seen:
            seen, still = now, 0.0


def move_index(source: Any, target: Any, name: str, force: bool = False,
               progress: Optional[Progress] = None, page: int = PAGE,
               settle_seconds: Optional[float] = None,
               sleep: Callable[[float], Any] = time.sleep) -> Dict[str, Any]:
    """Copy one index to the target and verify it. See the module docstring.

    force: delete the index on the target first when it is there, and copy it whole.
    progress: called as `progress(name, events on the target so far, total)` after
        every page.
    page: events per request, at most `MAX_PAGE`.
    settle_seconds: how long the count on the target may stand still below the
        expected number before the comparison is made anyway. None: three times the
        commit timeout of the index, and at least 30 seconds.
    sleep: waits that many seconds between two counts; for tests.

    Returns a report: `index`, `status` (`moved`, `skipped`, `differs` or `failed`),
    `ok`, `source_documents` (what the source holds at the end), `target_documents`,
    `copied`, `rejected`, `profile`,
    `retention_days`, `commit_timeout_secs`, `days_compared`, `day_differences`
    (`[{"day", "source", "target"}]`: days whose counts differ), `events_compared` (the
    events of the source whose identity was looked for on the target; 0 when the counts
    differed already), `content_differences` (`[{"day", "source", "target"}]`: days
    that hold other events although the counts are equal, with the events read on each
    side; `day` is None for an index compared as one piece), `source_changes`
    (`[{"day", "then", "now"}]`: days of the source that do not hold what they held
    when the move began, with their events then and now; empty for a source that
    stood still), `differences` (sentences; empty when `ok`) and `notes` (things to
    know that are not failures).

    `ok` is true only when the counts agree, the events are the same ones, and the
    source holds at the end what it held when it was read.

    Raises MoveError when `force` is set and the target turns out to be the source."""
    if force and same_engine(source, target):
        raise MoveError(_SAME)
    kept = {}  # type: Dict[str, Any]
    report = _move_index(source, target, name, force, progress, page, settle_seconds, sleep,
                         kept)
    _last_look(source, target, [report], kept)
    return report


def _move_index(source: Any, target: Any, name: str, force: bool,
                progress: Optional[Progress], page: int, settle_seconds: Optional[float],
                sleep: Callable[[float], Any], kept: Dict[str, Any]) -> Dict[str, Any]:
    """`move_index` once the two engines are known to be two, up to the last look at
    the source (`_last_look`), which the caller makes when every index is done. An
    index that has no difference so far leaves in `kept` what that look needs, and
    `ok` is still false in its report."""
    size = max(1, min(int(page), MAX_PAGE))
    began = time.time()                 # what the source holds now is what is copied
    origins = _origins(source, name, began)
    total, days = _census(source, name)
    settings = _settings(source, name)
    report = {"index": name, "status": "moved", "ok": False, "source_documents": total,
              "target_documents": None, "copied": 0, "rejected": 0,
              "profile": settings["profile"], "retention_days": settings["retention_days"],
              "commit_timeout_secs": settings["commit_timeout_secs"],
              "days_compared": 0, "day_differences": [], "events_compared": 0,
              "content_differences": [], "source_changes": [], "differences": [],
              "notes": []}  # type: Dict[str, Any]
    todo = None if days is None else sorted(days)  # type: Optional[List[int]]
    tallies = {}  # type: Dict[Slice, Tuple[int, int]]
    exists = target.index_exists(name)
    if exists and force:
        target.delete_index(name)
        exists = False
    if exists:
        held, held_days = _census(target, name)
        have = target.index_caps(name).profile
        if have != settings["profile"]:
            action, why = "differs", ("the index has the profile %s on the target and %s "
                                      "on the source" % (have, settings["profile"]))
        else:
            action, todo, why = _decide(total, days, held, held_days)
        other = []  # type: List[Dict[str, Any]]
        if action in ("skip", "resume"):
            # By their counts these days are on the target already. Whether they hold
            # the same events is found out now, before anything is written.
            missing = set(todo or ())
            there = _slices(days, None if days is None
                            else [day for day in days if day not in missing])
            tallies = dict((span, _read_tally(source, name, span, size)) for span in there)
            report["events_compared"] = sum(tally[0] for tally in tallies.values())
            other = _unlike(tallies, target, name, size)
            if other:
                action, why = "differs", _unlike_words(other)
        if action == "differs":
            report.update(status="differs", target_documents=held,
                          day_differences=_day_differences(days, held_days),
                          content_differences=other)
            report["differences"].append(why + (
                ". Nothing was written to it and nothing was deleted. Look at what the "
                "target holds; to replace it, move the index again with force, which "
                "deletes it on the target and copies it whole." if other else
                ". Nothing was written to it. Move it again with force to delete it on "
                "the target and copy it whole."))
            return report
        if action == "skip":
            report["status"] = "skipped"
    else:
        _create(target, name, settings)
    if target.retention(name) != settings["retention_days"]:
        target.set_retention(name, settings["retention_days"])

    copied = {}  # type: Dict[Slice, Tuple[int, int]]
    if report["status"] != "skipped":
        done = total - sum(days[day] for day in todo) if days is not None and todo is not None \
            else 0
        for span in _slices(days, todo):
            tally = (0, 0)
            for stored in _pages(source, name, span[0], span[1], size):
                sent = target.ingest(name, [target_document(event, not settings["long_paths"])
                                            for event in stored])
                report["copied"] += int(sent.get("ingested") or 0)
                report["rejected"] += int(sent.get("rejected") or 0)
                tally = _tally(stored, tally)       # what was read, for the comparison
                if progress is not None:
                    progress(name, done + report["copied"], total)
            copied[span] = tally
        quiet = settle_seconds if settle_seconds is not None \
            else max(30.0, 3 * float(target.commit_timeout(name)))
        _settle(target, name, total, float(quiet), sleep)

    held, held_days = _census(target, name)
    report["target_documents"] = held
    again = None  # type: Optional[Dict[Slice, Tuple[int, int]]]
    if copied and held == total and not report["rejected"] \
            and not _day_differences(days, held_days):
        # The counts agree. Are these the events that were read from the source?
        report["events_compared"] += sum(tally[0] for tally in copied.values())
        report["content_differences"] = _unlike(copied, target, name, size)
        if not report["content_differences"]:
            # And does the source still hold them? Copying took a while: every span
            # that was read from it, before the copy or during it, is read once more.
            tallies.update(copied)
            again = dict((span, _read_tally(source, name, span, size))
                         for span in sorted(tallies, key=lambda item: item[0] or 0))
    # The source as it is now: what is said of the index is said of that.
    seen = _census(source, name, by_day=days is not None)
    report["source_documents"] = seen[0]
    report["source_changes"] = _source_changes((total, days), seen, tallies, again)
    if days is not None and seen[1] is None:
        report["differences"].append(_NO_DAYS)
    if report["source_changes"]:
        report["differences"].append(_changes_words(
            report["source_changes"], total, seen[0],
            "while the index was %s" % ("copied" if copied else "compared"),
            "when the move began"))
    if held != seen[0]:
        report["differences"].append("the source holds %d events and the target %d"
                                     % (seen[0], held))
    if report["rejected"]:
        report["differences"].append("the target engine rejected %d events"
                                     % report["rejected"])
    if seen[1] is not None and held_days is not None:
        report["days_compared"] = len(set(seen[1]) | set(held_days))
        report["day_differences"] = _day_differences(seen[1], held_days)
        if report["day_differences"] and held == seen[0]:
            report["differences"].append("%d days hold a different number of events"
                                         % len(report["day_differences"]))
    else:
        report["notes"].append("the counts per day could not be read, so only the total "
                               "was compared")
    if report["content_differences"]:
        report["differences"].append(_unlike_words(report["content_differences"]))
    now = _settings(target, name)
    for key, what in (("profile", "profile"), ("retention_days", "retention in days")):
        if now[key] != settings[key]:
            report["differences"].append("the %s is %s on the source and %s on the target"
                                         % (what, settings[key], now[key]))
    if now["commit_timeout_secs"] != settings["commit_timeout_secs"]:
        report["notes"].append("the commit timeout is %d seconds on the source and %d on "
                               "the target" % (settings["commit_timeout_secs"],
                                               now["commit_timeout_secs"]))
    if not report["differences"]:
        kept[name] = (seen, held_days, origins)
    return report


_NO_DAYS = ("the source counted its events by day when the move began and its days do "
            "not add up now, so the index is not called verified. Run the move again: it "
            "compares the index")


def _source_changes(then: Tuple[int, Optional[Dict[int, int]]],
                    now: Tuple[int, Optional[Dict[int, int]]],
                    first: Optional[Dict[Slice, Tuple[int, int]]] = None,
                    again: Optional[Dict[Slice, Tuple[int, int]]] = None
                    ) -> List[Dict[str, Any]]:
    """Where the source is not what it was, oldest first: `[{"day", "then", "now"}]`,
    with the day as `2026-12-20` (None for an index looked at as one piece) and the
    number of events it held at the first look and at the second. Empty when nothing
    was seen to change.

    then, now: two answers of `_census`. Their days are compared, or their totals when
    one of them has no days.
    first, again: what `_read_tally` gave for each span at two moments, for a source
    that was read twice. A span whose events are other ones in the same number is
    found by these alone: one event that arrives while another is deleted leaves every
    count as it was."""
    rows = {}  # type: Dict[Optional[int], Dict[str, Any]]
    if then[1] is not None and now[1] is not None:
        for day in set(then[1]) | set(now[1]):
            if then[1].get(day, 0) != now[1].get(day, 0):
                rows[day] = {"day": _day_name(day), "then": then[1].get(day, 0),
                             "now": now[1].get(day, 0)}
    elif then[0] != now[0]:
        rows[None] = {"day": None, "then": then[0], "now": now[0]}
    for span in again or ():
        before = (first or {}).get(span, (0, 0))
        if again[span] != before and span[0] not in rows:
            rows[span[0]] = {"day": None if span[0] is None else _day_name(span[0]),
                             "then": before[0], "now": again[span][0]}
    return [rows[key] for key in sorted(rows, key=lambda day: -1 if day is None else day)]


def _changes_words(rows: List[Dict[str, Any]], then: int, now: int, when: str,
                   since: str) -> str:
    """One sentence, without its full stop, for what `_source_changes` found."""
    days = ["%s: %d then, %d now" % (row["day"], row["then"], row["now"])
            for row in rows if row["day"] is not None]
    named = ", ".join(days[:5]) + (" and %d more" % (len(days) - 5) if len(days) > 5 else "")
    if then != now:
        what = "it held %d events %s and holds %d now" % (then, since, now)
    else:
        what = "it holds as many events as %s, and other ones" % since
    return ("the source changed %s: %s%s. Something still writes to it or deletes from "
            "it. Stop that and run the move again" % (when, what,
                                                      " (%s)" % named if named else ""))


def _last_look(source: Any, target: Any, reports: List[Dict[str, Any]],
               kept: Dict[str, Any]) -> None:
    """The end of a move. Each index that has no difference so far is counted on the
    source once more, by day: it was compared a while ago when other indexes were
    moved after it, and what is said of it is said of the source as it is when the
    move ends. An index that changed since, or cannot be counted, does not verify.
    One that stood still is told what it is a copy of (`_hand_on`), and `ok` is set."""
    for report in reports:
        if report["index"] not in kept or report["differences"]:
            continue
        then, held_days, origins = kept[report["index"]]
        try:
            now = _census(source, report["index"], by_day=then[1] is not None)
        except EngineError as err:
            report["differences"].append(
                "the source could not be counted once more at the end (%s), so the index "
                "is not called verified. Run the move again: it compares the index" % (err,))
            continue
        if then[1] is not None and now[1] is None:
            report["differences"].append(_NO_DAYS)
            continue
        changes = _source_changes(then, now)
        if changes:
            report.update(source_documents=now[0], source_changes=changes,
                          day_differences=_day_differences(now[1], held_days))
            report["differences"].append(_changes_words(
                changes, then[0], now[0], "after the index was compared", "then"))
            continue
        _hand_on(target, report["index"], origins, report)
    for report in reports:
        if report["index"] in kept:
            report["ok"] = not report["differences"]


def _appeared(source: Any, wanted: Sequence[str],
              reports: List[Dict[str, Any]]) -> None:
    """The indexes the source has now and did not have when the move listed them: each
    gets a report of its own, with the status `new`, that does not verify. A source
    that cannot be listed leaves that unknown, and no index that had verified does."""
    try:
        have = list(source.list_indexes())
    except EngineError as err:
        for report in reports:
            if not report["differences"]:
                report["differences"].append(
                    "the source could not list its indexes at the end (%s), so it is not "
                    "known whether one was made while these were moved. Run the move "
                    "again: it compares the indexes" % (err,))
        return
    for name in have:
        if name in wanted:
            continue
        try:
            total = count_documents(source, name)  # type: Optional[int]
        except EngineError:
            total = None
        reports.append({"index": name, "status": "new", "ok": False,
                        "source_documents": total, "target_documents": None,
                        "copied": 0, "rejected": 0, "days_compared": 0,
                        "day_differences": [], "events_compared": 0,
                        "content_differences": [], "source_changes": [],
                        "differences": ["the index was made on the source after the move "
                                        "began, and was not copied. Something still "
                                        "writes to the source. Stop that and run the "
                                        "move again: it copies this index"],
                        "notes": []})


def _origins(source: Any, name: str, began: float) -> List[Dict[str, Any]]:
    """What a copy of the index that is read from `began` on is a copy of, nearest
    first (`Engine.index_origins`): the index itself, and behind it what it was copied
    from. Empty when the source cannot say what its index is.

    A source that does not make an event searchable at once may have accepted, in the
    seconds before `began`, events that the copy does not find. The copy is then said
    to hold what the source was given up to one commit timeout before `began`: what
    is written down as sent later than that is sent again, where it may be there
    twice, and never taken to be there when it is not."""
    asked = getattr(source, "index_uid", None)
    uid = asked(name) if callable(asked) else None
    if uid is None:
        return []
    at = began
    if not getattr(source, "commits_immediately", False):
        at -= float(source.commit_timeout(name))
    older = getattr(source, "index_origins", None)
    return [{"uid": str(uid), "at": at}] + (list(older(name)) if callable(older) else [])


def _hand_on(target: Any, name: str, origins: List[Dict[str, Any]],
             report: Dict[str, Any]) -> None:
    """The index verified: tell the copy on the target what it is a copy of. A target
    that cannot be told leaves `origins_kept` false in the report, for the caller to
    keep `origins` somewhere else. One that can and fails makes the index one that did
    not verify: the next move finds it there, compares it again and tells it then."""
    if not origins:
        return      # a source that cannot say what its index is: there is nothing to tell
    asked = getattr(target, "index_uid", None)
    report.update(origins=origins, origins_kept=False,
                  target_uid=asked(name) if callable(asked) else None)
    keep = getattr(target, "set_index_origins", None)
    if not callable(keep):
        return
    try:
        keep(name, origins)
    except EngineError as err:
        report["differences"].append(
            "the events are all there, and the index could not be told where they came "
            "from (%s). Run the move again: it compares the index and tells it then" % (err,))
        return
    report["origins_kept"] = True


def move_all(source: Any, target: Any, names: Optional[Sequence[str]] = None,
             progress: Optional[Progress] = None, dry_run: bool = False,
             force: bool = False, **options: Any) -> Dict[str, Any]:
    """Move every index of this deployment (or the ones in `names`) to the target.

    dry_run: only plan; nothing is written. `indexes` then holds the plan entries.
    force, progress and `options` (`page`, `settle_seconds`, `sleep`): as for
    `move_index`.

    Returns `{"dry_run", "ok", "indexes"}`: one report per index, in the order of the
    names, and `ok` true when every index verified. An index that fails does not stop
    the others; its report has the status `failed` and the reason in `differences`.
    With no names given, an index that the source has at the end and did not have at
    the start gets a report too, after the others, with the status `new`: it was not
    copied, and `ok` is false.

    Raises MoveError for a name the source does not have, and when the target turns out
    to be the source (see `same_engine`)."""
    if source is target:
        raise MoveError(_SAME)
    wanted = _names(source, names)
    if dry_run:
        return {"dry_run": True, "ok": True, "indexes": plan_move(source, target, wanted)}
    if same_engine(source, target):
        raise MoveError(_SAME)
    page = options.pop("page", PAGE)
    settle_seconds = options.pop("settle_seconds", None)
    sleep = options.pop("sleep", time.sleep)
    if options:
        raise TypeError("unknown options: %s" % ", ".join(sorted(options)))
    reports = []
    kept = {}  # type: Dict[str, Any]
    for name in wanted:
        try:
            reports.append(_move_index(source, target, name, force, progress, page,
                                       settle_seconds, sleep, kept))
        except (EngineError, MoveError) as err:
            reports.append({"index": name, "status": "failed", "ok": False,
                            "source_documents": None, "target_documents": None,
                            "copied": 0, "rejected": 0, "days_compared": 0,
                            "day_differences": [], "events_compared": 0,
                            "content_differences": [], "source_changes": [],
                            "differences": [str(err)], "notes": []})
    if not names:
        _appeared(source, wanted, reports)
    _last_look(source, target, reports, kept)
    return {"dry_run": False, "ok": all(report["ok"] for report in reports),
            "indexes": reports}
