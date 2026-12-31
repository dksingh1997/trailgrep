"""Build the evidence for one pack over one period.

    evidence = build(app, request, pack, start, end, as_of)

The result is plain data (see `build`), which `render` turns into HTML, JSON or tables.

Every item ends in one of five states, and the report shows which:

    collected       the item returned rows, and its query read every matching event
    empty           it ran, read every matching event and found nothing. For a query that
                    means no matching events were found in the logs this account may read,
                    which is not the same as "it did not happen": the source may not be
                    connected
    partial         it ran, and its query stopped before it had read every matching event
                    (the scan limit, a read of the engine that stopped early, segments
                    left out because their publication could not be verified), or the
                    source of a platform item knows of rows that it could not read
                    (changes whose audit events still wait to be indexed). Its rows
                    are a lower bound, and no rows does not mean that nothing matches.
                    The note says why, in the query's or the source's own words
    not_collected   the account that built the report may not read this, or the part of
                    the product that holds it is not running. The note says what is needed
    error           it could not be run. The note says why

An item made from part of the events is never `empty` and never `collected`, whichever
collector made it: every query an item runs is watched (`_Watched`), so an item that
reads the product's own audit trail is held to the same rule as a query item.

Queries run through `app.query` as the request's account, so its data scope applies:
allowed indexes, the restriction filter and masked fields. Platform items are checked
against the same account's permissions one by one. Nothing in the result says a control
is met; `STATEMENT` is printed on every report to say so.

No events is not the same as no logs. Every query item carries `coverage`, read from the
stored connections when the account holds `connections:read`:

    connected          every source type the item reads has a connection
    partly_connected   some have, some have not; the note names both
    not_connected      none has: the item could not have found anything
    unspecified        the item names no source type; it reads whatever is connected
    not_checked        the account may not read connections, or they could not be read

and `sources`, one entry per source type with how many connections it has, how many are
active and since when. An empty item's note is written from that.
"""

from typing import Any, Dict, List, Mapping, Optional

from . import platform
from .packs import PLATFORM_SOURCES

__all__ = ["build", "connected_sources", "coverage", "pack_statement", "STATEMENT",
           "LIST_STATEMENT", "STATES", "COVERAGE",
           "EMPTY_QUERY_NOTE", "CONNECTIONS_PERMISSION"]

STATES = ("collected", "empty", "partial", "not_collected", "error")
COVERAGE = ("connected", "partly_connected", "not_connected", "unspecified", "not_checked")
#: What the account needs for the report to say whether a source is connected.
CONNECTIONS_PERMISSION = "connections:read"
STATEMENT = (
    "This report collects evidence that can support an audit against {framework}. It is "
    "not an audit opinion, not a certification, and not a statement that your "
    "organization meets any control. Whether a control is met is for your auditor to "
    "decide. The evidence comes only from the logs and settings Trailgrep holds and that "
    "the account building the report may read. An item with no rows means no matching "
    "events were found for the period; it does not prove that nothing happened.")
#: What every statement says, word for word, whatever it is printed on.
_NOT_AN_OPINION = (
    "not an audit opinion, not a certification, and not a statement that your "
    "organization meets any control. Whether a control is met is for your auditor to "
    "decide.")
_FROM = ("The evidence comes only from the logs and settings Trailgrep holds and that the "
         "account building it may read.")
#: Sent with the list of packs, so that a page showing them does not write its own.
LIST_STATEMENT = ("These packs collect evidence that can support an audit. They are %s %s"
                  % (_NOT_AN_OPINION, _FROM))


def pack_statement(framework: Any = None) -> str:
    """What a pack is and is not, for the page that shows one pack: the same words as
    `STATEMENT`, said about the pack before any evidence is built. A pack whose file
    could not be read names no framework."""
    about = "an audit against %s" % framework if isinstance(framework, str) and framework \
        else "an audit"
    return "This pack collects evidence that can support %s. It is %s %s" % (
        about, _NOT_AN_OPINION, _FROM)


#: The note of an empty query item before `coverage` says what is connected.
EMPTY_QUERY_NOTE = ("No matching events were found in the logs this account may read. The "
                    "activity may not have happened, or its source may not be connected.")
_NEEDS = "Not collected: the account that built this report does not hold the permission %s."
#: What a query says about its result, kept on the item as `meta`.
_META = ("partial", "approximate", "exact", "more", "matched", "scanned", "notes")
#: The most characters of a query's own notes that go into the note of a partial item.
_REASON_CHARS = 600
_PARTIAL_ROWS = ("Partial: the query did not read every matching event, so these rows are a "
                 "lower bound and some may be missing.")
_PARTIAL_NO_ROWS = ("Partial: the query did not read every matching event. It found no rows "
                    "in the part it read, which does not mean that nothing matches.")
#: The same two for a platform item whose source says that it could not read every row.
_SOURCE_ROWS = ("Partial: this table does not hold every row that belongs in it, so its "
                "rows are a lower bound and some may be missing.")
_SOURCE_NO_ROWS = ("Partial: this table does not hold every row that belongs in it. It has "
                   "no rows, which does not mean that there are none.")
#: How the note of a platform item that was cut at its limit names the rows it had.
_THERE_ARE, _COULD_READ = "there are", "the source could read"
_NO_EVENTS = "No matching events were found for the period in the logs this account may read."
_NOT_CHECKED = ("No matching events were found in the logs this account may read. Whether "
                "a source for this item is connected was not checked: %s. The activity "
                "may not have happened, or its source may not be connected.")


def _iso(epoch: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain(value: Any) -> Any:
    """A cell as a JSON value that renders the same every time."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def _message(err: BaseException) -> str:
    message = getattr(err, "message", None)
    if isinstance(message, str) and message:
        return message
    to_dict = getattr(err, "to_dict", None)
    if callable(to_dict):
        try:
            found = to_dict().get("error") or {}
            if found.get("message"):
                return str(found["message"])
        except Exception:  # noqa: BLE001
            pass
    return ""


def _stopped(meta: Mapping[str, Any]) -> bool:
    """True when a query says that its result does not cover every matching event."""
    return bool(meta.get("partial") or meta.get("unacknowledged"))


def _said(meta: Mapping[str, Any]) -> Dict[str, Any]:
    """What a query said about its result, as an item keeps it."""
    out = {name: meta.get(name) for name in _META}  # type: Dict[str, Any]
    if "at_least" in meta:
        out["at_least"] = meta["at_least"]  # beside a `matched` of None: nobody counted
    out["notes"] = [" ".join(str(note).split()) for note in meta.get("notes") or [] if note]
    if meta.get("unacknowledged"):
        out["unacknowledged"] = True
    return out


def _partial_note(meta: Mapping[str, Any], rows: bool) -> str:
    """The note of an item whose query did not read every matching event: what that
    means for the rows it has, or for its having none, and the query's own reason."""
    reason = " ".join(" ".join(str(note).split()) for note in meta.get("notes") or [] if note)
    if len(reason) > _REASON_CHARS:
        reason = reason[:_REASON_CHARS - 1] + "\u2026"
    return ("%s %s" % (_PARTIAL_ROWS if rows else _PARTIAL_NO_ROWS, reason)).strip()


def _cut_note(limit: int, total: int, stopped: bool, found: str = "the query returned") -> str:
    """The note of an item that keeps fewer rows than there were, with both numbers."""
    return "Only the first %d rows are shown, of the %s %s%s." % (
        limit, format(total, ","), found, " from the part it read" if stopped else "")


class _Watched(object):
    """The app as the collector of one item sees it. Every query the collector runs is
    remembered with what it said about its result, so that an item made from part of
    the events says so whichever collector made it, and none has to pass it on."""

    def __init__(self, app: Any):
        self._app = app
        self.said = []  # type: List[Mapping[str, Any]]

    def query(self, *args: Any, **kwargs: Any) -> Any:
        result = self._app.query(*args, **kwargs)
        self.said.append(getattr(result, "meta", None) or {})
        return result

    def __getattr__(self, name: str) -> Any:
        return getattr(self._app, name)


def _failed(app: Any, err: BaseException, out: Dict[str, Any]) -> None:
    status = getattr(err, "status", None)
    message = _message(err)
    if status == 403:
        out["status"] = "not_collected"
        out["note"] = "Not collected: %s" % (message or "this account may not read it.")
    elif message and (isinstance(status, int) or type(err).__name__ == "QueryError"):
        out["status"] = "error"
        out["note"] = "Could not be run: %s" % message
    else:
        out["status"] = "error"
        out["note"] = "Could not be run (%s). The details are in the server log." \
            % type(err).__name__
        log = getattr(app, "log", None)
        if callable(log):
            log("compliance: an evidence item failed: %s: %s" % (type(err).__name__, err))


def connected_sources(app: Any, request: Any) -> Any:
    """What is connected, by source type: `{type: {"connections", "active", "since"}}`.

    Read from the stored connections. Returns a text instead, the reason, when that
    cannot be told: the account does not hold `connections:read`, or the connections
    could not be read."""
    access = getattr(request, "access", None)
    if access is None or not access.allowed(CONNECTIONS_PERMISSION):
        return "the account that built this report does not hold the permission %s" \
            % CONNECTIONS_PERMISSION
    try:
        records = app.store.list_all("connections")
    except Exception as err:  # noqa: BLE001 - the report says it could not look
        log = getattr(app, "log", None)
        if callable(log):
            log("compliance: the connections could not be read: %s: %s"
                % (type(err).__name__, err))
        return "the list of connections could not be read"
    found = {}  # type: Dict[str, Dict[str, Any]]
    for record in records:
        body = record.body
        kind = body.get("source_type")
        if not isinstance(kind, str) or not kind:
            continue
        entry = found.setdefault(kind, {"connections": 0, "active": 0, "since": None})
        entry["connections"] += 1
        if (body.get("status") or "active") == "active":
            entry["active"] += 1
        made = getattr(record, "created_at", None)
        if isinstance(made, str) and made and (entry["since"] is None or made < entry["since"]):
            entry["since"] = made
    return found


def _title(kind: str) -> str:
    try:
        from trailgrep.sources import get_source
        found = get_source(kind)
    except Exception:  # noqa: BLE001 - a name is enough when the catalog is not there
        found = None
    return getattr(found, "title", None) or kind


def _names(entries: List[Mapping[str, Any]]) -> str:
    names = [entry["title"] for entry in entries]
    if len(names) <= 2:
        return " and ".join(names)
    return "%s and %s" % (", ".join(names[:-1]), names[-1])


def _state(entry: Mapping[str, Any], start: int) -> str:
    """One connected source type as a sentence: how many connections, paused, how old."""
    count = entry["connections"]
    text = "%s is connected (%d connection%s" % (entry["title"], count,
                                                "" if count == 1 else "s")
    if not entry["active"]:
        text += ", paused"
    elif entry["active"] < count:
        text += ", %d of them paused" % (count - entry["active"])
    text += ")"
    since = entry.get("since")
    if isinstance(since, str) and since[:19] > _iso(start)[:19]:
        text += ("; its oldest connection was created on %s, after this period began, so "
                 "its logs may not cover the whole period" % since[:10])
    return text + "."


def coverage(item: Mapping[str, Any], connected: Any, start: int) -> Dict[str, Any]:
    """What an item's result can be put down to: `{"coverage", "sources", "empty_note",
    "gap_note"}`. `empty_note` is the note of an item that found nothing; `gap_note` is
    added to one that found rows while some of its sources are not connected."""
    wanted = list(item.get("sources") or [])
    if isinstance(connected, str):
        return {"coverage": "not_checked",
                "sources": [{"type": kind, "title": _title(kind), "connected": None,
                             "connections": None, "active": None, "since": None}
                            for kind in wanted],
                "empty_note": _NOT_CHECKED % connected, "gap_note": ""}
    if not wanted:
        total = sum(entry["connections"] for entry in connected.values())
        if not total:
            note = ("No log source is connected at all, so there are no logs this item "
                    "could have found events in. This says nothing about whether the "
                    "activity happened.")
        else:
            note = ("Connected, no matching events. This item reads every source, and %d "
                    "connection%s of %d source type%s exist%s. %s" % (
                        total, "" if total == 1 else "s", len(connected),
                        "" if len(connected) == 1 else "s", "s" if total == 1 else "",
                        _NO_EVENTS))
        return {"coverage": "unspecified", "sources": [], "empty_note": note, "gap_note": ""}
    entries = []
    for kind in wanted:
        have = connected.get(kind) or {}
        entries.append({"type": kind, "title": _title(kind),
                        "connected": bool(have.get("connections")),
                        "connections": int(have.get("connections") or 0),
                        "active": int(have.get("active") or 0), "since": have.get("since")})
    there = [entry for entry in entries if entry["connected"]]
    missing = [entry for entry in entries if not entry["connected"]]
    if not there:
        if len(missing) == 1:
            lead = "No %s source is connected" % missing[0]["title"]
        else:
            lead = "None of the sources this item reads is connected (%s)" % _names(missing)
        note = ("%s, so there are no logs it could have found events in. This says "
                "nothing about whether the activity happened." % lead)
        return {"coverage": "not_connected", "sources": entries, "empty_note": note,
                "gap_note": ""}
    note = "Connected, no matching events. %s %s" % (
        " ".join(_state(entry, start) for entry in there), _NO_EVENTS)
    gap = ""
    if missing:
        gap = "Not connected: %s; activity there would not appear here." % _names(missing)
        note = "%s %s" % (note, gap)
    return {"coverage": "partly_connected" if missing else "connected", "sources": entries,
            "empty_note": note, "gap_note": gap}


def _query_item(app: Any, request: Any, item: Mapping[str, Any], start: int, end: int,
                cache: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    key = "%s\n%d" % (item["query"], item["limit"])
    if key in cache:
        return dict(cache[key])
    out = {"status": "empty", "note": "", "columns": [], "rows": [], "truncated": False,
           "total_rows": None, "meta": None}  # type: Dict[str, Any]
    try:
        result = app.query(request, item["query"], start=start, end=end,
                           limit=item["limit"] + 1, source="compliance")
        out["columns"] = [str(name) for name in (result.columns or [])]
        rows = [[_plain(value) for value in row] for row in (result.rows or [])]
        out["total_rows"] = len(rows)
        out["truncated"] = len(rows) > item["limit"]
        out["rows"] = rows[:item["limit"]]
        meta = getattr(result, "meta", None) or {}
        out["meta"] = _said(meta)
        stopped = _stopped(meta)
        notes = []
        if stopped:
            # From part of the events: not "nothing found" without rows, not whole with them.
            out["status"] = "partial"
            notes.append(_partial_note(meta, bool(out["rows"])))
        elif out["rows"]:
            out["status"] = "collected"
        if out["truncated"]:
            notes.append(_cut_note(item["limit"], len(rows), stopped))
        out["note"] = EMPTY_QUERY_NOTE if out["status"] == "empty" else " ".join(notes)
    except Exception as err:  # noqa: BLE001 - the reason goes into the report
        _failed(app, err, out)
    cache[key] = out
    return dict(out)


def _platform_item(app: Any, request: Any, item: Mapping[str, Any],
                   control: Mapping[str, Any], start: int, end: int) -> Dict[str, Any]:
    out = {"status": "empty", "note": "", "columns": [], "rows": [], "truncated": False,
           "total_rows": None, "meta": None}  # type: Dict[str, Any]
    needs = PLATFORM_SOURCES[item["source"]]
    access = getattr(request, "access", None)
    if access is None or not access.allowed(needs):
        out["status"] = "not_collected"
        out["note"] = _NEEDS % needs
        return out
    watched = _Watched(app)
    try:
        table = platform.collect(watched, request, item["source"], control, start, end)
        out["columns"] = [str(name) for name in table.get("columns") or []]
        rows = [[_plain(value) for value in row] for row in table.get("rows") or []]
        out["total_rows"] = len(rows)
        out["truncated"] = len(rows) > item["limit"]
        out["rows"] = rows[:item["limit"]]
        notes = [table.get("note") or ""]
        stopped = [meta for meta in watched.said if _stopped(meta)]
        if stopped:
            # A source that reads events (the audit trail) read part of them.
            out["status"] = "partial"
            out["meta"] = _said(stopped[0])
            notes.insert(0, _partial_note(stopped[0], bool(out["rows"])))
        elif table.get("incomplete"):
            # The source knows of rows that it could not read, and says which in its
            # note: changes whose audit events still wait to be indexed.
            out["status"] = "partial"
            notes.insert(0, _SOURCE_ROWS if out["rows"] else _SOURCE_NO_ROWS)
        else:
            out["status"] = "collected" if out["rows"] else "empty"
        if out["truncated"]:
            notes.append(_cut_note(item["limit"], len(rows), False,
                                   _COULD_READ if out["status"] == "partial" else _THERE_ARE))
        out["note"] = " ".join(note for note in notes if note)
    except Exception as err:  # noqa: BLE001 - the reason goes into the report
        _failed(app, err, out)
    return out


def _count(items: List[Mapping[str, Any]]) -> Dict[str, int]:
    found = {name: 0 for name in STATES}
    for item in items:
        found[item["status"]] += 1
    return found


def build(app: Any, request: Any, pack: Mapping[str, Any], start: int, end: int,
          as_of: Optional[float] = None,
          controls: Optional[List[str]] = None) -> Dict[str, Any]:
    """The evidence for `pack` between `start` and `end` (epoch seconds), collected as
    `request`'s account.

        {"pack": {"id", "title", "framework", "version", "summary"},
         "period": {"start", "end"}, "generated_at", "collected_by", "statement",
         "controls": [{"id", "title", "description", "rule_tags", "rule_ids",
                       "summary": {state: count},
                       "items": [{"id", "title", "type", "why", "query", "source",
                                  "status", "note", "columns", "rows", "truncated",
                                  "total_rows", "meta", "coverage", "sources"}]}],
         "summary": {"controls", "items", "collected", "empty", "partial",
                     "not_collected", "error", "no_source"}}

    `coverage` and `sources` are set on query items (see the module text) and are None
    on platform items. `no_source` counts the empty items whose sources are not
    connected at all: no logs, as opposed to no events. `total_rows` is how many rows
    there were before the item's limit cut them (`truncated`); it is None for an item
    that did not run. `meta` is what the item's query said about its result (`partial`,
    `approximate`, `exact`, `more`, `matched`, `scanned`, `notes`); it is None for a
    platform item, unless a query that item ran did not read every matching event.

    `controls` limits the result to those control ids. `as_of` is the time printed as
    "generated"; it defaults to the end of the period, so the same period gives the same
    report.
    """
    cache = {}  # type: Dict[str, Dict[str, Any]]
    connected = connected_sources(app, request)
    principal = getattr(request, "principal", None)
    out = {"pack": {key: pack[key] for key in ("id", "title", "framework", "version",
                                               "summary")},
           "period": {"start": _iso(start), "end": _iso(end)},
           "generated_at": _iso(end if as_of is None else as_of),
           "collected_by": getattr(principal, "username", None)
           or getattr(principal, "id", None) or "system",
           "statement": STATEMENT.format(framework=pack["framework"]),
           "controls": []}  # type: Dict[str, Any]
    everything = []  # type: List[Mapping[str, Any]]
    for control in pack["controls"]:
        if controls and control["id"] not in controls:
            continue
        items = []
        for item in control["evidence"]:
            if item["type"] == "query":
                found = _query_item(app, request, item, start, end, cache)
                known = coverage(item, connected, start)
                found["coverage"], found["sources"] = known["coverage"], known["sources"]
                if found["status"] == "empty":
                    found["note"] = known["empty_note"]
                elif found["status"] in ("collected", "partial") and known["gap_note"]:
                    found["note"] = ("%s %s" % (found["note"], known["gap_note"])).strip()
            else:
                found = _platform_item(app, request, item, control, start, end)
                found["coverage"], found["sources"] = None, None
            shown = {"id": item["id"], "title": item["title"], "type": item["type"],
                     "why": item["why"], "query": item["query"], "source": item["source"]}
            shown.update(found)
            items.append(shown)
        everything.extend(items)
        out["controls"].append({
            "id": control["id"], "title": control["title"],
            "description": control["description"], "rule_tags": list(control["rule_tags"]),
            "rule_ids": list(control["rule_ids"]), "summary": _count(items), "items": items})
    summary = {"controls": len(out["controls"]), "items": len(everything)}
    summary.update(_count(everything))
    summary["no_source"] = sum(1 for item in everything if item["status"] == "empty"
                               and item.get("coverage") == "not_connected")
    out["summary"] = summary
    return out
