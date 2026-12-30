"""Run a report's sections and build the document that `render` turns into files.

    document = Runner(app).document(request, body, as_of, report_id="rep_...")

- Every query goes through `app.query` as `request`'s principal, so that account's
  allowed indexes, restriction filter and masked fields apply. A scheduled run passes a
  request built for the report's owner; "run now" and preview pass the caller's.
- The period is the report's range resolved against `as_of` (the scheduled time), not
  against the clock, so a run that starts late covers the period it was meant to.
- One part that fails is recorded with its reason and counted in `errors`; the others
  still run. The service decides what a failed part means for the run.
- A part says what it does not hold. `incomplete`: the query could not read every
  matching event (a scan limit, a read of the engine that stopped early, segments left
  out because their publication could not be verified), so its figures are a lower
  bound. Such a part is counted in `errors` too, and `first_failure` names it: a report
  with one is not a success. `cut`: the query returned more rows than the section's
  `limit` keeps. That is what the limit is for, and no failure; every format says it.
- The limit of a section is applied once, to the result of its query, before anything
  is drawn (`Held`). The chart, the number, the table on the page and the table behind
  it are all built from the rows that were kept, so no chart type and no display
  option (`rows`, `limit`, `series_limit`) can show a row past the limit.
- A dashboard is run only when the account the run is made as may see it
  (`trailgrep.dashboards.sharing`). One that it may not see is left out: the section gets
  the status `skipped` and a `note`, and nothing of the dashboard, not even its name,
  goes into the document. A skipped section is not a failure.
- The document holds no timings and no run id: the same data gives the same document.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError
from trailgrep.dashboards.model import resolve_range
from trailgrep.dashboards.runner import PANEL_ROWS, describe_error
from trailgrep.dashboards.shape import shape
from trailgrep.query import parse

from . import schedule as schedules
from .model import DEFAULT_ROWS, MAX_ROWS, iso, section_kind

__all__ = ["Runner", "Skipped", "Held", "table_of", "kept", "failures", "first_failure",
           "skipped", "unfinished", "cuts", "section_limit", "incomplete_of",
           "INCOMPLETE", "UNVERIFIED", "LOWER_BOUND"]

_META = ("exact", "approximate", "partial", "more", "matched", "scanned", "notes")
#: The codes of a part that does not hold every matching event (`block["incomplete"]`).
INCOMPLETE, UNVERIFIED, LOWER_BOUND = "partial_result", "unverified_publication", "lower_bound"
#: The most characters of the query's own notes that go into the reason of such a part.
_REASON_CHARS = 600
#: Words of a query note that say why a read did not cover everything.
_STOPPED = ("scan limit", "stopped", "omitted", "no receipt", "cut", "covers", "incomplete",
            "one page", "no progress", "missing")
#: Series kept apart in a chart before the rest are added up as "Other".
_SERIES = 7


def _cut(text: Any, limit: int = 40) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def table_of(data: Mapping[str, Any]) -> Dict[str, Any]:
    """The plain table behind chart-ready data, for CSV and the table under a chart."""
    kind = data.get("kind")
    if kind == "table":
        return {"columns": [item["name"] if isinstance(item, Mapping) else item
                            for item in data.get("columns") or []],
                "rows": [list(row) for row in data.get("rows") or []]}
    if kind == "stat":
        return {"columns": [data.get("label") or "value"], "rows": [[data.get("value")]]}
    if kind == "pie":
        return {"columns": ["name", data.get("label") or "value"],
                "rows": [[item.get("name"), item.get("value")]
                         for item in data.get("slices") or []]}
    if kind == "heatmap":
        xs, ys = data.get("x") or [], data.get("y") or []
        return {"columns": ["x", "y", data.get("label") or "value"],
                "rows": [[xs[column], ys[line], value]
                         for column, line, value in data.get("cells") or []]}
    if kind == "map-table":
        return {"columns": [data.get("code_column") or "country",
                            data.get("label") or "value", "share"],
                "rows": [[item.get("code"), item.get("value"), item.get("share")]
                         for item in data.get("rows") or []]}
    series = data.get("series") or []
    if data.get("categories") is not None and not data.get("time"):
        first, labels = data.get("x_label") or "category", data.get("categories") or []
    else:
        first, labels = "_time", data.get("x") or []
    rows = []
    for place, label in enumerate(labels):
        rows.append([label] + [item["values"][place] if place < len(item["values"]) else None
                               for item in series])
    return {"columns": [first] + [item.get("name") for item in series], "rows": rows}


def kept(table: Mapping[str, Any], limit: int) -> Dict[str, Any]:
    """The rows of a table that a section keeps: its `limit` at most, the first in the
    order the query gave them. `limit` on a query caps the events it returns and not the
    rows of a table (`stats ... by`, `fields`, `sort`), so the cut is made here. A table
    that had more rows says so (`truncated`) and how many it had (`total_rows`), so that
    no format gives a part of the rows as all of them."""
    out = dict(table)
    rows = list(table.get("rows") or [])
    if len(rows) > limit:
        out.update(rows=rows[:limit], total_rows=len(rows), truncated=True)
    return out


def _whole(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 \
        else None


def section_limit(section: Mapping[str, Any]) -> int:
    """The most rows a query section keeps: its `limit`, never more than `MAX_ROWS`,
    and `DEFAULT_ROWS` when it has none that is a whole number of 1 or more."""
    value = _whole(section.get("limit"))
    return min(value, MAX_ROWS) if value else DEFAULT_ROWS


class Held(object):
    """The result of a section's query, cut to the rows the section keeps.

    It stands in for the result wherever the section is built (`columns`, `rows`,
    `events`, `meta`), so nothing that is drawn or written can hold a row past `limit`.
    `cut` is None when every row the query returned is kept, else

        {"kept": 10, "of": 250, "at_least": False, "limit": 10, "figure": True}

    `of` is how many rows the query returned: the rows of a table, or for events the
    number that match (`meta.matched`, which the engine counted) when more match than
    the limit let the query return (`meta.more`). `at_least` says that `of` is a lower
    bound: the engine could not count the matches on its own, or the read stopped early.
    `figure` says that what the part draws (its chart, its number) was built from the
    kept rows alone; it is False for events, whose count is the engine's own.

    `staged` says that the query has a stage after its filter (`where`, `dedup`, `sort`,
    `eval`, `head`). `meta.matched` is then what the filter matched before the stages
    took events away or let them all through, so it is not how many events the query
    returns. `recount` asks the same query for its count (`... | count`); `of` is that
    number, and `total` holds it for a single number to print. A count that cannot be
    had, or that did not read every event, leaves `of` a lower bound (`at_least`)."""

    def __init__(self, result: Any, limit: int, staged: bool = False,
                 recount: Optional[Callable[[], Any]] = None):
        meta = getattr(result, "meta", None) or {}
        self.meta = meta
        self.columns = getattr(result, "columns", None)
        self.cursor = None
        self.cut = None  # type: Optional[Dict[str, Any]]
        self.staged = bool(staged)
        self.total = None  # type: Optional[int]
        stopped = bool(meta.get("partial"))
        if self.columns is not None:
            rows = list(getattr(result, "rows", None) or [])
            self.rows = rows[:limit]  # type: Optional[List[Any]]
            self.events = None  # type: Optional[List[Any]]
            kept_rows, returned, at_least = len(self.rows), len(rows), stopped
        else:
            events = list(getattr(result, "events", None) or [])
            self.rows = None
            self.events = events[:limit]
            kept_rows, returned, at_least = len(self.events), len(events), stopped
            if meta.get("more") or meta.get("truncated"):
                matched = _whole(meta.get("matched")) or 0
                counted = meta.get("exact") is True and not stopped and matched > kept_rows
                if self.staged:
                    # What the filter matched is not what the stages let through: the
                    # query is asked how many events it returns.
                    matched, whole = (0, False) if stopped else _asked(recount)
                    counted = whole and matched > kept_rows
                    if counted:
                        self.total = matched
                    elif whole and matched == kept_rows == returned:
                        # The query returns as many events as are kept (`head 100` under
                        # a limit of 100): nothing was left out.
                        return
                returned = max(returned, matched if counted else max(matched, kept_rows + 1))
                at_least = not counted
        if returned > kept_rows:
            self.cut = {"kept": kept_rows, "of": returned, "at_least": bool(at_least),
                        "limit": limit, "figure": self.columns is not None}


def _asked(recount: Optional[Callable[[], Any]]) -> Tuple[int, bool]:
    """(the number a query gave when it was asked for its count, that count covers every
    event). (0, False) when there is nobody to ask, the count failed or its answer is
    not one whole number: the caller then has a lower bound and says so, and the reason
    a query fails is the part's own when the part itself fails."""
    if recount is None:
        return 0, False
    try:
        again = recount()
    except Exception:  # noqa: BLE001 - no count is a lower bound, which the part reports
        return 0, False
    rows = getattr(again, "rows", None) or []
    if getattr(again, "columns", None) is None or len(rows) != 1 or len(rows[0]) != 1:
        return 0, False
    number = _whole(rows[0][0])
    if number is None:
        return 0, False
    meta = getattr(again, "meta", None) or {}
    return number, not (meta.get("partial") or meta.get("unacknowledged"))


def incomplete_of(meta: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Why a result does not cover every matching event, as `{"code", "message"}`, or
    None when it does. The reason is the query's own (`meta.notes`)."""
    meta = meta or {}
    if not (meta.get("partial") or meta.get("unacknowledged")):
        return None
    notes = [" ".join(str(note).split()) for note in meta.get("notes") or [] if note]
    said = [note for note in notes if any(word in note.lower() for word in _STOPPED)] or notes
    reason = " ".join(said) or "A read of the engine stopped before it had read every " \
                                "matching event."
    if len(reason) > _REASON_CHARS:
        reason = reason[:_REASON_CHARS - 1] + "\u2026"
    return {"code": UNVERIFIED if meta.get("unacknowledged") else INCOMPLETE,
            "message": "The result does not cover every matching event, so its figures "
                       "are a lower bound. %s" % reason}


class Skipped(Exception):
    """A section that is left out on purpose. The message is the note printed in its
    place."""


class Runner(object):
    """Builds report documents for one app."""

    def __init__(self, app: Any):
        self.app = app

    def _error(self, err: BaseException) -> Dict[str, Any]:
        found = describe_error(err, getattr(self.app, "log", None))
        if found.get("code") == "internal_error":
            found["message"] = "This part could not be run (%s). The details are in the " \
                               "server log." % type(err).__name__
        found["status"] = getattr(err, "status", None)
        return found

    # -- one section ----------------------------------------------------------------------

    def _query_block(self, request: Any, section: Mapping[str, Any], start: int,
                     end: int) -> Dict[str, Any]:
        kind = section_kind(section.get("kind") or "table")
        block = {"id": section["id"], "title": "", "kind": kind, "query": section["query"],
                 "status": "ok", "error": None, "data": None, "table": None,
                 "meta": None, "incomplete": None, "cut": None}  # type: Dict[str, Any]
        try:
            limit = section_limit(section)
            parsed = parse(section["query"])
            # The one place the limit is applied: everything below reads `held`.
            held = Held(self.app.query(request, section["query"], start=start, end=end,
                                       limit=limit, source="report"), limit,
                        staged=bool(parsed.stages),
                        recount=lambda: self.app.query(
                            request, section["query"] + " | count", start=start, end=end,
                            limit=limit, source="report"))
            options = dict(section.get("options") or {})
            shown = _whole(options.get("rows"))
            options["rows"] = min(shown, limit) if shown else limit
            if kind in ("line", "area", "bar"):
                options.setdefault("limit", _SERIES)
            # A time axis is filled from the start of the period to its end. Rows that
            # were cut would be drawn as buckets with nothing in them, so the axis of a
            # cut result covers the buckets that were kept and no more.
            first, last = (None, None) if held.cut and held.cut["figure"] else (start, end)
            data = shape(kind, held, parsed, options, first, last)
            if held.total is not None and data.get("kind") == "stat" \
                    and data.get("at_least") is True:
                # The query counted what it returns: that is the number, not the rows kept.
                data = dict(data, value=held.total)
                del data["at_least"]
            if held.columns is not None:
                table = {"columns": list(held.columns),
                         "rows": [list(row) for row in held.rows or []]}
            else:
                table = table_of(shape("table", held, parsed, dict(options, rows=limit),
                                       start, end))
            if held.cut is not None:
                said = {"total_rows": held.cut["of"], "truncated": True}
                if held.cut["at_least"]:
                    said["at_least"] = True
                for found in (table, data) if data.get("kind") == "table" else (table,):
                    found.update(said)
                    if not held.cut["at_least"]:
                        # The shaping marks events it cannot count on its own; here the
                        # count is known, and every format gives the same second number.
                        found.pop("at_least", None)
                # A chart keeps `truncated` for what it means there (it drew the largest
                # groups only); that it was made from the kept rows is in `cut`.
            block["data"], block["table"], block["cut"] = data, table, held.cut
            block["meta"] = {key: held.meta.get(key) for key in _META}
            block["incomplete"] = incomplete_of(held.meta) or _lower_bound(data, held)
        except Exception as err:  # noqa: BLE001 - the reason goes into the report
            block["status"] = "error"
            block["error"] = self._error(err)
        return block

    def _dashboard_blocks(self, request: Any, section: Mapping[str, Any], start: int,
                          end: int, out: Dict[str, Any], whose: str) -> None:
        dashboards = self.app.services.get("dashboards")
        if dashboards is None:
            raise ApiError.unavailable("The dashboards service is not running, so this "
                                       "dashboard cannot be included.", "service_unavailable")
        record = dashboards.get(section["dashboard_id"])
        if not dashboards.can_view(record, request):
            # Nothing of the dashboard is read past this point: not its name, not a panel.
            raise Skipped("This dashboard is not visible to %s, so it was left out of this "
                          "run. Ask the dashboard's owner to share it, or take the section "
                          "out of the report." % whose)
        if not out["title"]:
            out["title"] = record.body.get("name") or ""
        ran = dashboards.runner.run(request, record.body, None,
                                    {"start": iso(start), "end": iso(end)}, None, True)
        for panel in ran.get("panels") or []:
            block = {"id": "%s.%s" % (section["id"], panel.get("id")),
                     "title": panel.get("title") or "", "kind": panel.get("render"),
                     "query": panel.get("resolved_query") or panel.get("query"),
                     "status": panel.get("status"), "error": panel.get("error"),
                     "data": panel.get("data"), "table": None, "meta": panel.get("meta"),
                     "incomplete": None, "cut": None}
            if block["status"] == "ok" and block["data"] is not None:
                block["table"] = table_of(block["data"])
                _panel_said(block, panel)
            out["blocks"].append(block)

    def _pack(self, request: Any, section: Mapping[str, Any], start: int, end: int,
              as_of: float, out: Dict[str, Any]) -> None:
        service = self.app.services.get("compliance")
        if service is None:
            from trailgrep.compliance.service import create
            service = create(self.app)
        evidence = service.build(request, section["pack"], start, end, as_of=as_of)
        if not out["title"]:
            out["title"] = evidence.get("pack", {}).get("title") or ""
        out["evidence"] = evidence

    def _section(self, request: Any, section: Mapping[str, Any], start: int, end: int,
                 as_of: float, whose: str = "the account this run was made as"
                 ) -> Dict[str, Any]:
        source = "query" if section.get("query") else \
            "dashboard" if section.get("dashboard_id") else "pack"
        out = {"id": section["id"], "title": section.get("title") or "", "source": source,
               "status": "ok", "error": None, "note": None,
               "blocks": []}  # type: Dict[str, Any]
        try:
            if source == "query":
                if not out["title"]:
                    out["title"] = _cut(section["query"])
                out["blocks"].append(self._query_block(request, section, start, end))
            elif source == "dashboard":
                self._dashboard_blocks(request, section, start, end, out, whose)
            else:
                self._pack(request, section, start, end, as_of, out)
        except Skipped as left_out:
            out.update({"status": "skipped", "note": str(left_out), "blocks": [],
                        "title": section.get("title") or "Dashboard"})
        except Exception as err:  # noqa: BLE001 - the reason goes into the report
            out["status"] = "error"
            out["error"] = self._error(err)
        return out

    # -- the whole report -------------------------------------------------------------------

    def document(self, request: Any, body: Mapping[str, Any], as_of: float,
                 report_id: Optional[str] = None, ran_as: Optional[str] = None,
                 as_owner: bool = False) -> Dict[str, Any]:
        """Run every section for `request`'s principal and return the document.
        `as_owner` says that this principal is the report's owner; it only changes how a
        section that was left out names the account that may not see it."""
        start, end, _ = resolve_range(body.get("range"), as_of)
        name = ran_as or "the account this run was made as"
        whose = "the report's owner (%s)" % name if as_owner \
            else "%s, the account this run was made as" % name if ran_as else name
        sections = [self._section(request, section, start, end, as_of, whose)
                    for section in body.get("sections") or []]
        try:
            words = schedules.describe(schedules.parse(body.get("schedule")),
                                       body.get("timezone") or "UTC")
        except schedules.ScheduleError:
            words = ""
        return {
            "report": {"id": report_id, "name": body.get("name"),
                       "description": body.get("description") or "",
                       "schedule": body.get("schedule"),
                       "timezone": body.get("timezone") or "UTC", "schedule_text": words},
            "period": {"start": iso(start), "end": iso(end)},
            "generated_at": iso(as_of),
            "ran_as": ran_as,
            "sections": sections,
            "errors": failures(sections),
            "incomplete": len(unfinished(sections)),
            "cut": len(cuts(sections)),
            "skipped": len(skipped(sections)),
        }


def _lower_bound(data: Mapping[str, Any], held: Held) -> Optional[Dict[str, Any]]:
    """A single number over events that the engine could not count on its own: the
    number is how many events were read, and more match. None for every other part."""
    if data.get("kind") != "stat" or held.columns is not None or held.cut is None \
            or not held.cut["at_least"]:
        return None
    if held.staged:
        return {"code": LOWER_BOUND,
                "message": "This number counts the events that were kept, and the query "
                           "returns more: asked for its count, the query gave none that "
                           "covers every event. Count them in the query, with `| count`, "
                           "so that the part says why."}
    return {"code": LOWER_BOUND,
            "message": "This number counts the events that were read, and more match: the "
                       "engine cannot count the matches of this filter on its own. Count "
                       "them in the query, with `| count`, so that every matching event is "
                       "counted."}


def _panel_said(block: Dict[str, Any], panel: Mapping[str, Any]) -> None:
    """What the panel of a dashboard does not hold, on its block: `incomplete` when the
    panel's query reported a result that does not cover everything, and `cut` when the
    panel drew or listed fewer rows than its query returned."""
    meta = dict(panel.get("meta") or {})
    if panel.get("partial") is True:
        meta["partial"] = True
    if not meta.get("notes") and panel.get("notes"):
        meta["notes"] = list(panel.get("notes") or [])
    block["incomplete"] = incomplete_of(meta)
    data, table = block["data"] or {}, block["table"] or {}
    rows = len(table.get("rows") or [])
    total = _whole(data.get("total_rows"))
    cut = None  # type: Optional[Dict[str, Any]]
    if data.get("kind") == "table":
        matched = _whole(meta.get("matched")) or 0
        events = False
        try:
            events = bool(block.get("query")) and not parse(block["query"]).stages
        except Exception:  # noqa: BLE001 - a query that no longer parses says nothing
            events = False
        exact = meta.get("exact") is True and not meta.get("partial")
        if events and total is not None and matched > total:
            # The panel read the most events one panel reads, and more match.
            cut = {"kept": rows, "of": matched, "at_least": not exact}
        elif events and total is not None and total >= PANEL_ROWS and not exact:
            # As many events as one panel reads, of a filter the engine cannot count.
            cut = {"kept": rows, "of": max(total, rows) + 1, "at_least": True}
        elif total is not None and total > rows:
            cut = {"kept": rows, "of": total, "at_least": bool(meta.get("partial"))}
        elif data.get("truncated"):
            cut = {"kept": rows, "of": rows + 1, "at_least": True}
    elif data.get("truncated"):
        # A chart that drew the largest groups only: how many it left out is not kept.
        cut = {"kept": rows, "of": rows + 1, "at_least": True}
    if cut is not None:
        listed = data.get("kind") == "table"
        cut.update({"limit": None, "figure": listed})
        said = {"total_rows": cut["of"], "truncated": True}  # type: Dict[str, Any]
        if cut["at_least"]:
            said["at_least"] = True
        table.update(said)
        if listed:
            # A copy: the panel's own data may be held by the dashboards service.
            block["data"] = dict(data, **said)
        block["cut"] = cut


def skipped(sections: List[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The sections that were left out on purpose: `[{"id", "title", "note"}]`."""
    return [{"id": section.get("id"), "title": section.get("title"),
             "note": section.get("note")}
            for section in sections if section.get("status") == "skipped"]


def _problem(block: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    """Why a block that ran does not hold every matching event, or None. A block that
    carries only the query's own word for it (`meta.partial`) counts as well, so a
    document put together elsewhere is held to the same rule."""
    found = block.get("incomplete")
    if isinstance(found, Mapping):
        return found
    if block.get("status") == "ok":
        return incomplete_of(block.get("meta") if isinstance(block.get("meta"), Mapping)
                             else None)
    return None


def _where(section: Mapping[str, Any], block: Mapping[str, Any]) -> Any:
    return block.get("title") or section.get("title") or block.get("id")


def _evidence_gaps(section: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The items of a compliance pack whose query did not read every matching event.
    The pack prints its own note beside such an item; the run must not pass it over."""
    evidence = section.get("evidence")
    out = []  # type: List[Dict[str, Any]]
    if section.get("status") != "ok" or not isinstance(evidence, Mapping):
        return out
    for control in evidence.get("controls") or []:
        if not isinstance(control, Mapping):
            continue
        for item in control.get("items") or []:
            meta = item.get("meta") if isinstance(item, Mapping) else None
            problem = incomplete_of(meta if isinstance(meta, Mapping) else None)
            if problem is not None:
                out.append({"id": "%s.%s" % (section.get("id"), item.get("id")),
                            "title": "%s, %s" % (section.get("title") or section.get("id"),
                                                 item.get("title") or item.get("id")),
                            "code": problem["code"], "message": problem["message"]})
    return out


def unfinished(sections: List[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The parts that ran and do not hold every matching event:
    `[{"id", "title", "code", "message"}]`. An item of a compliance pack counts as a
    part here."""
    out = []  # type: List[Dict[str, Any]]
    for section in sections:
        for block in section.get("blocks") or []:
            problem = _problem(block) if block.get("status") == "ok" else None
            if problem is not None:
                out.append({"id": block.get("id"), "title": _where(section, block),
                            "code": problem.get("code"), "message": problem.get("message")})
        out.extend(_evidence_gaps(section))
    return out


def cuts(sections: List[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The parts that keep fewer rows than their query returned:
    `[{"id", "title", "kept", "of", "at_least", "limit"}]`."""
    out = []  # type: List[Dict[str, Any]]
    for section in sections:
        for block in section.get("blocks") or []:
            cut = block.get("cut")
            if block.get("status") == "ok" and isinstance(cut, Mapping):
                out.append({"id": block.get("id"), "title": _where(section, block),
                            "kept": cut.get("kept"), "of": cut.get("of"),
                            "at_least": bool(cut.get("at_least")), "limit": cut.get("limit")})
    return out


def failures(sections: List[Mapping[str, Any]]) -> int:
    """How many parts of a document are not what the report asked for: sections and
    blocks that failed, and blocks that ran and do not hold every matching event
    (`unfinished`). A section that was left out on purpose is not a failure, and neither
    is a part that keeps its limit of rows."""
    count = 0
    for section in sections:
        if section.get("status") not in ("ok", "skipped"):
            count += 1
        count += sum(1 for block in section.get("blocks") or [] if block.get("status") != "ok")
    return count + len(unfinished(sections))


def first_failure(document: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The first part that failed or does not hold every matching event:
    `{"where", "message", "status", "code"}`, or None."""
    for section in document.get("sections") or []:
        if section.get("status") not in ("ok", "skipped"):
            error = section.get("error") or {}
            return {"where": section.get("title") or section.get("id"),
                    "message": error.get("message"), "status": error.get("status"),
                    "code": error.get("code")}
        for block in section.get("blocks") or []:
            if block.get("status") != "ok":
                error = block.get("error") or {}
                return {"where": _where(section, block),
                        "message": error.get("message"), "status": error.get("status"),
                        "code": error.get("code")}
            problem = _problem(block)
            if problem is not None:
                return {"where": _where(section, block), "message": problem.get("message"),
                        "status": None, "code": problem.get("code")}
        for gap in _evidence_gaps(section):
            return {"where": gap["title"], "message": gap["message"], "status": None,
                    "code": gap["code"]}
    return None
