"""Run a report's sections and build the document that `render` turns into files.

    document = Runner(app).document(request, body, as_of, report_id="rep_...")

- Every query goes through `app.query` as `request`'s principal, so that account's
  allowed indexes, restriction filter and masked fields apply. A scheduled run passes a
  request built for the report's owner; "run now" and preview pass the caller's.
- The period is the report's range resolved against `as_of` (the scheduled time), not
  against the clock, so a run that starts late covers the period it was meant to.
- One part that fails is recorded with its reason and counted in `errors`; the others
  still run. The service decides what a failed part means for the run.
- A dashboard is run only when the account the run is made as may see it
  (`trailgrep.dashboards.sharing`). One that it may not see is left out: the section gets
  the status `skipped` and a `note`, and nothing of the dashboard, not even its name,
  goes into the document. A skipped section is not a failure.
- The document holds no timings and no run id: the same data gives the same document.
"""

from typing import Any, Dict, List, Mapping, Optional

from trailgrep.api import ApiError
from trailgrep.dashboards.model import resolve_range
from trailgrep.dashboards.runner import describe_error
from trailgrep.dashboards.shape import shape
from trailgrep.query import parse

from . import schedule as schedules
from .model import iso, section_kind

__all__ = ["Runner", "Skipped", "table_of", "kept", "failures", "first_failure", "skipped"]

_META = ("exact", "approximate", "partial", "matched", "scanned", "notes")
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
                 "meta": None}  # type: Dict[str, Any]
        try:
            limit = int(section.get("limit") or 100)
            parsed = parse(section["query"])
            result = self.app.query(request, section["query"], start=start, end=end,
                                    limit=limit, source="report")
            options = dict(section.get("options") or {})
            options.setdefault("rows", limit)
            if kind in ("line", "area", "bar"):
                options.setdefault("limit", _SERIES)
            block["data"] = shape(kind, result, parsed, options, start, end)
            if getattr(result, "columns", None) is not None:
                block["table"] = {"columns": list(result.columns),
                                  "rows": [list(row) for row in (result.rows or [])]}
            else:
                block["table"] = table_of(shape("table", result, parsed, options, start, end))
            block["table"] = kept(block["table"], limit)
            meta = getattr(result, "meta", None) or {}
            block["meta"] = {key: meta.get(key) for key in _META}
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
                     "data": panel.get("data"), "table": None, "meta": panel.get("meta")}
            if block["status"] == "ok" and block["data"] is not None:
                block["table"] = table_of(block["data"])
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
            "skipped": len(skipped(sections)),
        }


def skipped(sections: List[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The sections that were left out on purpose: `[{"id", "title", "note"}]`."""
    return [{"id": section.get("id"), "title": section.get("title"),
             "note": section.get("note")}
            for section in sections if section.get("status") == "skipped"]


def failures(sections: List[Mapping[str, Any]]) -> int:
    """How many parts of a document failed: sections and the blocks inside them. A
    section that was left out on purpose is not a failure."""
    count = 0
    for section in sections:
        if section.get("status") not in ("ok", "skipped"):
            count += 1
        count += sum(1 for block in section.get("blocks") or [] if block.get("status") != "ok")
    return count


def first_failure(document: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The first failed part: `{"where", "message", "status"}`, or None."""
    for section in document.get("sections") or []:
        if section.get("status") not in ("ok", "skipped"):
            error = section.get("error") or {}
            return {"where": section.get("title") or section.get("id"),
                    "message": error.get("message"), "status": error.get("status"),
                    "code": error.get("code")}
        for block in section.get("blocks") or []:
            if block.get("status") != "ok":
                error = block.get("error") or {}
                return {"where": block.get("title") or section.get("title") or block.get("id"),
                        "message": error.get("message"), "status": error.get("status"),
                        "code": error.get("code")}
    return None
