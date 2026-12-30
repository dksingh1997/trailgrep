"""The report document: what is stored, what is checked, and how it is shown.

    {
      "name": "Weekly sign-in review", "description": "...",
      "schedule": "weekly monday 08:00", "timezone": "Europe/Berlin",
      "range": {"start": "-7d", "end": "now"},          # relative to the scheduled time
      "sections": [
        {"id": "sec_01", "title": "Sign-ins per day", "kind": "line",
         "query": "ecs.event.action:signin | timechart span=1d count()", "limit": 100},
        {"id": "sec_02", "title": "AWS activity", "dashboard_id": "dash_..."},
        {"id": "sec_03", "title": "SOC 2 evidence", "pack": "soc2"}
      ],
      "format": "html",                                  # html | csv | json
      "delivery": {"type": "email", "sink": "security-mail"},   # or objstore, sink, null
      "enabled": true
    }

A section is one of: a query with a chart kind (`table`, `stat`, `bar`, `line`, `area`,
`pie`, `heatmap`, `map-table`), a stored dashboard (every panel becomes a block), or a
compliance pack (see `trailgrep.compliance`). `delivery: null` keeps the output on the
server for download. `{"type": "sink", "sink_id": "..."}` sends a summary through any
sink. It is stored under `delivery` like the other two when the store's own check of a
report takes that type there (`store_takes`), and beside it as `sink_delivery` with
`delivery: null` when the store knows only `email` and `objstore` (`beside`).
`delivery_of` gives the one a report has, whichever way it was stored.

The service adds who the report runs as (`owner`, `owner_id`, `owner_key_id`) and
`scheduled_from`, the moment after which scheduled times count.
"""

import copy
from typing import Any, Dict, List, Mapping, Optional

from trailgrep.dashboards.model import CHART_ALIASES, CHARTS, clean_range, resolve_range
from trailgrep.query import QueryError, parse
from trailgrep.store import StoreError, ValidationError, kind_spec
from trailgrep.store.kinds import ValidationContext

from . import schedule as schedules

__all__ = ["FORMATS", "DELIVERY_TYPES", "MAX_SECTIONS", "clean", "view", "brief",
           "default_range", "delivery_of", "one_off_range", "iso", "section_kind",
           "store_takes", "beside"]

FORMATS = ("html", "csv", "json")
DELIVERY_TYPES = ("email", "objstore", "sink")
MAX_SECTIONS = 30
MAX_QUERY_CHARS = 20000
MAX_TEXT = 2000
MAX_ROWS = 5000
DEFAULT_ROWS = 100
_RANGES = {"daily": "-24h", "weekly": "-7d", "monthly": "-30d"}
_FIELDS = ("name", "description", "schedule", "timezone", "range", "sections", "format",
           "delivery", "enabled")
#: Keys a read returns, so that what was read can be sent back. The service refuses a
#: changed `id` or owner; the others say what happened and are not part of a report.
_READ_ONLY = ("id", "version", "created_at", "updated_at", "created_by", "owner",
              "owner_id", "owner_key_id", "scheduled_from", "schedule_text", "last_run_at",
              "last_status", "next_run_at", "last_run_id", "section_count",
              "last_complete", "last_cut", "last_incomplete", "last_skipped")
#: What a report says of its last run beyond when it was and how it ended. It is made
#: from the data that run read, so `ReportService.state` leaves it out for a caller who
#: may not read the run's output, and it is then no key of the report either.
LAST_RUN_HOLDS = ("last_complete", "last_cut", "last_incomplete", "last_skipped")
_SECTION_KEYS = ("id", "title", "query", "kind", "limit", "options", "dashboard_id", "pack")


def _fail(message: str, field: Optional[str] = None) -> None:
    raise ValidationError(message, field=field)


def iso(epoch: Optional[float]) -> Optional[str]:
    """`2026-12-24T12:00:00Z`, or None."""
    if epoch is None:
        return None
    from datetime import datetime, timezone
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value: Any, field: str, limit: int = MAX_TEXT, required: bool = False) -> str:
    if value is None or value == "":
        if required:
            _fail("%s is required." % field, field)
        return ""
    if not isinstance(value, str):
        _fail("%s must be text." % field, field)
    if len(value) > limit:
        _fail("%s may hold at most %d characters." % (field, limit), field)
    return value.strip()


def section_kind(value: Any) -> str:
    """The chart type a section is drawn as (`timechart` draws as `line`)."""
    return CHART_ALIASES.get(value, value)


def default_range(schedule_text: str) -> Dict[str, str]:
    """The period a report covers when it names none: one schedule interval back."""
    kind = schedule_text.split(" ", 1)[0]
    return {"start": _RANGES.get(kind, "-24h"), "end": "now"}


def _section(value: Any, field: str, number: int, used: List[str]) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail("%s must be an object." % field, field)
    unknown = sorted(set(value) - set(_SECTION_KEYS))
    if unknown:
        _fail("%s has an unknown key: %s. A section is a query with a kind, a "
              "dashboard_id or a pack." % (field, unknown[0]), "%s.%s" % (field, unknown[0]))
    sources = [key for key in ("query", "dashboard_id", "pack") if value.get(key)]
    if len(sources) != 1:
        _fail("%s needs exactly one of query, dashboard_id or pack." % field, field)
    ident = value.get("id")
    if not isinstance(ident, str) or not ident or ident in used or len(ident) > 64 \
            or not all(char.isalnum() or char in "_-" for char in ident):
        ident = None
        candidate = number
        while ident is None or ident in used:
            ident = "sec_%02d" % candidate
            candidate += 1
    used.append(ident)
    out = {"id": ident, "title": _text(value.get("title"), field + ".title", 200)}
    if sources[0] == "query":
        query = value["query"]
        if not isinstance(query, str) or not query.strip():
            _fail("%s.query must be query text." % field, field + ".query")
        if len(query) > MAX_QUERY_CHARS:
            _fail("%s.query may hold at most %d characters." % (field, MAX_QUERY_CHARS),
                  field + ".query")
        try:
            parse(query)
        except QueryError as err:
            _fail("%s.query does not parse: %s" % (field, err), field + ".query")
        kind = value.get("kind") or "table"
        if kind not in CHARTS and kind not in CHART_ALIASES:
            _fail("%s.kind must be one of: %s." % (field, ", ".join(CHARTS)), field + ".kind")
        limit = value.get("limit", DEFAULT_ROWS)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_ROWS:
            _fail("%s.limit must be a whole number from 1 to %d." % (field, MAX_ROWS),
                  field + ".limit")
        options = value.get("options") or {}
        if not isinstance(options, Mapping):
            _fail("%s.options must be an object." % field, field + ".options")
        out.update({"query": query.strip(), "kind": kind, "limit": limit,
                    "options": copy.deepcopy(dict(options))})
    else:
        ident = value[sources[0]]
        if not isinstance(ident, str) or len(ident) > 255:
            _fail("%s.%s must be an id." % (field, sources[0]), "%s.%s" % (field, sources[0]))
        for key in ("kind", "limit", "options"):
            if value.get(key) not in (None, {}, ""):
                _fail("%s.%s applies to query sections only." % (field, key),
                      "%s.%s" % (field, key))
        out[sources[0]] = ident.strip()
    return out


def _delivery(value: Any) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        _fail("delivery must be an object, or null to keep the output for download.",
              "delivery")
    kind = value.get("type")
    if kind in ("download", "none", "keep"):
        return None
    if kind not in DELIVERY_TYPES:
        _fail("delivery.type must be email, objstore or sink; leave delivery out to keep "
              "the output for download.", "delivery.type")
    allowed = {"email": ("type", "sink", "subject"), "objstore": ("type", "sink", "prefix"),
               "sink": ("type", "sink_id")}[kind]
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        _fail("delivery has an unknown key for %s: %s. It takes: %s."
              % (kind, unknown[0], ", ".join(allowed)), "delivery.%s" % unknown[0])
    if kind == "sink":
        reference = value.get("sink_id")
        if not isinstance(reference, str) or not reference.strip():
            _fail("delivery.sink_id is required: the id or name of the sink that gets the "
                  "summary.", "delivery.sink_id")
        if len(reference) > 255:
            _fail("delivery.sink_id may hold at most 255 characters.", "delivery.sink_id")
        return {"type": "sink", "sink_id": reference.strip()}
    sink = value.get("sink")
    if not isinstance(sink, str) or not sink.strip():
        _fail("delivery.sink is required: the id or name of %s sink."
              % ("an email" if kind == "email" else "an object storage"), "delivery.sink")
    out = {"type": kind, "sink": sink.strip()}  # type: Dict[str, Any]
    if kind == "email":
        subject = _text(value.get("subject"), "delivery.subject", 200)
        if any(char in subject for char in "\r\n"):
            _fail("delivery.subject must be one line.", "delivery.subject")
        if subject:
            out["subject"] = subject
    else:
        prefix = _text(value.get("prefix"), "delivery.prefix", 500) or "reports"
        if prefix.startswith("/") or ".." in prefix.split("/") or "\\" in prefix:
            _fail("delivery.prefix must be a relative key prefix such as reports/weekly.",
                  "delivery.prefix")
        out["prefix"] = prefix.strip("/") or "reports"
    return out


def delivery_of(body: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The delivery a stored report has, as a client sends and reads it, or None.

    A delivery of type `sink` is under `delivery`, or under `sink_delivery` when it was
    saved on a store that takes only `email` and `objstore` there; see `beside`."""
    found = body.get("sink_delivery") or body.get("delivery")
    return copy.deepcopy(dict(found)) if isinstance(found, Mapping) else None


def store_takes(store: Any, body: Mapping[str, Any], record_id: Optional[str] = None,
                old: Optional[Mapping[str, Any]] = None) -> bool:
    """True when the store's own check of a report accepts `body` as it is.

    This runs the hooks the store would run on a write, on a copy, and writes nothing.
    It is how the service finds out whether this store takes a delivery of type `sink`
    under `delivery`: by trying, not by reading the store's list of types."""
    context = ValidationContext(store, "reports", record_id,
                                dict(old) if old is not None else None,
                                "create" if old is None else "update")
    trial = copy.deepcopy(dict(body))
    try:
        for hook in list(kind_spec("reports").validators):
            hook(trial, context)
    except StoreError:
        return False
    return True


def beside(body: Mapping[str, Any]) -> Dict[str, Any]:
    """`body` with a delivery of type `sink` moved to `sink_delivery`, beside
    `delivery: null`: the form for a store that takes only `email` and `objstore`."""
    out = dict(body)
    chosen = out.get("delivery")
    if isinstance(chosen, Mapping) and chosen.get("type") == "sink":
        out["delivery"], out["sink_delivery"] = None, copy.deepcopy(dict(chosen))
    return out


def one_off_range(value: Any, as_of: float) -> Dict[str, str]:
    """The period of a single run that names its own: the same forms as a report's
    `range`, checked against the moment of the run."""
    found = clean_range(value)
    if found is None:
        _fail("range must be an object with start and end, such as "
              "{\"start\": \"-30d\", \"end\": \"now\"}.", "range")
    try:
        start, end, _ = resolve_range(found, as_of)
    except ValidationError:
        start, end = 1, 0
    if start >= end:
        _fail("range.start must be before range.end, so the run covers a period.", "range")
    return found


def clean(body: Any, partial_from: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Check a report sent by a client and return the definition to store.

    With `partial_from` (the stored body) only the keys that were sent change. The
    owner fields are not part of the definition; the service sets them.
    """
    if not isinstance(body, Mapping):
        _fail("A report must be a JSON object.")
    body = {key: value for key, value in body.items() if key not in _READ_ONLY}
    if "sections" not in body and (body.get("query") or body.get("dashboard_id")):
        # the short form: one query, one dashboard, or both
        short = []  # type: List[Dict[str, Any]]
        if body.get("dashboard_id"):
            short.append({"dashboard_id": body["dashboard_id"]})
        if body.get("query"):
            short.append({"query": body["query"], "kind": body.get("kind") or "table"})
        body["sections"] = short
    elif "sections" in body:
        # A read returns `query` and `dashboard_id` as a short form of the sections, so
        # the same values sent back are fine. Different ones are not dropped silently.
        listed = body["sections"] if isinstance(body["sections"], list) else []
        for key in ("query", "dashboard_id"):
            held = [item.get(key) for item in listed
                    if isinstance(item, Mapping) and item.get(key)]
            if body.get(key) is not None and held != [body[key]]:
                _fail("%s was sent beside sections and does not match them. Send sections, "
                      "or the short form (query, kind, dashboard_id), not both." % key, key)
        if body.get("kind") is not None:
            _fail("kind was sent beside sections. Set the kind on each section.", "kind")
    for key in ("query", "dashboard_id", "kind"):
        body.pop(key, None)
    unknown = sorted(set(body) - set(_FIELDS))
    if unknown:
        _fail("Unknown field %s. A report has: %s." % (unknown[0], ", ".join(_FIELDS)),
              unknown[0])
    base = dict(partial_from or {})

    def pick(key: str, default: Any) -> Any:
        return body[key] if key in body else base.get(key, default)

    out = {"name": _text(pick("name", None), "name", 128, required=True),
           "description": _text(pick("description", ""), "description")}  # type: Dict[str, Any]
    try:
        out["schedule"] = schedules.parse(pick("schedule", None)).text()
        zone = pick("timezone", "UTC") or "UTC"
        schedules.time_zone(zone)
    except schedules.ScheduleError as err:
        _fail(err.message, err.field)
    out["timezone"] = zone.strip()
    out["range"] = clean_range(pick("range", None)) or default_range(out["schedule"])
    try:
        start, end, _ = resolve_range(out["range"], 1800000000.0)
    except ValidationError:
        start, end = 1, 0
    if start >= end:
        _fail("range.start must be before range.end, so the report covers a period.", "range")
    sections = pick("sections", None)
    if not isinstance(sections, list) or not sections:
        _fail("A report needs at least one section: a query, a dashboard_id or a pack.",
              "sections")
    if len(sections) > MAX_SECTIONS:
        _fail("A report may have at most %d sections." % MAX_SECTIONS, "sections")
    used = []  # type: List[str]
    out["sections"] = [_section(item, "sections.%d" % number, number + 1, used)
                       for number, item in enumerate(sections)]
    fmt = pick("format", "html") or "html"
    if fmt not in FORMATS:
        _fail("format must be one of: %s. PDF is not offered; print the HTML report to "
              "PDF when you need one." % ", ".join(FORMATS), "format")
    out["format"] = fmt
    # Every type goes under `delivery` here. The service moves a delivery of type sink
    # aside when the store does not take it there; see `beside`.
    out["delivery"] = _delivery(body["delivery"] if "delivery" in body
                                else delivery_of(base))
    enabled = pick("enabled", True)
    if not isinstance(enabled, bool):
        _fail("enabled must be true or false.", "enabled")
    out["enabled"] = enabled
    return out


def brief(record: Any, state: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """A report as a row of the list. `state` holds `last_run_at`, `last_status`,
    `last_run_id` and `next_run_at` from the run log and the schedule, and what the
    last run does not hold: `last_complete`, and how many of its parts were cut
    (`last_cut`), are incomplete (`last_incomplete`) or were left out (`last_skipped`).
    A status alone would give a run that was sent with rows left out as a whole one.
    These four (`LAST_RUN_HOLDS`) are keys of the report only when `state` holds them."""
    body = record.body
    state = state or {}
    sections = body.get("sections") or []
    dashboards = [item["dashboard_id"] for item in sections if item.get("dashboard_id")]
    queries = [item["query"] for item in sections if item.get("query")]
    try:
        text = schedules.describe(schedules.parse(body.get("schedule")),
                                  body.get("timezone") or "UTC")
    except schedules.ScheduleError:
        text = str(body.get("schedule") or "")
    out = {
        "id": record.id, "name": body.get("name"),
        "description": body.get("description") or "",
        "schedule": body.get("schedule"), "timezone": body.get("timezone") or "UTC",
        "schedule_text": text, "format": body.get("format") or "html",
        "delivery": delivery_of(body),
        "section_count": len(sections),
        # the short form the list page shows: set when there is exactly one of each
        "dashboard_id": dashboards[0] if len(dashboards) == 1 else None,
        "query": queries[0] if len(queries) == 1 else None,
        "enabled": body.get("enabled", True) is not False,
        "owner": body.get("owner"), "created_by": body.get("owner"),
        "last_run_at": state.get("last_run_at"), "last_status": state.get("last_status"),
        "last_run_id": state.get("last_run_id"), "next_run_at": state.get("next_run_at"),
    }
    out.update({key: state[key] for key in LAST_RUN_HOLDS if key in state})
    out.update({"created_at": record.created_at, "updated_at": record.updated_at})
    return out


def view(record: Any, state: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """A report in full."""
    body = record.body
    out = brief(record, state)
    out.update({"version": record.version,
                "range": copy.deepcopy(body.get("range")) or default_range(
                    str(body.get("schedule") or "daily")),
                "sections": copy.deepcopy(body.get("sections") or [])})
    return out
