"""The dashboard document: what is stored, what is checked, and how it is shown.

    {
      "name": "AWS activity", "description": "...", "tags": ["aws"],
      "range": {"start": "-24h", "end": "now"},        # the dashboard's time range
      "refresh_seconds": 300,                          # or null: no automatic refresh
      "variables": [
        {"name": "account", "label": "Account", "type": "query", "multi": true, "all": true,
         "query": "_type=aws:cloudtrail | stats count() by ecs.cloud.account.id",
         "default": {"all": true}},
        {"name": "user", "label": "User", "type": "text"},
        {"name": "env", "type": "list", "values": ["prod", "dev"], "default": "prod"}
      ],
      "panels": [
        {"id": "pnl_01", "title": "API calls per hour", "chart": "line",
         "query": "_type=aws:cloudtrail | timechart span=1h count()",
         "x": 0, "y": 0, "w": 8, "h": 4,              # a grid 12 columns wide
         "range": null,                               # null: the dashboard's range
         "options": {}}
      ]
    }

Panels sit on a grid 12 columns wide. A panel without a position is placed after the
ones before it. `chart` is one of CHARTS; `timechart` and `top` are accepted as other
names for `line` and `bar`.
"""

import copy
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.store import ValidationError

from .variables import NAME

__all__ = [
    "CHARTS", "CHART_ALIASES", "FORMAT", "GRID_COLUMNS", "VARIABLE_TYPES", "brief", "clean",
    "clean_range", "export_document", "import_document", "render_as", "resolve_range",
    "view",
]

CHARTS = ("stat", "table", "bar", "line", "area", "pie", "heatmap", "map-table")
CHART_ALIASES = {"timechart": "line", "top": "bar"}
VARIABLE_TYPES = ("query", "list", "text")
FORMAT = "trailgrep.dashboard/v1"
GRID_COLUMNS = 12
DEFAULT_RANGE = {"start": "-24h", "end": "now"}
DEFAULT_WIDTH, DEFAULT_HEIGHT = 6, 4
MAX_PANELS = 60
MAX_VARIABLES = 20
MAX_QUERY_CHARS = 20000
MAX_TEXT = 2000
MAX_OPTIONS_BYTES = 8192
MAX_LIST_VALUES = 500
MAX_TAGS = 30
MAX_HEIGHT = 40
MAX_ROW = 10000


def render_as(chart: str) -> str:
    """The chart type the data is shaped for (`timechart` draws as `line`)."""
    return CHART_ALIASES.get(chart, chart)


def _fail(message: str, field: Optional[str] = None) -> None:
    raise ValidationError(message, field=field)


def _text(value: Any, field: str, limit: int = MAX_TEXT, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        _fail("%s must be text" % field, field)
    if required and not value.strip():
        _fail("%s is required" % field, field)
    if len(value) > limit:
        _fail("%s may be at most %d characters" % (field, limit), field)
    return value


def _whole(value: Any, field: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        _fail("%s must be a whole number from %d to %d" % (field, low, high), field)
    return value


def clean_range(value: Any, field: str = "range") -> Optional[Dict[str, str]]:
    """A time range as stored: `{"start": ..., "end": ...}` with RFC 3339 or relative
    times (`-24h`, `now`), or None."""
    if value is None:
        return None
    if not isinstance(value, Mapping):
        _fail("%s must be an object with start and end, or null" % field, field)
    unknown = sorted(set(value) - {"start", "end"})
    if unknown:
        _fail("%s has an unknown key: %s" % (field, unknown[0]), field)
    out = {}
    moment = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for key, default in (("start", None), ("end", "now")):
        item = value.get(key, default)
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            item = str(int(item))
        if not isinstance(item, str) or not item.strip():
            _fail("%s.%s is required: an RFC 3339 time or a relative one such as -24h"
                  % (field, key), "%s.%s" % (field, key))
        try:
            parse_time(item.strip(), moment)
        except (TimeError, ValueError, OverflowError):
            _fail("%s.%s is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), a relative "
                  "form (-15m, -24h, -7d) or now." % (field, key), "%s.%s" % (field, key))
        out[key] = item.strip()
    return out


def resolve_range(value: Optional[Mapping[str, Any]], now: float) -> Tuple[int, int, bool]:
    """(start, end, relative) in epoch seconds. `relative` is True when either bound
    moves with the clock."""
    found = clean_range(value) or dict(DEFAULT_RANGE)
    moment = datetime.fromtimestamp(now, timezone.utc)
    start = parse_time(found["start"], moment).timestamp()
    end = parse_time(found["end"], moment).timestamp()
    if start > end:
        _fail("range.start is after range.end", "range.start")

    def moves(text: str) -> bool:
        return text == "now" or text[:1] in "+-"
    return int(start), int(end), moves(found["start"]) or moves(found["end"])


def _options(value: Any, field: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        _fail("%s must be an object" % field, field)
    try:
        size = len(json.dumps(value))
    except (TypeError, ValueError):
        _fail("%s must hold JSON values only" % field, field)
    if size > MAX_OPTIONS_BYTES:
        _fail("%s is larger than %d bytes" % (field, MAX_OPTIONS_BYTES), field)
    return copy.deepcopy(value)


def _selection(value: Any, field: str, multi: bool, may_all: bool) -> Any:
    """A variable's value as stored or sent: text, a list of texts, {"all": true} or None."""
    if value is None:
        return None
    if isinstance(value, Mapping):
        if dict(value) != {"all": True}:
            _fail("%s must be text, a list of texts or {\"all\": true}" % field, field)
        if not may_all:
            _fail("%s: this variable does not offer All" % field, field)
        return {"all": True}
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if isinstance(value, str):
        return _text(value, field)
    if isinstance(value, (list, tuple)):
        items = [_text(str(item) if isinstance(item, (int, float))
                       and not isinstance(item, bool) else item, field) for item in value]
        if len(items) > 1 and not multi:
            _fail("%s: this variable takes one value" % field, field)
        return items
    _fail("%s must be text, a list of texts or {\"all\": true}" % field, field)
    return None


def clean_selection(variable: Mapping[str, Any], value: Any, field: str) -> Any:
    """Check a value sent for a stored variable."""
    return _selection(value, field, bool(variable.get("multi")), bool(variable.get("all")))


def _variable(value: Any, field: str, seen: List[str]) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail("%s must be an object" % field, field)
    name = value.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        _fail("%s.name must be letters, digits and underscores, not starting with a digit"
              % field, "%s.name" % field)
    if name in seen:
        _fail("%s.name: the variable $%s is defined twice" % (field, name),
              "%s.name" % field)
    seen.append(name)
    kind = value.get("type", "text")
    if kind not in VARIABLE_TYPES:
        _fail("%s.type must be one of: %s" % (field, ", ".join(VARIABLE_TYPES)),
              "%s.type" % field)
    multi = value.get("multi", False)
    may_all = value.get("all", kind == "text")
    if not isinstance(multi, bool) or not isinstance(may_all, bool):
        _fail("%s.multi and %s.all must be true or false" % (field, field), field)
    out = {"name": name, "label": _text(value.get("label"), "%s.label" % field, 200) or name,
           "type": kind, "multi": multi, "all": may_all}  # type: Dict[str, Any]
    if kind == "query":
        out["query"] = _text(value.get("query"), "%s.query" % field, MAX_QUERY_CHARS, True)
    elif kind == "list":
        values = value.get("values")
        if not isinstance(values, list) or not values:
            _fail("%s.values must be a list with at least one value" % field,
                  "%s.values" % field)
        if len(values) > MAX_LIST_VALUES:
            _fail("%s.values may hold at most %d values" % (field, MAX_LIST_VALUES),
                  "%s.values" % field)
        cleaned = []
        for number, item in enumerate(values):
            where = "%s.values.%d" % (field, number)
            if isinstance(item, Mapping):
                text = item.get("value")
                label = item.get("label")
            else:
                text, label = item, None
            if isinstance(text, (int, float)) and not isinstance(text, bool):
                text = str(text)
            text = _text(text, where, required=True)
            cleaned.append({"value": text, "label": _text(label, where, 200) or text})
        out["values"] = cleaned
    out["default"] = _selection(value.get("default"), "%s.default" % field, multi, may_all)
    return out


def _panel(value: Any, field: str, number: int, used: List[str]) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail("%s must be an object" % field, field)
    ident = value.get("id")
    if ident is None or ident == "":
        ident = None
    elif not isinstance(ident, str) or len(ident) > 64 or ident in used:
        _fail("%s.id must be a short text that no other panel has" % field, "%s.id" % field)
    chart = value.get("chart")
    if chart not in CHARTS and chart not in CHART_ALIASES:
        _fail("%s.chart must be one of: %s" % (field, ", ".join(CHARTS)), "%s.chart" % field)
    out = {
        "id": ident,
        "title": _text(value.get("title"), "%s.title" % field, 200),
        "description": _text(value.get("description"), "%s.description" % field),
        "query": _text(value.get("query"), "%s.query" % field, MAX_QUERY_CHARS, True),
        "chart": chart,
        "range": clean_range(value.get("range"), "%s.range" % field),
        "options": _options(value.get("options"), "%s.options" % field),
    }  # type: Dict[str, Any]
    for key, low, high in (("x", 0, GRID_COLUMNS - 1), ("y", 0, MAX_ROW),
                           ("w", 1, GRID_COLUMNS), ("h", 1, MAX_HEIGHT)):
        item = value.get(key)
        out[key] = None if item is None else _whole(item, "%s.%s" % (field, key), low, high)
    if out["x"] is not None and out["w"] is not None and out["x"] + out["w"] > GRID_COLUMNS:
        _fail("%s is wider than the grid: x + w may be at most %d" % (field, GRID_COLUMNS),
              "%s.w" % field)
    return out


def _place(panels: List[Dict[str, Any]]) -> None:
    """Give ids to panels without one and a place to panels without a position."""
    used = set(panel["id"] for panel in panels if panel["id"])
    counter = 0
    column = row = row_height = 0
    for panel in panels:
        if not panel["id"]:
            counter += 1
            while "pnl_%02d" % counter in used:
                counter += 1
            panel["id"] = "pnl_%02d" % counter
            used.add(panel["id"])
        panel["w"] = panel["w"] or DEFAULT_WIDTH
        panel["h"] = panel["h"] or DEFAULT_HEIGHT
        if panel["x"] is None or panel["y"] is None:
            if column + panel["w"] > GRID_COLUMNS:
                column, row, row_height = 0, row + row_height, 0
            panel["x"], panel["y"] = column, row
        else:
            column, row = panel["x"], panel["y"]
        column += panel["w"]
        row_height = max(row_height, panel["h"])
        if column >= GRID_COLUMNS:
            column, row, row_height = 0, row + row_height, 0


def clean(body: Any, partial_from: Optional[Mapping[str, Any]] = None,
          store: Any = None) -> Dict[str, Any]:
    """Check a dashboard sent by a client and return it in stored form.

    partial_from: the stored body when this is an update; keys the client left out keep
    their stored value, and server-set keys (`owner`, `owner_id`, `builtin`) always do.
    store: when given, the roles named in `shared_with_roles` and `editors` must exist.
    """
    from . import sharing
    if not isinstance(body, Mapping):
        _fail("A dashboard must be a JSON object")
    base = dict(partial_from or {})
    known = {"name", "description", "tags", "range", "refresh_seconds", "variables", "panels",
             "visibility", "shared_with_roles", "editors"}
    ignored = {"id", "panel_count", "owner", "updated_at", "created_at", "version",
               "builtin", "created_by", "owner_id", "is_owner", "can_edit"}
    unknown = sorted(set(body) - known - ignored)
    if unknown:
        _fail("Unknown dashboard field: %s" % unknown[0], unknown[0])

    def pick(key: str, default: Any) -> Any:
        return body[key] if key in body else base.get(key, default)

    out = {"name": _text(pick("name", None), "name", 127, True).strip(),
           "description": _text(pick("description", ""), "description")}  # type: Dict[str, Any]
    tags = pick("tags", [])
    if not isinstance(tags, list) or len(tags) > MAX_TAGS or not all(
            isinstance(tag, str) and tag.strip() and len(tag) <= 64 for tag in tags):
        _fail("tags must be a list of at most %d short texts" % MAX_TAGS, "tags")
    out["tags"] = sorted(set(tag.strip() for tag in tags))
    out["range"] = clean_range(pick("range", None)) or dict(DEFAULT_RANGE)
    refresh = pick("refresh_seconds", None)
    out["refresh_seconds"] = None if refresh is None else _whole(refresh, "refresh_seconds",
                                                                 10, 86400)
    variables = pick("variables", [])
    if not isinstance(variables, list) or len(variables) > MAX_VARIABLES:
        _fail("variables must be a list of at most %d variables" % MAX_VARIABLES, "variables")
    seen = []  # type: List[str]
    out["variables"] = [_variable(item, "variables.%d" % number, seen)
                        for number, item in enumerate(variables)]
    panels = pick("panels", [])
    if not isinstance(panels, list) or len(panels) > MAX_PANELS:
        _fail("panels must be a list of at most %d panels" % MAX_PANELS, "panels")
    used = []  # type: List[str]
    cleaned = []
    for number, item in enumerate(panels):
        panel = _panel(item, "panels.%d" % number, number, used)
        if panel["id"]:
            used.append(panel["id"])
        cleaned.append(panel)
    _place(cleaned)
    out["panels"] = cleaned
    out.update(sharing.clean(body, base, store))
    out["owner"] = base.get("owner")
    out["owner_id"] = base.get("owner_id")
    out["builtin"] = base.get("builtin")
    return out


def brief(record: Any, viewer: Any = None, store: Any = None) -> Dict[str, Any]:
    """A dashboard as a row of the list. With a viewer (see `sharing.viewer_of`) the row
    also says whether they own it and may change it."""
    from . import sharing
    body = record.body
    out = {"id": record.id, "name": body.get("name"),
           "description": body.get("description") or "",
           "panel_count": len(body.get("panels") or []), "owner": body.get("owner"),
           "owner_id": body.get("owner_id"),
           "tags": list(body.get("tags") or []), "builtin": body.get("builtin"),
           "created_at": record.created_at, "updated_at": record.updated_at}
    out.update(sharing.shown(body, viewer, store))
    return out


def view(record: Any, viewer: Any = None, store: Any = None) -> Dict[str, Any]:
    """A dashboard in full."""
    body = record.body
    out = brief(record, viewer, store)
    out.update({"version": record.version,
                "range": body.get("range") or dict(DEFAULT_RANGE),
                "refresh_seconds": body.get("refresh_seconds"),
                "variables": copy.deepcopy(body.get("variables") or []),
                "panels": copy.deepcopy(body.get("panels") or [])})
    return out


_EXPORTED = ("name", "description", "tags", "range", "refresh_seconds", "variables", "panels")


def export_document(body: Mapping[str, Any]) -> Dict[str, Any]:
    """A dashboard as a file to keep or share: no id, owner or times."""
    return {"format": FORMAT,
            "dashboard": {key: copy.deepcopy(body.get(key)) for key in _EXPORTED}}


def import_document(document: Any) -> Dict[str, Any]:
    """The dashboard inside an exported file (or a bare dashboard object), checked."""
    if not isinstance(document, Mapping):
        _fail("An imported dashboard must be a JSON object")
    if "dashboard" in document or "format" in document:
        if document.get("format") != FORMAT:
            _fail("This file is not a dashboard export: its format must be %s" % FORMAT,
                  "format")
        document = document.get("dashboard")
        if not isinstance(document, Mapping):
            _fail("The export holds no dashboard", "dashboard")
    return clean({key: value for key, value in document.items() if key in _EXPORTED})
