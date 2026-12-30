"""Entity tools: find an entity, read its timeline, learn when a value was first and
last seen.

An entity is a user, an IP address, a host, an access key and so on: the kinds are
`trailgrep.entities.KINDS`, and nothing here lists them by hand. It is written `kind:value`
(`user:alice`, `ip:198.51.100.7`, `access_key:AKIA...`); a bare value is classified by
its shape. The fields that hold each kind come from `trailgrep.entities.fields`, the one
table of that mapping.

`search_entities` is the entity list of the API (`GET /v1/entities`): the same
`EntityService.search`, given the caller's own `app.query`, masked fields and view of
stored alerts, so the tool and the route cannot disagree about what a caller sees.
"""

from typing import Any, Dict, Optional, Tuple

from trailgrep.core.tokenize import tokenize
from trailgrep.entities import KIND_LABELS, KINDS, match_filter, resolve
from trailgrep.entities import manager as _manager
from trailgrep.query.predicate import rfc3339_micros

from .common import END, START, bounded, field_ref, quote, records
from .registry import ToolError, tool
from .render import event_line, fit

STORE_ROWS = 1000
#: The orders of the entity list this tool offers: every one the service takes. `risk`
#: is among them because the tool checks `alerts:read` itself before it asks for it.
_SORTS = tuple(getattr(_manager, "SORTS", _manager.LIST_SORTS))
#: `user, ip, host, ... or resource`, from the kinds the entity package knows.
_KIND_NAMES = "%s or %s" % (", ".join(KINDS[:-1]), KINDS[-1])
#: `user (User), ip (IP address), ...`, for a description a model reads.
_KIND_LIST = ", ".join("%s (%s)" % (name, KIND_LABELS.get(name, name).lower())
                       for name in KINDS)

_ENTITY = {"type": "string", "minLength": 1, "maxLength": 1100,
           "description": "kind:value, where kind is %s; for example user:alice or "
                          "ip:198.51.100.7. A bare value is classified by its shape."
                          % _KIND_NAMES}


def split_entity(text: Any) -> Tuple[Optional[str], str]:
    """`(kind, value)`; kind is None when the text names none and its shape is unknown."""
    if not isinstance(text, str) or not text.strip():
        raise ToolError("`entity` is empty.", code="invalid_entity",
                        hint="Write kind:value, for example user:alice.")
    value = text.strip()
    head, sep, rest = value.partition(":")
    if sep and head.lower() in KINDS and rest.strip():
        return head.lower(), rest.strip()
    found = resolve(value)
    if found:
        return found[0].kind, found[0].value
    return None, value


def entity_filter(kind: Optional[str], value: str) -> str:
    """Filter text that is true for events mentioning the entity."""
    if kind is None:
        return quote(value)
    try:
        return match_filter(kind, value)
    except Exception as err:  # noqa: BLE001 - the store's validation error
        raise ToolError("That is not a usable entity value: %s." % (err,),
                        code="invalid_entity", hint="Write kind:value, for example "
                                                    "user:alice.")


def _entities(ctx: Any) -> Any:
    """The entity service of the app; one is made for an app that does not run it."""
    services = getattr(ctx.app, "services", None)
    found = services.get("entities") if isinstance(services, dict) else None
    if found is None:
        from trailgrep.entities.service import create
        found = create(ctx.app)
    return found


def _entity_row(item: Dict[str, Any]) -> Dict[str, Any]:
    """One item of the entity list as the tool shows it."""
    row = {"entity": "%s:%s" % (item.get("kind"), item.get("value")),
           "events": item.get("events"),
           "events_exact": bool(item.get("events_exact", True))}  # type: Dict[str, Any]
    for name, shown in (("events_7d", "events_7d"), ("alerts_7d", "alerts_7d"),
                        ("first_seen_at", "first_seen"), ("last_seen_at", "last_seen")):
        if item.get(name) is not None:
            row[shown] = item[name]
    if item.get("sources"):
        row["source_types"] = list(item["sources"])[:6]
    if item.get("watched"):
        row["watched"] = True
    if item.get("tags"):
        row["tags"] = list(item["tags"])[:10]
    if item.get("notes"):
        row["notes"] = item["notes"]
    risk = item.get("risk")
    if isinstance(risk, dict) and risk.get("score") is not None:
        # The score and why, as the entity page shows it: the reasons add up to it.
        row["risk"] = {"score": risk.get("score"), "level": risk.get("level"),
                       "reasons": [str(line.get("text")) for line in (risk.get("reasons")
                                                                      or [])[:4]
                                   if isinstance(line, dict) and line.get("text")]}
        if risk.get("partial"):
            row["risk"]["partial"] = True
    return row


@tool(
    "search_entities",
    title="Find entities by name",
    description="""Finds entities whose value holds the text you give, over the whole
    time range (default: the last 7 days), most active first. The kinds are: %s. Use it
    when you have a partial or approximate name ("ali", "198.51.100") and need the exact
    value to investigate. Returns each entity as kind:value with `events` (the events of
    the range that hold it), `events_7d`, `alerts_7d` (alerts of the last seven days
    that name it, when your role reads alerts), the first and last time it was seen and
    its source types. The figures come from the search engine's own counts, not from a
    sample. `events` is exact unless the item says `events_exact: false`: then it is an
    upper bound. `partial: true` means something was cut short; `capped` and `notes` say
    what, for example a field with more distinct values than the engine lists, so a
    rarely seen entity can be missing. `sort` is events (default), alerts or risk. When
    your role reads alerts each entity has `risk`: a score from 0 to 100, its level and
    the reasons that add up to it, made of the alerts of the last days that name the
    entity; it is not a verdict. With `sort: risk` or `min_risk`, `q` may be left out:
    the list is then the entities an alert names and the watched ones, riskiest first.
    When `next` is present there are more entities: call again with the same arguments
    and `cursor` set to it.""" % _KIND_LIST,
    permission="query:run",
    input_schema={
        "properties": {
            "q": {"type": "string", "minLength": 2, "maxLength": 200,
                  "description": "Part of the entity's value, at least 2 characters. "
                                 "Needed unless sort is risk or min_risk is given."},
            "kind": {"type": "string", "enum": list(KINDS),
                     "description": "Only this kind of entity."},
            "sort": {"type": "string", "enum": list(_SORTS),
                     "description": "Order: events (default), alerts for the entities "
                                    "the most alerts of the last seven days name, or risk "
                                    "for the highest risk score first."},
            "min_risk": {"type": "integer", "minimum": 0, "maximum": 100,
                         "description": "Only entities with at least this risk score."},
            "start": START, "end": END,
            "limit": {"type": "integer", "minimum": 1, "maximum": 100,
                      "description": "Entities to return. Default 20."},
            "cursor": {"type": "string", "minLength": 1, "maxLength": 600,
                       "description": "`next` of the result before, for the following "
                                      "page. Keep q, kind, sort and the range the same."},
        },
    },
    examples=[{"q": "ali", "kind": "user"}, {"q": "198.51.100", "start": "-7d", "limit": 10},
              {"q": "svc", "sort": "alerts"}, {"sort": "risk", "limit": 10},
              {"kind": "user", "min_risk": 50}],
)
def search_entities(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    from trailgrep.queryapi.errors import QueryApiError
    from trailgrep.server.visibility import Visibility
    from trailgrep.store.errors import ValidationError
    text = str(args.get("q") or "").strip()
    limit = bounded(args.get("limit"), 20, 1, 100)
    start, end = ctx.times(args, default_start="-7d")
    by_risk = args.get("sort") == "risk" or bool(args.get("min_risk"))
    if by_risk and not ctx.allowed("alerts:read"):
        raise ToolError("The risk score is made of alerts, and your role does not read "
                        "alerts.", code="forbidden",
                        hint="Leave out min_risk and use sort events, or ask for a role "
                             "with alerts:read.")
    if not text and not by_risk:
        raise ToolError("`q` is needed: part of the entity's value.", code="invalid_request",
                        hint="Give part of a name, an address or an id, or list by risk "
                             "with sort: risk.")
    if text and not tokenize(text):
        raise ToolError("`q` has no letter or digit to search for.", code="invalid_request",
                        hint="Give part of a name, an address or an id.")
    try:
        # The call of `GET /v1/entities` (trailgrep.api.routes.entities.search_entities):
        # the caller's queries, the fields their role masks, and what they may see of
        # stored alerts and notes.
        found = _entities(ctx).search(
            ctx.runner(), kind=args.get("kind"), q=text, start=start, end=end, limit=limit,
            hidden=ctx.hidden_field(), with_stored=ctx.allowed("cases:read"),
            with_alerts=ctx.allowed("alerts:read"), view=Visibility.of(ctx.request),
            sort=args.get("sort"), cursor=args.get("cursor"),
            min_risk=args.get("min_risk") or None)
    except (ValidationError, QueryApiError) as err:
        field = getattr(err, "field", None)
        raise ToolError(str(getattr(err, "message", None) or err), code="invalid_request",
                        hint="Correct %s and call the tool again."
                             % ("`%s`" % field if field else "the argument"))
    ctx.check_cancelled()
    window = found.get("window") or {}
    rows = [_entity_row(item) for item in found.get("items") or []]
    out = {"q": text, "range": {"start": window.get("start") or ctx.stamp(start),
                                "end": window.get("end") or ctx.stamp(end)},
           "sort": found.get("sort"), "entities": rows,
           "total": found.get("total"),
           "partial": bool(found.get("partial"))}  # type: Dict[str, Any]
    guess = resolve(text) if text else None
    if guess:
        out["looks_like"] = {"entity": "%s:%s" % (guess[0].kind, guess[0].value),
                             "because": guess[0].reason}
    if found.get("capped"):
        out["capped"] = found["capped"]
    notes = [str(note) for note in found.get("notes") or []]
    if notes:
        out["notes"] = notes
    if found.get("sampled_events"):
        # The engine could not count for this caller: the list is from a sample.
        out["sampled_events"] = found["sampled_events"]
    inexact = sum(1 for row in rows if not row["events_exact"])
    if inexact:
        out["upper_bound"] = ("`events` is an upper bound for the %d entit%s with "
                              "events_exact false: the value is in more than one field of "
                              "one source and the events were not counted again. "
                              "first_last_seen(value) gives the exact number."
                              % (inexact, "y" if inexact == 1 else "ies"))
    if found.get("next"):
        out["next"] = found["next"]
        out["more"] = ("There are more entities. Call search_entities again with the same "
                       "q, kind, sort and range, and cursor set to `next`.")
    if not rows:
        out["note"] = ("No entity matched in this range. Try fewer characters, another "
                       "kind, or a wider start.") if text else \
            ("No entity has a risk score to list: no alert of the last days names one, "
             "and none is watched.")
    return out


search_entities.lists = ("entities",)  # type: ignore[attr-defined]
search_entities.more = "Pass kind or a longer q to narrow the list."  # type: ignore[attr-defined]


@tool(
    "entity_timeline",
    title="Timeline of one entity",
    description="""Returns what one entity did or what happened to it, as events in time
    order (oldest first), with a summary: the number of events, the first and last time
    in the range, and the most common actions and source types. The entity is matched in
    every field that can hold its kind, across all source types, so one call covers a
    user's cloud, identity and endpoint activity. The result has a result_id; read more
    events with fetch_results. Default range: the last 24 hours.""",
    permission="query:run",
    input_schema={
        "properties": {
            "entity": _ENTITY, "start": START, "end": END,
            "limit": {"type": "integer", "minimum": 1, "maximum": 200,
                      "description": "Events shown in this result. Default 50."},
        },
        "required": ["entity"],
    },
    examples=[{"entity": "user:alice"},
              {"entity": "ip:198.51.100.7", "start": "-7d", "end": "now", "limit": 100}],
)
def entity_timeline(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    kind, value = split_entity(args["entity"])
    start, end = ctx.times(args)
    shown = bounded(args.get("limit"), 50, 1, 200)
    text = entity_filter(kind, value)
    result = ctx.query(text, start, end, limit=STORE_ROWS)
    events = list(reversed(records(result)))  # the engine returns newest first
    meta = result.meta or {}
    out = {
        "entity": "%s:%s" % (kind, value) if kind else value,
        "range": {"start": ctx.stamp(start), "end": ctx.stamp(end)},
        "events_total": meta.get("matched", len(events)),
    }  # type: Dict[str, Any]
    if kind is None:
        out["matched_as"] = "text in any field, because the value's kind is not known"
    if not events:
        out["events"] = []
        out["note"] = ("No event mentions this entity in the range. first_last_seen checks "
                       "a longer period; search_entities finds the exact value.")
        return out
    result_id = ctx.keep(events, [], meta, text, start, end, False)
    out["result_id"] = result_id
    out["first_seen"] = events[0].get("_time")
    out["last_seen"] = events[-1].get("_time")
    actions = ctx.query("%s | stats count() as count by ecs.event.action | sort -count "
                        "| head 8" % text, start, end, limit=8)
    out["top_actions"] = [[row.get("ecs.event.action"), row.get("count")]
                          for row in records(actions)]
    types = ctx.query("%s | stats count() as count by _type | sort -count | head 6" % text,
                      start, end, limit=6)
    out["source_types"] = [[row.get("_type"), row.get("count")] for row in records(types)]
    matched = meta.get("matched")
    if isinstance(matched, int) and matched > len(events):
        out["note"] = ("%d events matched; the newest %d are kept. Narrow the range to "
                       "read the earlier ones." % (matched, len(events)))
    out["events"] = [event_line(event) for event in events[:shown]]
    fitted = fit(out, ctx.limit - 120, lists=["events"],
                 more="Call fetch_results with the result_id.")
    listed = fitted.get("events")
    count = len(listed) if isinstance(listed, list) else 0
    if count < len(events):
        fitted["next"] = "fetch_results(result_id=\"%s\", offset=%d)" % (result_id, count)
        if "truncated" in fitted:
            fitted["truncated"]["more"] = "Call %s for the next events." % fitted["next"]
    return fitted


def _edge(rows: Any, name: str, pick: Any) -> Optional[str]:
    """The earliest (`pick` is `min`) or latest (`max`) of the rows' `name`, by the
    instant and as the engine printed it. The engine cuts a fraction after its last
    digit that is not zero, so as text a whole second reads later than its fractions."""
    timed = [(micros, text) for micros, text in
             ((rfc3339_micros(text), text) for text in
              (str(row.get(name)) for row in rows if row.get(name)))
             if micros is not None]
    return pick(timed)[1] if timed else None


@tool(
    "first_last_seen",
    title="First and last time a value was seen",
    description="""Answers "is this new?" for a value: how many events mention it, and
    the first and last time, within the range (default: the last 30 days), with the
    earliest and the latest event. Give `field` to look in one field exactly
    (field=value); without it the value is treated as an entity (an address, a user, a
    key) and matched in every field of that kind, or as plain text if its kind is
    unknown. A value that was first seen minutes before an alert is a strong signal;
    remember the answer only covers the range you asked for.""",
    permission="query:run",
    input_schema={
        "properties": {
            "value": {"type": "string", "minLength": 1, "maxLength": 1100,
                      "description": "The value to look for, for example 198.51.100.7."},
            "field": {"type": "string",
                      "description": "Field to match exactly, for example "
                                     "userIdentity.accessKeyId."},
            "start": START, "end": END,
        },
        "required": ["value"],
    },
    examples=[{"value": "198.51.100.7"},
              {"value": "AKIAIOSFODNN7EXAMPLE", "field": "userIdentity.accessKeyId",
               "start": "-90d"}],
)
def first_last_seen(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    value = str(args["value"]).strip()
    start, end = ctx.times(args, default_start="-30d")
    out = {"value": value,
           "range": {"start": ctx.stamp(start), "end": ctx.stamp(end)}}  # type: Dict[str, Any]
    if args.get("field"):
        text = "%s=%s" % (field_ref(args["field"]), quote(value))
        out["field"] = args["field"]
    else:
        kind, cleaned = split_entity(value)
        text = entity_filter(kind, cleaned)
        out["matched_as"] = ("%s:%s" % (kind, cleaned)) if kind else "text in any field"
    rows = records(ctx.query("%s | stats count() as events, earliest() as first_seen, "
                             "latest() as last_seen by _type | sort -events | head 10"
                             % text, start, end, limit=10))
    total = sum(int(row.get("events") or 0) for row in rows)
    out["events"] = total
    out["seen"] = total > 0
    if not total:
        out["note"] = ("Not seen in this range. That does not prove it was never seen: "
                       "widen start to check older data.")
        return out
    out["first_seen"] = _edge(rows, "first_seen", min)
    out["last_seen"] = _edge(rows, "last_seen", max)
    out["by_source_type"] = [{"type": row.get("_type"), "events": row.get("events"),
                              "first_seen": row.get("first_seen"),
                              "last_seen": row.get("last_seen")} for row in rows]
    oldest = records(ctx.query("%s | sort _time | head 1" % text, start, end, limit=1))
    newest = records(ctx.query(text, start, end, limit=1))
    if oldest:
        out["first_event"] = event_line(oldest[0])
    if newest:
        out["last_event"] = event_line(newest[0])
    return out


first_last_seen.lists = ("by_source_type",)  # type: ignore[attr-defined]
