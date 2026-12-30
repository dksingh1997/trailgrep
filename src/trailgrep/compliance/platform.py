"""Evidence computed from the product itself.

    table = collect(app, request, "retention", control, start, end)
    table == {"columns": [...], "rows": [[...]], "note": "..."}

Each source reads what the product already holds: its own settings and records, or its
audit trail. Nothing is taken from outside. What a source needs is in
`packs.PLATFORM_SOURCES`; the caller checks that permission before calling `collect`,
so an account never gets rows through a report that it could not read directly. The
audit trail sources go through `app.query`, which applies the same check again together
with the account's data scope.

Limits worth knowing, repeated in each table's note where they matter:

- `source_health`, `alert_handling` and `cases` read stored alerts and cases, which are
  made from events. For an account whose data scope is limited they count only what that
  account may see (`trailgrep.server.visibility`), and the note says so.
- `retention` reports the setting, not how far back events really go.
- `source_health` is built from the alerts the product raised when a source went quiet
  or lost its credentials. A source that was never connected leaves no such alert.
- `rule_coverage` lists rules by tag and id. A rule in the list watches for something;
  it is not proof that the thing did not happen.
- `rule_changes` and `access_changes` read the `_audit` index. A change whose audit
  event still waits to be indexed is not in it yet. The table then counts those changes
  in its note and is marked incomplete (`"incomplete": True`), as it is when the search
  stopped at its scan limit.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.server.visibility import Visibility
from trailgrep.store import parse_timestamp

from .packs import matches

__all__ = ["collect", "SOURCES", "AUDIT_QUERIES", "AUDIT_ACTIONS", "WAITING_LOOK"]

_SOURCE_PROBLEMS = {
    "system.source.quiet": "No events arrived",
    "system.source.auth-failed": "Credentials were rejected",
    "system.source.credential-expiring": "A credential was close to expiring",
}
_SEVERITIES = ("critical", "high", "medium", "low", "info")
#: The audit trail sources, as queries over the product's own `_audit` index.
AUDIT_QUERIES = {
    "rule_changes": "_index=_audit action=(rule.* rule_exception.* rule_pack.*) "
                    "| fields _time, actor.name, action, target.id, target.name, outcome, changed "
                    "| sort _time",
    "access_changes": "_index=_audit action=(user.* role.* group.* api_key.* "
                      "sso_connection.* scim_token.*) "
                      "| fields _time, actor.name, action, target.kind, target.name, outcome, changed "
                      "| sort _time",
}
#: The actions each audit trail source reads: the `action=(...)` of its query.
AUDIT_ACTIONS = {
    "rule_changes": ("rule.*", "rule_exception.*", "rule_pack.*"),
    "access_changes": ("user.*", "role.*", "group.*", "api_key.*", "sso_connection.*",
                       "scim_token.*"),
}
#: How many of the audit events that still wait to be indexed one table looks at, to
#: count the changes among them that it does not hold.
WAITING_LOOK = 20000
_MICROS_A_SECOND = 10 ** 6


def _iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    from datetime import datetime, timezone
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value.strip():
        try:
            return parse_timestamp(value)
        except Exception:  # noqa: BLE001 - a time that cannot be read is no time
            return None
    return None


def _hours(seconds: Optional[float]) -> Optional[float]:
    return None if seconds is None else round(max(0.0, seconds) / 3600.0, 1)


_LIMITED = (" Only the %s this account's data scope shows are counted: its roles do not "
            "read every index, or hide some events or fields.")


def _seen(view: Any, record: Any) -> bool:
    """True when the caller of this report may see the stored alert `record`."""
    return view.unrestricted or view.alert(dict(record.body, id=record.id)) is not None


def _median(values: List[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def _retention(app: Any, request: Any, control: Mapping[str, Any], start: int,
               end: int) -> Dict[str, Any]:
    rows = []
    for record in app.store.list_all("indexes"):
        body = record.body
        days = body.get("retention_days")
        rows.append([body.get("name") or record.id,
                     days if isinstance(days, int) else "not set (kept until deleted)",
                     "yes" if body.get("legal_hold") else "no", record.updated_at])
    rows.sort(key=lambda row: str(row[0]))
    return {"columns": ["index", "retention_days", "legal_hold", "setting_changed_at"],
            "rows": rows,
            "note": "This is the retention setting of each index as of the time the report "
                    "was built, not a measurement of how far back its events go."}


def _roles(app: Any, request: Any, control: Mapping[str, Any], start: int,
           end: int) -> Dict[str, Any]:
    rows = []
    for record in app.store.list_all("users"):
        body = record.body
        names = app.access.user_role_names(body, record.id)
        rows.append([body.get("username"), body.get("type") or "human",
                     "no" if body.get("active") is False else "yes",
                     ", ".join(sorted(names)) or "none", body.get("source") or "local"])
    rows.sort(key=lambda row: str(row[0]).lower())
    return {"columns": ["user", "type", "active", "roles", "managed_by"], "rows": rows,
            "note": "Role membership as of the time the report was built, including roles "
                    "that come from groups. Changes during the period are in the audit "
                    "trail of access changes."}


def _role_definitions(app: Any, request: Any, control: Mapping[str, Any], start: int,
                      end: int) -> Dict[str, Any]:
    rows = []
    for role in app.access.list_roles():
        held = sorted(role.get("permissions") or [])
        rows.append([role.get("name"), "yes" if role.get("builtin") else "no",
                     ", ".join(held) or "none",
                     "yes" if ("audit:read" in held or "*" in held) else "no",
                     ", ".join(role.get("indexes") or []) or "none",
                     role.get("restriction_filter") or "",
                     ", ".join(role.get("masked_fields") or [])])
    rows.sort(key=lambda row: str(row[0]))
    return {"columns": ["role", "built_in", "permissions", "reads_audit_log", "indexes",
                        "restriction_filter", "masked_fields"], "rows": rows,
            "note": "Role definitions as of the time the report was built."}


def _waiting(app: Any, source: str, start: int, end: int) -> Tuple[int, bool]:
    """The changes of a source whose audit events still wait to be indexed: `(how many,
    whether more events wait than were looked at)`. The period is taken with its last
    second, so that no change at its end is left uncounted."""
    places = app.store.newest_audit((int(end) + 1) * _MICROS_A_SECOND,
                                    int(start) * _MICROS_A_SECOND, WAITING_LOOK + 1)
    looked = places[:WAITING_LOOK]
    events = app.store.audit_events([outbox_id for _, outbox_id in looked])
    count = sum(1 for event in events.values()
                if matches(event.get("action") or "", AUDIT_ACTIONS[source]))
    return count, len(places) > len(looked)


def _audit(source: str) -> Callable[..., Dict[str, Any]]:
    def run(app: Any, request: Any, control: Mapping[str, Any], start: int,
            end: int) -> Dict[str, Any]:
        result = app.query(request, AUDIT_QUERIES[source], start=start, end=end, limit=1000,
                           source="compliance")
        rows = [[", ".join(str(item) for item in value) if isinstance(value, list) else value
                 for value in row] for row in (result.rows or [])]
        notes = ["From the product's audit trail (the _audit index)."]
        if (getattr(result, "meta", None) or {}).get("partial"):
            notes.append("The search of the audit trail stopped at its scan limit before it "
                         "had read every event, so changes may be missing.")
        count, more = _waiting(app, source, start, end)
        if count:
            notes.append("Changes whose audit events still wait to be indexed are not in "
                         "this table: %d." % count)
        if more:
            notes.append("More audit events wait to be indexed than were looked at (%d), so "
                         "further changes may be missing." % WAITING_LOOK)
        return {"columns": list(result.columns or []), "rows": rows, "note": " ".join(notes),
                "incomplete": len(notes) > 1}
    return run


def _rule_coverage(app: Any, request: Any, control: Mapping[str, Any], start: int,
                   end: int) -> Dict[str, Any]:
    tags, ids = control.get("rule_tags") or [], control.get("rule_ids") or []
    rows, idle = [], 0
    for record in app.store.list_all("rules"):
        body = record.body
        hit = []
        for tag in body.get("tags") or []:
            if matches(tag, tags) and tag not in hit:
                hit.append(tag)
        by_id = matches(record.id, ids)
        if not hit and not by_id:
            continue
        if (body.get("status") or "active") != "active":
            idle += 1
            continue
        why = ([", ".join(sorted(hit))] if hit else []) + (["rule id"] if by_id else [])
        rows.append([record.id, body.get("name"), body.get("severity"), "; ".join(why)])
    rows.sort(key=lambda row: str(row[0]))
    wanted = ", ".join(list(tags) + list(ids))
    note = "Active rules whose tags or ids match: %s." % wanted
    if idle:
        note += " %d more matching rule%s paused or in staging and not counted." % (
            idle, " is" if idle == 1 else "s are")
    if not rows:
        note += " No active rule matches, so nothing in Trailgrep watches for this at the moment."
    return {"columns": ["rule", "name", "severity", "matched_by"], "rows": rows, "note": note}


def _source_health(app: Any, request: Any, control: Mapping[str, Any], start: int,
                   end: int) -> Dict[str, Any]:
    names = {record.id: record.body.get("name")
             for record in app.store.list_all("connections")}
    rows = []
    view = Visibility.of(request)
    for record in app.store.list_all("alerts", {"rule_id": {"prefix": "system.source."}}):
        if not _seen(view, record):
            continue
        body = record.body
        began = _epoch(body.get("created_at") or body.get("time")) or _epoch(record.created_at)
        ended = _epoch(body.get("closed_at")) if body.get("status") == "closed" else None
        if began is None or began >= end or (ended is not None and ended < start):
            continue
        connection = (body.get("group") or {}).get("connection_id")
        rows.append([names.get(connection) or connection or body.get("title"),
                     _SOURCE_PROBLEMS.get(body.get("rule_id"), body.get("rule_id")),
                     _iso(began), _iso(ended) if ended is not None else "still open",
                     _hours((ended if ended is not None else end) - max(began, start))])
    rows.sort(key=lambda row: (str(row[2]), str(row[0])))
    return {"columns": ["source", "problem", "began", "ended", "hours_in_period"],
            "rows": rows,
            "note": "Built from the alerts Trailgrep raised when a connected source went "
                    "quiet or its credentials were rejected. No rows means no such alert "
                    "overlapped the period; a source that was never connected has none."
                    + ("" if view.unrestricted else _LIMITED % "alerts")}


def _alert_handling(app: Any, request: Any, control: Mapping[str, Any], start: int,
                    end: int) -> Dict[str, Any]:
    found = {}  # type: Dict[str, Dict[str, Any]]
    # the store compares times as text, so ask for a second more on each side and
    # check the exact bounds here
    span = {"gte": _iso(start - 1), "lt": _iso(end + 1)}
    view = Visibility.of(request)
    for record in app.store.list_all("alerts", {"time": span}):
        if not _seen(view, record):
            continue
        body = record.body
        began = _epoch(body.get("created_at") or body.get("time"))
        if began is None or not start <= began < end:
            continue
        if str(body.get("rule_id") or "").startswith("system."):
            continue
        entry = found.setdefault(body.get("severity") or "unknown",
                                 {"opened": 0, "closed": 0, "open": 0, "took": []})
        entry["opened"] += 1
        if body.get("status") == "closed":
            entry["closed"] += 1
            ended = _epoch(body.get("closed_at"))
            if ended is not None:
                entry["took"].append(ended - began)
        else:
            entry["open"] += 1
    order = {name: place for place, name in enumerate(_SEVERITIES)}
    rows = [[name, entry["opened"], entry["closed"], entry["open"],
             _hours(_median(entry["took"]))]
            for name, entry in sorted(found.items(), key=lambda item: order.get(item[0], 99))]
    return {"columns": ["severity", "opened", "closed", "still_open",
                        "median_hours_to_close"], "rows": rows,
            "note": "Alerts opened in the period, by their state when the report was "
                    "built. Alerts about log sources are in the item on gaps in collection."
                    + ("" if view.unrestricted else _LIMITED % "alerts")}


def _cases(app: Any, request: Any, control: Mapping[str, Any], start: int,
           end: int) -> Dict[str, Any]:
    rows = []
    view = Visibility.of(request)
    for record in app.store.list_all("cases"):
        if not view.case(app.store, record):
            continue
        body = record.body
        began = _epoch(body.get("opened_at")) or _epoch(record.created_at)
        if began is None or not start <= began < end:
            continue
        ended = _epoch(body.get("resolved_at"))
        rows.append([record.id, body.get("title"), body.get("severity"), body.get("status"),
                     body.get("owner"), _iso(began), _iso(ended),
                     _hours(ended - began) if ended is not None else None,
                     len(body.get("alerts") or [])])
    rows.sort(key=lambda row: str(row[5]))
    return {"columns": ["case", "title", "severity", "status", "owner", "opened",
                        "resolved", "hours_to_resolve", "linked_alerts"], "rows": rows,
            "note": "Cases opened in the period, by their state when the report was built."
                    + ("" if view.unrestricted else _LIMITED % "cases")}


SOURCES = {
    "retention": _retention,
    "roles": _roles,
    "role_definitions": _role_definitions,
    "rule_changes": _audit("rule_changes"),
    "access_changes": _audit("access_changes"),
    "rule_coverage": _rule_coverage,
    "source_health": _source_health,
    "alert_handling": _alert_handling,
    "cases": _cases,
}  # type: Dict[str, Callable[..., Dict[str, Any]]]


def collect(app: Any, request: Any, source: str, control: Mapping[str, Any], start: int,
            end: int) -> Dict[str, Any]:
    """Run one platform source. Returns `{"columns", "rows", "note"}`, and
    `"incomplete": True` where the source knows of rows that the table does not hold."""
    return SOURCES[source](app, request, control, start, end)
