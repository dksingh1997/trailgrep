"""`GET /v1/home` and `GET /v1/status`: one response each, already filtered by role.

Home is a set of panels (docs/spec/product.md, section 4). Each panel the caller's role
allows is a top-level key. A panel whose service is not running is `null` and
`reasons[<panel>]` says why. `panels` lists the ones to draw, in display order: those
that have a value, so the page never shows zeros for something that is not running.

`connections` (connection health) is computed for everyone who may see it and is drawn
only for a caller with no other panel, such as an ingest-only role.

A service can supply a panel itself by defining `home_panel(name, request)`; returning
None hands the panel back to the store-based default written here.
"""

import math
import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.store import parse_timestamp, timestamp
from trailgrep.store.usage import day_of

from .auditlog import QUIET_ACTIONS, read_audit
from .scoped import SYSTEM_INDEXES

__all__ = ["home", "status", "engine_state", "PANELS"]

SEVERITIES = ("critical", "high", "medium", "low", "info")
RULE_STATUSES = ("active", "staging", "paused")
TACTICS = ("reconnaissance", "resource_development", "initial_access", "execution",
           "persistence", "privilege_escalation", "defense_evasion", "credential_access",
           "discovery", "lateral_movement", "collection", "command_and_control",
           "exfiltration", "impact")
BYTES_PER_GB = 1000000000
EXPIRY_DAYS = 14
ALERT_DAYS = 14
ENTITY_DAYS = 7
CONNECTION_ROWS = 50
FAILED = "This panel could not be loaded. The error was logged."


def _whole_number(variable: str, default: int, least: int, most: int) -> int:
    """A whole number from the environment, read once when the program starts: the
    default when the variable is not set or is no whole number, and never outside
    `least` to `most`."""
    text = os.environ.get(variable, "").strip()
    try:
        found = int(text) if text else default
    except ValueError:
        found = default
    return max(least, min(found, most))


#: The most alerts Home reads, newest first, for the alerts of the last 14 days and for
#: the top entities of the last 7: `TRAILGREP_HOME_ALERT_SCAN`, from 1,000 to
#: 10,000,000. A panel whose reading stopped there says so (`truncated`).
ALERT_SCAN_VARIABLE = "TRAILGREP_HOME_ALERT_SCAN"
DEFAULT_ALERT_SCAN = 5000
ALERT_SCAN_RANGE = (1000, 10000000)
ALERT_SCAN: int = _whole_number(ALERT_SCAN_VARIABLE, DEFAULT_ALERT_SCAN, *ALERT_SCAN_RANGE)


class Unavailable(Exception):
    """A panel that cannot be shown; the message is the reason given to the caller."""


def _can(request: Any, *permissions: str) -> bool:
    return any(request.access.allowed(permission) for permission in permissions)


def _day_start(day: str) -> str:
    return "%sT00:00:00Z" % day


def _gb(count: Any) -> float:
    """Bytes as GB with three decimals. A megabyte is the smallest amount that shows, so
    every volume on Home is sent with its bytes as well (`_volume`)."""
    return round(float(count or 0) / BYTES_PER_GB, 3)


def _volume(count: Any, events: Any) -> Dict[str, Any]:
    """One ingest figure: the bytes, the same in GB and the number of events."""
    size = int(count or 0)
    return {"gb": _gb(size), "bytes": size, "events": int(events or 0)}


def _link(path: str, **query: str) -> Dict[str, Any]:
    return {"path": path, "query": dict(query)}


# --------------------------------------------------------------------------- panels


def _view(request: Any) -> Any:
    """The caller's data scope as it applies to alerts (`trailgrep.server.visibility`)."""
    from .visibility import Visibility
    return Visibility.of(request)


#: The most open alerts Home reads to count the ones a caller with a limited data scope
#: may see. Their alert list reads every alert, so the default is far above what a
#: deployment keeps open; a count that stopped here says so (`open_truncated`).
OPEN_SCAN_VARIABLE = "TRAILGREP_HOME_OPEN_ALERT_SCAN"
DEFAULT_OPEN_SCAN = 100000
OPEN_SCAN_RANGE = (1000, 10000000)
#: The severities of the "needs attention" item.
URGENT = ("critical", "high")


def _open_scan() -> int:
    """`TRAILGREP_HOME_OPEN_ALERT_SCAN`, read once when the program starts: from 1,000
    to 10,000,000 open alerts; the default (100,000) when it is not set or is no whole
    number."""
    return _whole_number(OPEN_SCAN_VARIABLE, DEFAULT_OPEN_SCAN, *OPEN_SCAN_RANGE)


OPEN_SCAN: int = _open_scan()


def _open_alerts(app: Any, view: Any) -> Dict[str, Any]:
    """Open alerts the caller may see, by severity, and when the oldest of each severity
    was made:

        {"counts": {severity: n}, "oldest": {severity: time or None},
         "truncated": bool, "scanned": int or None}

    A caller with a limited data scope is counted alert by alert, as their alert list
    is made, so a number on Home says neither more nor less than that list does. Every
    open alert is read, newest first, however many there are that the caller may not
    see. Only past `OPEN_SCAN` alerts does the reading stop, and then `truncated` is
    true: the counts are of the alerts read, a lower bound, and whoever shows them must
    say so."""
    store = app.store
    counts = {severity: 0 for severity in SEVERITIES}
    oldest = {severity: None for severity in SEVERITIES}  # type: Dict[str, Any]
    if view.unrestricted:
        for severity in SEVERITIES:
            filters = {"status": "open", "severity": severity}
            counts[severity] = store.count("alerts", filters)
            if counts[severity] and severity in URGENT:
                page = store.list("alerts", filters, 1)
                oldest[severity] = page.items[0].created_at if page.items else None
        return {"counts": counts, "oldest": oldest, "truncated": False, "scanned": None}
    limit = max(1, int(OPEN_SCAN))
    seen = 0
    cursor = None
    filters = {"status": "open", "severity": list(SEVERITIES)}
    while True:
        page = store.list("alerts", filters, min(1000, limit - seen), cursor, "desc")
        for record in page.items:
            seen += 1
            severity = record.body.get("severity")
            if severity in counts and view.alert(record.body) is not None:
                counts[severity] += 1
                if oldest[severity] is None or record.created_at < oldest[severity]:
                    oldest[severity] = record.created_at
        cursor = page.next_cursor
        if cursor is None or seen >= limit:
            break
    return {"counts": counts, "oldest": oldest, "truncated": cursor is not None,
            "scanned": seen}


def _open_now(app: Any, request: Any) -> Dict[str, Any]:
    """`_open_alerts` for the caller of `request`, read once for one answer of Home: two
    panels show these counts, and they must show the same ones. `home` forgets them
    before it builds an answer (`_open_forget`), so no answer shows an earlier count."""
    found = getattr(request, "_home_open_alerts", None)
    if found is None:
        found = _open_alerts(app, _view(request))
        try:
            request._home_open_alerts = found
        except AttributeError:      # a caller that is no `Request`: counted each time
            pass
    return found


def _open_forget(request: Any) -> None:
    try:
        del request._home_open_alerts
    except AttributeError:
        pass


def _alerts(app: Any, request: Any) -> Dict[str, Any]:
    store, now = app.store, app.now()
    view = _view(request)
    open_found = _open_now(app, request)
    open_counts = dict(open_found["counts"])
    days = {}  # type: Dict[str, Dict[str, Any]]
    for back in range(ALERT_DAYS - 1, -1, -1):
        day = day_of(now - back * 86400)
        row = {"day": _day_start(day)}  # type: Dict[str, Any]
        row.update({severity: 0 for severity in SEVERITIES})
        days[day] = row
    waits = []  # type: List[float]
    seen = shown = 0
    cursor = None
    # The same window as the rows: from the start of the first UTC day shown. Fourteen
    # times 24 hours back would also count the alerts of the evening before it, which no
    # row holds, and the total would be more than the rows add up to.
    first = parse_timestamp(_day_start(next(iter(days))))
    filters = {"created_at": {"gte": timestamp(first)}}
    while seen < ALERT_SCAN:
        page = store.list("alerts", filters, min(1000, ALERT_SCAN - seen), cursor, "desc")
        for record in page.items:
            seen += 1
            if not view.unrestricted and view.alert(record.body) is None:
                continue                    # outside the caller's data scope
            row = days.get(record.created_at[:10])
            severity = record.body.get("severity")
            if row is None or severity not in row:
                continue                    # counted in no row, so not in the total
            row[severity] += 1
            shown += 1
            acknowledged = record.body.get("acknowledged_at")
            if acknowledged:
                try:
                    waits.append(parse_timestamp(str(acknowledged))
                                 - parse_timestamp(record.created_at))
                except Exception:  # noqa: BLE001 - an odd time just does not count
                    pass
        cursor = page.next_cursor
        if cursor is None:
            break
    waits.sort()
    median = int(waits[len(waits) // 2]) if waits else None
    # `truncated` is of the 14 days; `open_truncated` is of the open alerts, which are
    # counted over every day: true when their count stopped before the last open alert.
    return {"days": list(days.values()), "median_ack_seconds": median, "open": open_counts,
            "open_truncated": bool(open_found["truncated"]),
            "total_14d": shown, "truncated": cursor is not None}


def _sources(app: Any, request: Any) -> Dict[str, Any]:
    """Connection counts from the store. Healthy, delayed, quiet and failing are known
    only to the health service, which answers through `home_panel`."""
    total = app.store.count("connections")
    paused = app.store.count("connections", {"status": "paused"})
    return {"total": total, "active": total - paused, "paused": paused, "healthy": None,
            "delayed": None, "quiet": None, "failing": None}


def _connections(app: Any, request: Any) -> Dict[str, Any]:
    """Each connection with its state and the reason, from the health service's reading
    of the sources."""
    check = getattr(app.services.get("health"), "check", None)
    found = check("sources") if callable(check) else None
    if not isinstance(found, Mapping):
        raise Unavailable("The health service does not report on connections.")
    if found.get("level") == "unknown" and not found.get("items"):
        raise Unavailable(str(found.get("summary") or "The state of the connections is "
                                                      "not known."))
    rows = [row for row in found.get("items") or [] if isinstance(row, Mapping)]
    items = [{"id": row.get("connection_id") or row.get("id"), "name": row.get("name"),
              "source_type": row.get("source_type"), "status": row.get("status"),
              "reason": row.get("reason"), "last_event_at": row.get("last_event_at")}
             for row in rows[:CONNECTION_ROWS]]
    return {"items": items, "total": len(rows), "counts": dict(found.get("counts") or {})}


def _ingest(app: Any, request: Any) -> Dict[str, Any]:
    """Volume by source for today and the six days before. Every figure is sent in
    bytes and in GB: GB has three decimals, so a day of less than a megabyte reads 0.0
    there and only its bytes say that something arrived. Totals are added up in bytes,
    not from the rounded GB of each source."""
    now = app.now()
    wanted = [day_of(now - back * 86400) for back in range(6, -1, -1)]
    per_day = {day: {} for day in wanted}  # type: Dict[str, Dict[str, Dict[str, Any]]]
    for row in app.store.usage(wanted[0], wanted[-1], group_by=("day", "source")):
        if not row["bytes_ingested"] and not row["events_ingested"]:
            continue
        name = row["source"] or "unknown"
        if row["day"] in per_day:
            per_day[row["day"]][name] = _volume(row["bytes_ingested"], row["events_ingested"])
    days = [{"day": _day_start(day), "by_source": per_day[day]} for day in wanted]

    def total(day: Mapping[str, Any]) -> Tuple[int, int]:
        values = day["by_source"].values()
        return sum(item["bytes"] for item in values), sum(item["events"] for item in values)

    for day in days:
        day["total"] = _volume(*total(day))
    prior = [total(day) for day in days[:-1]]
    names = sorted({name for day in days for name in day["by_source"]})
    return {
        "sources": [{"type": name, "name": name} for name in names],
        "days": days,
        "today": _volume(*total(days[-1])),
        "average_7d": _volume(sum(item[0] for item in prior) // len(prior),
                              sum(item[1] for item in prior) // len(prior)),
    }


def _coverage(app: Any, request: Any) -> Dict[str, Any]:
    store = app.store
    counts = {name: store.count("rules", {"status": name}) for name in RULE_STATUSES}
    covered = set()
    for record in store.list_all("rules", {"status": "active"}):
        for tag in record.body.get("tags") or []:
            slug = str(tag).lower().replace("-", "_").replace(" ", "_")
            for prefix in ("attack.", "tactic:", "tactic."):
                if slug.startswith(prefix):
                    slug = slug[len(prefix):]
            if slug in TACTICS:
                covered.add(slug)
    return {"rules": counts,
            "tactics": {"covered": len(covered), "total": len(TACTICS),
                        "names": sorted(covered)},
            "sources_without_rules": None, "recommended_rules": None}


def _month(app: Any, request: Any) -> Dict[str, Any]:
    estimate = getattr(app.services.get("sysindex"), "estimate", None)
    if not callable(estimate):
        raise Unavailable("The sysindex service does not offer a cost estimate.")
    found = estimate()
    now = app.now()
    moment = datetime.fromtimestamp(now, timezone.utc)
    following = moment.replace(year=moment.year + moment.month // 12,
                               month=moment.month % 12 + 1, day=1)
    length = (following.replace(hour=0, minute=0, second=0, microsecond=0)
              - moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)).days
    elapsed = (moment.day - 1) + (moment.hour * 3600 + moment.minute * 60) / 86400.0
    scale = length / elapsed if elapsed > 0 else None
    priced = bool(found.get("priced"))
    gb = found.get("gb_ingested") or 0
    size = found.get("bytes_ingested")
    if isinstance(size, bool) or not isinstance(size, (int, float)):
        size = None                         # an estimate that gives GB only
    amount = found.get("total") if priced else None
    # The base fee of the month, charged whole however early in the month it is, and the
    # amount of the GB ingested so far. `amount` is the two added.
    base = (found.get("base_amount") or 0) if priced else 0
    used = found.get("usage_amount") if priced else None
    if used is None and amount is not None:
        used = round(amount - base, 2)
    projected = None
    if scale and amount is not None:
        project = getattr(app.services.get("sysindex"), "projected_total", None)
        # Without a service that prices the month again, only the usage grows with time.
        projected = (project(found, scale) if callable(project)
                     else round(base + (amount - base) * scale, 2))
    return {"month": moment.strftime("%Y-%m"),
            "basis": (found.get("basis") or "price_table") if priced else "unpriced",
            "currency": found.get("currency"), "gb_ingested": gb,
            "bytes_ingested": None if size is None else int(size),
            "free_gb_per_month": found.get("free_gb_per_month") or 0,
            "base_amount": base, "usage_amount": used,
            "lines": found.get("lines") or [], "amount": amount, "through": timestamp(now),
            "projected_gb": round(gb * scale, 1) if scale else None,
            "projected_bytes": int(size * scale) if scale and size is not None else None,
            "projected_amount": projected,
            "complete": found.get("complete"), "note": found.get("note")}


def _recent_activity(app: Any, request: Any) -> Dict[str, Any]:
    found = read_audit(app, request, limit=10, skip=QUIET_ACTIONS)
    return {"items": found["items"], "note": found["note"]}


def _top_entities(app: Any, request: Any) -> Dict[str, Any]:
    """The five users and five IP addresses named by the most alerts in seven days."""
    try:
        from trailgrep.entities import alert_entities
    except ImportError:
        raise Unavailable("The entities package is not installed.")
    store, now = app.store, app.now()
    view = _view(request)
    counts = {"user": {}, "ip": {}}  # type: Dict[str, Dict[str, int]]
    filters = {"created_at": {"gte": timestamp(now - ENTITY_DAYS * 86400)}}
    seen = 0
    cursor = None
    while seen < ALERT_SCAN:
        page = store.list("alerts", filters, min(1000, ALERT_SCAN - seen), cursor, "desc")
        for record in page.items:
            seen += 1
            body = view.alert(record.body)   # hidden alerts and hidden values do not count
            if body is None:
                continue
            for kind, value in alert_entities(body):
                if kind in counts:
                    counts[kind][value] = counts[kind].get(value, 0) + 1
        cursor = page.next_cursor
        if cursor is None:
            break

    def top(found: Dict[str, int]) -> List[Dict[str, Any]]:
        ranked = sorted(found.items(), key=lambda pair: (-pair[1], pair[0]))
        return [{"value": value, "alerts": alerts} for value, alerts in ranked[:5]]

    return {"users": top(counts["user"]), "ips": top(counts["ip"]), "days": ENTITY_DAYS,
            "truncated": cursor is not None}


def _has_events(app: Any) -> bool:
    if app.store.usage(group_by=())[0].get("events_ingested"):
        return True
    try:
        from trailgrep.health import probe
        reserved = set(SYSTEM_INDEXES.values())
        return any(name not in reserved for name in probe.bounded(
            app, "home-engine-indexes", app.engine.list_indexes, probe.ENGINE_SECONDS))
    except Exception:  # noqa: BLE001 - an engine that is down or hangs has shown none
        return False


def _getting_started(app: Any, request: Any) -> Dict[str, Any]:
    store = app.store
    people = store.count("users") - store.count("users", {"type": "service"})
    steps = [
        ("connect_storage", "Connect storage", store.count("storage_accounts") > 0,
         _link("/connections", tab="storage"), "connections:write"),
        ("connect_source", "Connect a source", store.count("connections") > 0,
         _link("/connections"), "connections:write"),
        ("see_events", "See events", _has_events(app), _link("/search"), "query:run"),
        ("enable_rules", "Enable starter rules",
         store.count("rules", {"status": "active"}) > 0,
         _link("/detections", tab="packs"), "rules:promote"),
        ("add_sink", "Add an alert destination", store.count("sinks") > 0,
         _link("/settings/sinks"), "sinks:write"),
        ("invite_teammate", "Invite a teammate", people > 1, _link("/settings/users"),
         "users:manage"),
    ]
    shown = [{"id": ident, "label": label, "done": bool(done), "link": link,
              "permission": permission, "allowed": _can(request, permission)}
             for ident, label, done, link, permission in steps]
    waiting = [step for step in shown if not step["done"]]
    return {"done": len(shown) - len(waiting), "total": len(shown), "steps": shown,
            "complete": not waiting, "next": waiting[0] if waiting else None}


def _needs_attention(app: Any, request: Any) -> Dict[str, Any]:
    store, now = app.store, app.now()
    items = []  # type: List[Dict[str, Any]]
    if _can(request, "alerts:read") and app.services.get("detect") is not None:
        found = _open_now(app, request)
        critical, high = found["counts"]["critical"], found["counts"]["high"]
        cut = bool(found["truncated"])
        # A count that stopped early is a lower bound, also when it is 0: the item
        # stays and says so, where "nothing needs attention" would not be known.
        if critical + high or cut:
            since = [found["oldest"][severity] for severity in URGENT
                     if found["oldest"][severity]]
            detail = "%d critical, %d high" % (critical, high)
            if cut:
                detail += " among the newest %s open alerts. Older open alerts were " \
                          "not counted: open the alert list to see them all." \
                          % format(int(found["scanned"] or 0), ",")
            title = "%d open critical and high alerts" % (critical + high)
            if cut:
                title = "At least " + title if critical + high else \
                    "Open critical and high alerts were not all counted"
            items.append({
                "kind": "alerts",
                "severity": "critical" if critical else "high",
                "title": title,
                "detail": detail,
                "count": critical + high,
                "at_least": cut,
                "since": min(since) if since else None,
                "link": _link("/alerts", status="open", severity="critical,high"),
                "action": "Review alerts"})
    if _can(request, "health:read"):
        state = engine_state(app)
        if state["status"] != "ok":
            items.append({"kind": "engine_down", "severity": "critical",
                          "title": "The search engine does not answer",
                          "detail": state.get("error"), "count": 1, "since": None,
                          "link": _link("/settings/health"), "action": "Open system health"})
    owner = None if _can(request, "keys:read") else request.principal.user_id
    if owner is not None or _can(request, "keys:read"):
        soon = timestamp(now + EXPIRY_DAYS * 86400)
        filters = {"expires_at": {"lte": soon, "gte": timestamp(now)}}  # type: Dict[str, Any]
        if owner is not None:
            filters["user_id"] = owner
        for record in store.list("api_keys", filters, 20).items:
            left = max(0, int(math.ceil(
                (parse_timestamp(record.body["expires_at"]) - now) / 86400.0)))
            items.append({
                "kind": "credential_expiring", "severity": "info",
                "title": "API key \"%s\" expires in %d day%s"
                         % (record.body.get("name"), left, "" if left == 1 else "s"),
                "detail": "Rotate it before it stops working", "count": 1,
                "since": record.body["expires_at"], "link": _link("/settings/api-keys"),
                "action": "Rotate key"})
    if _can(request, "settings:write"):
        from . import restoreaccess
        waiting = restoreaccess.attention_item(store)
        if waiting is not None:
            items.append(waiting)
    extra = getattr(app.services.get("health"), "home_panel", None)
    if callable(extra):
        more = extra("needs_attention", request)
        if isinstance(more, Mapping):
            items.extend(more.get("items") or [])
    return {"checked_at": timestamp(now), "items": items}


# name, permissions (any one), the service it needs, the default builder
PANELS = (
    ("needs_attention", ("alerts:read", "rules:read", "sinks:read", "connections:read"),
     None, _needs_attention),
    ("getting_started", ("connections:write", "rules:write", "users:manage"), None,
     _getting_started),
    ("ingest", ("usage:read", "connections:read"), None, _ingest),
    ("alerts", ("alerts:read",), "detect", _alerts),
    ("top_entities", ("entities:read",), "entities", _top_entities),
    ("coverage", ("rules:read",), "detect", _coverage),
    ("month", ("usage:read",), "sysindex", _month),
    ("recent_activity", ("audit:read",), None, _recent_activity),
    ("connections", ("health:read", "connections:read"), "health", _connections),
)  # type: Tuple[Tuple[str, Tuple[str, ...], Optional[str], Callable[..., Any]], ...]
#: Computed for whoever may see it, drawn only when the caller has no other panel.
FALLBACK_PANEL = "connections"


def _panel(app: Any, request: Any, name: str, service_name: Optional[str],
           build: Callable[[Any, Any], Any]) -> Tuple[Any, Optional[str]]:
    """(value, reason): the panel, or None with why it is not available."""
    try:
        if service_name is not None:
            service = app.services.get(service_name)
            if service is None:
                return None, "The %s service is not running." % service_name
            own = getattr(service, "home_panel", None)
            if callable(own):
                value = own(name, request)
                if value is not None:
                    return value, None
        return build(app, request), None
    except Unavailable as why:
        return None, str(why)
    except Exception as err:  # noqa: BLE001 - one panel must not take Home down
        if getattr(err, "status", None) == 403:
            return None, "Your role does not allow this panel."
        app.log("home panel %s failed: %s: %s" % (name, type(err).__name__, err))
        return None, FAILED


def home(app: Any, request: Any) -> Dict[str, Any]:
    """Everything Home shows, for this caller."""
    _open_forget(request)       # the open alerts are counted anew for every answer
    out = {"generated_at": timestamp(app.now()), "panels": [],
           "reasons": {}}  # type: Dict[str, Any]
    shown = []  # type: List[str]
    for name, permissions, service_name, build in PANELS:
        if not _can(request, *permissions):
            continue
        value, reason = _panel(app, request, name, service_name, build)
        out[name] = value
        if value is None:
            out["reasons"][name] = reason
        elif name != FALLBACK_PANEL:
            shown.append(name)
    if "alerts" in shown and not _can(request, "connections:write"):
        # someone who works alerts rather than sources: alerts lead
        shown.remove("alerts")
        shown.insert(1 if "needs_attention" in shown else 0, "alerts")
    if not shown and out.get(FALLBACK_PANEL) is not None:
        shown.append(FALLBACK_PANEL)
    out["panels"] = shown
    return out


# --------------------------------------------------------------------------- status


def engine_state(app: Any) -> Dict[str, Any]:
    """Whether the search engine answers, and how many ordinary indexes it holds.

    `index_prefix` is what this process puts before its index names in the engine
    (`TRAILGREP_ENGINE_INDEX_PREFIX`): the value the engine client itself uses, so two
    deployments that share an engine can be told apart from their status.
    `provider` is which engine it is (`chunk`, `quickwit`): what the engine client
    says of itself, else the `engine` setting.

    The engine is waited for no longer than `TRAILGREP_HEALTH_ENGINE_SECONDS`
    (`trailgrep.health.probe`): one that hangs is `down`, with how long it has not
    answered, and the status and Home answer."""
    from trailgrep.engine import INDEX_PREFIX
    from trailgrep.health import probe
    state = {"status": "ok", "url": app.config.get("engine_url"),
             "provider": getattr(app.engine, "name", None) or app.config.get("engine"),
             "index_prefix": INDEX_PREFIX, "version": None,
             "indexes": None, "error": None}  # type: Dict[str, Any]

    def answers() -> Tuple[Any, int]:
        alive = getattr(app.engine, "health", None)
        if callable(alive) and not alive():
            raise RuntimeError("it does not answer its health check")
        version = getattr(app.engine, "version", None)
        found = version() if callable(version) else None
        reserved = set(SYSTEM_INDEXES.values())
        return found, len([name for name in app.engine.list_indexes()
                           if name not in reserved])

    try:
        state["version"], state["indexes"] = probe.bounded(
            app, "status-engine", answers, probe.ENGINE_SECONDS)
    except Exception as err:  # noqa: BLE001
        state["status"] = "down"
        state["error"] = "The search engine at %s cannot be used: %s" % (
            state["url"], " ".join(str(err).split())[:300])
    return state


def _services(app: Any, reasons: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """(failed, impaired): the services that were to start and did not, and those that
    run without something they need, each with why (`trailgrep.api.services`). Each is
    also a reason of the status, which is then not `ok`."""
    from trailgrep.api.services import impaired
    failed = dict(getattr(app, "services_failed", None) or {})
    for name in list(failed):
        if name in app.services:
            del failed[name]                # it was started later, by other means
    for name, why in sorted(failed.items()):
        reasons["services.%s" % name] = (
            "The %s service is not running: it did not start (%s). What it does is not "
            "done until the cause is removed and the server is restarted." % (name, why))
    held_back = impaired(app.services)
    for name, why in sorted(held_back.items()):
        reasons["services.%s" % name] = "The %s service is impaired: %s" % (name, why)
    return failed, held_back


def _stored_secrets(app: Any, reasons: Dict[str, str]) -> Optional[int]:
    """How many stored secrets are under a key this process was not started with, so
    that it cannot read them: the state after a restore with another secret key. None
    when the store cannot say. More than none is a reason of the status."""
    read = getattr(app.store, "secret_status", None)
    if not callable(read):
        return None
    try:
        unreadable = int(read(1).get("unreadable") or 0)
    except Exception as err:  # noqa: BLE001 - status must answer, and must not say ok
        app.log("status: the stored secrets could not be checked: %s: %s"
                % (type(err).__name__, err))
        reasons["store.secrets"] = ("The stored secrets could not be checked. The error "
                                    "was logged.")
        return None
    if unreadable:
        reasons["store.secrets"] = (
            "%d stored secret%s encrypted with a key this server was not started with, so "
            "the server cannot read %s: what uses %s (alert destinations, connections, "
            "single sign-on) fails. Start the server with the secret key the data was "
            "saved under, or put that key in TRAILGREP_SECRET_KEY_OLD. `trailgrep admin "
            "rotate-secrets --status` lists them."
            % (unreadable, " is" if unreadable == 1 else "s are",
               "it" if unreadable == 1 else "them", "it" if unreadable == 1 else "them"))
    return unreadable


def _restored_access(app: Any, reasons: Dict[str, str]) -> None:
    """Keys, users and roles that are as of a backup and that no administrator has
    looked at since the restore (`trailgrep.server.restoreaccess.waiting`): a reason of
    the status until it is acknowledged. It is the part `credentials` of the note of
    the restore, which health lists too."""
    from . import restoreaccess
    try:
        found = restoreaccess.waiting(app.store)
    except Exception as err:  # noqa: BLE001 - status must answer, and must not say ok
        app.log("status: the state of the last restore could not be read: %s: %s"
                % (type(err).__name__, err))
        reasons["restore.access"] = ("Whether keys, users and roles are as of a backup "
                                     "could not be checked. The error was logged.")
        return
    if found is not None:
        reasons["restore.access"] = found["reason"]


def _watchdog(app: Any, reasons: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """The platform watchdog of the health service (`trailgrep.health.platform`):
    whether it is meant to run in this process, whether it runs, and how many starts
    of its thread the system refused. None without the health service. Meant to run
    and not running is a reason of the status."""
    monitor = getattr(app.services.get("health"), "platform", None)
    if monitor is None:
        return None
    expected = bool(getattr(monitor, "wanted", False))
    running = bool(getattr(monitor, "watching", False))
    if expected and not running:
        reasons["watchdog"] = ("The platform watchdog is meant to run in this process and "
                               "does not: a scheduler that stops is not reported. The "
                               "server keeps trying to start it.")
    return {"expected": expected, "running": running,
            "start_failures": int(getattr(monitor, "start_failures", 0) or 0)}


def status(app: Any, request: Any) -> Dict[str, Any]:
    """`GET /v1/status`: the engine, sources, rules, sinks and the server's own parts.

    `status` is `ok` only when nothing here is known to be wrong: `down` without the
    engine; `degraded` when a route module was skipped, a job failed, the scheduler or
    the platform watchdog is meant to run and does not, a service that was to start did
    not (`services.failed`) or runs without something it needs (`services.impaired`),
    or stored secrets cannot be read with the key the server has
    (`store.secrets_unreadable`), or the keys, users and roles are as of a backup
    that was restored and nobody has acknowledged it (`reasons["restore.access"]`;
    the reason says whether the keys and users of the backup are held until then).
    `reasons` says which, in words."""
    from . import casenotify
    from .app import VERSION
    from .main import secret_key_set
    from trailgrep.api.services import SERVICE_MODULES
    engine = engine_state(app)
    reasons = {}  # type: Dict[str, str]
    sources, why = _panel(app, request, "sources", "health", _sources)
    if sources is None:
        reasons["sources"] = why or FAILED
    rules = {name: app.store.count("rules", {"status": name})
             for name in RULE_STATUSES}  # type: Dict[str, Any]
    rules["errors"] = None
    sinks, why = _panel(app, request, "sinks", "health", lambda a, r: {
        "total": a.store.count("sinks"), "healthy": None, "failing": None})
    if sinks is None:
        reasons["sinks"] = why or FAILED
    health = getattr(app.services.get("health"), "home_panel", None)
    if callable(health):
        try:
            rules.update(health("rules", request) or {})
        except Exception as err:  # noqa: BLE001
            app.log("status: rule health failed: %s: %s" % (type(err).__name__, err))
    else:
        reasons["rules.errors"] = "The health service is not running."
    try:
        case_events = casenotify.figures(app)  # type: Optional[Dict[str, Any]]
    except Exception as err:  # noqa: BLE001 - status must answer
        app.log("status: the case events could not be read: %s: %s"
                % (type(err).__name__, err))
        case_events, reasons["case_events"] = None, FAILED
    jobs = app.scheduler.status()
    skipped = sorted(name for name, state in app.route_report.items() if state != "ok")
    planned = [module.split(".")[1] for module in SERVICE_MODULES]
    failed, impaired = _services(app, reasons)
    unreadable = _stored_secrets(app, reasons)
    stalled = getattr(app.scheduler, "expected", False) and not app.scheduler.running
    if stalled:
        reasons["scheduler"] = ("The scheduler is meant to run in this process and does "
                                "not: no scheduled job runs. The server keeps trying to "
                                "start it.")
    watchdog = _watchdog(app, reasons)
    _restored_access(app, reasons)
    overall = "down" if engine["status"] != "ok" else \
        "degraded" if skipped or stalled or any(job["last_error"] for job in jobs) \
        or failed or impaired or unreadable or "store.secrets" in reasons \
        or "watchdog" in reasons or "restore.access" in reasons else "ok"
    return {
        "status": overall, "version": VERSION, "time": timestamp(app.now()),
        "uptime_seconds": int(max(0, app.now() - app.started_at)),
        "engine": engine, "sources": sources, "rules": rules, "sinks": sinks,
        "store": {"schema_version": app.store.schema_version(),
                  "audit_backlog": app.store.audit_backlog(),
                  "secret_key_set": secret_key_set(app),
                  "secrets_unreadable": unreadable},
        "case_events": case_events,
        "services": {"running": sorted(app.services),
                     "missing": [name for name in planned if name not in app.services],
                     "failed": failed, "impaired": impaired},
        "routes": {"loaded": sorted(name for name, state in app.route_report.items()
                                    if state == "ok"), "skipped": skipped},
        "scheduler": {"running": app.scheduler.running, "jobs": jobs},
        "watchdog": watchdog,
        "process": process_state(app),
        "reasons": reasons,
    }


def process_state(app: Any) -> Optional[Dict[str, Any]]:
    """The role of this process and who holds the worker lease of the data directory
    (`trailgrep.server.role.Coordinator.status`). None when the app has no coordinator."""
    coordinator = getattr(app, "coordinator", None)
    if coordinator is None:
        return None
    try:
        return coordinator.status()
    except Exception as err:  # noqa: BLE001 - status must answer
        app.log("status: the role of this process could not be read: %s: %s"
                % (type(err).__name__, err))
        return None
