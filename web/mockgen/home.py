"""Fixtures for Home, usage, audit, connection health and index fields."""

import random
from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from core import ago, ahead, day, details, fixture, listing
from collect import CONNECTIONS, connection_summary
from mock_query import field_stats
from events import BAD_IP, build_events
from triage import ALERTS

# Demo rates per GB by retention tier. Real rates are published with the cost model
# (docs/spec/product.md section 8); these only make the arithmetic visible.
RATES = [(30, 0.08), (90, 0.12), (365, 0.20)]
SOURCE_NAMES = {"aws:cloudtrail": "AWS CloudTrail", "okta:system": "Okta", "github:audit": "GitHub", "custom:json": "Payments app"}
SOURCE_INDEX = {"aws:cloudtrail": "main", "okta:system": "main", "github:audit": "main", "custom:json": "app"}
DAILY_GB = {"aws:cloudtrail": 1.8, "okta:system": 0.06, "github:audit": 0.012, "custom:json": 4.9}
EVENTS_PER_GB = {"aws:cloudtrail": 224000, "okta:system": 363000, "github:audit": 258000, "custom:json": 254000}


def _daily(n_days):
    # type: (int) -> List[Dict[str, Any]]
    """Per-day ingest by source, oldest first. The last day is today and is partial."""
    rng = random.Random(23)
    out = []
    for n in range(n_days - 1, -1, -1):
        weekday = (3 - n) % 7  # the anchor day is a Thursday
        by_source = {}
        for stype, base in DAILY_GB.items():
            factor = (0.62 if weekday in (5, 6) else 1.0) * rng.uniform(0.9, 1.12)
            if n == 0:
                factor *= 0.5  # half of today has passed
            if stype == "github:audit" and n == 0:
                factor *= 0.3  # the quiet source
            gb = round(base * factor, 3)
            by_source[stype] = {"gb": gb, "events": int(gb * EVENTS_PER_GB[stype])}
        out.append({"day": day(n), "by_source": by_source})
    return out


def _month_lines(days):
    gb_by_index = {"main": 0.0, "app": 0.0}
    for d in days:
        for stype, v in d["by_source"].items():
            gb_by_index[SOURCE_INDEX[stype]] += v["gb"]
    retention = {"main": 90, "app": 30}
    rate = dict(RATES)
    lines = []
    for name in ("main", "app"):
        gb = round(gb_by_index[name], 2)
        lines.append({"index": name, "retention_days": retention[name], "gb": gb, "rate_per_gb": rate[retention[name]],
                      "amount": round(gb * rate[retention[name]], 2)})
    return lines


def _attention():
    open_hi = [a for a in ALERTS if a["status"] == "open" and a["severity"] in ("critical", "high")]
    oldest = min(a["created_at"] for a in open_hi)
    crit = sum(1 for a in open_hi if a["severity"] == "critical")
    return [
        {"kind": "alerts", "severity": "critical", "title": "%d open critical and high alerts" % len(open_hi),
         "detail": "%d critical, %d high" % (crit, len(open_hi) - crit), "count": len(open_hi), "since": oldest,
         "link": {"path": "/alerts", "query": {"status": "open", "severity": "critical,high"}}, "action": "Review alerts"},
        {"kind": "source_quiet", "severity": "warning", "title": "GitHub audit log (example-org) went quiet",
         "detail": "No events for 3 hours 40 minutes; it usually sends one every 6 minutes", "count": 1, "since": ago(minutes=220),
         "link": {"path": "/connections/con_03", "query": {}}, "action": "Open connection"},
        {"kind": "rule_error", "severity": "warning", "title": "Rule \"Impossible travel between sign-ins\" is failing",
         "detail": "Lookup table 'geoip_city' is missing", "count": 1, "since": ago(hours=24),
         "link": {"path": "/detections/rul_014", "query": {}}, "action": "Fix rule"},
        {"kind": "sink_failing", "severity": "warning", "title": "Alert destination \"SOAR webhook\" is failing",
         "detail": "14 deliveries failed in 24 hours: HTTP 401, the signing secret was rejected", "count": 14, "since": ago(hours=9),
         "link": {"path": "/settings/sinks/snk_03", "query": {}}, "action": "Fix destination"},
        {"kind": "credential_expiring", "severity": "info", "title": "API key \"terraform\" expires in 9 days",
         "detail": "Rotate it before it stops working", "count": 1, "since": ahead(days=9),
         "link": {"path": "/settings/api-keys", "query": {}}, "action": "Rotate key"},
        {"kind": "credential_expiring", "severity": "info", "title": "The Okta token for \"Okta (example.okta.com)\" expires in 9 days",
         "detail": "Collection stops when it expires", "count": 1, "since": ahead(days=9),
         "link": {"path": "/connections/con_02", "query": {}}, "action": "Rotate credentials"},
    ]


def _alert_days():
    days = []
    for n in range(13, -1, -1):
        start, end = day(n), day(n - 1)
        row = {"day": start, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for a in ALERTS:
            if start <= a["created_at"] < end:
                row[a["severity"]] += 1
        days.append(row)
    return days


def _top_entities():
    users = {}  # type: Dict[str, int]
    ips = {}  # type: Dict[str, int]
    week = ago(days=7)
    for a in ALERTS:
        if a["created_at"] < week:
            continue
        for e in a["entities"]:
            bucket = users if e["kind"] == "user" else ips if e["kind"] == "ip" else None
            if bucket is not None:
                bucket[e["value"]] = bucket.get(e["value"], 0) + 1

    def top(d):
        return [{"value": k, "alerts": v} for k, v in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:5]]

    return {"users": top(users), "ips": top(ips)}


@fixture("GET", "/v1/home")
def home():
    days30 = _daily(24)  # the month so far: the 1st to the 24th
    week = days30[-7:]
    lines = _month_lines(days30)
    total_gb = round(sum(line["gb"] for line in lines), 2)
    amount = round(sum(line["amount"] for line in lines), 2)
    today = week[-1]["by_source"]
    prior = week[:-1]
    open_counts = dict((s, sum(1 for a in ALERTS if a["status"] == "open" and a["severity"] == s)) for s in ("critical", "high", "medium", "low", "info"))
    return {
        "generated_at": ago(seconds=5),
        # The panels this caller may see, in the order to show them.
        "panels": ["needs_attention", "getting_started", "ingest", "alerts", "top_entities", "coverage", "month", "recent_activity"],
        "needs_attention": {"checked_at": ago(seconds=20), "items": _attention()},
        # Connection health. It is the only panel an ingest-only caller gets.
        "connections": {"items": [dict((k, connection_summary(r)[k]) for k in ("id", "name", "source_type", "status", "reason", "last_event_at"))
                                  for r in CONNECTIONS]},
        "getting_started": {"done": 5, "total": 6, "steps": [
            {"id": "connect_storage", "label": "Connect storage", "done": True, "link": {"path": "/connections", "query": {"tab": "storage"}}},
            {"id": "connect_source", "label": "Connect a source", "done": True, "link": {"path": "/connections", "query": {}}},
            {"id": "see_events", "label": "See events", "done": True, "link": {"path": "/search", "query": {}}},
            {"id": "enable_rules", "label": "Enable starter rules", "done": True, "link": {"path": "/detections", "query": {"tab": "packs"}}},
            {"id": "add_sink", "label": "Add an alert destination", "done": True, "link": {"path": "/settings/sinks", "query": {}}},
            {"id": "invite_teammate", "label": "Invite a teammate", "done": False, "link": {"path": "/settings/users", "query": {}}}]},
        "ingest": {
            "sources": [{"type": t, "name": SOURCE_NAMES[t]} for t in ("custom:json", "aws:cloudtrail", "okta:system", "github:audit")],
            "days": week,
            "today": {"gb": round(sum(v["gb"] for v in today.values()), 2), "events": sum(v["events"] for v in today.values())},
            "average_7d": {"gb": round(sum(sum(v["gb"] for v in d["by_source"].values()) for d in prior) / len(prior), 2),
                           "events": int(sum(sum(v["events"] for v in d["by_source"].values()) for d in prior) / len(prior))},
        },
        "alerts": {"days": _alert_days(), "median_ack_seconds": 1380, "open": open_counts, "total_14d": len(ALERTS)},
        "top_entities": _top_entities(),
        "coverage": {"rules": {"active": 48, "staging": 6, "paused": 3}, "tactics": {"covered": 8, "total": 14},
                     "sources_without_rules": [{"connection_id": "con_04", "name": "Payments app logs", "source_type": "custom:json"}],
                     "recommended_rules": 12},
        "month": {"month": "2026-12", "basis": "hosted_price", "currency": "USD", "gb_ingested": total_gb, "lines": lines, "amount": amount,
                  "through": ago(minutes=5), "projected_gb": round(total_gb / 23.5 * 31, 1), "projected_amount": round(amount / 23.5 * 31, 2)},
        "recent_activity": {"items": audit()["items"][:10]},
    }


@fixture("GET", "/v1/usage")
def usage():
    days = _daily(24)
    rng = random.Random(5)
    series = []
    for d in days:
        by_source = dict((k, int(v["gb"] * 1e9)) for k, v in d["by_source"].items())
        by_index = {"main": 0, "app": 0}
        for k, b in by_source.items():
            by_index[SOURCE_INDEX[k]] += b
        series.append({"day": d["day"], "bytes_ingested": sum(by_source.values()), "events": sum(v["events"] for v in d["by_source"].values()),
                       "bytes_scanned": int(rng.uniform(2e9, 9e10)), "queries": rng.randint(180, 900), "by_index": by_index, "by_source": by_source})
    lines = _month_lines(days)
    return {"start": day(23), "end": day(-1), "by": "day", "currency": "USD", "basis": "hosted_price",
            "rates": [{"retention_days": r, "rate_per_gb": p} for r, p in RATES],
            "totals": {"bytes_ingested": sum(s["bytes_ingested"] for s in series), "gb_ingested": round(sum(line["gb"] for line in lines), 2),
                       "events": sum(s["events"] for s in series), "bytes_scanned": sum(s["bytes_scanned"] for s in series),
                       "queries": sum(s["queries"] for s in series), "amount": round(sum(line["amount"] for line in lines), 2)},
            "by_index": lines, "series": series,
            "formula": "sum over indexes (GB ingested this month x rate for that index's retention)",
            "not_metered": ["queries", "scanned bytes", "users", "API calls", "rules", "alerts", "sources", "agents"]}


AUDIT = [
    (22, "tomas@example.com", "user", "case.updated", "case", "svc-backup key used from an unfamiliar address", "allowed", "/alerts/cases/cas_001"),
    (118, "tomas@example.com", "user", "case.note_added", "case", "svc-backup key used from an unfamiliar address", "allowed", "/alerts/cases/cas_001"),
    (150, "tomas@example.com", "user", "alert.acknowledged", "alert", "Console sign-in without MFA: admin-temp", "allowed", "/alerts/alr_0997"),
    (160, "tomas@example.com", "user", "case.created", "case", "svc-backup key used from an unfamiliar address", "allowed", "/alerts/cases/cas_001"),
    (300, "sam@example.com", "user", "rule.update", "rule", "Root console sign-in", "denied", "/detections/rul_001"),
    (1500, "priya@example.com", "user", "rule.promoted", "rule", "GitHub organisation owner added", "allowed", "/detections/rul_016"),
    (1620, "priya@example.com", "user", "rule.exception_added", "rule", "Many objects read from a sensitive bucket", "allowed", "/detections/rul_006"),
    (2900, "dana@example.com", "user", "role.granted", "user", "mei@example.com: analyst", "allowed", "/settings/users"),
    (3100, "dana@example.com", "user", "api_key.created", "api_key", "triage agent", "allowed", "/settings/api-keys"),
    (4300, "triage agent", "agent", "rule.proposed", "rule", "Access key used from a new country", "allowed", "/detections/rul_012"),
    (5200, "dana@example.com", "user", "connection.created", "connection", "Payments app logs", "allowed", "/connections/con_04"),
    (7300, "dana@example.com", "user", "sink.updated", "sink", "SOAR webhook", "allowed", "/settings/sinks/snk_03"),
    (9100, "system", "system", "source.quiet", "connection", "GitHub audit log (example-org)", "allowed", "/connections/con_03"),
]

VERBS = {"case.updated": "updated case", "case.note_added": "added a note to case", "alert.acknowledged": "acknowledged alert",
         "case.created": "opened case", "rule.update": "was refused changing rule", "rule.promoted": "promoted rule",
         "rule.exception_added": "added an exception to rule", "role.granted": "granted a role to", "api_key.created": "created API key",
         "rule.proposed": "proposed rule", "connection.created": "added connection", "sink.updated": "changed alert destination",
         "source.quiet": "flagged a quiet source:"}


@fixture("GET", "/v1/audit")
def audit():
    items = []
    for i, (minutes, actor, kind, action, target_kind, target, outcome, path) in enumerate(AUDIT):
        items.append({"id": "aud_%04d" % (9000 - i), "at": ago(minutes=minutes), "actor": actor, "actor_kind": kind, "action": action,
                      "target_kind": target_kind, "target": target, "outcome": outcome, "ip": "198.51.100.14" if kind == "user" else None,
                      "summary": "%s %s %s" % (actor, VERBS[action], target), "link": {"path": path, "query": {}},
                      "detail": "Missing permission rules:write" if outcome == "denied" else None})
    return listing(items)


def _connection_health(row):
    rng = random.Random(3 + int(row[0][-2:]))
    quiet = row[4] == "quiet"
    per_hour = row[7] / 24.0
    hourly = []
    for h in range(167, -1, -1):
        events = 0 if quiet and h < 3 else int(per_hour * rng.uniform(0.7, 1.25))
        hourly.append({"t": ago(hours=h + 1), "events": events, "gb": round(events / 224000.0, 4)})
    cadence = 360 if row[0] == "con_03" else 60
    api = None if row[3] != "pull" else {"calls_24h": 1440, "errors_24h": 0, "rate_limited_24h": 0 if not quiet else 3, "last_status": 200}
    return {"connection_id": row[0], "status": row[4], "reason": row[5], "last_event_at": ago(minutes=row[6]),
            "lag": {"p50_seconds": 41, "p95_seconds": 96}, "expected_cadence_seconds": cadence, "quiet_for_seconds": row[6] * 60,
            "hourly": hourly, "bad_records_24h": 0, "api": api, "queue_depth": 3 if row[3] == "s3" else None,
            "checks": [{"id": "read", "label": "Read the newest data", "status": "warn" if quiet else "pass", "at": ago(minutes=2)},
                       {"id": "credential", "label": "Credential still works", "status": "pass", "at": ago(minutes=12)}]}


@fixture("GET", "/v1/connections/{id}/health")
def connection_health():
    return _connection_health(CONNECTIONS[0])


details("/v1/connections/{id}/health", dict((r[0], _connection_health(r)) for r in CONNECTIONS))


@fixture("GET", "/v1/indexes/{name}/fields")
def index_fields():
    events = build_events()
    hidden = ("_id", "_file", "_ingest_time", "_time")
    fields = [f for f in field_stats(events, top=5) if f["name"] not in hidden]
    return {"index": "main", "sample": len(events), "start": ago(days=7), "end": ago(minutes=0), "fields": fields}


__all__ = ["BAD_IP"]
