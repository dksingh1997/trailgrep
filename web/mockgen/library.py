"""Fixtures for the library (saved queries, lookup tables, dashboards) and example
responses for the query endpoints.

The mock server computes query answers from the events; the query fixtures here are the
documented example of each response shape.
"""

from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from core import ago, ahead, day, details, fixture, listing
from events import ACCOUNT, BAD_IP, build_events


def saved_query(i, name, query, text, start="-24h", shared=True, tags=None):
    return {"id": "sq_%03d" % i, "name": name, "description": text, "query": query, "start": start, "end": "now",
            "owner": "priya@example.com" if i % 2 else "tomas@example.com", "shared": shared, "tags": tags or [],
            "created_at": ago(days=20 + i), "updated_at": ago(days=i)}


SAVED = [
    saved_query(1, "Failed API calls by user", "_type=aws:cloudtrail errorCode:* | stats count() as failures by ecs.user.name, errorCode | sort -failures",
                "Who is being denied, and for what.", tags=["aws", "triage"]),
    saved_query(2, "Console sign-ins without MFA", "_type=aws:cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No",
                "Evidence query for the MFA control.", start="-7d", tags=["aws", "compliance"]),
    saved_query(3, "Everything from 203.0.113.66", "ecs.source.ip=" + BAD_IP, "Pinned to case cas_001.", start="-7d", shared=False, tags=["case"]),
    saved_query(4, "Okta failed sign-ins per address", "_type=okta:system eventType=user.session.start outcome.result=FAILURE | stats count() as n, dc(actor.alternateId) as users by client.ipAddress | sort -users",
                "Password spray shows up as many users from one address.", tags=["okta"]),
    saved_query(5, "Events per hour by source", "* | timechart span=1h count() by _type", "Ingest at a glance.", start="-7d", tags=["health"]),
    saved_query(6, "IAM changes", "_type=aws:cloudtrail eventSource=iam.amazonaws.com readOnly=false | top 20 eventName", "What changed in IAM.", start="-7d", tags=["aws"]),
]


@fixture("GET", "/v1/saved-queries")
def saved_queries():
    return listing(SAVED)


@fixture("GET", "/v1/saved-queries/{id}")
def saved_query_get():
    return SAVED[0]


@fixture("POST", "/v1/saved-queries")
def saved_query_create():
    return saved_query(7, "New saved query", "errorCode:*", "", shared=False)


@fixture("PUT", "/v1/saved-queries/{id}")
def saved_query_update():
    return SAVED[0]


@fixture("DELETE", "/v1/saved-queries/{id}")
def saved_query_delete():
    return {"deleted": True, "id": "sq_006"}


def lookup(name, text, columns, rows, used):
    return {"name": name, "description": text, "columns": columns, "rows": rows, "size_bytes": rows * 42,
            "updated_at": ago(days=2), "updated_by": "priya@example.com", "used_by_rules": used}


LOOKUPS = [
    lookup("tor_exit_nodes", "Addresses of Tor exit relays, refreshed daily.", ["ip", "first_listed"], 1312, ["rul_012"]),
    lookup("employees", "Directory export: email, team, manager, start date.", ["email", "team", "manager", "start_date"], 214, []),
    lookup("aws_accounts", "Account id to name and environment.", ["account_id", "name", "environment"], 6, ["rul_001", "rul_003"]),
]


@fixture("GET", "/v1/lookup-tables")
def lookup_tables():
    return listing(LOOKUPS)


@fixture("GET", "/v1/lookup-tables/{name}")
def lookup_table():
    return LOOKUPS[2]


@fixture("POST", "/v1/lookup-tables")
def lookup_table_create():
    return lookup("vip_users", "Accounts that page on any alert.", ["email", "reason"], 0, [])


@fixture("PUT", "/v1/lookup-tables/{name}")
def lookup_table_update():
    return LOOKUPS[2]


@fixture("DELETE", "/v1/lookup-tables/{name}")
def lookup_table_delete():
    return {"deleted": True, "name": "employees"}


@fixture("GET", "/v1/lookup-tables/{name}/rows")
def lookup_table_rows():
    # Only account ids reserved for examples: the two the demo data uses.
    return {"name": "aws_accounts", "columns": ["account_id", "name", "environment"], "total": 2, "offset": 0, "rows": [
        [ACCOUNT, "example-prod", "production"], ["123456789012", "example-staging", "staging"]]}


def dashboard(i, name, text, panels):
    return {"id": "dsh_%02d" % i, "name": name, "description": text, "panel_count": len(panels), "owner": "priya@example.com",
            "updated_at": ago(days=i), "panels": panels}


def panel(i, title, query, chart, x, y, w, h):
    return {"id": "pnl_%02d" % i, "title": title, "query": query, "chart": chart, "x": x, "y": y, "w": w, "h": h, "range": None}


DASHBOARDS = [
    dashboard(1, "AWS activity", "API calls, errors and who made them.", [
        panel(1, "API calls per hour", "_type=aws:cloudtrail | timechart span=1h count()", "timechart", 0, 0, 8, 4),
        panel(2, "Denied calls", "_type=aws:cloudtrail errorCode=AccessDenied | count", "stat", 8, 0, 4, 4),
        panel(3, "Top callers", "_type=aws:cloudtrail | top 10 ecs.user.name", "top", 0, 4, 6, 5),
        panel(4, "Calls by service", "_type=aws:cloudtrail | stats count() by eventSource | sort -count", "bar", 6, 4, 6, 5)]),
    dashboard(2, "Identity", "Sign-ins and MFA across Okta.", [
        panel(5, "Sign-ins by outcome", "_type=okta:system eventType=user.session.start | timechart span=1h count() by outcome.result", "timechart", 0, 0, 12, 4),
        panel(6, "Failures by address", "_type=okta:system outcome.result=FAILURE | top 10 client.ipAddress", "top", 0, 4, 6, 5)]),
]


details("/v1/dashboards/{id}", dict((d["id"], d) for d in DASHBOARDS))


@fixture("GET", "/v1/dashboards")
def dashboards():
    return listing([dict((k, v) for k, v in d.items() if k != "panels") for d in DASHBOARDS])


@fixture("GET", "/v1/dashboards/{id}")
def dashboard_get():
    return DASHBOARDS[0]


@fixture("POST", "/v1/dashboards")
def dashboard_create():
    return dashboard(3, "New dashboard", "", [])


@fixture("PUT", "/v1/dashboards/{id}")
def dashboard_update():
    return DASHBOARDS[0]


@fixture("DELETE", "/v1/dashboards/{id}")
def dashboard_delete():
    return {"deleted": True, "id": "dsh_02"}


# Reports, compliance packs and playbooks have no written example: every fixture of
# theirs is what the real server answers (web/mockgen/capture_more.py).


META = {"exact": True, "pushdown": True, "approximate": False, "partial": False, "matched": 26, "scanned": 0, "engine_ms": 11, "total_ms": 14, "notes": []}


@fixture("POST", "/v1/query")
def query():
    # A query with stages returns a table; a query without returns `events` and leaves
    # `columns` and `rows` null (docs/spec/query-language.md section 5).
    return {"columns": ["ecs.user.name", "failures"], "rows": [["svc-backup", 2], ["bob", 1]], "events": None, "meta": META}


@fixture("POST", "/v1/query/validate")
def query_validate():
    return {"valid": True, "plan": {"exact": True, "pushdown": True, "notes": []}, "stages": ["stats", "sort"], "indexes": ["main"]}


@fixture("POST", "/v1/query/suggest")
def query_suggest():
    return {"context": "field", "replace": {"start": 0, "end": 5},
            "items": [{"text": "eventName", "kind": "field", "detail": "66% of events", "insert": "eventName:"},
                      {"text": "eventSource", "kind": "field", "detail": "66% of events", "insert": "eventSource:"},
                      {"text": "eventType", "kind": "field", "detail": "89% of events", "insert": "eventType:"}]}


@fixture("POST", "/v1/query/histogram")
def query_histogram():
    return {"span_seconds": 3600, "start": ago(hours=6), "end": ago(hours=0), "total": 131, "exact": True,
            "buckets": [{"t": ago(hours=6 - i), "count": [9, 14, 11, 68, 17, 12][i]} for i in range(6)]}


@fixture("POST", "/v1/query/export")
def query_export():
    # The real response is a text stream (text/csv or application/x-ndjson). This
    # fixture documents it as JSON so that every endpoint has one readable example.
    return {"content_type": "text/csv", "filename": "trailgrep-export.csv",
            "body": "_time,_type,ecs.user.name,ecs.event.action\n2026-12-24T08:59:12.000Z,aws:cloudtrail,svc-backup,StopLogging\n"}


@fixture("POST", "/v1/query/translate")
def query_translate():
    return {"from": "spl", "query": "_type=aws:cloudtrail errorCode=AccessDenied | stats count() by ecs.user.name",
            "notes": ["sourcetype=aws:cloudtrail became _type=aws:cloudtrail", "`stats count by user` became `stats count() by ecs.user.name`"], "warnings": []}


@fixture("GET", "/v1/query/context")
def query_context():
    events = [e for e in build_events() if e.get("ecs", {}).get("user", {}).get("name") == "svc-backup"]
    anchor = events[len(events) // 2]
    return {"anchor_id": anchor["_id"], "index": "main", "fields": ["ecs.user.name"], "before": "5m", "after": "5m",
            "events": events[max(0, len(events) // 2 - 3):len(events) // 2 + 4]}


@fixture("POST", "/v1/query/jobs")
def query_job_start():
    return {"job_id": "job_000123", "status": "running"}


@fixture("GET", "/v1/query/jobs/{id}")
def query_job():
    return {"job_id": "job_000123", "status": "done", "progress": 1.0, "started_at": ago(seconds=9), "finished_at": ago(seconds=2),
            "result": query(), "offset": 0, "limit": 100, "total_rows": 2, "error": None}


@fixture("DELETE", "/v1/query/jobs/{id}")
def query_job_cancel():
    return {"cancelled": True, "job_id": "job_000123"}


__all__ = ["day"]
