"""Fixtures for identity, access control, health, Home, usage and audit.

Every function returns the JSON body of one endpoint. The shapes are the contract the
API server is built to match; change them deliberately.
"""

from datetime import timedelta
from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from events import ANCHOR

FIXTURES = {}  # type: Dict[Any, Any]
# Path template -> {id: object}. The mock server answers item requests from here so that
# every row of a list opens to its own detail, not to the one example in the fixture.
DETAILS = {}  # type: Dict[str, Dict[str, Any]]


def fixture(method, path):
    def register(fn):
        FIXTURES[(method, path)] = fn
        return fn
    return register


def details(path, mapping):
    # type: (str, Dict[str, Any]) -> None
    DETAILS[path] = mapping


def ago(**kw):
    # type: (...) -> str
    return (ANCHOR - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ahead(**kw):
    # type: (...) -> str
    return (ANCHOR + timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def day(n):
    # type: (int) -> str
    """Midnight UTC, n days before the anchor's day. Day buckets always use this form."""
    d = (ANCHOR - timedelta(days=n)).replace(hour=0, minute=0, second=0, microsecond=0)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def listing(items):
    # type: (List[Any]) -> Dict[str, Any]
    return {"items": items, "total": len(items)}


PERMISSIONS = [
    ("query:run", "Run searches and queries"),
    ("alerts:read", "See alerts"), ("alerts:write", "Acknowledge, close, assign and annotate alerts"),
    ("cases:read", "See cases"), ("cases:write", "Create and change cases"),
    ("rules:read", "See detection rules"), ("rules:write", "Create and change rules in staging"),
    ("rules:promote", "Promote a rule from staging to active"),
    ("connections:read", "See connections and their health"), ("connections:write", "Create, change and delete connections"),
    ("sinks:read", "See alert destinations"), ("sinks:write", "Create and change alert destinations"),
    ("lookups:read", "See lookup tables"), ("lookups:write", "Create and change lookup tables"),
    ("saved_queries:read", "See saved queries"), ("saved_queries:write", "Save and change queries"),
    ("dashboards:read", "See dashboards"), ("dashboards:write", "Create and change dashboards"),
    ("reports:read", "See scheduled reports"), ("reports:write", "Create and change scheduled reports"),
    ("entities:read", "See entity pages"),
    ("indexes:read", "See indexes and retention"),
    ("playbooks:read", "See response playbooks"), ("playbooks:run", "Run and approve response playbooks"),
    ("users:manage", "Invite users and assign roles"), ("keys:manage", "Create and revoke API keys"),
    ("settings:read", "See workspace settings"), ("settings:write", "Change workspace settings, indexes and retention"),
    ("audit:read", "Read the audit log"), ("usage:read", "See usage and cost"),
    ("health:read", "See system health"), ("agents:use", "Use AI agents and the MCP server"),
    ("ingest:push", "Send events to push endpoints"),
]

READ_ALL = [p for p, _ in PERMISSIONS if p.endswith(":read")]

ROLE_PERMISSIONS = {
    "admin": ["*"],
    "detection_engineer": sorted(set(READ_ALL) - {"audit:read"} | {
        "query:run", "rules:write", "rules:promote", "lookups:write", "dashboards:write", "saved_queries:write", "agents:use"}),
    "analyst": ["query:run", "alerts:read", "alerts:write", "cases:read", "cases:write", "entities:read", "dashboards:read",
                "dashboards:write", "saved_queries:read", "saved_queries:write", "rules:read", "connections:read", "lookups:read",
                "health:read"],
    "reader": sorted(set(READ_ALL) - {"audit:read", "usage:read"} | {"query:run"}),
    "ingest": ["ingest:push", "connections:read", "health:read"],
    "agent": ["query:run", "alerts:read", "rules:read", "rules:propose", "entities:read", "agents:use"],
}

ROLE_TEXT = {
    "admin": "Everything.",
    "detection_engineer": "Rules, lookups and dashboards; reads everything else.",
    "analyst": "Query, alerts, cases, entities and dashboards. No rule or connection changes.",
    "reader": "Read only.",
    "ingest": "Push endpoints only.",
    "agent": "What an AI agent gets by default: query, read alerts and rules, propose rules into staging.",
}

USERS = [
    ("usr_01", "Dana Okafor", "dana@example.com", ["admin"], "active", "password", 4),
    ("usr_02", "Priya Raman", "priya@example.com", ["detection_engineer"], "active", "sso", 55),
    ("usr_03", "Tomas Weber", "tomas@example.com", ["analyst"], "active", "sso", 12),
    ("usr_04", "Mei Tanaka", "mei@example.com", ["analyst"], "active", "sso", 190),
    ("usr_05", "Sam Lindqvist", "sam@example.com", ["reader"], "active", "sso", 2890),
    ("usr_06", "Noor Haddad", "noor@example.com", ["analyst"], "invited", "sso", None),
]


def user_object(row):
    uid, name, email, roles, status, auth, seen = row
    return {"id": uid, "name": name, "email": email, "roles": roles, "status": status, "auth": auth,
            "last_seen_at": ago(minutes=seen) if seen is not None else None, "created_at": ago(days=40)}


def me_for(role):
    # type: (str) -> Dict[str, Any]
    """GET /v1/me for a built-in role. The mock server calls this to switch roles."""
    row = {"admin": USERS[0], "detection_engineer": USERS[1], "analyst": USERS[2], "reader": USERS[4]}.get(role)
    if row:
        user = {"id": row[0], "name": row[1], "email": row[2], "auth": row[5]}
    else:
        user = {"id": "key_ingest", "name": "Ingest key (fluent-bit)", "email": None, "auth": "api_key"}
    scope = {"indexes": ["*"], "restriction_filter": None, "masked_fields": []}  # type: Dict[str, Any]
    if role == "reader":
        scope = {"indexes": ["main"], "restriction_filter": "not _type=okta:system", "masked_fields": ["requestParameters.*"]}
    if role == "ingest":
        scope = {"indexes": [], "restriction_filter": None, "masked_fields": []}
    return {
        "user": user,
        "workspace": {"id": "ws_main", "name": "Acme Security", "deployment": "self-hosted", "version": "0.1.0"},
        "roles": [{"id": "rol_" + role, "name": role}],
        "permissions": ROLE_PERMISSIONS[role],
        "data_scope": scope,
        "csrf_token": "mock-csrf-token",
        "session": {"expires_at": ahead(hours=11)},
    }


@fixture("GET", "/v1/me")
def me():
    return me_for("admin")


@fixture("GET", "/v1/auth/status")
def auth_status():
    return {"setup_required": False, "password": True,
            "sso": {"enabled": True, "provider": "Okta", "start_path": "/v1/auth/oidc/start"},
            "demo_data_available": True, "workspace": {"name": "Acme Security"}, "version": "0.1.0"}


@fixture("POST", "/v1/auth/login")
def login():
    return {"user": {"id": "usr_01", "name": "Dana Okafor", "email": "dana@example.com", "auth": "password"},
            "csrf_token": "mock-csrf-token", "session": {"expires_at": ahead(hours=12)}}


@fixture("POST", "/v1/auth/logout")
def logout():
    return {"ok": True}


@fixture("POST", "/v1/auth/setup")
def setup():
    return {"user": {"id": "usr_01", "name": "Dana Okafor", "email": "dana@example.com", "auth": "password"},
            "workspace": {"id": "ws_main", "name": "Acme Security"},
            "csrf_token": "mock-csrf-token",
            "demo_data": {"loaded": True, "events": 435, "sources": ["aws:cloudtrail", "okta:system", "github:audit"], "rules_enabled": 12}}


@fixture("GET", "/v1/permissions")
def permissions():
    return listing([{"name": p, "resource": p.split(":")[0], "action": p.split(":")[1], "description": d} for p, d in PERMISSIONS])


def role_object(name):
    scope = me_for(name if name in ("reader", "ingest") else "admin")["data_scope"]
    return {"id": "rol_" + name, "name": name, "builtin": True, "description": ROLE_TEXT[name],
            "permissions": ROLE_PERMISSIONS[name], "data_scope": scope,
            "user_count": sum(1 for u in USERS if name in u[3])}


@fixture("GET", "/v1/roles")
def roles():
    items = [role_object(name) for name in ["admin", "detection_engineer", "analyst", "reader", "ingest", "agent"]]
    items.append({"id": "rol_emea_soc", "name": "emea-soc", "builtin": False, "description": "Analysts who may read only the EU index.",
                  "permissions": ROLE_PERMISSIONS["analyst"],
                  "data_scope": {"indexes": ["eu-*"], "restriction_filter": "ecs.cloud.region:(eu-west-1 eu-central-1)",
                                 "masked_fields": ["ecs.user.email"]},
                  "user_count": 0})
    return listing(items)


@fixture("GET", "/v1/roles/{id}")
def role():
    return role_object("analyst")


@fixture("POST", "/v1/roles")
def role_create():
    return roles()["items"][-1]


@fixture("PUT", "/v1/roles/{id}")
def role_update():
    return roles()["items"][-1]


@fixture("DELETE", "/v1/roles/{id}")
def role_delete():
    return {"deleted": True, "id": "rol_emea_soc"}


@fixture("GET", "/v1/users")
def users():
    return listing([user_object(u) for u in USERS])


@fixture("POST", "/v1/users")
def user_create():
    return dict(user_object(USERS[5]), invite_sent=True)


@fixture("PATCH", "/v1/users/{id}")
def user_update():
    return user_object(USERS[2])


def api_key(i, name, roles, used, expires_days):
    return {"id": "key_%02d" % i, "name": name, "prefix": "tgk_%04x" % (0x3f9a + i * 977), "roles": roles,
            "created_by": "dana@example.com", "created_at": ago(days=30 - i),
            "last_used_at": ago(minutes=used) if used is not None else None,
            "expires_at": ahead(days=expires_days) if expires_days is not None else None}


@fixture("GET", "/v1/api-keys")
def api_keys():
    return listing([api_key(1, "terraform", ["admin"], 240, 9), api_key(2, "fluent-bit ingest", ["ingest"], 1, None),
                    api_key(3, "triage agent", ["agent"], 16, 60), api_key(4, "grafana", ["reader"], None, 300)])


@fixture("POST", "/v1/api-keys")
def api_key_create():
    # The secret is returned once, here, and never again.
    return dict(api_key(5, "ci pipeline", ["detection_engineer"], None, 90), key="tgk_0123456789abcdef0123456789abcdef")


@fixture("DELETE", "/v1/api-keys/{id}")
def api_key_delete():
    return {"deleted": True, "id": "key_04"}


@fixture("GET", "/v1/health")
def health():
    return {
        "status": "degraded",
        "summary": "1 source is quiet, 1 alert destination is failing, 1 rule has errors",
        "checked_at": ago(seconds=20),
        "components": [
            {"id": "engine", "name": "Search engine", "status": "ok", "detail": "Quickwit 0.9.3, 3 indexes, p95 query 410 ms"},
            {"id": "ingest", "name": "Ingest", "status": "ok", "detail": "Lag p95 38 s, 0 files waiting"},
            {"id": "sources", "name": "Sources", "status": "degraded", "detail": "3 healthy, 1 quiet", "path": "/settings/health"},
            {"id": "rules", "name": "Detection rules", "status": "degraded", "detail": "56 running, 1 with errors"},
            {"id": "sinks", "name": "Alert destinations", "status": "degraded", "detail": "2 delivering, 1 failing"},
            {"id": "storage", "name": "Object storage", "status": "ok", "detail": "s3://example-trailgrep-index, 41.2 GB used"},
        ],
    }


@fixture("GET", "/v1/health/sources")
def health_sources():
    return listing([
        {"connection_id": "con_01", "name": "AWS CloudTrail (org trail)", "source_type": "aws:cloudtrail", "status": "healthy", "reason": "Events arriving as expected",
         "last_event_at": ago(minutes=2), "lag_p50_seconds": 41, "lag_p95_seconds": 96, "events_1h": 18240, "bad_records_24h": 0},
        {"connection_id": "con_02", "name": "Okta (example.okta.com)", "source_type": "okta:system", "status": "healthy", "reason": "Events arriving as expected",
         "last_event_at": ago(minutes=1), "lag_p50_seconds": 22, "lag_p95_seconds": 45, "events_1h": 940, "bad_records_24h": 0},
        {"connection_id": "con_03", "name": "GitHub audit log (example-org)", "source_type": "github:audit", "status": "quiet",
         "reason": "No events for 3 hours 40 minutes; this source usually sends one every 6 minutes",
         "last_event_at": ago(minutes=220), "lag_p50_seconds": 60, "lag_p95_seconds": 180, "events_1h": 0, "bad_records_24h": 0},
        {"connection_id": "con_04", "name": "Payments app logs", "source_type": "custom:json", "status": "healthy", "reason": "Events arriving as expected",
         "last_event_at": ago(minutes=1), "lag_p50_seconds": 4, "lag_p95_seconds": 9, "events_1h": 52100, "bad_records_24h": 37},
    ])


@fixture("GET", "/v1/health/rules")
def health_rules():
    return listing([
        {"rule_id": "rul_014", "name": "Impossible travel between sign-ins", "status": "error", "last_run_at": ago(minutes=1),
         "last_error": "lookup table 'geoip_city' is missing; the rule cannot enrich source addresses", "run_ms_p95": 0, "errors_24h": 1440},
        {"rule_id": "rul_001", "name": "Root console sign-in", "status": "ok", "last_run_at": ago(seconds=30), "last_error": None, "run_ms_p95": 3, "errors_24h": 0},
        {"rule_id": "rul_003", "name": "CloudTrail logging stopped or deleted", "status": "ok", "last_run_at": ago(seconds=30), "last_error": None, "run_ms_p95": 2, "errors_24h": 0},
    ])


@fixture("GET", "/v1/health/sinks")
def health_sinks():
    return listing([
        {"sink_id": "snk_01", "name": "#sec-alerts", "kind": "slack", "status": "healthy", "last_delivery_at": ago(minutes=31), "failures_24h": 0, "last_error": None},
        {"sink_id": "snk_02", "name": "On-call rotation", "kind": "pagerduty", "status": "healthy", "last_delivery_at": ago(minutes=170), "failures_24h": 0, "last_error": None},
        {"sink_id": "snk_03", "name": "SOAR webhook", "kind": "webhook", "status": "failing", "last_delivery_at": ago(hours=9), "failures_24h": 14,
         "last_error": "HTTP 401 from https://soar.example.com/hooks/trailgrep: the signing secret was rejected"},
    ])


@fixture("GET", "/v1/health/storage")
def health_storage():
    """The server's shape with round numbers: the real answer holds the free space of the
    machine it runs on."""
    summary = "412.0 GB free of 500.0 GB (82%) for /var/lib/trailgrep; the data directory holds 18.1 MB, the store 14.3 MB"
    return {"id": "storage", "name": "Storage", "status": "ok", "level": "ok", "summary": summary, "detail": summary, "fix": None,
            "path": "/settings/health", "data_dir": "/var/lib/trailgrep", "free_bytes": 412000000000, "total_bytes": 500000000000,
            "free_fraction": 0.824, "store_bytes": 14300000, "data_dir_bytes": 18100000, "data_dir_counted": True,
            "checked_at": ago(seconds=20), "since": ago(hours=6), "history": []}


@fixture("GET", "/v1/status")
def status():
    return {"version": "0.1.0", "uptime_seconds": 412380,
            "engine": {"status": "ok", "url": "http://127.0.0.1:7280", "version": "0.9.3", "indexes": 3},
            "sources": {"healthy": 3, "delayed": 0, "quiet": 1, "failing": 0, "paused": 0},
            "rules": {"active": 48, "staging": 6, "paused": 3, "errors": 1},
            "sinks": {"healthy": 2, "failing": 1}}
