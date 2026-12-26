"""Fixtures for the source catalog, connections, storage, index and collect rules,
backfills and indexes."""

from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from core import ago, ahead, details, fixture, listing
from events import ACCOUNT, build_events

# type, name, vendor, category, kinds, minutes, rules, description
CATALOG = [
    ("aws:cloudtrail", "AWS CloudTrail", "Amazon Web Services", "cloud", ["s3"], 5, 64, "Every API call in your AWS accounts."),
    ("aws:guardduty", "AWS GuardDuty", "Amazon Web Services", "cloud", ["s3"], 5, 12, "Threat findings from GuardDuty."),
    ("aws:vpcflow", "AWS VPC Flow Logs", "Amazon Web Services", "network", ["s3"], 5, 9, "Accepted and rejected network flows."),
    ("aws:waf", "AWS WAF", "Amazon Web Services", "network", ["s3"], 5, 6, "Web requests seen and blocked by WAF."),
    ("azure:activity", "Azure Activity Log", "Microsoft", "cloud", ["stream"], 15, 14, "Control-plane operations in Azure subscriptions."),
    ("okta:system", "Okta System Log", "Okta", "identity", ["pull"], 3, 22, "Sign-ins, MFA, and administrator changes."),
    ("gws:admin", "Google Workspace", "Google", "identity", ["pull"], 10, 20, "Admin, login, Drive and token audit events."),
    ("duo:admin", "Duo", "Cisco", "identity", ["pull"], 5, 8, "Authentication and administrator logs."),
    ("github:audit", "GitHub audit log", "GitHub", "code", ["pull", "push"], 4, 18, "Organisation and repository audit events."),
    ("crowdstrike:fdr", "CrowdStrike Falcon Data Replicator", "CrowdStrike", "endpoint", ["s3"], 15, 30, "Raw endpoint telemetry from Falcon."),
    ("sentinelone:activity", "SentinelOne", "SentinelOne", "endpoint", ["pull"], 5, 10, "Threats and console activity."),
    ("cloudflare:http", "Cloudflare HTTP requests", "Cloudflare", "network", ["s3", "push"], 10, 7, "Edge request logs through Logpush."),
    ("slack:audit", "Slack audit logs", "Slack", "saas", ["pull"], 5, 6, "Workspace administration and access events."),
    ("atlassian:audit", "Atlassian audit log", "Atlassian", "saas", ["pull"], 5, 5, "Organisation administration events."),
    ("custom:json", "Custom JSON", "Any", "custom", ["s3", "push"], 5, 0, "Any JSON or NDJSON in a bucket, or sent over HTTP."),
    ("custom:csv", "Custom CSV", "Any", "custom", ["s3"], 5, 0, "Delimited text with a header row."),
    ("custom:text", "Custom text and syslog", "Any", "custom", ["s3", "push", "stream"], 10, 0, "Lines of text, parsed with a pattern you give."),
]

PERMS = {
    "s3": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
    "pull": ["A read-only API token"],
    "push": ["Nothing in your account; we give you an endpoint and a token"],
    "stream": ["Read access to the stream or topic"],
}

CONNECTED = {"aws:cloudtrail": "con_01", "okta:system": "con_02", "github:audit": "con_03", "custom:json": "con_04"}


def source(row):
    stype, name, vendor, category, kinds, minutes, rules, text = row
    return {"type": stype, "name": name, "vendor": vendor, "category": category, "kinds": kinds, "setup_minutes": minutes,
            "rules": rules, "description": text, "permissions": [p for k in kinds for p in PERMS[k]][:4],
            "expected_volume": "0.5 to 5 GB per day for a 200-person company" if category != "custom" else "Depends on what you send",
            "docs_path": "docs/sources/" + stype.replace(":", "-"),
            "connection_id": CONNECTED.get(stype), "status": {"con_03": "quiet"}.get(CONNECTED.get(stype, ""), "healthy") if stype in CONNECTED else None}


@fixture("GET", "/v1/sources")
def sources():
    return listing([source(r) for r in CATALOG])


# id, name, type, kind, status, reason, minutes since last event, events 24h, gb 24h, index, retention
CONNECTIONS = [
    ("con_01", "AWS CloudTrail (org trail)", "aws:cloudtrail", "s3", "healthy", "Events arriving as expected", 2, 412600, 1.84, "main", 90),
    ("con_02", "Okta (example.okta.com)", "okta:system", "pull", "healthy", "Events arriving as expected", 1, 21800, 0.06, "main", 90),
    ("con_03", "GitHub audit log (example-org)", "github:audit", "pull", "quiet",
     "No events for 3 hours 40 minutes; this source usually sends one every 6 minutes", 220, 3100, 0.01, "main", 90),
    ("con_04", "Payments app logs", "custom:json", "push", "healthy", "Events arriving as expected", 1, 1250400, 4.92, "app", 30),
]


def connection_summary(row):
    cid, name, stype, kind, status, reason, last, events, gb, index, retention = row
    return {"id": cid, "name": name, "source_type": stype, "kind": kind, "status": status, "reason": reason,
            "index": index, "retention_days": retention, "last_event_at": ago(minutes=last), "events_24h": events, "gb_24h": gb,
            "expected_cadence_seconds": 360 if cid == "con_03" else 60,
            "storage_account_id": "sa_01" if kind == "s3" else None,
            "created_at": ago(days=36), "created_by": "dana@example.com"}


def connection_detail(row):
    out = connection_summary(row)
    cid, _name, stype, kind = row[0], row[1], row[2], row[3]
    config = {
        "s3": {"prefix": "AWSLogs/%s/CloudTrail/" % ACCOUNT, "format": "cloudtrail", "compression": "gzip"},
        "pull": {"domain": "example.okta.com" if stype == "okta:system" else "example-org", "interval_seconds": 60},
        "push": {"receiver_url": "/v1/collect/http/rcv_04", "format": "ndjson"},
    }[kind]
    out.update({
        "config": config,
        "index_rule_id": "ir_" + cid[-2:], "collect_rule_id": None if kind == "s3" else "cr_" + cid[-2:],
        "transforms": [{"step": "redact", "fields": ["requestParameters.password"]}] if cid == "con_01" else [],
        "credential": {"kind": {"s3": "role", "pull": "api_token", "push": "push_token"}[kind],
                       "expires_at": ahead(days=9) if cid == "con_02" else None, "last_rotated_at": ago(days=81)},
        "rules": {"available": {"aws:cloudtrail": 64, "okta:system": 22, "github:audit": 18}.get(stype, 0),
                  "active": {"aws:cloudtrail": 9, "okta:system": 4, "github:audit": 3}.get(stype, 0)},
        "backfill": {"id": "bf_01", "status": "done"} if cid == "con_01" else None,
    })
    return out


@fixture("GET", "/v1/connections")
def connections():
    return listing([connection_summary(r) for r in CONNECTIONS])


@fixture("GET", "/v1/connections/{id}")
def connection():
    return connection_detail(CONNECTIONS[0])


details("/v1/connections/{id}", dict((r[0], connection_detail(r)) for r in CONNECTIONS))


@fixture("POST", "/v1/connections")
def connection_create():
    row = ("con_05", "AWS GuardDuty", "aws:guardduty", "s3", "healthy", "Waiting for the first event", 0, 0, 0.0, "main", 90)
    return connection_detail(row)


@fixture("PUT", "/v1/connections/{id}")
def connection_update():
    return connection_detail(CONNECTIONS[0])


@fixture("DELETE", "/v1/connections/{id}")
def connection_delete():
    return {"deleted": True, "id": "con_04"}


@fixture("POST", "/v1/connections/{id}/pause")
def connection_pause():
    return dict(connection_detail(CONNECTIONS[0]), status="paused", reason="Paused by dana@example.com")


@fixture("POST", "/v1/connections/{id}/resume")
def connection_resume():
    return connection_detail(CONNECTIONS[0])


@fixture("POST", "/v1/connections/{id}/rotate")
def connection_rotate():
    # A new secret is shown once, here.
    return {"rotated": True, "credential": {"kind": "push_token", "expires_at": None, "last_rotated_at": ago(minutes=0)},
            "secret": "plt_0123456789abcdef0123456789abcdef"}


@fixture("POST", "/v1/connections/test")
def connection_test():
    return {"ok": False, "checks": [
        {"id": "sts:AssumeRole", "label": "Assume the role with the external id", "status": "pass", "detail": None, "fix": None},
        {"id": "s3:GetBucketLocation", "label": "Find the bucket's region", "status": "pass", "detail": "us-east-1", "fix": None},
        {"id": "s3:ListBucket", "label": "List objects under the prefix", "status": "fail", "detail": "AccessDenied",
         "fix": "Add s3:ListBucket on arn:aws:s3:::example-org-trail to the role's policy, then check again."},
        {"id": "s3:GetObject", "label": "Read one object", "status": "skipped", "detail": "Needs the list permission first", "fix": None}]}


@fixture("POST", "/v1/connections/discover")
def connection_discover():
    return {"storage_account_id": "sa_01", "bucket": "example-org-trail", "prefixes": [
        {"prefix": "AWSLogs/%s/CloudTrail/" % ACCOUNT, "source_type": "aws:cloudtrail", "confidence": "high", "objects": 184220,
         "bytes": 41200000000, "newest_at": ago(minutes=4), "oldest_at": ago(days=400)},
        {"prefix": "AWSLogs/%s/GuardDuty/" % ACCOUNT, "source_type": "aws:guardduty", "confidence": "high", "objects": 912,
         "bytes": 48000000, "newest_at": ago(hours=5), "oldest_at": ago(days=200)},
        {"prefix": "exports/", "source_type": None, "confidence": "none", "objects": 37, "bytes": 9100000, "newest_at": ago(days=3), "oldest_at": ago(days=60)}]}


def _preview_events():
    out = []
    for e in [x for x in build_events() if x["_type"] == "aws:cloudtrail"][:3]:
        raw = dict((k, v) for k, v in e.items() if not k.startswith("_") and k != "ecs")
        out.append({"raw": __import__("json").dumps(raw, separators=(",", ":"))[:1200], "parsed": raw, "normalised": e["ecs"],
                    "time": e["_time"], "time_source": "eventTime", "source_type": e["_type"], "warnings": []})
    out[2]["warnings"] = ["Field 'additionalEventData.vpcEndpointId' is not in the CloudTrail field list; it is kept as is."]
    return out


@fixture("POST", "/v1/connections/preview")
def connection_preview():
    return {"files": [{"key": "AWSLogs/%s/CloudTrail/us-east-1/2026/12/24/%s_CloudTrail_us-east-1_20261224T1155Z.json.gz" % (ACCOUNT, ACCOUNT),
                       "size": 18244, "modified_at": ago(minutes=4)}],
            "format": "cloudtrail", "compression": "gzip", "events": _preview_events(),
            "summary": {"events": 3, "unparsed_lines": 0, "missing_time": 0, "unknown_fields": 1}}


def storage(i, name, bucket):
    return {"id": "sa_%02d" % i, "name": name, "kind": "s3", "bucket": bucket, "region": "us-east-1",
            "role_arn": "arn:aws:iam::%s:role/trailgrep-read-%s" % (ACCOUNT, bucket), "external_id": "plx-4f1d0c7a9e22",
            "status": "healthy", "last_checked_at": ago(minutes=12), "created_at": ago(days=36), "connections": 1}


@fixture("GET", "/v1/storage-accounts")
def storage_accounts():
    return listing([storage(1, "Org trail bucket", "example-org-trail"), storage(2, "Security archive", "example-logs-archive")])


@fixture("GET", "/v1/storage-accounts/{id}")
def storage_account():
    return storage(1, "Org trail bucket", "example-org-trail")


@fixture("POST", "/v1/storage-accounts")
def storage_account_create():
    return dict(storage(3, "New bucket", "example-new-bucket"), status="unchecked",
                setup={"cloudformation_url": "https://console.aws.amazon.com/cloudformation/home#/stacks/quickcreate?stackName=trailgrep-read&param_ExternalId=plx-4f1d0c7a9e22",
                       "terraform": 'module "trailgrep_read" {\n  source      = "./trailgrep-read"\n  bucket      = "example-new-bucket"\n  external_id = "plx-4f1d0c7a9e22"\n}\n',
                       "cli": "aws iam create-role --role-name trailgrep-read-example-new-bucket --assume-role-policy-document file://trust.json"})


@fixture("DELETE", "/v1/storage-accounts/{id}")
def storage_account_delete():
    return {"deleted": True, "id": "sa_02"}


def index_rule(i, name, stype, prefix, index):
    return {"id": "ir_%02d" % i, "name": name, "storage_account_id": "sa_01" if i == 1 else None, "prefix": prefix, "source_type": stype,
            "index": index, "format": "cloudtrail" if i == 1 else "ndjson", "compression": "gzip", "transforms": [], "enabled": True,
            "files_indexed": 184220 if i == 1 else 9120, "last_file_at": ago(minutes=4), "created_at": ago(days=36)}


INDEX_RULES = [index_rule(1, "CloudTrail org trail", "aws:cloudtrail", "AWSLogs/%s/CloudTrail/" % ACCOUNT, "main"),
               index_rule(2, "Okta collector output", "okta:system", "collect/okta/", "main"),
               index_rule(3, "GitHub collector output", "github:audit", "collect/github/", "main"),
               index_rule(4, "Payments push buffer", "custom:json", "collect/payments/", "app")]


@fixture("GET", "/v1/index-rules")
def index_rules():
    return listing(INDEX_RULES)


@fixture("GET", "/v1/index-rules/{id}")
def index_rule_get():
    return INDEX_RULES[0]


@fixture("POST", "/v1/index-rules")
def index_rule_create():
    return index_rule(5, "GuardDuty findings", "aws:guardduty", "AWSLogs/%s/GuardDuty/" % ACCOUNT, "main")


@fixture("PUT", "/v1/index-rules/{id}")
def index_rule_update():
    return INDEX_RULES[0]


@fixture("DELETE", "/v1/index-rules/{id}")
def index_rule_delete():
    return {"deleted": True, "id": "ir_04"}


@fixture("POST", "/v1/index-rules/preview")
def index_rule_preview():
    ev = _preview_events()
    return {"files": connection_preview()["files"], "matched_files": 184220,
            "steps": [{"step": "decode", "events": [e["raw"][:300] for e in ev]}, {"step": "parse", "events": [e["parsed"] for e in ev]},
                      {"step": "normalise", "events": [e["normalised"] for e in ev]}]}


def collect_rule(i, name, kind, stype, config):
    return {"id": "cr_%02d" % i, "name": name, "kind": kind, "source_type": stype, "config": config, "status": "quiet" if i == 3 else "healthy",
            "last_run_at": ago(minutes=1), "last_error": None, "created_at": ago(days=36)}


COLLECT_RULES = [collect_rule(2, "Okta system log", "pull", "okta:system", {"domain": "example.okta.com", "interval_seconds": 60, "token": "set"}),
                 collect_rule(3, "GitHub audit log", "pull", "github:audit", {"org": "example-org", "interval_seconds": 120, "token": "set"}),
                 collect_rule(4, "Payments app", "push", "custom:json", {"receiver_id": "rcv_04", "receiver_url": "/v1/collect/http/rcv_04", "token": "set"})]


@fixture("GET", "/v1/collect-rules")
def collect_rules():
    return listing(COLLECT_RULES)


@fixture("GET", "/v1/collect-rules/{id}")
def collect_rule_get():
    return COLLECT_RULES[0]


@fixture("POST", "/v1/collect-rules")
def collect_rule_create():
    return dict(collect_rule(5, "Vector forwarder", "push", "custom:json", {"receiver_id": "rcv_05", "receiver_url": "/v1/collect/http/rcv_05", "token": "set"}),
                secret="plt_fedcba9876543210fedcba9876543210")


@fixture("PUT", "/v1/collect-rules/{id}")
def collect_rule_update():
    return COLLECT_RULES[0]


@fixture("DELETE", "/v1/collect-rules/{id}")
def collect_rule_delete():
    return {"deleted": True, "id": "cr_04"}


def backfill(i, status, done):
    return {"id": "bf_%02d" % i, "connection_id": "con_01", "index_rule_id": "ir_01", "status": status,
            "start": ago(days=90), "end": ago(days=36), "files_total": 96200, "files_done": done, "bytes_total": 21400000000,
            "bytes_done": int(21400000000 * done / 96200.0), "events": done * 410, "estimated_gb": 21.4,
            "created_at": ago(days=36), "finished_at": ago(days=35) if status == "done" else None, "error": None}


@fixture("GET", "/v1/backfills")
def backfills():
    return listing([backfill(1, "done", 96200), backfill(2, "running", 31800)])


@fixture("GET", "/v1/backfills/{id}")
def backfill_get():
    return backfill(2, "running", 31800)


@fixture("POST", "/v1/backfills")
def backfill_create():
    return backfill(3, "scanning", 0)


@fixture("DELETE", "/v1/backfills/{id}")
def backfill_cancel():
    return dict(backfill(2, "cancelled", 31800), cancelled=True)


def index(name, retention, size, events, sources_):
    return {"name": name, "retention_days": retention, "legal_hold": False, "size_bytes": size, "events": events,
            "earliest_at": ago(days=min(retention, 90)), "latest_at": ago(minutes=1), "sources": sources_, "builtin": name.startswith("_")}


INDEXES = [index("main", 90, 38200000000, 61200000, ["aws:cloudtrail", "okta:system", "github:audit"]),
           index("app", 30, 2900000000, 37400000, ["custom:json"]),
           index("_audit", 365, 41000000, 182000, []), index("_usage", 365, 9000000, 44000, []), index("_detections", 365, 3000000, 2100, [])]


@fixture("GET", "/v1/indexes")
def indexes():
    return listing(INDEXES)


@fixture("GET", "/v1/indexes/{name}")
def index_get():
    return INDEXES[0]


@fixture("POST", "/v1/indexes")
def index_create():
    return index("eu-main", 90, 0, 0, [])


@fixture("PATCH", "/v1/indexes/{name}")
def index_update():
    return dict(INDEXES[1], retention_days=90)


@fixture("DELETE", "/v1/indexes/{name}")
def index_delete():
    return {"deleted": True, "name": "app"}
