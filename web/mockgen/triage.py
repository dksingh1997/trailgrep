"""Fixtures for alerts, cases and entities."""

import random
from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from core import ago, ahead, day, details, fixture, listing
from detect import RULES
from events import ACCOUNT, BAD_IP, build_events

RULE = dict((r[0], r) for r in RULES)
EVENTS = build_events()

# rule, minutes ago, status, resolution, assignee, group field, group value, count, entities
INCIDENT = [
    ("rul_003", 180, "open", None, None, "ecs.user.name", "svc-backup", 2, [("user", "svc-backup"), ("ip", BAD_IP), ("access_key", "AKIAEXAMPLEBACKUP0001")]),
    ("rul_004", 184, "open", None, None, "requestParameters.userName", "admin-temp", 2, [("user", "svc-backup"), ("user", "admin-temp"), ("ip", BAD_IP)]),
    ("rul_005", 178, "open", None, "tomas@example.com", "requestParameters.bucketName", "example-finance-exports", 1, [("user", "svc-backup"), ("ip", BAD_IP)]),
    ("rul_002", 165, "acknowledged", None, "tomas@example.com", "ecs.user.name", "admin-temp", 1, [("user", "admin-temp"), ("ip", BAD_IP)]),
    ("rul_006", 172, "open", None, None, "ecs.user.name", "svc-backup", 24, [("user", "svc-backup"), ("ip", BAD_IP)]),
    ("rul_007", 240, "acknowledged", None, "mei@example.com", "client.ipAddress", BAD_IP, 27, [("ip", BAD_IP), ("user", "alice@example.com")]),
    ("rul_008", 219, "open", None, None, "actor.alternateId", "alice@example.com", 1, [("user", "alice@example.com"), ("ip", BAD_IP)]),
    ("rul_009", 217, "open", None, None, "actor.alternateId", "alice@example.com", 1, [("user", "alice@example.com"), ("ip", BAD_IP)]),
    ("rul_010", 157, "open", None, None, "repo", "example-org/billing-service", 1, [("user", "alice-ng"), ("ip", BAD_IP)]),
    ("rul_011", 155, "open", None, None, "repo", "example-org/billing-service", 1, [("user", "alice-ng"), ("ip", BAD_IP)]),
    ("rul_016", 151, "open", None, None, "user", "ext-contractor-77", 1, [("user", "alice-ng"), ("user", "ext-contractor-77"), ("ip", BAD_IP)]),
]


def _history():
    # type: () -> List[Any]
    """Older alerts over 14 days, mostly closed, so the charts and the queue have depth."""
    rng = random.Random(11)
    rows = []
    people = ["alice", "bob", "carol", "dmitri", "erin", "data-pipeline"]
    ips = ["198.51.100.14", "198.51.100.27", "198.51.100.41", "198.51.100.63", "198.51.100.88"]
    pool = ["rul_013", "rul_013", "rul_012", "rul_012", "rul_006", "rul_002", "rul_013", "rul_011", "rul_007"]
    for i in range(34):
        rid = pool[i % len(pool)]
        minutes = int(rng.uniform(26 * 60, 14 * 24 * 60))
        who = rng.choice(people)
        ip = rng.choice(ips)
        resolution = rng.choices(["false_positive", "benign", "true_positive", "duplicate"], weights=[4, 5, 1, 1])[0]
        status = "closed" if minutes > 40 * 60 or rng.random() < 0.6 else "acknowledged"
        rows.append((rid, minutes, status, resolution if status == "closed" else None, rng.choice(["tomas@example.com", "mei@example.com"]),
                     "ecs.user.name", who, rng.randint(1, 30), [("user", who), ("ip", ip)]))
    return rows


def alert_summary(i, row):
    rid, minutes, status, resolution, assignee, field, value, count, entities = row
    rule = RULE[rid]
    ack_delay = 9 + (i * 7) % 48
    return {
        "id": "alr_%04d" % (1000 - i), "rule_id": rid, "rule_name": rule[1], "severity": rule[2], "status": status, "resolution": resolution,
        "title": "%s: %s" % (rule[1], value),
        "group_field": field, "group_value": value, "source_type": rule[5][0], "count": count,
        "first_event_at": ago(minutes=minutes + 4), "last_event_at": ago(minutes=minutes), "created_at": ago(minutes=minutes - 1),
        "acknowledged_at": ago(minutes=max(1, minutes - 1 - ack_delay)) if status != "open" else None,
        "closed_at": ago(minutes=max(1, minutes - 90)) if status == "closed" else None,
        "assignee": assignee, "tags": rule_tags(rule), "case_id": "cas_001" if minutes < 260 and i < 6 else None,
        "entities": [{"kind": k, "value": v} for k, v in entities],
    }


def rule_tags(rule):
    return ["attack." + rule[6].lower(), "attack." + rule[7].lower().replace(" ", "_")]


ALERT_ROWS = INCIDENT + sorted(_history(), key=lambda r: r[1])
ALERTS = [alert_summary(i, row) for i, row in enumerate(ALERT_ROWS)]


def alert_detail(i):
    out = dict(ALERTS[i])
    row = ALERT_ROWS[i]
    rule = RULE[row[0]]
    # The evidence: events from the story that mention the group value.
    needle = row[6]
    samples = [e for e in EVENTS if needle in repr(e)][:3]
    out.update({
        "why": {"rule_id": rule[0], "rule_name": rule[1], "query": rule[10], "window": "15m" if rule[4] != "event" else None,
                "threshold": "n > 20" if rule[0] == "rul_006" else None, "count": row[7],
                "text": "%d matching event%s for %s = %s." % (row[7], "" if row[7] == 1 else "s", row[5], row[6])},
        "sample_events": samples,
        "earlier": [{"id": a["id"], "created_at": a["created_at"], "status": a["status"], "resolution": a["resolution"]}
                    for a in ALERTS if a["rule_id"] == out["rule_id"] and a["group_value"] == out["group_value"] and a["id"] != out["id"]][:5],
        "runbook_url": "https://runbooks.example.com/" + rule[1].lower().replace(" ", "-"),
        "notes": [{"id": "note_01", "at": ago(minutes=150), "author": "tomas@example.com",
                   "text": "Key AKIAEXAMPLEBACKUP0001 belongs to the backup service. It has never been used from this address before."}] if i < 3 else [],
        "deliveries": [{"sink_id": "snk_01", "sink_name": "#sec-alerts", "status": "delivered", "at": out["created_at"]},
                       {"sink_id": "snk_03", "sink_name": "SOAR webhook", "status": "failed", "at": out["created_at"], "error": "HTTP 401"}],
    })
    return out


@fixture("GET", "/v1/alerts")
def alerts():
    return listing(ALERTS)


@fixture("GET", "/v1/alerts/{id}")
def alert():
    return alert_detail(0)


details("/v1/alerts/{id}", dict((ALERTS[i]["id"], alert_detail(i)) for i in range(len(ALERTS))))


@fixture("PATCH", "/v1/alerts/{id}")
def alert_update():
    return dict(alert_detail(0), status="acknowledged", acknowledged_at=ago(minutes=0), assignee="dana@example.com")


def case_summary():
    return {"id": "cas_001", "title": "svc-backup key used from an unfamiliar address", "severity": "critical", "status": "in_progress",
            "owner": "tomas@example.com", "alert_count": 6, "created_at": ago(minutes=160), "updated_at": ago(minutes=22)}


def case_detail():
    out = case_summary()
    linked = [a for a in ALERTS if a["case_id"] == "cas_001"]
    out.update({
        "description": "An access key for the backup service created an administrator and read finance exports from 203.0.113.66.",
        "alerts": [{"id": a["id"], "title": a["title"], "severity": a["severity"], "status": a["status"], "created_at": a["created_at"]} for a in linked],
        "pins": [{"id": "pin_01", "kind": "event", "event_id": build_events()[60]["_id"], "index": "main", "note": "First call from the new address", "at": ago(minutes=140)}],
        "saved_queries": [{"id": "sq_003", "name": "Everything from 203.0.113.66"}],
        "tasks": [{"id": "tsk_01", "text": "Disable access key AKIAEXAMPLEBACKUP0001", "done": True, "done_by": "tomas@example.com", "done_at": ago(minutes=120)},
                  {"id": "tsk_02", "text": "Delete user admin-temp and its access key", "done": False, "done_by": None, "done_at": None},
                  {"id": "tsk_03", "text": "Revert the bucket policy on example-finance-exports", "done": False, "done_by": None, "done_at": None}],
        "notes": [{"id": "note_11", "at": ago(minutes=150), "author": "tomas@example.com", "text": "Opened from the CloudTrail logging alert. Scoping now."},
                  {"id": "note_12", "at": ago(minutes=118), "author": "tomas@example.com", "text": "Key disabled. The same address sprayed Okta 55 minutes earlier."}],
        "timeline": [{"at": ago(minutes=240), "kind": "alert", "text": "Okta password spray from one address", "ref": linked[-1]["id"] if linked else None},
                     {"at": ago(minutes=184), "kind": "alert", "text": "IAM user created with administrator policy", "ref": "alr_0999"},
                     {"at": ago(minutes=160), "kind": "status", "text": "Case opened by tomas@example.com", "ref": None},
                     {"at": ago(minutes=150), "kind": "note", "text": "Opened from the CloudTrail logging alert. Scoping now.", "ref": "note_11"},
                     {"at": ago(minutes=120), "kind": "task", "text": "Done: Disable access key AKIAEXAMPLEBACKUP0001", "ref": "tsk_01"}],
    })
    return out


@fixture("GET", "/v1/cases")
def cases():
    return listing([case_summary(),
                    {"id": "cas_000", "title": "Contractor laptop reported lost", "severity": "medium", "status": "resolved", "owner": "mei@example.com",
                     "alert_count": 1, "created_at": ago(days=9), "updated_at": ago(days=8)}])


@fixture("GET", "/v1/cases/{id}")
def case():
    return case_detail()


@fixture("POST", "/v1/cases")
def case_create():
    return dict(case_detail(), id="cas_002", title="New case", status="open", alerts=[], pins=[], tasks=[], notes=[], timeline=[], alert_count=0)


@fixture("PATCH", "/v1/cases/{id}")
def case_update():
    return case_detail()


@fixture("DELETE", "/v1/cases/{id}")
def case_delete():
    return {"deleted": True, "id": "cas_000"}


@fixture("POST", "/v1/cases/{id}/alerts")
def case_add_alerts():
    return case_detail()


@fixture("POST", "/v1/cases/{id}/notes")
def case_add_note():
    return {"id": "note_13", "at": ago(minutes=0), "author": "dana@example.com", "text": "Bucket policy reverted."}


@fixture("POST", "/v1/cases/{id}/tasks")
def case_add_task():
    return {"id": "tsk_04", "text": "Rotate the Okta API token", "done": False, "done_by": None, "done_at": None}


@fixture("POST", "/v1/cases/{id}/pins")
def case_add_pin():
    return {"id": "pin_02", "kind": "event", "event_id": build_events()[61]["_id"], "index": "main", "note": "", "at": ago(minutes=0)}


@fixture("GET", "/v1/cases/{id}/export")
def case_export():
    return {"format": "markdown", "filename": "cas_001.md",
            "content": "# svc-backup key used from an unfamiliar address\n\nSeverity: critical. Status: in progress. Owner: tomas@example.com.\n\n## Timeline\n\n- Okta password spray from one address\n- IAM user created with administrator policy\n- Case opened\n\n## Tasks\n\n- [x] Disable access key AKIAEXAMPLEBACKUP0001\n- [ ] Delete user admin-temp and its access key\n"}


ENTITIES = [
    ("ip", BAD_IP, 250, 150, ["aws:cloudtrail", "okta:system", "github:audit"], 10, 77),
    ("user", "svc-backup", 9000, 172, ["aws:cloudtrail"], 4, 36),
    ("user", "alice@example.com", 20000, 28, ["okta:system"], 3, 41),
    ("user", "admin-temp", 184, 164, ["aws:cloudtrail"], 2, 4),
    ("access_key", "AKIAEXAMPLEBACKUP0001", 9000, 172, ["aws:cloudtrail"], 3, 36),
    ("user", "bob", 30000, 14, ["aws:cloudtrail", "okta:system"], 1, 62),
    ("ip", "198.51.100.14", 30000, 9, ["aws:cloudtrail", "okta:system", "github:audit"], 1, 58),
    ("ip", "198.51.100.27", 30000, 14, ["aws:cloudtrail", "okta:system"], 1, 62),
    ("host", "i-0abc12345def67890", 4000, 166, ["aws:cloudtrail"], 0, 3),
    ("domain", "soar.example.com", 9000, 540, ["custom:json"], 0, 14),
    ("hash", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", 3000, 2900, ["custom:json"], 0, 1),
]


def entity_summary(row):
    kind, value, first, last, sources, alerts_7d, events_7d = row
    return {"kind": kind, "value": value, "first_seen_at": ago(minutes=first), "last_seen_at": ago(minutes=last),
            "sources": sources, "alerts_7d": alerts_7d, "events_7d": events_7d}


@fixture("GET", "/v1/entities")
def entities():
    return listing([entity_summary(r) for r in ENTITIES])


@fixture("GET", "/v1/entities/{kind}/{value}")
def entity():
    out = entity_summary(ENTITIES[0])
    out.update({
        "sources": [{"type": "aws:cloudtrail", "events": 41}, {"type": "okta:system", "events": 30}, {"type": "github:audit", "events": 6}],
        "activity": [{"t": ago(hours=h), "events": [0, 0, 6, 41, 30, 0, 0, 0, 0, 0, 0, 0][h] if h < 12 else 0} for h in range(23, -1, -1)],
        "alerts": [{"id": a["id"], "title": a["title"], "severity": a["severity"], "status": a["status"], "created_at": a["created_at"]} for a in ALERTS[:6]],
        "cases": [{"id": "cas_001", "title": case_summary()["title"], "status": "in_progress"}],
        "related": [{"kind": "user", "value": "svc-backup", "events": 36}, {"kind": "user", "value": "alice@example.com", "events": 12},
                    {"kind": "user", "value": "admin-temp", "events": 4}, {"kind": "access_key", "value": "AKIAEXAMPLEBACKUP0001", "events": 36}],
        "lookups": {"geoip": {"country_iso_code": "NL", "city": "Amsterdam", "asn": 64500, "as_org": "Example Hosting B.V."},
                    "intel": [{"feed": "tor_exit_nodes", "match": BAD_IP, "first_listed_at": ago(days=12), "confidence": "high"}]},
    })
    return out


@fixture("GET", "/v1/entities/{kind}/{value}/timeline")
def entity_timeline():
    items = []
    for e in [e for e in build_events() if BAD_IP in repr(e)][:40]:
        action = e["ecs"]["event"]["action"]
        who = e["ecs"]["user"]["name"]
        items.append({"time": e["_time"], "source_type": e["_type"], "action": action, "outcome": e["ecs"]["event"]["outcome"],
                      "summary": "%s by %s" % (action, who), "event_id": e["_id"], "index": "main"})
    return {"kind": "ip", "value": BAD_IP, "items": items, "total": len(items), "next": None}


__all__ = ["ALERTS", "ACCOUNT", "ahead", "day"]
