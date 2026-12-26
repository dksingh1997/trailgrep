"""Fixtures for detection rules, rule packs, coverage, alerts, sinks and cases."""

from typing import Any, Dict, List  # noqa: F401 (used in type comments)

from core import ago, ahead, day, details, fixture, listing
from events import ACCOUNT, BAD_IP

# id, name, severity, status, type, source types, technique, tactic, hits 7d, minutes since fired, query
RULES = [
    ("rul_001", "Root console sign-in", "critical", "active", "event", ["aws:cloudtrail"], "T1078.004", "Initial Access", 0, None,
     "_type=aws:cloudtrail eventName=ConsoleLogin userIdentity.type=Root"),
    ("rul_002", "Console sign-in without MFA", "high", "active", "event", ["aws:cloudtrail"], "T1078", "Initial Access", 3, 165,
     "_type=aws:cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No responseElements.ConsoleLogin=Success"),
    ("rul_003", "CloudTrail logging stopped or deleted", "critical", "active", "event", ["aws:cloudtrail"], "T1562.008", "Defense Evasion", 2, 180,
     "_type=aws:cloudtrail eventSource=cloudtrail.amazonaws.com eventName:(StopLogging DeleteTrail UpdateTrail)"),
    ("rul_004", "IAM user created with administrator policy", "high", "active", "sequence", ["aws:cloudtrail"], "T1136.003", "Persistence", 1, 184,
     "_type=aws:cloudtrail eventName:(CreateUser AttachUserPolicy) | stats dc(eventName) as steps by requestParameters.userName | where steps = 2"),
    ("rul_005", "S3 bucket policy allows public read", "high", "active", "event", ["aws:cloudtrail"], "T1530", "Collection", 1, 178,
     '_type=aws:cloudtrail eventName=PutBucketPolicy requestParameters.bucketPolicy.Statement.Principal="*"'),
    ("rul_006", "Many objects read from a sensitive bucket", "medium", "active", "threshold", ["aws:cloudtrail"], "T1530", "Collection", 4, 172,
     "_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-finance-exports | stats count() as n by ecs.user.name | where n > 20"),
    ("rul_007", "Okta password spray from one address", "high", "active", "threshold", ["okta:system"], "T1110.003", "Credential Access", 2, 240,
     "_type=okta:system eventType=user.session.start outcome.result=FAILURE | stats dc(actor.alternateId) as users by client.ipAddress | where users >= 5"),
    ("rul_008", "Okta MFA factor removed", "medium", "active", "event", ["okta:system"], "T1556.006", "Persistence", 1, 219,
     "_type=okta:system eventType=user.mfa.factor.deactivate"),
    ("rul_009", "Okta administrator privilege granted", "high", "active", "event", ["okta:system"], "T1098", "Privilege Escalation", 1, 217,
     "_type=okta:system eventType=user.account.privilege.grant"),
    ("rul_010", "GitHub repository made public", "high", "active", "event", ["github:audit"], "T1567", "Exfiltration", 1, 157,
     "_type=github:audit action=repo.access visibility=public"),
    ("rul_011", "GitHub branch protection overridden", "medium", "active", "event", ["github:audit"], "T1562", "Defense Evasion", 1, 155,
     "_type=github:audit action=protected_branch.policy_override"),
    ("rul_012", "Access key used from a new country", "medium", "staging", "new_value", ["aws:cloudtrail"], "T1078.004", "Initial Access", 6, 190,
     "_type=aws:cloudtrail userIdentity.accessKeyId:* | stats values(ecs.source.geo.country_iso_code) by userIdentity.accessKeyId"),
    ("rul_013", "Secrets Manager read by an unusual principal", "low", "staging", "baseline", ["aws:cloudtrail"], "T1555", "Credential Access", 9, 44,
     "_type=aws:cloudtrail eventName=GetSecretValue"),
    ("rul_014", "Impossible travel between sign-ins", "medium", "active", "correlation", ["okta:system", "aws:cloudtrail"], "T1078", "Initial Access", 0, None,
     "ecs.event.action:(ConsoleLogin user.session.start) ecs.event.outcome=success | lookup geoip_city ecs.source.ip"),
    ("rul_015", "Security group opened to the internet", "medium", "paused", "event", ["aws:cloudtrail"], "T1190", "Initial Access", 0, None,
     '_type=aws:cloudtrail eventName=AuthorizeSecurityGroupIngress requestParameters.ipPermissions.items.ipRanges.items.cidrIp="0.0.0.0/0"'),
    ("rul_016", "GitHub organisation owner added", "high", "active", "event", ["github:audit"], "T1098", "Privilege Escalation", 1, 151,
     "_type=github:audit action=org.add_member permission=admin"),
]

NOISE = {"rul_013": (1.3, 0.55), "rul_012": (0.9, 0.33), "rul_006": (0.6, 0.25), "rul_002": (0.4, 0.0)}


def rule_summary(row):
    rid, name, severity, status, kind, sources, technique, tactic, hits, fired, _query = row
    per_day, fp = NOISE.get(rid, (round(hits / 7.0, 2), 0.0))
    return {
        "id": rid, "name": name, "severity": severity, "status": status, "type": kind, "source_types": sources,
        "tags": ["attack." + technique.lower(), "attack." + tactic.lower().replace(" ", "_")],
        "techniques": [technique], "tactics": [tactic],
        "hits_7d": hits, "last_fired_at": ago(minutes=fired) if fired is not None else None,
        "errors_24h": 1440 if rid == "rul_014" else 0,
        "last_error": "lookup table 'geoip_city' is missing; the rule cannot enrich source addresses" if rid == "rul_014" else None,
        "noise": {"alerts_per_day": per_day, "false_positive_share": fp},
        "pack_id": "pack_okta" if sources == ["okta:system"] else "pack_github" if sources == ["github:audit"] else "pack_aws",
        "exceptions_count": 1 if rid == "rul_006" else 0,
        "updated_at": ago(days=3, minutes=hits * 17), "updated_by": "priya@example.com",
    }


def rule_detail(row):
    out = rule_summary(row)
    rid, name, severity, status, kind, _sources, technique, _tactic, _hits, _fired, query = row
    slug = name.lower().replace(" ", "-")
    out.update({
        "description": "Raises an alert when this happens: %s." % name.lower(),
        "query": query,
        "window": "15m" if kind in ("threshold", "sequence", "correlation") else None,
        "group_by": ["ecs.user.name"] if kind != "event" else [],
        "schedule": "streaming" if kind == "event" else "every 1m",
        "runbook_url": "https://runbooks.example.com/" + slug,
        "sinks": ["snk_01"] + (["snk_02"] if severity in ("critical", "high") else []),
        "yaml": "id: %s\nname: %s\nseverity: %s\nstatus: %s\ntype: %s\nquery: |\n  %s\ntags:\n  - attack.%s\n" % (
            slug, name, severity, status, kind, query, technique.lower()),
        "tests": [{"name": "fires on a matching event", "expect": "alert"}, {"name": "ignores an unrelated event", "expect": "no_alert"}],
        "created_at": ago(days=38), "created_by": "priya@example.com",
    })
    return out


@fixture("GET", "/v1/rules")
def rules():
    return listing([rule_summary(r) for r in RULES])


@fixture("GET", "/v1/rules/{id}")
def rule():
    return rule_detail(RULES[5])


details("/v1/rules/{id}", dict((r[0], rule_detail(r)) for r in RULES))


@fixture("POST", "/v1/rules")
def rule_create():
    return dict(rule_detail(RULES[11]), id="rul_017", name="New rule", status="staging", hits_7d=0, last_fired_at=None)


@fixture("PUT", "/v1/rules/{id}")
def rule_update():
    return rule_detail(RULES[5])


@fixture("DELETE", "/v1/rules/{id}")
def rule_delete():
    return {"deleted": True, "id": "rul_015"}


@fixture("POST", "/v1/rules/validate")
def rule_validate():
    return {"valid": True, "errors": [], "warnings": [{"field": "window", "message": "A 15 minute window with a 1 minute schedule re-reads each event up to 15 times."}],
            "plan": {"exact": True, "pushdown": True, "streaming": False}}


@fixture("POST", "/v1/rules/test")
def rule_test():
    return {"passed": 2, "failed": 0, "tests": [
        {"name": "fires on a matching event", "passed": True, "expected": "alert", "actual": "alert"},
        {"name": "ignores an unrelated event", "passed": True, "expected": "no_alert", "actual": "no_alert"}]}


@fixture("POST", "/v1/rules/sync")
def rule_sync():
    return {"created": 2, "updated": 5, "deleted": 0, "unchanged": 41, "errors": [], "commit": "9f3c2ab", "synced_at": ago(minutes=1)}


@fixture("POST", "/v1/rules/import-sigma")
def rule_import_sigma():
    return {"rules": [{"name": "AWS root account usage", "severity": "high", "yaml": "name: AWS root account usage\nseverity: high\nstatus: staging\nquery: |\n  _type=aws:cloudtrail userIdentity.type=Root\n",
                       "notes": ["Sigma 'logsource: cloudtrail' became _type=aws:cloudtrail"]}],
            "skipped": [{"name": "Windows process creation", "reason": "No connected source provides process creation events."}]}


TACTICS = [
    ("TA0001", "Initial Access", [("T1078", "Valid Accounts", 3, 1), ("T1190", "Exploit Public-Facing Application", 0, 0), ("T1566", "Phishing", 0, 0)]),
    ("TA0003", "Persistence", [("T1136", "Create Account", 1, 0), ("T1098", "Account Manipulation", 2, 0), ("T1556", "Modify Authentication Process", 1, 0)]),
    ("TA0004", "Privilege Escalation", [("T1098", "Account Manipulation", 2, 0), ("T1548", "Abuse Elevation Control Mechanism", 0, 0)]),
    ("TA0005", "Defense Evasion", [("T1562", "Impair Defenses", 2, 0), ("T1070", "Indicator Removal", 0, 0)]),
    ("TA0006", "Credential Access", [("T1110", "Brute Force", 1, 0), ("T1555", "Credentials from Password Stores", 0, 1), ("T1528", "Steal Application Access Token", 0, 0)]),
    ("TA0007", "Discovery", [("T1087", "Account Discovery", 0, 0), ("T1580", "Cloud Infrastructure Discovery", 0, 0)]),
    ("TA0009", "Collection", [("T1530", "Data from Cloud Storage", 2, 0)]),
    ("TA0010", "Exfiltration", [("T1567", "Exfiltration Over Web Service", 1, 0), ("T1537", "Transfer Data to Cloud Account", 0, 0)]),
    ("TA0040", "Impact", [("T1485", "Data Destruction", 0, 0), ("T1496", "Resource Hijacking", 0, 0)]),
]


@fixture("GET", "/v1/rules/coverage")
def coverage():
    tactics = []
    covered_tactics = 0
    covered_techniques = 0
    for tid, name, techniques in TACTICS:
        items = []
        for code, tname, active, staging in techniques:
            covered = active > 0
            covered_techniques += 1 if covered else 0
            items.append({"id": code, "name": tname, "rules_active": active, "rules_staging": staging, "covered": covered,
                          "available_rules": 0 if covered else 2,
                          "sources_needed": [] if covered or staging else ["aws:cloudtrail"]})
        if any(i["covered"] for i in items):
            covered_tactics += 1
        tactics.append({"id": tid, "name": name, "techniques": items})
    return {"tactics": tactics, "summary": {"tactics_covered": covered_tactics, "tactics_total": 14, "techniques_covered": covered_techniques,
                                            "techniques_listed": sum(len(t[2]) for t in TACTICS)},
            "connected_source_types": ["aws:cloudtrail", "okta:system", "github:audit", "custom:json"]}


def exception(i):
    return {"id": "exc_%02d" % i, "rule_id": "rul_006", "filter": "ecs.user.name=data-pipeline", "reason": "The nightly export job reads every file in this bucket.",
            "author": "priya@example.com", "created_at": ago(days=6), "expires_at": ahead(days=84)}


@fixture("GET", "/v1/rules/{id}/exceptions")
def rule_exceptions():
    return listing([exception(1)])


@fixture("POST", "/v1/rules/{id}/exceptions")
def rule_exception_create():
    return exception(2)


@fixture("DELETE", "/v1/rules/{id}/exceptions/{eid}")
def rule_exception_delete():
    return {"deleted": True, "id": "exc_01"}


@fixture("POST", "/v1/rules/{id}/backtest")
def rule_backtest():
    return {"rule_id": "rul_006", "range": {"start": ago(days=30), "end": ago(minutes=0)}, "would_raise": 7, "events_scanned": 1840200, "took_ms": 2140,
            "by_day": [{"day": day(n), "alerts": [0, 1, 0, 0, 2, 0, 0, 1, 0, 0, 0, 3, 0, 0][n]} for n in range(13, -1, -1)],
            "samples": [{"group_value": "svc-backup", "count": 24, "first_event_at": ago(minutes=176), "last_event_at": ago(minutes=172)},
                        {"group_value": "data-pipeline", "count": 212, "first_event_at": ago(days=4, hours=2), "last_event_at": ago(days=4, hours=1)}],
            "notes": ["With the current exceptions applied, 2 of the 7 would be suppressed."]}


@fixture("POST", "/v1/rules/{id}/promote")
def rule_promote():
    return dict(rule_detail(RULES[11]), status="active")


def pack(pid, name, text, n, installed, sources):
    return {"id": pid, "name": name, "description": text, "rules": n, "installed": installed,
            "installed_version": "1.4.0" if installed else None, "latest_version": "1.5.0" if pid == "pack_aws" else "1.4.0",
            "update_available": pid == "pack_aws", "source_types": sources, "license": "Apache-2.0"}


@fixture("GET", "/v1/rule-packs")
def rule_packs():
    return listing([
        pack("pack_aws", "AWS core", "Account takeover, logging changes, public exposure and privilege changes in AWS.", 64, True, ["aws:cloudtrail"]),
        pack("pack_okta", "Okta identity", "Password attacks, MFA changes and administrator activity in Okta.", 22, True, ["okta:system"]),
        pack("pack_github", "GitHub organisation", "Repository exposure, branch protection and membership changes.", 18, True, ["github:audit"]),
        pack("pack_gws", "Google Workspace", "Sign-in risk, forwarding rules and sharing outside the organisation.", 20, False, ["gws:admin"]),
    ])


@fixture("POST", "/v1/rule-packs/{id}/install")
def rule_pack_install():
    return {"pack_id": "pack_aws", "version": "1.5.0", "installed": 3, "updated": 5, "unchanged": 56,
            "diff": [{"rule": "Root console sign-in", "change": "updated", "summary": "Now also matches sign-in through IAM Identity Center."},
                     {"rule": "EBS snapshot shared publicly", "change": "added", "summary": "New rule, added in staging."}]}


def sink(sid, name, kind, status, config, minutes, failures, error):
    return {"id": sid, "name": name, "kind": kind, "status": status, "config": config,
            "routes": [{"severity": ["critical", "high"]}] if kind == "pagerduty" else [{"severity": ["critical", "high", "medium"]}],
            "last_delivery_at": ago(minutes=minutes), "failures_24h": failures, "last_error": error, "created_at": ago(days=35)}


SINKS = [
    sink("snk_01", "#sec-alerts", "slack", "healthy", {"channel": "#sec-alerts", "webhook_url": "set"}, 31, 0, None),
    sink("snk_02", "On-call rotation", "pagerduty", "healthy", {"routing_key": "set", "service": "Security on-call"}, 170, 0, None),
    sink("snk_03", "SOAR webhook", "webhook", "failing", {"url": "https://soar.example.com/hooks/trailgrep", "signing_secret": "set"}, 540, 14,
         "HTTP 401 from https://soar.example.com/hooks/trailgrep: the signing secret was rejected"),
]


@fixture("GET", "/v1/sinks")
def sinks():
    return listing(SINKS)


@fixture("GET", "/v1/sinks/{id}")
def sink_get():
    return SINKS[0]


@fixture("POST", "/v1/sinks")
def sink_create():
    return sink("snk_04", "Security email", "email", "healthy", {"to": ["security@example.com"]}, 0, 0, None)


@fixture("PUT", "/v1/sinks/{id}")
def sink_update():
    return SINKS[0]


@fixture("DELETE", "/v1/sinks/{id}")
def sink_delete():
    return {"deleted": True, "id": "snk_03"}


@fixture("POST", "/v1/sinks/{id}/test")
def sink_test():
    return {"delivered": True, "status": 200, "took_ms": 212, "detail": "Slack accepted the test message in #sec-alerts.", "fix": None}


__all__ = ["RULES", "SINKS", "rule_summary", "ACCOUNT", "BAD_IP"]
