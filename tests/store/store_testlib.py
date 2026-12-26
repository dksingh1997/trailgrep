"""Helpers shared by the store tests: a hand-moved clock and sample bodies."""

# 2026-12-20T12:00:00Z
NOW = 1797768000.0
SECRET_KEY = "test-secret-key-for-unit-tests-only"


class Clock:
    """A clock the test moves by hand."""

    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


def slack_sink(name="secops-slack", url="https://hooks.example.com/services/T0/B0/inline-secret"):
    return {"name": name, "type": "slack", "config": {"webhook_url": url}}


# One minimal valid body per kind. Kinds that refer to another record are created in order.
def minimal_bodies(store):
    """Create one record of every kind and return {kind: record}."""
    made = {}

    def add(kind, body, **extra):
        made[kind] = store.create(kind, body, actor="usr_test", **extra)
        return made[kind]

    add("sources", {"name": "prod-cloudtrail", "type": "aws:cloudtrail"})
    account = add("storage_accounts", {"name": "logs", "type": "s3", "bucket": "example-logs",
                                       "role_arn": "arn:aws:iam::111122223333:role/trailgrep-read"})
    add("indexes", {"name": "main", "retention_days": 90})
    rule = add("index_rules", {"name": "cloudtrail", "source_type": "aws:cloudtrail",
                               "index": "main", "storage_account_id": account.id,
                               "prefix": "AWSLogs/"})
    collect = add("collect_rules", {"name": "okta", "source_type": "okta:system", "mode": "pull",
                                    "config": {"domain": "example.okta.com",
                                               "api_token": "okta-secret-token"}})
    add("backfills", {"index_rule_id": rule.id, "status": "pending"})
    add("connections", {"name": "Okta production", "source_type": "okta:system",
                        "method": "pull", "collect_rule_id": collect.id, "index": "okta",
                        "config": {"client_secret": "conn-secret"}})
    add("rules", {"id": "aws.iam.access-key-created", "name": "Access key created",
                  "severity": "high", "query": "_type=aws:cloudtrail eventName=CreateAccessKey",
                  "window": "5m", "every": "1m"})
    add("rule_exceptions", {"rule_id": "aws.iam.access-key-created",
                            "filter": "userIdentity.userName=deploy-bot",
                            "reason": "rotation job"})
    add("rule_packs", {"id": "aws-cloudtrail", "version": "1.2.0", "status": "installed"})
    alert = add("alerts", {"rule_id": "aws.iam.access-key-created", "severity": "high",
                           "status": "open", "title": "Access key created"})
    add("sinks", slack_sink())
    add("detections", {"rule_id": "aws.iam.access-key-created", "count": 1})
    add("deliveries", {"alert_id": alert.id, "sink": "secops-slack", "status": "sent"})
    add("lookup_tables", {"name": "tor_exit_nodes", "columns": ["ip"], "size_bytes": 2048})
    add("saved_queries", {"name": "Root logins", "query": "userIdentity.type=Root"})
    dashboard = add("dashboards", {"name": "Overview", "panels": [
        {"title": "Events", "query": "* | timechart span=1h count()", "chart": "line"}]})
    add("reports", {"name": "Weekly access review", "schedule": "7d",
                    "dashboard_id": dashboard.id,
                    "delivery": {"type": "email", "to": ["sec@example.com"],
                                 "smtp_password": "report-secret"}})
    add("query_jobs", {"query": "*", "status": "running"})
    add("agent_runs", {"kind": "triage", "owner": "usr_test", "target": "alr_1",
                       "status": "done"})
    add("cases", {"title": "Suspicious key use", "severity": "high", "status": "open",
                  "alerts": [alert.id], "notes": [{"text": "Started triage"}],
                  "tasks": [{"title": "Rotate key", "done": False}],
                  "pins": [{"kind": "query", "query": "sourceIPAddress=203.0.113.9"}]})
    add("entities", {"kind": "ip", "value": "203.0.113.9", "notes": [{"text": "Scanner"}]})
    playbook = add("playbooks", {"name": "Disable user", "steps": [
        {"action": "webhook", "config": {"url": "https://example.com/hook",
                                         "token": "playbook-secret"}}]})
    add("playbook_runs", {"playbook_id": playbook.id, "status": "pending_approval"})
    user = add("users", {"username": "alice@example.com", "roles": ["analyst"]})
    add("groups", {"name": "secops", "members": [user.id], "roles": ["analyst"]})
    add("roles", {"name": "soc-emea", "permissions": ["query:run"], "indexes": ["prod-*"]})
    add("api_keys", {"name": "notebook", "user_id": user.id, "key_hash": "ab" * 32,
                     "prefix": "tgk_abcd", "roles": ["analyst"]}, internal=True)
    add("sessions", {"user_id": user.id, "token_hash": "cd" * 32, "expires_at": NOW + 3600},
        internal=True)
    add("settings", {"name": "workspace", "value": {"name": "Example Corp"}})
    add("git_sync_configs", {"name": "rules-repo", "mode": "push", "push_key": "git-secret"})
    add("sso_connections", {"name": "okta", "issuer": "https://example.okta.com",
                            "client_id": "0oa1example", "client_secret": "sso-client-secret"})
    add("sso_logins", {"state": "state-1", "connection_id": made["sso_connections"].id,
                       "nonce": "n-1", "code_verifier": "v-1", "expires_at": NOW + 600},
        internal=True)
    add("scim_tokens", {"name": "okta", "token_hash": "ef" * 32}, internal=True)
    add("mfa_factors", {"user_id": user.id, "secret": "JBSWY3DPEHPK3PXP", "confirmed": True},
        internal=True)
    add("mfa_challenges", {"user_id": user.id, "token_hash": "12" * 32,
                           "expires_at": NOW + 300}, internal=True)
    # A kind that `trailgrep.auth.lockout` registers when it is imported. It is in the
    # table of kinds in a test run that imported `trailgrep.auth` (the whole suite) and
    # absent when the store tests run alone.
    from trailgrep.store import KINDS
    if "login_attempts" in KINDS:
        add("login_attempts", {"name_hash": "34" * 32, "failed_attempts": 1,
                               "locked_until": 0})
    return made
