"""Capture what the administration API really answers, for the web page tests.

    /usr/bin/python3 tests/web/payloads/settings/capture.py

Builds the server's own app (`trailgrep.server.App`, which offers what
`trailgrep.api.testing.FakeApp` offers plus sign-in, `/v1/me` and the audit log) on a
temporary store and the fake engine, loads every service and route module, signs in
through `App.handle` like a browser and saves each answer next to this file. Nothing
opens a socket; alert destinations send through a fake transport.

Two files are not answers of a route, because the server has no route for them yet.
They are built here from the functions such a route would call and are marked
`"_handwritten": true`:

    sink_types.json    trailgrep.sinks.base.sink_schemas()
    sink_preview.json  trailgrep.sinks.preview.render_preview()
"""

import calendar
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.engine.fake import FakeEngine  # noqa: E402
from trailgrep.server import App  # noqa: E402

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
PASSWORD = "walnut-tram-Signal-88"
ADMIN = "root@example.com"
PRICES = {"currency": "USD", "rates": [
    {"profile": "full", "retention": "30d", "rate_per_gb": "0.30"},
    {"profile": "full", "retention": "90d", "rate_per_gb": "0.40"},
    {"profile": "full", "retention": "1y", "rate_per_gb": "0.60"},
    {"profile": "lean", "retention": "30d", "rate_per_gb": "0.18"},
    {"profile": "lean", "retention": "90d", "rate_per_gb": "0.24"},
    {"profile": "lean", "retention": "1y", "rate_per_gb": "0.36"},
    {"profile": "compact", "retention": "30d", "rate_per_gb": "0.12"},
    {"profile": "compact", "retention": "90d", "rate_per_gb": "0.16"},
    {"profile": "compact", "retention": "1y", "rate_per_gb": "0.25"}]}


def _testlib():
    """`Client` and `Clock` of tests/server/server_testlib.py: a browser's cookies and
    CSRF header over `App.handle`."""
    path = os.path.join(ROOT, "tests", "server", "server_testlib.py")
    spec = importlib.util.spec_from_file_location("trailgrep_server_testlib", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LIB = _testlib()


class SinkTransport(object):
    """Answers every delivery: 200, except for an address that holds `refused`."""

    def __init__(self):
        self.requests = []

    def __call__(self, request, *args, **kwargs):
        from trailgrep.sinks.transport import Response
        self.requests.append(request)
        if "refused" in request.url:
            return Response(403, {}, b'{"error":"invalid_token"}')
        return Response(200, {}, b"ok")


class Capture(object):
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="trailgrep-capture-settings-")
        self.clock = LIB.Clock(NOW)
        self.engine = FakeEngine()
        self.logs = []
        self.app = App({"data_dir": os.path.join(self.tmp, "data"),
                        "public_url": "https://trailgrep.example.com"},
                       engine=self.engine, clock=self.clock, log=self.logs.append,
                       auth_overrides={"password_iterations": 1000},
                       env={"TRAILGREP_SECRET_KEY": LIB.SECRET_KEY})
        self.written = []

    def save(self, name, response, expect=None):
        payload = response.json_body()
        if expect is not None and response.status != expect:
            raise SystemExit("%s: expected HTTP %s, got %s: %s\n%s" % (
                name, expect, response.status, json.dumps(payload)[:600],
                "\n".join(self.logs[-5:])))
        if response.status >= 400:
            payload = {"status": response.status, "body": payload}
        return self.write(name, payload)

    def write(self, name, payload):
        text = json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False)
        text = text.replace(self.tmp, "/var/lib/trailgrep")
        with open(os.path.join(HERE, name + ".json"), "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        self.written.append(name)
        return payload


def stamp(seconds_ago):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def seed_engine(c):
    """Three indexes with events, so the index list, the usage and health have data."""
    trail = [{"_time": stamp(60 * n), "_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
              "sourceIPAddress": "198.51.100.%d" % (10 + n),
              "userIdentity": {"userName": "user%d" % n}} for n in range(1, 9)]
    okta = [{"_time": stamp(90 * n), "_type": "okta:system", "eventType": "user.session.start",
             "actor": {"alternateId": "u%d@example.com" % n}} for n in range(1, 5)]
    flow = [{"_time": stamp(30 * n), "_type": "aws:vpcflow", "srcaddr": "198.51.100.7",
             "dstaddr": "203.0.113.9", "action": "ACCEPT"} for n in range(1, 7)]
    for name, profile, events in (("aws-cloudtrail", "full", trail), ("okta-system", "full", okta),
                                  ("aws-vpcflow", "lean", flow)):
        try:
            c.engine.create_index(name, profile=profile)
        except TypeError:
            c.engine.create_index(name)
        c.engine.add(name, events)


def capture_identity(c):
    """Sign-in, users, roles, permissions, keys; `me` for every built-in role."""
    admin = LIB.Client(c.app)
    c.save("auth_status_first_run", admin.get("/v1/auth/status"), 200)
    made = admin.setup(ADMIN, PASSWORD, name="Root Example", workspace="Example Corp")
    assert made.status == 201, made.data()
    c.save("me_admin", admin.get("/v1/me"), 200)
    c.save("permissions", admin.get("/v1/permissions"), 200)
    c.save("roles_builtin", admin.get("/v1/roles"), 200)

    # A custom role with a data scope.
    role = {"name": "contractor", "description": "Outside responders: cloud audit logs only.",
            "permissions": ["query:run", "alerts:read", "cases:read", "entities:read"],
            "data_scope": {"indexes": ["aws-*"],
                           "restriction_filter": "cloud.account.id=111122223333",
                           "masked_fields": ["userIdentity.accessKeyId", "*.email"]}}
    c.save("role_create", admin.post("/v1/roles", role), 201)
    c.save("role", admin.get("/v1/roles/contractor"), 200)
    c.save("role_builtin", admin.get("/v1/roles/analyst"), 200)
    c.save("role_update", admin.put("/v1/roles/contractor", dict(
        role, permissions=role["permissions"] + ["dashboards:read"])), 200)
    c.save("error_role_builtin", admin.put("/v1/roles/analyst", {"permissions": ["*"]}), 409)
    c.save("error_role_permission", admin.post("/v1/roles", {
        "name": "broken", "permissions": ["query:fly"]}))
    c.save("error_role_filter", admin.post("/v1/roles", {
        "name": "broken", "permissions": ["query:run"], "indexes": ["*"],
        "restriction_filter": "team=(("}))
    c.save("error_role_name", admin.post("/v1/roles", {"permissions": ["query:run"]}))
    c.save("error_role_duplicate", admin.post("/v1/roles", role))

    # Users: one per built-in role, one invited, one custom.
    clients = {"admin": admin}
    people = (("analyst", "ann@example.com", "Ann Analyst"),
              ("detection_engineer", "dee@example.com", "Dee Engineer"),
              ("reader", "rae@example.com", "Rae Reader"),
              ("ingest", "ingest@example.com", "Ingest Only"),
              ("agent", "agent@example.com", "Triage Agent"),
              ("contractor", "con@example.com", "Con Tractor"))
    for role_name, username, name in people:
        created = admin.post("/v1/users", {"username": username, "password": PASSWORD,
                                           "roles": [role_name], "name": name})
        assert created.status == 201, created.data()
        if role_name == "analyst":
            c.write("user_create", created.json_body())
        client = LIB.Client(c.app)
        assert client.login(username).status == 200
        client.user_id = created.json_body()["id"]
        clients[role_name] = client
        c.save("me_%s" % role_name, client.get("/v1/me"), 200)
    c.save("user_invite", admin.post("/v1/users", {
        "username": "new@example.com", "email": "new@example.com", "roles": ["reader"]}), 201)
    c.save("users", admin.get("/v1/users"), 200)
    ann = clients["analyst"].user_id
    c.save("user_update", admin.patch("/v1/users/%s" % ann, {"roles": ["analyst", "reader"]}),
           200)
    c.save("user_deactivate", admin.patch("/v1/users/%s" % clients["reader"].user_id,
                                          {"active": False}), 200)
    c.save("user_activate", admin.patch("/v1/users/%s" % clients["reader"].user_id,
                                        {"active": True}), 200)
    me_id = admin.get("/v1/me").json_body()["user"]["id"]
    c.save("error_user_self", admin.patch("/v1/users/%s" % me_id, {"active": False}), 409)
    c.save("error_user_last_admin", admin.patch("/v1/users/%s" % me_id,
                                                {"roles": ["reader"]}), 409)
    c.save("error_user_duplicate", admin.post("/v1/users", {
        "username": "ann@example.com", "password": PASSWORD}), 409)
    c.save("error_user_role", admin.post("/v1/users", {
        "username": "x@example.com", "roles": ["nope"]}), 400)
    c.save("error_user_password", admin.post("/v1/users", {
        "username": "x@example.com", "password": "abc"}), 400)
    c.save("error_user_username", admin.post("/v1/users", {"password": PASSWORD}), 400)
    c.save("error_role_in_use", admin.delete("/v1/roles/contractor"), 409)
    c.save("error_forbidden", clients["analyst"].get("/v1/users"), 403)
    c.save("roles", admin.get("/v1/roles"), 200)

    # API keys: the key is in the answer to the create and nowhere after it.
    c.save("api_key_create", admin.post("/v1/api-keys", {
        "name": "CI rule sync", "expires_in_days": 90}), 201)
    c.save("api_key_create_agent", admin.post("/v1/api-keys", {
        "name": "Assistant", "roles": ["agent"], "user_id": clients["agent"].user_id}), 201)
    c.save("error_api_key_roles_not_held", admin.post("/v1/api-keys", {
        "name": "CI rule sync", "roles": ["detection_engineer"]}), 400)
    own = clients["analyst"].post("/v1/api-keys", {"name": "Ann's notebook"})
    c.save("api_key_create_own", own)
    c.save("api_keys", admin.get("/v1/api-keys"), 200)
    c.save("api_keys_own", clients["analyst"].get("/v1/api-keys"))
    # Deactivating the reader ended that session; sign in again before asking as them.
    assert clients["reader"].login("rae@example.com").status == 200
    c.save("api_keys_reader", clients["reader"].get("/v1/api-keys"))
    c.save("error_api_key_name", admin.post("/v1/api-keys", {"name": " "}), 400)
    c.save("error_api_key_role", admin.post("/v1/api-keys", {"name": "x", "roles": ["nope"]}))
    # Anyone may make a key for themselves; a key for someone else needs keys:manage.
    c.save("api_key_create_reader_own", clients["reader"].post(
        "/v1/api-keys", {"name": "Rae's script"}), 201)
    c.save("error_api_key_forbidden", clients["reader"].post(
        "/v1/api-keys", {"name": "x", "user_id": clients["analyst"].user_id}), 403)
    key_id = admin.get("/v1/api-keys").json_body()["items"][0]["id"]
    c.save("api_key_delete", admin.delete("/v1/api-keys/%s" % key_id), 200)
    return clients


def capture_sso(c, admin):
    c.save("sso_connections_empty", admin.get("/v1/sso-connections"), 200)
    body = {"name": "Okta", "type": "oidc", "issuer": "https://example.okta.com",
            "client_id": "0oa1example", "client_secret": "sso-client-secret-value",
            "scopes": ["openid", "email", "profile", "groups"],
            "allowed_domains": ["example.com"], "default_roles": ["reader"],
            "groups_claim": "groups",
            "group_role_map": {"security": ["analyst"], "detection": ["detection_engineer"]},
            "jit": True, "enabled": True}
    made = c.save("sso_create", admin.post("/v1/sso-connections", body), 201)
    c.save("sso_connections", admin.get("/v1/sso-connections"), 200)
    c.save("sso_update", admin.put("/v1/sso-connections/%s" % made["id"], dict(
        body, client_secret=None, default_roles=["analyst"], version=made["version"])))
    c.save("error_sso_issuer", admin.post("/v1/sso-connections", dict(
        body, name="Bad", issuer="http://example.okta.com")))
    c.save("error_sso_saml", admin.post("/v1/sso-connections", dict(
        body, name="Saml", type="saml")))
    c.save("error_sso_client_id", admin.post("/v1/sso-connections", {
        "name": "Entra", "issuer": "https://login.example.com"}))
    c.save("auth_status", admin.get("/v1/auth/status"), 200)
    c.save("scim_tokens_empty", admin.get("/v1/scim-tokens"), 200)
    token = c.save("scim_token_create", admin.post("/v1/scim-tokens", {
        "name": "Okta provisioning", "expires_in_days": 365}), 201)
    c.save("scim_tokens", admin.get("/v1/scim-tokens"), 200)
    c.save("error_scim_token_name", admin.post("/v1/scim-tokens", {}), 400)
    c.save("scim_token_delete", admin.delete("/v1/scim-tokens/%s" % token["id"]), 200)


def capture_sinks(c, admin):
    from trailgrep.sinks.base import sink_schemas
    from trailgrep.sinks.preview import render_preview
    detect = c.app.services.get("detect")
    transport = SinkTransport()
    if detect is not None:
        detect.sinks.transport = transport
        detect.sinks.sleep = lambda seconds: None
    c.write("sink_types", {"_handwritten": True, "items": sink_schemas(), "next": None})
    rule = {"id": "root-console-login", "name": "Root console login", "severity": "high"}
    c.write("sink_preview", dict(render_preview(rule, None, "slack"), _handwritten=True))
    c.write("sink_preview_webhook", dict(render_preview(rule, None, "webhook"),
                                         _handwritten=True))
    c.save("sinks_empty", admin.get("/v1/sinks"), 200)
    slack = c.save("sink_create", admin.post("/v1/sinks", {
        "name": "Security alerts", "type": "slack", "min_severity": "medium",
        "config": {"webhook_url": "https://hooks.slack.example.com/services/T000/B000/XXXX",
                   "mention": ["here"], "mention_min_severity": "critical"}}), 201)
    hook = c.save("sink_create_webhook", admin.post("/v1/sinks", {
        "name": "SOAR intake", "type": "webhook", "include_tags": ["attack.*"],
        "config": {"url": "https://soar.example.com/refused/intake",
                   "hmac_secret": "hmac-secret-value"}}), 201)
    c.save("sink_test", admin.post("/v1/sinks/%s/test" % slack["id"]), 200)
    c.save("sink_test_failed", admin.post("/v1/sinks/%s/test" % hook["id"]), 200)
    c.save("sinks", admin.get("/v1/sinks"), 200)
    c.save("sink", admin.get("/v1/sinks/%s" % slack["id"]), 200)
    c.save("sink_update", admin.put("/v1/sinks/%s" % slack["id"], {
        "name": "Security alerts", "type": "slack", "min_severity": "high",
        "config": dict(slack["config"], mention=["channel"])}), 200)
    c.save("error_sink_config", admin.post("/v1/sinks", {
        "name": "Pager", "type": "pagerduty", "config": {}}))
    c.save("error_sink_url", admin.post("/v1/sinks", {
        "name": "Hook", "type": "webhook", "config": {"url": "http://127.0.0.1/x"}}))
    c.save("error_sink_type", admin.post("/v1/sinks", {
        "name": "Fax", "type": "fax", "config": {}}))
    c.save("error_sink_name", admin.post("/v1/sinks", {
        "type": "teams", "config": {"webhook_url": "https://teams.example.com/hook"}}))
    c.save("sink_delete", admin.delete("/v1/sinks/%s" % hook["id"]), 200)


def capture_system(c, clients):
    admin = clients["admin"]
    c.save("indexes", admin.get("/v1/indexes"), 200)
    c.save("indexes_contractor", clients["contractor"].get("/v1/indexes"))
    c.save("index_create", admin.post("/v1/indexes", {
        "name": "dns-resolver", "profile": "compact", "retention_days": 365,
        "description": "Resolver query logs, kept a year for look-ups."}), 201)
    c.save("index_update", admin.patch("/v1/indexes/aws-cloudtrail", {
        "retention_days": 90, "description": "Cloud audit trail."}), 200)
    c.save("index_update_vpcflow", admin.patch("/v1/indexes/aws-vpcflow",
                                              {"retention_days": 30}), 200)
    c.save("index_update_okta", admin.patch("/v1/indexes/okta-system",
                                           {"retention_days": 365}), 200)
    c.save("error_index_name", admin.post("/v1/indexes", {"name": "AWS Logs"}), 400)
    c.save("error_index_profile", admin.post("/v1/indexes", {
        "name": "proxy", "profile": "tiny"}), 400)
    c.save("error_index_exists", admin.post("/v1/indexes", {"name": "aws-cloudtrail"}), 409)
    c.save("error_index_retention", admin.patch("/v1/indexes/aws-cloudtrail",
                                               {"retention_days": 0}), 400)
    c.save("error_index_profile_change", admin.patch("/v1/indexes/aws-cloudtrail",
                                                    {"profile": "lean"}), 400)
    c.save("error_index_builtin", admin.delete("/v1/indexes/_audit"))
    c.save("index_delete", admin.delete("/v1/indexes/dns-resolver"), 200)
    c.save("indexes_after", admin.get("/v1/indexes"), 200)

    # Usage: a price table, then three weeks of metered ingest.
    c.save("usage_unpriced", admin.get("/v1/usage"), 200)
    c.save("setting_pricing", admin.put("/v1/settings/pricing", {"value": PRICES}), 200)
    volumes = (("aws-cloudtrail", "aws:cloudtrail", 2.1), ("okta-system", "okta:system", 0.3),
               ("aws-vpcflow", "aws:vpcflow", 6.4))
    for day in range(23, -1, -1):
        c.clock.now = NOW - day * 86400
        for index, source_type, gb in volumes:
            amount = int(gb * 1e9 * (0.8 + 0.02 * ((day * 7) % 11)))
            c.app.record_usage("bytes_ingested", amount, index=index, source_type=source_type)
            c.app.record_usage("events_ingested", amount // 900, index=index,
                               source_type=source_type)
    c.clock.now = NOW
    flush = getattr(c.app, "flush_usage", None)
    if callable(flush):
        flush()
    c.save("usage", admin.get("/v1/usage"), 200)
    c.save("usage_by_index", admin.get("/v1/usage?by=index"), 200)
    c.save("usage_month", admin.get("/v1/usage?start=2026-12-01&end=2026-12-24&by=day"), 200)
    c.save("usage_estimate", admin.get("/v1/usage/estimate"))
    c.save("usage_summary", admin.get("/v1/usage/summary?by=index"))
    c.save("error_usage_range", admin.get("/v1/usage?start=2026-12-24&end=2026-12-01"), 400)

    # The audit log: everything above was recorded.
    c.save("audit", admin.get("/v1/audit?limit=40"))
    c.save("audit_denied", admin.get("/v1/audit?outcome=denied&limit=20"))
    c.save("audit_action", admin.get("/v1/audit?action=role.*&limit=20"))
    c.save("audit_empty", admin.get("/v1/audit?actor=nobody@example.com"))
    c.save("error_audit_range", admin.get("/v1/audit?start=tomorrowish"))
    c.save("error_audit_forbidden", clients["analyst"].get("/v1/audit"), 403)

    # Health.
    c.save("health", admin.get("/v1/health?refresh=true"), 200)
    for part in ("sources", "rules", "sinks", "engine", "storage", "ingest"):
        c.save("health_%s" % part, admin.get("/v1/health/%s" % part), 200)
    c.save("health_history", admin.get("/v1/health/history"), 200)
    c.save("status", admin.get("/v1/status"))

    # AI and MCP.
    c.save("agent_status", admin.get("/v1/agent/status"), 200)
    c.save("agent_runs", admin.get("/v1/agent/runs"))
    c.save("error_mcp_session", admin.post("/mcp", {"jsonrpc": "2.0", "id": 1,
                                                    "method": "tools/list"}))
    c.save("settings", admin.get("/v1/settings"), 200)
    c.save("sessions", admin.get("/v1/sessions"), 200)


def main():
    c = Capture()
    seed_engine(c)
    clients = capture_identity(c)
    capture_sso(c, clients["admin"])
    capture_sinks(c, clients["admin"])
    capture_system(c, clients)
    c.app.close()
    print("wrote %d files to %s" % (len(c.written), HERE))


if __name__ == "__main__":
    main()
