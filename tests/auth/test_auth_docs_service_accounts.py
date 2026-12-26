"""What the administration pages say about service accounts, key hardening, the grant
ceiling and the rescue from a terminal is what the server does."""

import json
import os
import re

import auth_flowlib as flow
from auth_flowlib import Client

from trailgrep.auth.serviceaccounts import clean_scope
from trailgrep.query import parse
from trailgrep.store import parse_timestamp

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "docs", "site", "admin")


def read(page):
    with open(os.path.join(ADMIN, page), encoding="utf-8") as handle:
        return handle.read()


def json_blocks(page):
    found = re.findall(r"^```json\n(.*?)^```[ \t]*$", read(page), re.M | re.S)
    return [json.loads(body) for body in found]


def block_with(page, key, value=None):
    for body in json_blocks(page):
        probe = body.get("error", body)
        if key in probe and (value is None or probe[key] == value):
            return body
    raise AssertionError("%s has no JSON block with %s" % (page, key))


def manager(admin, member):
    made = admin.post("/v1/roles", {"name": "manager", "indexes": ["*"], "permissions": [
        "users:read", "users:manage", "keys:read", "keys:manage", "query:run",
        "indexes:read"]})
    assert made.status == 201, made.data()
    return member("mia@example.com", "manager")


def test_the_examples_on_the_service_accounts_page_are_what_the_server_answers(app, admin):
    page = "service-accounts.md"
    shown = block_with(page, "key_count")
    made = admin.post("/v1/service-accounts", {
        "name": shown["name"], "roles": shown["roles"],
        "description": shown["description"]})
    assert made.status == 201, made.data()
    real = made.json_body()
    assert list(real) == list(shown)                         # the same fields, in order
    for field in ("name", "description", "roles", "scope", "enabled", "created_by",
                  "version", "last_used_at", "last_used_from", "key_count", "permissions",
                  "data_scope"):
        assert real[field] == shown[field], field

    key_shown = block_with(page, "key")
    key = admin.post("/v1/service-accounts/%s/keys" % real["id"], {
        "name": key_shown["name"], "expires_in_days": 90,
        "allowed_cidrs": key_shown["allowed_cidrs"]})
    assert key.status == 201, key.data()
    key_real = key.json_body()
    assert list(key_real) == list(key_shown)
    for field in ("name", "roles", "owner", "created_by", "created_by_name",
                  "created_by_other", "created_by_note", "allowed_cidrs", "expired",
                  "service_account", "last_used_at", "last_used_from"):
        assert key_real[field] == key_shown[field], field
    for key in (key_real, key_shown):                        # ninety days, as asked
        assert parse_timestamp(key["expires_at"]) - parse_timestamp(key["created_at"]) \
            == 90 * 86400


def test_the_scope_example_is_a_valid_scope(app, admin):
    example = [body for body in json_blocks("service-accounts.md")
               if isinstance(body.get("scope"), dict)][0]
    assert clean_scope(example["scope"]) == example["scope"]
    parse(example["scope"]["restriction_filter"])
    made = admin.post("/v1/service-accounts", example)
    assert made.status == 201, made.data()
    assert made.json_body()["data_scope"]["restriction_filters"] == [
        example["scope"]["restriction_filter"]]
    assert made.json_body()["data_scope"]["indexes"][0] == "emea-*"
    assert made.json_body()["data_scope"]["masked_fields"] == ["user.email"]


def test_the_endpoint_table_is_the_routes_with_their_permissions(app):
    rows = re.findall(r"^\| `(GET|POST|PUT|DELETE) (/v1/service-accounts[^`]*)` \| `([a-z:]+)` \|",
                      read("service-accounts.md"), re.M)
    routes = {(route.method, route.pattern): route.permission
              for route in app.router.routes() if "/service-accounts" in route.pattern}
    assert len(rows) == len(routes) == 8
    for method, pattern, permission in rows:
        assert tuple(routes[(method, pattern)]) == (permission,), (method, pattern)


def test_the_refusals_on_the_pages_are_the_servers_words(app, admin, member):
    mia = manager(admin, member)
    refused = mia.post("/v1/service-accounts", {"name": "bot", "roles": ["admin"]})
    assert refused.status == 403
    assert refused.json_body() == block_with("service-accounts.md", "code",
                                             "grant_exceeds_own_rights")
    role = mia.post("/v1/roles", {"name": "all", "permissions": ["*"], "indexes": ["*"]})
    assert role.status == 403
    assert role.json_body() == block_with("roles-and-permissions.md", "code",
                                          "grant_exceeds_own_rights")
    # the table on that page: each row is a refusal that really happens
    assert mia.patch("/v1/users/%s" % mia.user_id, {"roles": ["admin"]}).status == 403
    assert mia.post("/v1/api-keys", {"name": "k", "user_id": admin.user_id}).status == 403
    assert mia.patch("/v1/users/%s" % admin.user_id,
                     {"password": "a brand new pass phrase"}).status == 403
    assert mia.post("/v1/users/%s/mfa/reset" % admin.user_id, {}).status == 403
    assert flow.error_code(mia.post("/v1/users/%s/mfa/reset" % admin.user_id, {})) \
        == "grant_exceeds_own_rights"

    made = admin.post("/v1/api-keys", block_with("api-keys.md", "allowed_cidrs"))
    assert made.status == 201, made.data()
    assert made.json_body()["allowed_cidrs"] == ["198.51.100.0/24", "2001:db8:12::/48"]
    outside = Client(app, key=made.json_body()["key"], ip="203.0.113.9").get("/v1/me")
    assert outside.status == 403
    assert outside.json_body() == block_with("api-keys.md", "code",
                                             "api_key_address_not_allowed")
    assert Client(app, key=made.json_body()["key"], ip="2001:db8:12::7").get(
        "/v1/me").status == 200


def test_the_pages_say_what_is_checked_and_what_is_not():
    accounts, keys, roles = (read("service-accounts.md"), read("api-keys.md"),
                             read("roles-and-permissions.md"))
    assert "## The shortest example" in accounts and accounts.rstrip().count("## Limits") == 1
    # the revoked parent key is covered now (the rule reads the maker kept on the key)
    assert "One case is not covered yet" not in accounts
    assert "after that other key is revoked" in " ".join(accounts.split())
    assert "hmac.compare_digest" in keys and "trust_proxy" in keys
    assert "Treat this permission as equal to full administration" in roles
    assert "equal to full administration" not in roles.split("`settings:write`")[0]
    sso = read("sso.md")
    for words in ("role_mappings", "require_verified_email", "modular exponentiation",
                  "The UserInfo endpoint is not used as a substitute"):
        assert words in sso, words
    lockout = read("authentication.md")
    assert "not in the memory of the server process" in lockout
    assert "A locked account also answers differently" not in lockout


# --- the rescue from a terminal -------------------------------------------------------------


def test_the_rescue_commands_on_the_authentication_page_work(tmp_path):
    import sys
    here = os.path.join(ROOT, "tests", "cli")
    if here not in sys.path:
        sys.path.append(here)
    from cli_testlib import Cli
    text = read("authentication.md")
    section = text.split("## When nobody can get in")[1].split("\n## ")[0]
    commands = re.findall(r"^```bash\n(.*?)^```", section, re.M | re.S)
    assert len(commands) == 2
    create = " ".join(commands[0].replace("\\\n", " ").split())
    assert create == ("printf '%s\\n' 'nine quiet lanterns drift' | trailgrep users create "
                      "rescue@example.com --admin --password-stdin --data-dir "
                      "/srv/trailgrep/data")
    assert " ".join(commands[1].split()) == \
        "trailgrep keys create --name rescue --role admin --data-dir /srv/trailgrep/data"

    cli = Cli(tmp_path)
    # an install where the only way in is single sign-on, and that is down
    app = flow.make_app(tmp_path, env=dict(cli.env))
    app.store.create("sso_connections", {
        "name": "okta", "issuer": "https://idp.example.com", "client_id": "trailgrep",
        "client_secret": "client-secret-with-at-least-32-bytes!!"})
    assert app.first_run is False                 # setup is closed: SSO could admit someone
    app.close()

    cli.ok("users", "create", "rescue@example.com", "--admin", "--password-stdin",
           stdin="nine quiet lanterns drift\n")
    made = cli.ok("keys", "create", "--name", "rescue", "--role", "admin", "--json").json()
    assert made["key"].startswith("tgk_")

    app = flow.make_app(tmp_path, env=dict(cli.env))
    try:
        rescued = Client(app)
        assert rescued.login("rescue@example.com", "nine quiet lanterns drift").status == 200
        assert "users:manage" in rescued.get("/v1/me").json_body()["permissions"]
        events = {event["action"]: event for event in flow.audit_events(app)
                  if event["action"] in ("user.create", "api_key.create")
                  and event["detail"].get("source") == "cli"}
        assert set(events) == {"user.create", "api_key.create"}
        assert all(event["actor"]["id"] == "system" for event in events.values())
        # password sign-in was turned off: the key turns it back on
        key = Client(app, key=made["key"])
        assert key.put("/v1/settings/auth", {"value": {"password_login": False}}).status == 200
        assert Client(app).login("rescue@example.com",
                                 "nine quiet lanterns drift").status == 401
        assert key.put("/v1/settings/auth", {"value": {"password_login": True}}).status == 200
        assert Client(app).login("rescue@example.com",
                                 "nine quiet lanterns drift").status == 200
    finally:
        app.close()
