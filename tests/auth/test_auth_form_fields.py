"""What the web forms and the Users page need from the answers: a refusal that is about
one field of the request names it in `field`, and the list of users says who has
two-step sign-in on, to those who may manage users and to nobody else. Through the whole
server (`App.handle`); nothing opens a socket."""

import json
import os
import re

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client, error_code, error_message

from trailgrep.auth.errors import WeakPassword
from trailgrep.auth.firstrun import SetupRefused
from trailgrep.auth.permissions import BUILTIN_ROLES

KEY = "tgk_" + "cd" * 16
WRONG = "tgk_" + "11" * 16
OWNER = "owner@example.com"
MARI = "mari@example.com"
OFF = {"enabled": False, "methods": [], "enrolled_at": None}
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(name):
    with open(os.path.join(ROOT, "docs", "site", "admin", name), encoding="utf-8") as handle:
        return handle.read()


def field(response):
    return (response.json_body() or {}).get("error", {}).get("field")


def install(tmp_path, clock, env=None, **options):
    variables = {"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}
    variables.update(env or {})
    return flow.make_app(tmp_path, clock=clock, env=variables, **options)


@pytest.fixture
def keyed(tmp_path, clock):
    """A new install started with an admin API key: only its service account exists."""
    made = install(tmp_path, clock, {"TRAILGREP_ADMIN_API_KEY": KEY})
    yield made
    made.close()


def claim(app, **more):
    body = dict({"username": OWNER, "password": PASSWORD}, **more)
    return Client(app).post("/v1/auth/setup", body)


# --- 1. a refusal names the field it is about ----------------------------------------------------


def test_the_setup_refusals_about_the_key_name_the_bootstrap_key_field(keyed):
    missing = claim(keyed)
    assert missing.status == 403 and error_code(missing) == "bootstrap_key_required"
    assert field(missing) == "bootstrap_key"
    wrong = claim(keyed, bootstrap_key=WRONG)
    assert wrong.status == 403 and error_code(wrong) == "bootstrap_key_invalid"
    assert field(wrong) == "bootstrap_key"
    # the same when the wrong key came in the header: it is still that field of the form
    header = Client(keyed).post("/v1/auth/setup", {"username": OWNER, "password": PASSWORD},
                                headers={"Authorization": "Bearer " + WRONG})
    assert error_code(header) == "bootstrap_key_invalid" and field(header) == "bootstrap_key"
    assert WRONG not in json.dumps(wrong.json_body()) and keyed.first_run is True


def test_a_weak_password_and_a_taken_name_at_setup_name_their_fields(keyed):
    weak = claim(keyed, bootstrap_key=KEY, password="short")
    assert weak.status == 400 and error_code(weak) == "weak_password"
    assert field(weak) == "password" and "short" not in json.dumps(weak.json_body())
    taken = claim(keyed, bootstrap_key=KEY, username="admin")
    assert taken.status == 409 and error_code(taken) == "username_taken"
    assert field(taken) == "username"
    assert keyed.first_run is True and keyed.store.count("users") == 1
    assert claim(keyed, bootstrap_key=KEY).status == 201


def test_a_refusal_that_is_about_no_field_carries_none(tmp_path, clock, keyed):
    app = install(tmp_path / "open", clock, config={"listen": "0.0.0.0:8280"})
    try:
        elsewhere = claim(app)
        assert elsewhere.status == 403 and error_code(elsewhere) == "setup_not_local"
        assert "field" not in elsewhere.json_body()["error"]
    finally:
        app.close()
    assert claim(keyed, bootstrap_key=KEY).status == 201
    done = claim(keyed, bootstrap_key=KEY)
    assert done.status == 409 and error_code(done) == "setup_done"
    assert "field" not in done.json_body()["error"]


def test_a_weak_password_names_the_field_wherever_it_is_sent(app, admin):
    created = admin.post("/v1/users", {"username": MARI, "password": "short",
                                       "roles": ["analyst"]})
    assert created.status == 400 and error_code(created) == "weak_password"
    assert field(created) == "password"
    ident = flow.new_user(admin, MARI, "analyst")
    reset = admin.patch("/v1/users/%s" % ident, {"password": "short"})
    assert reset.status == 400 and error_code(reset) == "weak_password"
    assert field(reset) == "password"
    # someone who changes their own password sends it as `new_password`
    mari = Client(app)
    assert mari.login(MARI).status == 200
    changed = mari.post("/v1/auth/password", {"current_password": PASSWORD,
                                              "new_password": "short"})
    assert changed.status == 400 and error_code(changed) == "weak_password"
    assert field(changed) == "new_password"
    assert "at least" in error_message(changed)          # the message still says what to fix
    assert Client(app).login(MARI).status == 200         # and nothing changed


def test_the_error_classes_say_which_field():
    assert WeakPassword("too short").to_dict() == {
        "error": {"code": "weak_password", "message": "too short", "field": "password"}}
    assert WeakPassword("too short", "new_password").to_dict()["error"]["field"] \
        == "new_password"
    for code, expected in (("bootstrap_key_required", "bootstrap_key"),
                           ("bootstrap_key_invalid", "bootstrap_key"),
                           ("setup_not_local", None)):
        error = SetupRefused("no", code, "why").to_dict()["error"]
        assert error.get("field") == expected and error["code"] == code
        assert "reason" not in error


def test_the_pages_show_the_field_as_the_server_sends_it(keyed):
    def block(page, code):
        for text in re.findall(r"```json\n(.*?)```", read(page), re.S):
            found = json.loads(text)
            if isinstance(found.get("error"), dict) and found["error"].get("code") == code:
                return found
        raise AssertionError("%s prints no %s" % (page, code))

    assert claim(keyed).json_body() == block("authentication.md", "bootstrap_key_required")
    shown = block("mfa.md", "weak_password")["error"]
    answer = claim(keyed, bootstrap_key=KEY, password="short1234").json_body()["error"]
    assert shown == answer


# --- 2. who has two-step sign-in on ----------------------------------------------------------


def users(client, query=""):
    answer = client.get("/v1/users" + query)
    assert answer.status == 200, answer.data()
    return answer.json_body()


def by_name(client, query=""):
    return {item["username"]: item for item in users(client, query)["items"]}


def test_the_user_list_says_who_has_two_step_sign_in_on(app, admin, member):
    mari = member(MARI, "analyst")
    assert by_name(admin)[MARI]["mfa"] == OFF
    # a set-up that was started and never confirmed is not two-step sign-in
    begun = mari.post("/v1/auth/mfa/enroll", {"password": PASSWORD})
    assert begun.status == 200
    assert by_name(admin)[MARI]["mfa"] == OFF
    secret, codes = flow.enroll(app, mari)
    own = mari.get("/v1/auth/mfa")
    assert own.status == 200, own.data()
    shown = by_name(admin)[MARI]["mfa"]
    assert shown == {"enabled": True, "methods": ["totp"],
                     "enrolled_at": own.json_body()["confirmed_at"]}
    assert shown["enrolled_at"].startswith("2026-12-20T12:00:00")     # the test clock
    # one user: the same
    one = admin.get("/v1/users/%s" % mari.user_id).json_body()
    assert one["mfa"] == shown
    # the administrator has not set it up
    assert by_name(admin)[flow.ADMIN]["mfa"] == OFF
    # nothing secret is in the answer
    text = json.dumps(users(admin)) + json.dumps(one)
    assert secret not in text and not [code for code in codes if code in text]
    assert sorted(shown) == ["enabled", "enrolled_at", "methods"]
    # a reset by an administrator turns it off again
    reset = admin.post("/v1/users/%s/mfa/reset" % mari.user_id, {"reason": "lost phone"})
    assert reset.status in (200, 204), reset.data()
    assert by_name(admin)[MARI]["mfa"] == OFF


def test_only_those_who_may_manage_users_see_it(app, admin, member):
    mari = member(MARI, "analyst")
    flow.enroll(app, mari)
    # detection_engineer reads users and cannot manage them
    reader = member("dee@example.com", "detection_engineer")
    assert "users:read" in BUILTIN_ROLES["detection_engineer"]["permissions"]
    listed = by_name(reader)
    assert MARI in listed and all("mfa" not in item for item in listed.values())
    assert "mfa" not in reader.get("/v1/users/%s" % mari.user_id).json_body()
    assert "totp" not in json.dumps(users(reader))
    # an analyst cannot read the list at all
    assert mari.get("/v1/users").status == 403
    # a custom role with users:manage sees it, and so does a key that carries it
    made = admin.post("/v1/roles", {"name": "people-admin",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    helper = member("hal@example.com", "people-admin")
    assert by_name(helper)[MARI]["mfa"]["enabled"] is True
    key = admin.post("/v1/api-keys", {"name": "inventory"})
    assert key.status == 201, key.data()
    assert by_name(Client(app, key=key.json_body()["key"]))[MARI]["mfa"]["enabled"] is True


def test_the_answers_to_creating_and_changing_a_user_carry_it_too(app, admin):
    created = admin.post("/v1/users", {"username": MARI, "password": PASSWORD,
                                       "roles": ["analyst"]})
    assert created.status == 201 and created.json_body()["mfa"] == OFF
    changed = admin.patch("/v1/users/%s" % created.json_body()["id"], {"name": "Mari"})
    assert changed.status == 200 and changed.json_body()["mfa"] == OFF


def test_service_accounts_are_in_the_list_and_can_be_left_out(app, admin, member):
    member(MARI, "analyst")
    bot = admin.post("/v1/service-accounts", {"name": "shipper", "roles": ["ingest"]})
    assert bot.status == 201, bot.data()
    everyone = by_name(admin)
    assert everyone["shipper"]["type"] == "service" and everyone["shipper"]["mfa"] == OFF
    people, robots = users(admin, "?type=human"), users(admin, "?type=service")
    assert sorted(item["username"] for item in people["items"]) == sorted([flow.ADMIN, MARI])
    assert [item["username"] for item in robots["items"]] == ["shipper"]
    assert people["total"] == 2 and robots["total"] == 1
    assert people["total"] + robots["total"] == users(admin)["total"]
    assert all("mfa" in item for item in people["items"] + robots["items"])
    # pages work with the filter
    first = users(admin, "?type=human&limit=1")
    assert len(first["items"]) == 1 and first["next"] and first["total"] == 2
    second = users(admin, "?type=human&limit=1&cursor=%s" % first["next"])
    assert [item["username"] for item in first["items"] + second["items"]] \
        == [flow.ADMIN, MARI] and second["next"] is None
    wrong = admin.get("/v1/users?type=robot")
    assert wrong.status == 400 and field(wrong) == "type"


def test_every_way_to_make_an_account_gives_it_a_type(app, admin, auth):
    # `?type=human` reads the stored type, so no account may be without one
    flow.new_user(admin, MARI, "analyst")
    admin.post("/v1/service-accounts", {"name": "shipper", "roles": ["ingest"]})
    app.auth.create_user("sso-person@example.com", roles=["reader"], source="sso")
    app.auth.create_user("scim-person@example.com", roles=["reader"], source="scim")
    kinds = [record.body.get("type") for record in app.store.list_all("users")]
    assert sorted(kinds) == ["human", "human", "human", "human", "service"]
    assert users(admin, "?type=human")["total"] == 4


def test_the_states_of_many_users_come_from_one_read_of_the_public_part(auth, store):
    names = ["u%03d@example.com" % number for number in range(3)]
    made = [auth.create_user(name, "correct horse battery staple", roles=["reader"])
            for name in names]
    found = auth.mfa.states([record.id for record in made] + ["usr_nobody", None, ""])
    assert found == dict({record.id: OFF for record in made}, usr_nobody=OFF)
    assert auth.mfa.states([]) == {}


def test_the_mfa_page_prints_what_the_list_carries(app, admin, member):
    mari = member(MARI, "analyst")
    flow.enroll(app, mari)
    shown = None
    for text in re.findall(r"```json\n(.*?)```", read("mfa.md"), re.S):
        found = json.loads(text)
        if isinstance(found.get("mfa"), dict):
            shown = found
    assert shown is not None, "mfa.md prints no `mfa` object"
    assert shown == {"mfa": by_name(admin)[MARI]["mfa"]}
    flat = " ".join(read("mfa.md").split())
    assert "A caller with `users:read` alone gets the same list without `mfa`" in flat
    assert "`GET /v1/users?type=human` lists people only" in flat
    # and what the page says such a caller can still learn is true
    reader = member("dee@example.com", "detection_engineer")
    one = reader.get("/v1/users/%s/sessions" % mari.user_id)
    assert one.status == 200 and one.json_body()["mfa"]["enabled"] is True
    assert "`GET /v1/users/{id}/sessions` says whether two-step sign-in is on" in flat


# --- 3. who may place legal holds and delete events ------------------------------------------

HOLD_AND_DELETE = ("indexes:hold", "events:delete")
RECORDS_MANAGER = ["indexes:hold", "events:delete", "indexes:read", "query:run"]
HOLD = "/v1/indexes/main/legal-hold"
DELETIONS = "/v1/indexes/main/deletions"


@pytest.fixture
def records(tmp_path):
    """The whole server with the index and lifecycle routes on the fake engine. The index
    `main` has six events: user0, user2 and user4 of team a, the others of team b."""
    made = flow.make_app(
        tmp_path, route_modules=("core", "auth", "admin", "query", "indexes", "lifecycle"),
        service_modules=("trailgrep.queryapi.service", "trailgrep.lifecycle.service"))
    yield made
    running = made.services.get("queryapi")
    if running is not None:
        running.stop()
    made.close()


def with_role(app, admin, username, permissions, **more):
    role = dict({"name": "role-" + username.split("@")[0], "permissions": permissions,
                 "indexes": ["main"]}, **more)
    made = admin.post("/v1/roles", role)
    assert made.status == 201, made.data()
    flow.new_user(admin, username, role["name"])
    client = Client(app)
    assert client.login(username).status == 200
    return client


def delete(client, query, **more):
    return client.post(DELETIONS, dict({"query": query}, **more))


def test_among_the_built_in_roles_only_admin_may_hold_and_delete(auth):
    for name in sorted(BUILTIN_ROLES):
        auth.create_user("%s@example.com" % name, "correct horse battery staple", roles=[name])
        principal = auth.login("%s@example.com" % name, "correct horse battery staple")[1]
        held = [permission for permission in HOLD_AND_DELETE
                if auth.access.allowed(principal, permission)]
        assert held == (list(HOLD_AND_DELETE) if name == "admin" else []), name
    assert BUILTIN_ROLES["admin"]["permissions"] == ["*"]


def test_the_records_manager_role_of_the_roles_page_can_hold_and_delete(records):
    admin = Client(records)
    assert admin.setup().status == 201
    rita = with_role(records, admin, "rita@example.com", RECORDS_MANAGER)
    placed = rita.post(HOLD, {"reason": "matter 12"})
    assert placed.status == 200 and placed.json_body()["legal_hold"]["on"] is True
    assert rita.get("/v1/indexes").status == 200                    # indexes:read
    released = rita.send("DELETE", HOLD, {"reason": "matter 12 closed"})
    assert released.status == 200 and released.json_body()["legal_hold"]["on"] is False
    preview = delete(rita, "team=b", dry_run=True)
    assert preview.status == 200 and preview.json_body()["count"] == 3
    done = delete(rita, "team=b", reason="erasure request 7", confirm=3)
    assert done.status == 201 and done.json_body()["count"] == 3
    # an analyst, like every built-in role but admin, may do neither
    ann = Client(records)
    flow.new_user(admin, "ann@example.com", "analyst")
    assert ann.login("ann@example.com").status == 200
    assert ann.post(HOLD, {"reason": "x"}).status == 403
    assert delete(ann, "team=a", dry_run=True).status == 403


def test_a_deletion_also_needs_to_search_and_to_see_what_it_removes(records):
    admin = Client(records)
    assert admin.setup().status == 201
    # the same role without query:run: holds work, a deletion does not
    nell = with_role(records, admin, "nell@example.com",
                     ["indexes:hold", "events:delete", "indexes:read"])
    assert nell.post(HOLD, {"reason": "matter 12"}).status == 200
    assert nell.send("DELETE", HOLD, {"reason": "closed"}).status == 200
    for body in ({"dry_run": True}, {"reason": "x", "confirm": 3}):
        refused = delete(nell, "team=b", **body)
        assert refused.status == 403 and "cannot read the index" in error_message(refused)
    # deleting events needs sight of the whole index. A restriction filter hides a part
    # of it, so the caller is refused whatever the filter of the deletion matches: a
    # refusal only where a hidden event matched told the caller that such events exist
    tess = with_role(records, admin, "tess@example.com", RECORDS_MANAGER,
                     restriction_filter="team=a")
    answers = [delete(tess, "team=b", reason="x", confirm=3),
               delete(tess, "user.name=user0 or user.name=user1", dry_run=True),
               delete(tess, "user.name=user0", dry_run=True)]
    for answer in answers:
        assert answer.status == 403, answer.status
        assert "only a part of the index" in error_message(answer)
        # and it gives no number: nothing is counted for this caller
        assert not any(char.isdigit() for char in error_message(answer))
    assert len({error_message(answer) for answer in answers}) == 1
    # an index outside the role's indexes: neither a hold nor a deletion
    omar = with_role(records, admin, "omar@example.com", RECORDS_MANAGER, indexes=["other"])
    assert omar.post(HOLD, {"reason": "x"}).status == 403
    outside = delete(omar, "team=b", dry_run=True)
    assert outside.status == 403 and "outside your data scope" in error_message(outside)
    # nothing was deleted by any of them
    listed = admin.get(DELETIONS)
    assert listed.status == 200 and listed.json_body()["items"] == []


def test_the_roles_page_says_how_to_delegate_holds_and_deletions():
    flat = " ".join(read("roles-and-permissions.md").split())
    start = flat.index("**`indexes:hold` and `events:delete`.**")
    bullet = flat[start:flat.index("## Built-in roles")]
    assert "Among the built-in roles only `admin` holds these two, through `*`" in bullet
    assert "records manager" in bullet
    for permission in RECORDS_MANAGER:
        assert "`%s`" % permission in bullet, permission
    assert "a data scope that shows the caller the whole index" in bullet
    assert "the index must be inside the role's indexes" in bullet
    assert "with no restriction filter and no masked fields on it" in bullet
    # and why: the answer may not depend on events the caller cannot see
    assert "whatever the filter of the deletion matches" in bullet
    assert ("a refusal that depended on the hidden events would tell the caller that "
            "they exist") in bullet
