"""The first run: setup stays required until a person can sign in, and only the owner of
the install can run it. Through the whole server (`App.handle`); nothing opens a socket."""

import os
import sys
import threading

import auth_flowlib as flow
import pytest
from auth_flowlib import ADMIN, PASSWORD, Client, error_code, error_message
from server_testlib import SECRET_KEY

from trailgrep.auth.firstrun import (FirstRun, SetupRefused, bearer_key, is_loopback,
                                  listens_on_loopback)

KEY = "tgk_" + "ab" * 16
WRONG = "tgk_" + "00" * 16
OWNER = "owner@example.com"
REMOTE = "198.51.100.7"
DEMO_USERS = ["ava.chen", "ben.okafor", "cara.diaz", "dev.patel", "eli.novak", "fay.moreau"]


def make(tmp_path, clock, env=None, **options):
    variables = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
    variables.update(env or {})
    return flow.make_app(tmp_path, clock=clock, env=variables, **options)


@pytest.fixture
def keyed(tmp_path, clock):
    """A new install started with an admin API key: only its service account exists."""
    made = make(tmp_path, clock, {"TRAILGREP_ADMIN_API_KEY": KEY})
    yield made
    made.close()


def status(app, ip=REMOTE):
    answer = Client(app, ip=ip).get("/v1/auth/status")
    assert answer.status == 200, answer.data()
    return answer.json_body()


def claim(app, username=OWNER, ip=REMOTE, headers=None, **more):
    client = Client(app, ip=ip)
    body = dict({"username": username, "password": PASSWORD}, **more)
    answer = client.post("/v1/auth/setup", body, headers=headers)
    client.csrf = (answer.json_body() or {}).get("csrf_token")
    return client, answer


def setup_events(app):
    return [(event["outcome"], event["detail"].get("proof") or event["detail"].get("code"))
            for event in flow.audit_events(app) if event["action"] == "auth.setup"]


# --- when setup is required ------------------------------------------------------------------


def test_an_empty_store_needs_setup_and_the_first_caller_on_the_machine_gets_it(app):
    assert app.first_run is True
    found = status(app)
    assert found["setup_required"] is True
    assert found["setup"] == {"required": True, "needs_bootstrap_key": False,
                              "local_only": True, "allowed_from_this_address": True}
    owner, made = claim(app)
    assert made.status == 201 and made.json_body()["user"]["username"] == OWNER
    assert [role["name"] for role in made.json_body()["roles"]] == ["admin"]
    assert owner.get("/v1/me").status == 200
    assert app.first_run is False
    assert status(app)["setup"] == {"required": False, "needs_bootstrap_key": False,
                                    "local_only": False, "allowed_from_this_address": False}
    assert setup_events(app) == [("success", "local")]


def test_the_service_account_of_the_admin_key_does_not_count(keyed):
    users = keyed.store.list_all("users")
    assert [(user.body["username"], user.body["type"]) for user in users] == [
        ("admin", "service")]
    assert Client(keyed, key=KEY).get("/v1/me").status == 200      # the key itself works
    assert keyed.first_run is True
    found = status(keyed)
    assert found["setup_required"] is True
    assert found["setup"] == {"required": True, "needs_bootstrap_key": True,
                              "local_only": False, "allowed_from_this_address": True}
    assert found["signed_in"] is False and KEY not in str(found)


def test_demo_users_without_passwords_do_not_count_and_stay_without_one(keyed):
    for name in DEMO_USERS:
        keyed.auth.create_user(name, roles=["analyst"], display_name=name.title())
    assert keyed.store.count("users") == 7 and keyed.first_run is True
    assert status(keyed)["setup"]["required"] is True
    assert Client(keyed).login(DEMO_USERS[0], PASSWORD).status == 401   # nobody can sign in

    owner, made = claim(keyed, bootstrap_key=KEY)
    assert made.status == 201, made.data()
    assert keyed.first_run is False and status(keyed)["setup_required"] is False
    # the new administrator simply signs in, and sees the demo's people
    again = Client(keyed)
    assert again.login(OWNER).status == 200
    listed = {item["username"]: item for item in again.get("/v1/users").json_body()["items"]}
    assert set(DEMO_USERS) <= set(listed)
    assert all(listed[name]["auth"] != "password" for name in DEMO_USERS)
    assert Client(keyed).login(DEMO_USERS[0], PASSWORD).status == 401
    # until the administrator gives one of them a password
    assert again.patch("/v1/users/%s" % listed[DEMO_USERS[0]]["id"],
                       {"password": "nine quiet lanterns drift"}).status == 200
    assert Client(keyed).login(DEMO_USERS[0], "nine quiet lanterns drift").status == 200


@pytest.mark.parametrize("fields,counts", [
    ({"password": PASSWORD}, True),                                   # a person with a password
    ({"password": PASSWORD, "active": False}, False),                 # disabled
    ({"type": "service"}, False),                                     # not a person
    ({}, False),                                                      # no password
])
def test_only_an_active_person_with_a_password_ends_the_first_run(auth, fields, counts):
    password = fields.pop("password", None)
    auth.create_user("someone@example.com", password, roles=["admin"], **fields)
    assert auth.setup_required() is (not counts)


def test_single_sign_on_that_can_admit_someone_ends_the_first_run(auth):
    connection = {"name": "okta", "issuer": "https://example.okta.com",
                  "client_id": "0oa1example", "client_secret": "sso-client-secret"}
    made = auth.store.create("sso_connections", dict(connection, jit=False), actor="usr_test")
    assert auth.setup_required() is True            # it creates no account, and none exists
    auth.create_user("local@example.com", roles=["reader"])
    assert auth.setup_required() is True            # a local account it may not link
    auth.create_user("synced@example.com", roles=["reader"], source="scim")
    assert auth.setup_required() is False           # an account the provider can match
    auth.store.mutate("sso_connections", made.id, lambda body: body.update({"enabled": False}),
                      actor="usr_test")
    assert auth.setup_required() is True            # turned off: nobody gets in
    auth.store.mutate("sso_connections", made.id,
                      lambda body: body.update({"enabled": True, "jit": True}), actor="usr_test")
    assert auth.setup_required() is False           # accounts are made at first sign-in


# --- the admin API key is the proof ------------------------------------------------------------


def test_setup_without_the_admin_key_is_refused(keyed):
    _, refused = claim(keyed)
    assert refused.status == 403 and error_code(refused) == "bootstrap_key_required"
    assert "TRAILGREP_ADMIN_API_KEY" in error_message(refused)
    assert flow.cookie(refused, "trailgrep_session") is None
    # also from the machine itself: the key is the only proof
    _, local = claim(keyed, ip="127.0.0.1")
    assert local.status == 403 and error_code(local) == "bootstrap_key_required"
    assert keyed.store.count("users") == 1 and keyed.first_run is True
    assert setup_events(keyed) == [("denied", "bootstrap_key_required")] * 2


@pytest.mark.parametrize("how", ["field", "header"])
def test_setup_with_a_wrong_admin_key_is_refused(keyed, how):
    if how == "field":
        _, refused = claim(keyed, bootstrap_key=WRONG)
    else:
        _, refused = claim(keyed, headers={"Authorization": "Bearer " + WRONG})
    assert refused.status == 403 and error_code(refused) == "bootstrap_key_invalid"
    assert WRONG not in refused.data().decode("utf-8") and KEY not in refused.data().decode("utf-8")
    assert keyed.store.count("users") == 1 and keyed.first_run is True
    assert ("denied", "bootstrap_key_invalid") in setup_events(keyed)
    for value in ("", "   ", 7, ["tgk_x"], KEY[:-1], KEY.upper()):
        _, again = claim(keyed, bootstrap_key=value)
        assert again.status == 403, value
    assert keyed.store.count("users") == 1


@pytest.mark.parametrize("how", ["field", "header"])
def test_setup_with_the_admin_key_creates_the_first_administrator(keyed, how):
    if how == "field":
        owner, made = claim(keyed, bootstrap_key=KEY, name="Olive Owner", workspace="Example")
    else:
        owner, made = claim(keyed, headers={"Authorization": "Bearer " + KEY},
                            name="Olive Owner", workspace="Example")
    assert made.status == 201, made.data()
    body = made.json_body()
    assert body["user"]["username"] == OWNER
    assert [role["name"] for role in body["roles"]] == ["admin"]
    assert body["workspace"]["name"] == "Example" and KEY not in made.data().decode("utf-8")
    session = flow.cookie(made, "trailgrep_session")
    assert "HttpOnly" in session and "SameSite=Lax" in session
    assert owner.get("/v1/me").json_body()["user"]["username"] == OWNER
    assert Client(keyed).login(OWNER).status == 200
    stored = keyed.store.get_by_unique("users", OWNER)
    assert stored.body["type"] == "human" and stored.body["roles"] == ["admin"]
    assert setup_events(keyed) == [("success", "bootstrap_key")]
    event = [found for found in flow.audit_events(keyed) if found["action"] == "auth.setup"][0]
    assert event["resource"]["name"] == OWNER and KEY not in str(event)
    assert Client(keyed, key=KEY).get("/v1/me").status == 200       # the key still works


def test_the_service_accounts_name_cannot_be_taken_at_setup(keyed):
    _, refused = claim(keyed, username="admin", bootstrap_key=KEY)
    assert refused.status == 409 and error_code(refused) == "username_taken"
    assert "service account" in error_message(refused)
    assert keyed.first_run is True


def test_setup_is_refused_once_a_person_with_a_password_exists(keyed):
    assert claim(keyed, bootstrap_key=KEY)[1].status == 201
    for more in ({}, {"bootstrap_key": KEY}, {"bootstrap_key": WRONG}):
        _, again = claim(keyed, username="second@example.com", **more)
        assert again.status == 409 and error_code(again) == "setup_done", more
    _, header = claim(keyed, username="second@example.com",
                      headers={"Authorization": "Bearer " + KEY})
    assert header.status == 409
    assert keyed.store.get_by_unique("users", "second@example.com") is None
    # a person made another way ends the first run just the same
    assert status(keyed)["setup"]["required"] is False


def test_a_person_created_with_the_key_ends_the_first_run(keyed):
    made = Client(keyed, key=KEY).post("/v1/users", {
        "username": OWNER, "password": PASSWORD, "roles": ["admin"]})
    assert made.status == 201, made.data()
    assert keyed.first_run is False
    assert claim(keyed, username="second@example.com", bootstrap_key=KEY)[1].status == 409
    assert Client(keyed).login(OWNER).status == 200


def test_two_setups_at_once_make_one_administrator(keyed):
    answers, gate = {}, threading.Barrier(2)

    def run(name):
        gate.wait(timeout=10)
        answers[name] = claim(keyed, username=name, bootstrap_key=KEY)[1]

    threads = [threading.Thread(target=run, args=("%s@example.com" % who,))
               for who in ("first", "second")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(answer.status for answer in answers.values()) == [201, 409]
    lost = [answer for answer in answers.values() if answer.status == 409][0]
    assert error_code(lost) == "setup_done"
    people = [user.body["username"] for user in keyed.store.list_all("users")
              if user.body.get("type") != "service"]
    won = [name for name, answer in answers.items() if answer.status == 201]
    assert people == won
    assert [outcome for outcome, _ in setup_events(keyed)] == ["success"]


def test_setup_with_the_key_still_refuses_another_site(keyed):
    _, refused = claim(keyed, bootstrap_key=KEY, headers={"Origin": "https://evil.example"})
    assert refused.status == 403 and error_code(refused) == "csrf_failed"
    assert keyed.first_run is True


# --- without an admin key: only from the machine itself -----------------------------------------


def test_without_a_key_setup_is_only_taken_from_the_machine_itself(tmp_path, clock):
    app = make(tmp_path, clock, config={"listen": "0.0.0.0:8280"})
    try:
        assert status(app)["setup"] == {"required": True, "needs_bootstrap_key": False,
                                        "local_only": True, "allowed_from_this_address": False}
        _, refused = claim(app)
        assert refused.status == 403 and error_code(refused) == "setup_not_local"
        assert "TRAILGREP_ADMIN_API_KEY" in error_message(refused)
        assert "TRAILGREP_SETUP_FROM_ANYWHERE" in error_message(refused)
        assert app.store.count("users") == 0
        assert setup_events(app) == [("denied", "setup_not_local")]
        assert status(app, ip="127.0.0.1")["setup"]["allowed_from_this_address"] is True
        _, made = claim(app, ip="127.0.0.1")
        assert made.status == 201 and setup_events(app)[-1] == ("success", "local")
    finally:
        app.close()


@pytest.mark.parametrize("address", ["::1", "127.0.0.53", "::ffff:127.0.0.1"])
def test_every_loopback_form_is_the_machine_itself(tmp_path, clock, address):
    app = make(tmp_path, clock, config={"listen": "0.0.0.0:8280"})
    try:
        assert claim(app, ip=address)[1].status == 201
    finally:
        app.close()


def test_behind_a_trusted_proxy_a_remote_caller_is_not_local(tmp_path, clock):
    # The server listens on loopback and takes the caller's address from the proxy, so it
    # knows this caller is somewhere else.
    app = make(tmp_path, clock, config={"trust_proxy": True})
    try:
        assert status(app)["setup"]["allowed_from_this_address"] is False
        assert claim(app)[1].status == 403
        assert claim(app, ip="127.0.0.1")[1].status == 201
    finally:
        app.close()


def test_setup_from_anywhere_is_a_choice_the_owner_makes(tmp_path, clock):
    app = make(tmp_path, clock, {"TRAILGREP_SETUP_FROM_ANYWHERE": "true"},
               config={"listen": "0.0.0.0:8280"})
    try:
        assert status(app)["setup"] == {"required": True, "needs_bootstrap_key": False,
                                        "local_only": False, "allowed_from_this_address": True}
        assert claim(app)[1].status == 201
        assert setup_events(app) == [("success", "anywhere")]
    finally:
        app.close()


def test_the_admin_key_wins_over_setup_from_anywhere(tmp_path, clock):
    app = make(tmp_path, clock, {"TRAILGREP_ADMIN_API_KEY": KEY,
                                 "TRAILGREP_SETUP_FROM_ANYWHERE": "true"})
    try:
        assert status(app)["setup"]["needs_bootstrap_key"] is True
        assert claim(app)[1].status == 403
        assert claim(app, bootstrap_key=KEY)[1].status == 201
    finally:
        app.close()


# --- the rules by themselves --------------------------------------------------------------------


def test_the_rules_as_plain_functions(auth):
    assert [is_loopback(value) for value in
            ("127.0.0.1", "::1", "[::1]", "198.51.100.7", "localhost", "", None, "nope")] \
        == [True, True, True, False, False, False, False, False]
    assert [listens_on_loopback(value) for value in
            ("127.0.0.1:8280", "localhost:8280", "[::1]:8280", "0.0.0.0:8280", ":8280",
             "[::]:8280", "198.51.100.7:8280", None)] \
        == [True, True, True, False, False, False, False, False]
    assert bearer_key("Bearer tgk_x") == "tgk_x" and bearer_key("bearer  tgk_x ") == "tgk_x"
    assert bearer_key("Basic abc") is None and bearer_key(None) is None

    first = FirstRun(auth, env={})
    assert first.required() and not first.needs_bootstrap_key() and not first.from_anywhere()
    assert first.check(None, "127.0.0.1", "0.0.0.0:8280") == "local"
    assert first.check(None, REMOTE, "127.0.0.1:8280") == "local"      # only local callers
    with pytest.raises(SetupRefused) as refused:
        first.check(None, REMOTE, "0.0.0.0:8280")
    assert refused.value.code == "setup_not_local" and refused.value.status == 403
    keyed = FirstRun(auth, env={"TRAILGREP_ADMIN_API_KEY": KEY})
    assert keyed.needs_bootstrap_key() and keyed.check(KEY, REMOTE, "0.0.0.0:8280") \
        == "bootstrap_key"
    with pytest.raises(SetupRefused) as refused:
        keyed.check(WRONG, "127.0.0.1", "127.0.0.1:8280")
    assert refused.value.code == "bootstrap_key_invalid"
    # a value that is not a key does not count as a configured key
    assert not FirstRun(auth, env={"TRAILGREP_ADMIN_API_KEY": "hunter2"}).needs_bootstrap_key()


# --- the terminal path ---------------------------------------------------------------------------


def _cli(tmp_path, **parts):
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli")
    if here not in sys.path:
        sys.path.append(here)
    from cli_testlib import Cli
    return Cli(tmp_path, **parts)


def test_the_first_administrator_can_be_created_from_a_terminal(tmp_path):
    cli = _cli(tmp_path)
    cli.env["TRAILGREP_ADMIN_API_KEY"] = KEY
    listed = cli.ok("users", "list", "--json").json()["items"]
    assert [(item["username"], item["type"]) for item in listed] == [("admin", "service")]
    made = cli.ok("users", "create", OWNER, "--role", "admin", "--email", OWNER,
                  "--password-stdin", "--json", stdin=PASSWORD + "\n").json()
    assert made["username"] == OWNER and made["roles"] == ["admin"] and made["auth"] == "password"
    assert PASSWORD not in str(made)
    # the server started on that data directory afterwards has nothing left to set up
    app = flow.make_app(tmp_path, env=dict(cli.env))
    try:
        assert app.first_run is False
        assert Client(app).get("/v1/auth/status").json_body()["setup_required"] is False
        assert Client(app).login(OWNER).status == 200
    finally:
        app.close()


def test_the_demo_ends_by_saying_how_to_create_the_first_administrator(tmp_path):
    cli = _cli(tmp_path, demo_module="cli_fake_demo")
    cli.env["TRAILGREP_ADMIN_API_KEY"] = KEY
    last = cli.ok("demo", "--size", "50MB").out.splitlines()[-1]
    assert last == ("Start the server with `trailgrep serve --data-dir %s`, open "
                    "http://127.0.0.1:8280, and create the first administrator there (you "
                    "will be asked for your admin API key)." % cli.data_dir)
    # once a person can sign in, the line is the plain one
    cli.ok("users", "create", OWNER, "--role", "admin", "--password-stdin",
           stdin=PASSWORD + "\n")
    last = cli.ok("demo", "--size", "50MB").out.splitlines()[-1]
    assert last == ("Start the server with `trailgrep serve --data-dir %s`, then open "
                    "http://127.0.0.1:8280" % cli.data_dir)


def test_the_demo_without_an_admin_key_does_not_promise_a_key_prompt(tmp_path):
    cli = _cli(tmp_path, demo_module="cli_fake_demo")
    last = cli.ok("demo", "--size", "50MB").out.splitlines()[-1]
    assert last == ("Start the server with `trailgrep serve --data-dir %s`, open "
                    "http://127.0.0.1:8280, and create the first administrator there."
                    % cli.data_dir)
    assert ADMIN  # the name the other auth tests set up with


# --- what the authentication page says ----------------------------------------------------------


def _page():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "docs", "site", "admin", "authentication.md"),
              encoding="utf-8") as handle:
        return handle.read()


def _printed(code):
    """The JSON block of the page that holds this error code."""
    import json
    import re
    for text in re.findall(r"^```json\n(.*?)^```$", _page(), re.M | re.S):
        found = json.loads(text)
        if found.get("error", {}).get("code") == code or code in found:
            return found
    raise AssertionError("the page prints no JSON for %r" % code)


def test_the_authentication_page_prints_what_the_server_answers(keyed):
    shown = _printed("setup")
    found = status(keyed)
    assert shown == {"setup_required": found["setup_required"], "setup": found["setup"]}
    assert claim(keyed)[1].json_body() == _printed("bootstrap_key_required")
    assert claim(keyed, bootstrap_key=KEY)[1].status == 201
    assert claim(keyed, bootstrap_key=KEY)[1].json_body() == _printed("setup_done")
    page = _page()
    for code in ("bootstrap_key_required", "bootstrap_key_invalid", "setup_not_local",
                 "csrf_failed", "username_taken", "setup_done", "weak_password"):
        assert "`%s`" % code in page, code
    assert "TRAILGREP_SETUP_FROM_ANYWHERE" in page and "trust_proxy" in page
    weak, refused = claim(keyed, username="x@example.com", password="short")
    assert refused.status == 409        # closed already: the policy is not even looked at


def test_a_weak_password_at_setup_is_refused_and_nothing_is_created(keyed):
    _, refused = claim(keyed, password="short", bootstrap_key=KEY)
    assert refused.status == 400 and error_code(refused) == "weak_password"
    assert keyed.first_run is True and keyed.store.count("users") == 1


def test_setup_opens_again_when_nobody_is_left_who_can_sign_in(keyed):
    owner, made = claim(keyed, bootstrap_key=KEY)
    assert made.status == 201 and status(keyed)["setup_required"] is False
    ident = made.json_body()["user"]["id"]
    disabled = Client(keyed, key=KEY).patch("/v1/users/%s" % ident, {"active": False})
    assert disabled.status == 200, disabled.data()
    found = status(keyed)["setup"]
    assert found["required"] is True and found["needs_bootstrap_key"] is True
    assert claim(keyed, username="second@example.com")[1].status == 403    # still needs the key
    assert claim(keyed, username="second@example.com", bootstrap_key=KEY)[1].status == 201
