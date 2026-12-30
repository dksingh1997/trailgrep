"""Two administrators who go at the same moment: one of them stays.

`test_auth_last_admin_race.py` sends the second request from inside the first, so the
order is forced. Here the two requests run on two threads. Each is held at the door of
the store transaction its handler opens until both stand there: both were let in on
what was stored before (who the caller is, what they may do), neither has the write
lock. Then both go on, and take turns in whatever order the machine gives. Whichever
is first, one request is answered 200 and the other is refused, and one administrator
is left.

The ways an administrator goes here: the role is taken away, the account is disabled
or deleted, and for a service account the last API key that works is revoked. Each is
sent twice at once, and each together with every other. (Through SCIM and through
single sign-on: `test_auth_last_admin_scim.py`, `test_auth_last_admin_sso.py`.)

The last tests do the same with two real server processes on one data directory.

Nothing sleeps: the door is a barrier (`auth_racelib.together`), and for a process a
line it writes and a line it waits for (`auth_racelib.in_a_process`).
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import ADMIN, PASSWORD, Client
from server_testlib import SECRET_KEY

BEA = "bea@example.com"
KEY = "tgk_" + "5c" * 16
USER_ROUTES = ("update_user", "delete_user")
KEY_ROUTES = ("revoke_key", "revoke_service_account_key", "update_service_account",
              "delete_service_account")
DONE = (200, None)
LAST = (409, "last_admin")
GONE = (401, "unauthenticated")


@pytest.fixture
def bea(member):
    return member(BEA, "admin")


@pytest.fixture
def people(admin, member):
    """Mona may manage users and is not an administrator."""
    made = admin.post("/v1/roles", {"name": "people",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    return member("mona@example.com", "people")


def code(answer):
    """(status, error code) of an answer, from this process or from another."""
    if isinstance(answer, race.Answer):
        return (answer.status, answer.code)
    return (answer.status, flow.error_code(answer))


def usable(app):
    """Who administers the workspace by the product's own rule: the accounts with the
    `admin` role that somebody can act as."""
    return sorted(record.body["username"] for record in app.auth.firstrun.administrators())


def one_is_left(app, among=(ADMIN, BEA)):
    left = usable(app)
    assert len(left) == 1 and left[0] in among, left
    assert app.auth.setup_required() is False
    return left[0]


# --- the ways a person who is an administrator goes: (method, path, body) ---------------


def demote(user_id):
    return ("PATCH", "/v1/users/%s" % user_id, {"roles": []})


def disable(user_id):
    return ("PATCH", "/v1/users/%s" % user_id, {"active": False})


def delete(user_id):
    return ("DELETE", "/v1/users/%s" % user_id, None)


WAYS = [demote, disable, delete]
#: What the request whose turn came second is answered when the first one took its
#: caller away like this: the right is gone (403), or the account is (401).
REFUSED = {"demote": (403, "forbidden"), "disable": GONE, "delete": GONE}


def at_once(app, monkeypatch, routes, first, second):
    """Send two requests, each `(client, (method, path, body))`, on two threads that
    meet at the door of the store transaction of their handlers. Returns the answers
    as {"first": ..., "second": ...}."""
    met = race.together(monkeypatch, app.store, routes)
    answers = race.both({"first": lambda: first[0].send(*first[1]),
                         "second": lambda: second[0].send(*second[1])})
    assert sorted(met) == ["first", "second"]
    return answers


def in_two_processes(app, tmp_path, routes, first, second):
    """The same through two real server processes on the data directory of `app`."""
    one = race.in_a_process(app, tmp_path, first[0], *first[1], handler=routes)
    two = race.in_a_process(app, tmp_path, second[0], *second[1], handler=routes)
    answers = race.both_processes(one, two)
    return {"first": answers[0], "second": answers[1]}


def outcome(answers):
    return sorted(code(answer) for answer in answers.values())


# --- the two administrators take each other away ----------------------------------------


def test_two_administrators_who_demote_each_other_at_once_leave_one(app, admin, bea,
                                                                    monkeypatch):
    answers = at_once(app, monkeypatch, "update_user",
                      (admin, ("PATCH", "/v1/users/%s" % bea.user_id,
                               {"roles": ["analyst"]})),
                      (bea, ("PATCH", "/v1/users/%s" % admin.user_id,
                             {"roles": ["analyst"]})))

    # The one whose turn came second is no administrator any more by then: the right
    # to manage users is asked again with the write lock held, and is gone.
    assert outcome(answers) == [DONE, (403, "forbidden")], outcome(answers)
    left = one_is_left(app)
    assert code(answers["first" if left == ADMIN else "second"]) == DONE


def mutual(app, one, two, answers):
    """Each of the two took the other away: the one whose request was done is left,
    and the other request was refused because its caller was gone by its turn."""
    left = one_is_left(app)
    won, lost, way = ("first", "second", one) if left == ADMIN else ("second", "first", two)
    assert code(answers[won]) == DONE, outcome(answers)
    assert code(answers[lost]) == REFUSED[way.__name__], (way.__name__, outcome(answers))


@pytest.mark.parametrize("one", WAYS)
@pytest.mark.parametrize("two", WAYS)
def test_each_of_two_administrators_takes_the_other_away_at_once(app, admin, bea, one, two,
                                                                 monkeypatch):
    answers = at_once(app, monkeypatch, USER_ROUTES,
                      (admin, one(bea.user_id)), (bea, two(admin.user_id)))
    mutual(app, one, two, answers)


# --- somebody else takes both away ------------------------------------------------------


@pytest.mark.parametrize("one", WAYS)
@pytest.mark.parametrize("two", WAYS)
def test_someone_else_takes_both_administrators_away_at_once(app, admin, bea, people,
                                                             one, two, monkeypatch):
    """Mona stays allowed whichever request is first, so the second one gets as far as
    the look for another administrator, and that look refuses it."""
    answers = at_once(app, monkeypatch, USER_ROUTES, (people, one(admin.user_id)),
                      (race.on(app, people), two(bea.user_id)))

    assert outcome(answers) == [DONE, LAST], outcome(answers)
    left = one_is_left(app)
    assert code(answers["second" if left == ADMIN else "first"]) == DONE
    # nobody who is left could have given the role back
    assert people.patch("/v1/users/%s" % people.user_id, {"roles": ["admin"]}).status == 403


def test_a_person_stays_when_a_service_account_is_an_administrator_too(app, admin, bea,
                                                                      people, monkeypatch):
    """The look counts three administrators and must still refuse the second request:
    the service account does not stand in for the last person who is one."""
    account = admin.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    assert account.status == 201, account.data()
    assert admin.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                      {"name": "ops"}).status == 201

    answers = at_once(app, monkeypatch, USER_ROUTES, (people, delete(admin.user_id)),
                      (race.on(app, people), demote(bea.user_id)))

    assert outcome(answers) == [DONE, LAST], outcome(answers)
    left = usable(app)
    assert len(left) == 2 and "ops" in left and (ADMIN in left or BEA in left), left


# --- the administrators are the owners of API keys --------------------------------------


@pytest.fixture
def key_owners(tmp_path, clock):
    """An install whose administrators are two service accounts, each with one API key:
    `admin`, which `TRAILGREP_ADMIN_API_KEY` made, and `ops`. Mona may manage users and
    keys and is no administrator."""
    app = flow.make_app(tmp_path, clock=clock, env={
        "TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": KEY})
    app.clock = clock
    owner = Client(app, key=KEY)
    owner.user_id = owner.get("/v1/me").json_body()["user"]["id"]
    owner.key_id = owner.get("/v1/service-accounts/%s/keys" % owner.user_id).json_body()[
        "items"][0]["id"]
    account = owner.post("/v1/service-accounts", {"name": "ops", "roles": ["admin"]})
    assert account.status == 201, account.data()
    issued = owner.post("/v1/service-accounts/%s/keys" % account.json_body()["id"],
                        {"name": "ops"})
    assert issued.status == 201, issued.data()
    ops = Client(app, key=issued.json_body()["key"])
    ops.user_id, ops.key_id = account.json_body()["id"], issued.json_body()["id"]
    assert owner.post("/v1/roles", {"name": "keeper", "permissions": [
        "users:read", "users:manage", "keys:read", "keys:manage"]}).status == 201
    made = owner.post("/v1/users", {"username": "mona@example.com", "password": PASSWORD,
                                    "roles": ["keeper"]})
    assert made.status == 201, made.data()
    mona = Client(app)
    assert mona.login("mona@example.com").status == 200
    mona.user_id = made.json_body()["id"]
    assert usable(app) == ["admin", "ops"]
    yield app, owner, ops, mona
    app.close()


def revoke(account):
    return ("DELETE", "/v1/service-accounts/%s/keys/%s" % (account.user_id,
                                                           account.key_id), None)


def revoke_by_id(account):
    return ("DELETE", "/v1/api-keys/%s" % account.key_id, None)


def turn_off(account):
    return ("PUT", "/v1/service-accounts/%s" % account.user_id,
            {"roles": ["admin"], "enabled": False})


def take_role(account):
    return ("PUT", "/v1/service-accounts/%s" % account.user_id, {"roles": []})


def remove(account):
    return ("DELETE", "/v1/service-accounts/%s" % account.user_id, None)


KEY_WAYS = [revoke, revoke_by_id, turn_off, take_role, remove]


def a_key_works(app, owner, ops):
    left = one_is_left(app, among=("admin", "ops"))
    assert (owner if left == "admin" else ops).get("/v1/users").status == 200
    assert (ops if left == "admin" else owner).get("/v1/users").status in (401, 403)


@pytest.mark.parametrize("way", [revoke, revoke_by_id])
def test_two_keys_that_revoke_each_other_at_once_leave_one_that_works(key_owners, way,
                                                                      monkeypatch):
    app, owner, ops, mona = key_owners

    answers = at_once(app, monkeypatch, KEY_ROUTES, (owner, way(ops)), (ops, way(owner)))

    # The key whose turn came second is revoked by then, and is not let through.
    assert outcome(answers) == [DONE, GONE], outcome(answers)
    a_key_works(app, owner, ops)


@pytest.mark.parametrize("one", KEY_WAYS)
@pytest.mark.parametrize("two", KEY_WAYS)
def test_someone_else_takes_both_key_owners_away_at_once(key_owners, one, two,
                                                         monkeypatch):
    """The last key of each is revoked, or the account is turned off, loses the role
    or is deleted: one administrator with a key that works is left."""
    app, owner, ops, mona = key_owners

    answers = at_once(app, monkeypatch, KEY_ROUTES, (mona, one(owner)),
                      (race.on(app, mona), two(ops)))

    assert outcome(answers) == [DONE, LAST], outcome(answers)
    a_key_works(app, owner, ops)


# --- two real server processes on one data directory -----------------------------------


@pytest.mark.parametrize("way", WAYS)
def test_two_processes_each_administrator_takes_the_other_away(app, admin, bea, way,
                                                               tmp_path):
    """Each administrator takes the other away, each through a server process of its
    own. What takes turns is the write lock of the database file."""
    answers = in_two_processes(app, tmp_path, USER_ROUTES,
                               (admin, way(bea.user_id)), (bea, way(admin.user_id)))
    mutual(app, way, way, answers)


@pytest.mark.parametrize("way", WAYS)
def test_two_processes_someone_else_takes_both_away(app, admin, bea, people, way,
                                                    tmp_path):
    answers = in_two_processes(app, tmp_path, USER_ROUTES,
                               (people, way(admin.user_id)), (people, way(bea.user_id)))

    assert outcome(answers) == [DONE, LAST], outcome(answers)
    one_is_left(app)


def test_two_processes_two_keys_revoke_each_other(key_owners, tmp_path):
    app, owner, ops, mona = key_owners

    answers = in_two_processes(app, tmp_path, KEY_ROUTES,
                               (owner, revoke(ops)), (ops, revoke(owner)))

    assert outcome(answers) == [DONE, GONE], outcome(answers)
    a_key_works(app, owner, ops)


@pytest.mark.parametrize("one,two", [(revoke, revoke_by_id), (remove, revoke),
                                     (turn_off, take_role)])
def test_two_processes_someone_else_takes_both_key_owners_away(key_owners, one, two,
                                                               tmp_path):
    app, owner, ops, mona = key_owners

    answers = in_two_processes(app, tmp_path, KEY_ROUTES,
                               (mona, one(owner)), (mona, two(ops)))

    assert outcome(answers) == [DONE, LAST], outcome(answers)
    a_key_works(app, owner, ops)
