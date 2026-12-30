"""A password is hashed before the write lock of the store is asked for.

Hashing a password is slow on purpose. `POST /v1/users` and `PATCH /v1/users/{id}` read,
decide and write in one store transaction, and that transaction holds the one write
lock of the database. A hash made inside it makes every sign-in and every change wait
for it, in this server process and in every other one on the data directory. So the
hash is made first. What the request decides on is still read inside the transaction
that writes: who the caller is, what they hold, whether the account is still there.

"While the password is hashed" is a place here, not a length of time: the hash function
is wrapped, and the wrapper runs the other request to its end before the hash is made
(`auth_racelib.inside`). Nothing sleeps.
"""

import auth_flowlib as flow
import auth_racelib as race
import pytest
from auth_flowlib import PASSWORD, Client

from trailgrep.auth import service
from trailgrep.auth.passwords import MAX_PASSWORD_CHARS, verify_password

MONA = "mona@example.com"
NEW = "another-Long-passphrase-77"


def while_hashing(monkeypatch, gap):
    """Run `gap()` once, at the moment a new password is about to be hashed."""
    return race.inside(monkeypatch, service, "hash_password", gap)


@pytest.fixture
def people(admin, member):
    """Mona may manage users, and holds the analyst role, so she can give it."""
    made = admin.post("/v1/roles", {"name": "people",
                                    "permissions": ["users:read", "users:manage"]})
    assert made.status == 201, made.data()
    return member(MONA, "people", "analyst")


def create(caller):
    return caller.post("/v1/users", {"username": "new@example.com", "password": PASSWORD,
                                     "roles": ["analyst"]})


def set_password(caller, ident):
    return caller.patch("/v1/users/%s" % ident, {"password": NEW})


def signs_in(app, username, password):
    return Client(app).login(username, password).status == 200


# ------------------------------------------------------------------ nobody waits


@pytest.mark.parametrize("change", ["a_new_user", "a_new_password"])
def test_another_server_process_signs_in_and_writes_while_a_password_is_hashed(
        app, admin, member, monkeypatch, tmp_path, change):
    """What was lost: for as long as one password was hashed, every sign-in and every
    change on the data directory waited, and one that does not wait was answered 503."""
    member("bea@example.com", "analyst")
    ann = flow.new_user(admin, "ann@example.com", "analyst")
    other = race.second_server(app, tmp_path)
    seen = {}

    def meanwhile():
        # Another server process: a sign-in writes a session, a change writes a user.
        seen["sign_in"] = Client(other).login("bea@example.com").status
        seen["change"] = race.on(other, admin).patch("/v1/users/%s" % ann,
                                                     {"name": "Ann A"}).status

    hashing = while_hashing(monkeypatch, meanwhile)
    try:
        answer = create(admin) if change == "a_new_user" else set_password(admin, ann)
    finally:
        race.close_server(other)

    assert hashing["ran"] and answer.status in (200, 201), answer.data()
    assert seen == {"sign_in": 200, "change": 200}, (
        "while the password of %s was hashed, a sign-in on another server process "
        "answered %d and a change of another user answered %d"
        % (change, seen["sign_in"], seen["change"]))
    # The other change is there, and so is this one.
    assert app.store.get("users", ann).body["display_name"] == "Ann A"
    if change == "a_new_user":
        assert signs_in(app, "new@example.com", PASSWORD)
    else:
        assert signs_in(app, "ann@example.com", NEW)
        assert not signs_in(app, "ann@example.com", PASSWORD)


def test_the_first_administrator_is_made_without_the_lock_held_for_the_hash(
        app, monkeypatch, tmp_path):
    """First-run setup makes an account with a password too."""
    other = race.second_server(app, tmp_path)
    seen = {}
    # A sign-in that fails is written down (it counts towards a lockout).
    hashing = while_hashing(monkeypatch, lambda: seen.update(
        sign_in=Client(other).login("nobody@example.com").status))
    try:
        made = Client(app).setup()
    finally:
        race.close_server(other)
    assert hashing["ran"] and made.status == 201, made.data()
    assert seen == {"sign_in": 401}, seen
    assert signs_in(app, flow.ADMIN, PASSWORD)


# ------------------------------------------------- and the decision is still one step


def test_a_caller_disabled_while_the_password_was_hashed_creates_nobody(
        app, admin, people, monkeypatch):
    answers = {}
    hashing = while_hashing(monkeypatch, lambda: answers.update(
        second=admin.patch("/v1/users/%s" % people.user_id, {"active": False})))

    first = create(people)

    assert hashing["ran"] and answers["second"].status == 200, answers["second"].data()
    assert first.status == 401, first.data()
    assert app.store.get_by_unique("users", "new@example.com") is None


def test_a_role_the_caller_lost_while_the_password_was_hashed_is_not_given(
        app, admin, people, monkeypatch):
    """Mona stays a user manager and loses the analyst role she was about to give."""
    answers = {}
    hashing = while_hashing(monkeypatch, lambda: answers.update(
        second=admin.patch("/v1/users/%s" % people.user_id, {"roles": ["people"]})))

    first = create(people)

    assert hashing["ran"] and answers["second"].status == 200, answers["second"].data()
    assert (first.status, flow.error_code(first)) == (403, "grant_exceeds_own_rights"), \
        first.data()
    assert app.store.get_by_unique("users", "new@example.com") is None
    denied = [event for event in flow.audit_events(app)
              if event.get("action") == "access.denied"
              and (event.get("detail") or {}).get("why")]
    assert len(denied) == 1 and denied[0]["actor"]["id"] == people.user_id, denied


def test_a_role_deleted_while_the_password_was_hashed_is_not_given(
        app, admin, monkeypatch):
    assert admin.post("/v1/roles", {"name": "night", "permissions": ["query:run"]}).status == 201
    answers = {}
    hashing = while_hashing(monkeypatch, lambda: answers.update(
        second=admin.delete("/v1/roles/night")))

    first = admin.post("/v1/users", {"username": "new@example.com", "password": PASSWORD,
                                     "roles": ["night"]})

    assert hashing["ran"] and answers["second"].status == 200, answers["second"].data()
    assert first.status == 400 and "does not exist" in flow.error_message(first), first.data()
    assert app.store.get_by_unique("users", "new@example.com") is None


@pytest.mark.parametrize("meanwhile, answer", [("the_caller_is_disabled", 401),
                                               ("the_user_is_deleted", 404),
                                               ("the_user_becomes_an_administrator", 403)])
def test_a_password_is_set_on_the_account_as_it_is_after_the_hash(
        app, admin, people, monkeypatch, meanwhile, answer):
    ann = flow.new_user(admin, "ann@example.com", "analyst")
    changes = {
        "the_caller_is_disabled": lambda: admin.patch("/v1/users/%s" % people.user_id,
                                                      {"active": False}),
        "the_user_is_deleted": lambda: admin.delete("/v1/users/%s" % ann),
        # Mona holds less than an administrator, so she may not set this password now.
        "the_user_becomes_an_administrator": lambda: admin.patch(
            "/v1/users/%s" % ann, {"roles": ["admin"]}),
    }
    answers = {}
    hashing = while_hashing(monkeypatch, lambda: answers.update(second=changes[meanwhile]()))

    first = set_password(people, ann)

    assert hashing["ran"] and answers["second"].status == 200, answers["second"].data()
    assert first.status == answer, first.data()
    if meanwhile != "the_user_is_deleted":
        assert signs_in(app, "ann@example.com", PASSWORD)
        assert not signs_in(app, "ann@example.com", NEW)


# ---------------------------------------------------------------------- the hash itself


def test_what_is_refused_is_refused_as_before(app, admin):
    """The checks of the password are where they were: a weak one names its field, a
    service account takes none."""
    ann = flow.new_user(admin, "ann@example.com", "analyst")
    weak = admin.post("/v1/users", {"username": "new@example.com", "password": "short",
                                    "roles": ["analyst"]})
    assert (weak.status, flow.error_code(weak)) == (400, "weak_password"), weak.data()
    weak = admin.patch("/v1/users/%s" % ann, {"password": "short"})
    assert (weak.status, flow.error_code(weak)) == (400, "weak_password"), weak.data()
    for bad in ("", "x" * (MAX_PASSWORD_CHARS + 1), 12345678901234):
        refused = admin.post("/v1/users", {"username": "new@example.com", "password": bad,
                                           "roles": ["analyst"]})
        assert refused.status == 400, (bad, refused.data())
    service_account = admin.post("/v1/users", {"username": "robot", "password": PASSWORD,
                                               "roles": ["analyst"], "type": "service"})
    assert service_account.status == 400, service_account.data()
    assert app.store.get_by_unique("users", "new@example.com") is None
    assert app.store.get_by_unique("users", "robot") is None
    assert signs_in(app, "ann@example.com", PASSWORD)


def test_a_hash_made_ahead_is_the_one_that_is_stored(auth):
    """`Auth.password_hash` is what a caller that holds the write lock makes first."""
    made = auth.password_hash(PASSWORD)
    assert verify_password(PASSWORD, made)
    user = auth.create_user("ann@example.com", PASSWORD, hashed=made)
    assert auth.store.get("users", user.id, private=True).body["password_hash"] == made
    other = auth.password_hash(NEW)
    auth.set_password(user.id, NEW, hashed=other)
    assert auth.store.get("users", user.id, private=True).body["password_hash"] == other
    # Without one, the hash is made by the call itself, as before.
    plain = auth.create_user("bea@example.com", PASSWORD)
    assert verify_password(PASSWORD,
                           auth.store.get("users", plain.id, private=True).body["password_hash"])
    # What cannot be hashed gives None, and the call that follows says what is wrong.
    for bad in (None, "", 7, "x" * (MAX_PASSWORD_CHARS + 1)):
        assert auth.password_hash(bad) is None
