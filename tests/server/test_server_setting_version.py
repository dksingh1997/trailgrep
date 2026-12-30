"""`PUT /v1/settings/{name}` with the `version` the caller read.

A setting is one value for the whole of what it configures: the `auth` setting is the
sign-in policy. Two administrators who each change one field of it, on the copy they
read, would lose the first one's change. `GET` hands out a `version`; a `PUT` that
carries it is stored only while the setting is still at that version.

No forced interleaving is needed: read, read, write, write.
"""

import pytest
from server_testlib import PASSWORD, Client, audit_events, error_code, error_message

from trailgrep.store import NotFoundError, ValidationError, VersionConflictError


def conflict(response):
    assert (response.status, error_code(response)) == (409, "version_conflict"), \
        response.data()
    return response.json_body()["error"]


@pytest.fixture
def bea(app, admin):
    made = admin.post("/v1/users", {"username": "bea@example.com", "password": PASSWORD,
                                    "roles": ["admin"]})
    assert made.status == 201, made.data()
    client = Client(app)
    assert client.login("bea@example.com").status == 200
    return client


def test_a_put_with_a_stale_version_does_not_undo_another_administrators_change(
        app, admin, bea):
    assert admin.put("/v1/settings/auth", {"value": {"lockout_threshold": 5}}).status == 200
    # Both read the setting: the same value, the same version.
    mine = admin.get("/v1/settings/auth").json_body()
    hers = bea.get("/v1/settings/auth").json_body()
    assert mine["version"] == hers["version"]

    # The first administrator forbids API keys made in another person's name.
    first = admin.put("/v1/settings/auth", {
        "value": dict(mine["value"], keys_for_other_people=False),
        "version": mine["version"]})
    assert first.status == 200, first.data()
    assert first.json_body()["version"] == mine["version"] + 1
    assert app.auth.settings()["keys_for_other_people"] is False

    # The second one shortens the idle time, on what she read, with the version she read.
    second = bea.put("/v1/settings/auth", {
        "value": dict(hers["value"], session_idle_seconds=900), "version": hers["version"]})

    error = conflict(second)
    assert (error["expected"], error["actual"]) == (hers["version"], mine["version"] + 1)
    assert "read it again" in error["message"]
    now = admin.get("/v1/settings/auth").json_body()
    assert now == first.json_body()                 # nothing of the second was stored
    assert app.auth.settings()["keys_for_other_people"] is False
    # She reads again, applies her change to what is there, and both changes stand.
    again = bea.put("/v1/settings/auth", {
        "value": dict(now["value"], session_idle_seconds=900), "version": now["version"]})
    assert again.status == 200, again.data()
    assert again.json_body()["value"] == {"lockout_threshold": 5, "session_idle_seconds": 900,
                                          "keys_for_other_people": False}


def test_a_refused_put_writes_no_audit_event_of_a_change(app, admin):
    assert admin.put("/v1/settings/pricing", {"value": {"per_gb": 1}}).status == 200
    assert admin.put("/v1/settings/pricing", {"value": {"per_gb": 2}}).status == 200
    before = [event["action"] for event in audit_events(app)].count("setting.update")
    conflict(admin.put("/v1/settings/pricing", {"value": {"per_gb": 3}, "version": 1}))
    assert [event["action"] for event in audit_events(app)].count("setting.update") == before
    assert admin.get("/v1/settings/pricing").json_body()["value"] == {"per_gb": 2}


def test_without_a_version_the_last_writer_wins_as_before(admin):
    assert admin.put("/v1/settings/pricing", {"value": {"per_gb": 1}}).status == 200
    assert admin.put("/v1/settings/pricing", {"value": {"per_gb": 2}}).status == 200
    kept = admin.put("/v1/settings/pricing", {"value": {"per_gb": 3}, "version": None})
    assert kept.status == 200 and kept.json_body()["version"] == 3, kept.data()


def test_a_setting_deleted_meanwhile_is_not_made_again_from_an_old_copy(admin):
    read = admin.put("/v1/settings/pricing", {"value": {"per_gb": 1}}).json_body()
    assert admin.delete("/v1/settings/pricing").status == 200
    error = conflict(admin.put("/v1/settings/pricing",
                               {"value": {"per_gb": 2}, "version": read["version"]}))
    assert "deleted" in error["message"] and error["expected"] == read["version"]
    assert admin.get("/v1/settings/pricing").status == 404
    # and a version for a setting that was never stored is refused the same way
    conflict(admin.put("/v1/settings/never", {"value": 1, "version": 1}))
    assert admin.get("/v1/settings/never").status == 404
    assert admin.put("/v1/settings/never", {"value": 1}).json_body()["version"] == 1


@pytest.mark.parametrize("version", ["2", 1.0, True, [1], {"n": 1}, 7, -1])
def test_a_version_that_is_no_version_is_refused_and_nothing_is_stored(admin, version):
    for name in ("pricing", "never"):
        if name == "pricing":
            assert admin.put("/v1/settings/pricing", {"value": {"per_gb": 1}}).status == 200
        refused = admin.put("/v1/settings/%s" % name, {"value": {"per_gb": 9},
                                                       "version": version})
        if isinstance(version, int) and not isinstance(version, bool):
            conflict(refused)                           # a whole number, and not the one
        else:
            assert refused.status == 400 and "version must be an integer" in \
                error_message(refused), refused.data()
    assert admin.get("/v1/settings/pricing").json_body()["value"] == {"per_gb": 1}
    assert admin.get("/v1/settings/never").status == 404


def test_version_0_says_that_nothing_was_stored_and_holds_only_while_that_is_so(
        admin, bea):
    assert admin.get("/v1/settings/pricing").status == 404
    assert bea.get("/v1/settings/pricing").status == 404
    # Both saw that nothing is stored, and both save their own first value.
    first = admin.put("/v1/settings/pricing", {"value": {"per_gb": 1}, "version": 0})
    assert first.status == 200 and first.json_body()["version"] == 1, first.data()
    refused = conflict(bea.put("/v1/settings/pricing", {"value": {"per_gb": 9},
                                                        "version": 0}))
    assert (refused["expected"], refused["actual"]) == (0, 1)
    assert admin.get("/v1/settings/pricing").json_body()["value"] == {"per_gb": 1}
    # Deleted, nothing is stored again: version 0 is true once more.
    assert admin.delete("/v1/settings/pricing").status == 200
    again = bea.put("/v1/settings/pricing", {"value": {"per_gb": 9}, "version": 0})
    assert again.status == 200 and again.json_body()["value"] == {"per_gb": 9}


def test_a_value_that_fails_its_check_is_refused_before_the_version_is_looked_at(admin):
    bad = admin.put("/v1/settings/alert_sla", {"value": "soon", "version": 7})
    assert bad.status == 400 and error_code(bad) != "version_conflict", bad.data()


def test_the_store_compares_the_version_of_a_setting(app):
    store = app.store
    first = store.set_setting("workspace", {"name": "Example"})
    assert store.set_setting("workspace", {"name": "Example Corp"},
                             version=first.version).version == 2
    with pytest.raises(VersionConflictError) as stale:
        store.set_setting("workspace", {"name": "Old"}, version=first.version)
    assert (stale.value.expected, stale.value.actual) == (1, 2)
    assert store.get_setting("workspace") == {"name": "Example Corp"}
    with pytest.raises(VersionConflictError):
        store.set_setting("absent", 1, version=1)
    with pytest.raises(ValidationError):
        store.set_setting("absent", 1, version="1")
    with pytest.raises(NotFoundError):
        store.get("settings", "absent")
    assert store.set_setting("workspace", {"name": "Any"}).version == 3    # no version

