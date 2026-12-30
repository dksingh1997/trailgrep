"""`PATCH /v1/users/{id}` compares the `version` it is sent.

`GET /v1/users/{id}` gives a `version`, and the PATCH takes the field. A change that
carries the version of an older read is refused with 409 `version_conflict` and changes
nothing, as for a role and a service account: otherwise a page that was open for a
while gives back a role that someone else took away since. PATCH is the one write
route users have.
"""

import auth_flowlib as flow


def code(response):
    return (response.status, flow.error_code(response))


def test_control_a_role_and_a_service_account_refuse_a_stale_version(admin):
    made = admin.post("/v1/roles", {"name": "night", "permissions": ["query:run"]})
    assert made.status == 201, made.data()
    version = made.json_body()["version"]
    assert admin.put("/v1/roles/night", {"permissions": ["query:run", "alerts:read"],
                                         "version": version}).status == 200
    assert code(admin.put("/v1/roles/night", {"permissions": ["query:run"],
                                              "version": version})) == (409, "version_conflict")
    account = admin.post("/v1/service-accounts", {"name": "ci", "roles": ["reader"]}).json_body()
    assert admin.put("/v1/service-accounts/%s" % account["id"],
                     {"roles": [], "version": account["version"]}).status == 200
    assert code(admin.put("/v1/service-accounts/%s" % account["id"], {
        "roles": ["reader"], "version": account["version"]})) == (409, "version_conflict")


def test_a_patch_of_a_user_with_a_stale_version_does_not_give_back_a_role_that_was_taken_away(
        admin, member):
    """What is lost: Bea took `detection_engineer` away from Ann (200). The other
    administrator, who had Ann's page open from before, saves a new display name; the
    console sends the roles and the version it read. The answer is 200, Ann holds
    `detection_engineer` again, and neither administrator is told."""
    bea = member("bea@example.com", "admin")
    ann = flow.new_user(admin, "ann@example.com", "analyst", "detection_engineer")
    read = admin.get("/v1/users/%s" % ann).json_body()
    taken = bea.patch("/v1/users/%s" % ann, {"roles": ["analyst"]})
    assert taken.status == 200 and taken.json_body()["version"] == read["version"] + 1

    stale = admin.patch("/v1/users/%s" % ann, {"name": "Ann A", "roles": read["roles"],
                                               "version": read["version"]})

    now = admin.get("/v1/users/%s" % ann).json_body()
    assert (code(stale), now["roles"]) == ((409, "version_conflict"), ["analyst"]), (
        "the PATCH carried version %d while the user was at version %d, and it answered "
        "%r: ann's roles are %r again at version %d"
        % (read["version"], taken.json_body()["version"], code(stale), now["roles"],
           now["version"]))


def test_a_version_that_is_no_number_is_not_accepted_without_a_word(admin, member):
    """The field is taken whatever it holds: text, a list, a version from the future."""
    ann = flow.new_user(admin, "ann@example.com", "analyst")
    answers = [admin.patch("/v1/users/%s" % ann, {"name": "Ann", "version": value}).status
               for value in ("seven", [1], 999)]
    assert answers == [400, 400, 409], (
        "PATCH /v1/users/{id} with version 'seven', [1] and 999 answered %r" % (answers,))
