"""/v1/saved-queries: create, read, list, replace, delete; private and workspace sharing."""

import pytest
from queryapi_testlib import data, header

from trailgrep.auth import Principal
from trailgrep.queryapi.saved import owner_of

LOGINS = {"name": "Console logins", "start": "-24h", "end": "now", "tags": ["aws"],
          "query": "eventName=ConsoleLogin | stats count() by sourceIPAddress"}
SHARED = {"name": "Server errors", "query": "status>=500", "sharing": "workspace"}


@pytest.fixture
def people(user):
    return {"ann": user("ann", "analyst"), "ben": user("ben", "analyst"),
            "root": user("root", "admin"), "rae": user("rae", "reader")}


def save(api, body, principal):
    response = api("POST", "/v1/saved-queries", body, principal=principal)
    assert response.status == 201, data(response)
    return data(response)


def listed(api, principal, query=""):
    response = api("GET", "/v1/saved-queries" + query, principal=principal)
    assert response.status == 200
    return [item["name"] for item in data(response)["items"]]


def test_create_and_read_a_saved_query(api, people):
    ann = people["ann"]
    response = api("POST", "/v1/saved-queries", LOGINS, principal=ann)
    assert response.status == 201
    saved = data(response)
    assert header(response, "Location") == "/v1/saved-queries/%s" % saved["id"]
    # The sharing layer over the routes (`trailgrep.dashboards.savedsharing`) adds its own
    # fields to these; it is tested with the dashboards.
    assert {"created_at", "description", "end", "id", "name", "owner", "owner_id", "query",
            "shared", "sharing", "start", "tags", "updated_at", "version"} <= set(saved)
    assert saved["name"] == "Console logins" and saved["query"] == LOGINS["query"]
    assert (saved["start"], saved["end"]) == ("-24h", "now")          # kept as written
    assert saved["sharing"] == "private" and saved["shared"] is False
    assert saved["tags"] == ["aws"]
    assert saved["owner"] == "ann" and saved["owner_id"] == ann.user_id
    assert saved["version"] == 1 and saved["description"] == ""
    assert data(api("GET", "/v1/saved-queries/%s" % saved["id"], principal=ann)) == saved


@pytest.mark.parametrize("fixture", ["POST_v1_saved-queries", "GET_v1_saved-queries_ID",
                                     "PUT_v1_saved-queries_ID", "DELETE_v1_saved-queries_ID",
                                     "GET_v1_saved-queries"])
def test_answers_have_the_shape_of_the_web_fixtures(api, people, fixture):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock", fixture + ".json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    ann = people["ann"]
    # What the web app sends when a query is saved from the search page.
    sent = {"name": "Failed API calls", "description": "Who is denied.", "query": "errorCode:*",
            "start": "-24h", "end": "now", "shared": True, "tags": []}
    saved = save(api, sent, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    found = saved
    if fixture == "GET_v1_saved-queries":
        found = data(api("GET", "/v1/saved-queries", principal=ann))
        assert set(wanted) <= set(found) and found["total"] == 1
        wanted, found = wanted["items"][0], found["items"][0]
    elif fixture.startswith("GET"):
        found = data(api("GET", url, principal=ann))
    elif fixture.startswith("PUT"):
        found = data(api("PUT", url, dict(sent, name="Renamed"), principal=ann))
    elif fixture.startswith("DELETE"):
        found = data(api("DELETE", url, principal=ann))
        assert found == {"deleted": True, "id": saved["id"]}
    assert set(wanted) <= set(found)
    for name in wanted:
        assert type(found[name]) is type(wanted[name]), name


def test_shared_is_another_way_to_say_sharing(api, people):
    ann, ben = people["ann"], people["ben"]
    shared = save(api, {"name": "Open", "query": "x", "shared": True}, ann)
    assert shared["shared"] is True and shared["sharing"] == "workspace"
    assert listed(api, ben) == ["Open"]
    private = save(api, {"name": "Closed", "query": "x", "shared": False}, ann)
    assert private["shared"] is False and private["sharing"] == "private"
    assert listed(api, ben) == ["Open"]
    # `sharing` wins when both are sent.
    both = save(api, {"name": "Both", "query": "x", "shared": True, "sharing": "private"}, ann)
    assert both["shared"] is False
    response = api("POST", "/v1/saved-queries", {"name": "x", "query": "x", "shared": "yes"},
                   principal=ann)
    assert response.status == 400 and data(response)["error"]["field"] == "shared"
    url = "/v1/saved-queries/%s" % shared["id"]
    assert data(api("PUT", url, {"name": "Open", "query": "x", "shared": False},
                    principal=ann))["sharing"] == "private"
    assert listed(api, ben) == []


def test_text_is_accepted_as_another_name_for_query(api, people):
    saved = save(api, {"name": "By text", "text": "status>=500"}, people["ann"])
    assert saved["query"] == "status>=500" and "text" not in saved
    assert saved["start"] is None and saved["end"] is None and saved["tags"] == []


def test_a_private_query_exists_only_for_its_owner(api, people):
    ann, ben, root = people["ann"], people["ben"], people["root"]
    saved = save(api, LOGINS, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    assert listed(api, ann) == ["Console logins"]
    for other in (ben, root):                      # not even an administrator
        assert listed(api, other) == []
        assert api("GET", url, principal=other).status == 404
        assert api("PUT", url, dict(LOGINS, name="Taken"), principal=other).status == 404
        assert api("DELETE", url, principal=other).status == 404
    assert data(api("GET", url, principal=ann))["name"] == "Console logins"


def test_a_workspace_query_is_seen_by_everyone_and_changed_by_its_owner(api, people):
    ann, ben, rae = people["ann"], people["ben"], people["rae"]
    saved = save(api, SHARED, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    for other in (ben, rae):
        assert listed(api, other) == ["Server errors"]
        assert data(api("GET", url, principal=other))["owner"] == "ann"
    response = api("PUT", url, dict(SHARED, name="Mine now"), principal=ben)
    assert response.status == 403
    assert "ann" in data(response)["error"]["message"]
    assert api("DELETE", url, principal=ben).status == 403
    assert data(api("GET", url, principal=ann))["name"] == "Server errors"
    assert listed(api, ben, "?mine=true") == []
    assert listed(api, ann, "?mine=true") == ["Server errors"]


def test_an_administrator_may_change_or_delete_a_shared_query(api, people):
    ann, root = people["ann"], people["root"]
    saved = save(api, SHARED, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    changed = data(api("PUT", url, dict(SHARED, name="Renamed by admin"), principal=root))
    assert changed["name"] == "Renamed by admin"
    assert changed["owner_id"] == ann.user_id and changed["owner"] == "ann"     # still hers
    response = api("PUT", url, dict(SHARED, sharing="private"), principal=root)
    assert response.status == 403                  # that would hide it from the admin too
    assert api("DELETE", url, principal=root).status == 200
    assert api("GET", url, principal=ann).status == 404


def test_replace_a_saved_query(api, people):
    ann = people["ann"]
    saved = save(api, LOGINS, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    changed = data(api("PUT", url, {"name": "Logins by user", "sharing": "workspace",
                                    "query": "eventName=ConsoleLogin | top userIdentity.userName",
                                    "description": "who signs in"}, principal=ann))
    assert changed["version"] == 2 and changed["id"] == saved["id"]
    assert changed["name"] == "Logins by user" and changed["sharing"] == "workspace"
    assert changed["description"] == "who signs in"
    assert changed["start"] is None and changed["tags"] == []        # PUT replaces the whole
    assert changed["created_at"] == saved["created_at"]
    assert listed(api, people["ben"]) == ["Logins by user"]


def test_a_stale_version_is_a_conflict(api, people):
    ann = people["ann"]
    saved = save(api, LOGINS, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    assert api("PUT", url, dict(LOGINS, name="First", version=1), principal=ann).status == 200
    response = api("PUT", url, dict(LOGINS, name="Second", version=1), principal=ann)
    assert response.status == 409
    assert data(response)["error"]["code"] == "version_conflict"
    assert data(api("GET", url, principal=ann))["name"] == "First"


def test_delete_a_saved_query(api, people):
    ann = people["ann"]
    saved = save(api, LOGINS, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    response = api("DELETE", url, principal=ann)
    assert response.status == 200 and data(response) == {"deleted": True, "id": saved["id"]}
    assert api("GET", url, principal=ann).status == 404
    assert api("DELETE", url, principal=ann).status == 404
    assert api("PUT", url, LOGINS, principal=ann).status == 404
    assert listed(api, ann) == []


def test_the_list_is_paged_and_skips_what_the_caller_may_not_see(api, people):
    ann, ben = people["ann"], people["ben"]
    for number in range(7):
        save(api, {"name": "ann-%d" % number, "query": "bytes=%d" % number,
                   "sharing": "workspace" if number % 2 else "private"}, ann)
    save(api, {"name": "ben-own", "query": "x"}, ben)
    assert listed(api, ann) == ["ann-%d" % number for number in range(7)]
    seen, cursor, pages = [], None, 0
    while True:
        query = "?limit=2" + ("&cursor=%s" % cursor if cursor else "")
        page = data(api("GET", "/v1/saved-queries" + query, principal=ben))
        seen.extend(item["name"] for item in page["items"])
        assert len(page["items"]) <= 2 and page["total"] == 4
        cursor, pages = page["next"], pages + 1
        if cursor is None:
            break
        assert pages < 20
    assert seen == ["ann-1", "ann-3", "ann-5", "ben-own"]             # each once, in order
    assert pages == 2
    assert api("GET", "/v1/saved-queries?limit=0", principal=ben).status == 400
    assert api("GET", "/v1/saved-queries?cursor=abc", principal=ben).status == 400
    assert api("GET", "/v1/saved-queries?offset=-1", principal=ben).status == 400
    by_offset = data(api("GET", "/v1/saved-queries?limit=2&offset=3", principal=ben))
    assert [item["name"] for item in by_offset["items"]] == ["ben-own"]
    assert by_offset["next"] is None and by_offset["total"] == 4


def test_the_list_can_be_searched_and_sorted(api, people):
    ann = people["ann"]
    save(api, {"name": "Zebra logins", "query": "eventName=ConsoleLogin", "tags": ["aws"]}, ann)
    save(api, {"name": "alpha errors", "query": "status>=500", "description": "Server side"}, ann)
    save(api, {"name": "Mid", "query": "bytes>10", "tags": ["network"]}, ann)
    assert listed(api, ann) == ["Zebra logins", "alpha errors", "Mid"]         # oldest first
    assert listed(api, ann, "?sort=name") == ["alpha errors", "Mid", "Zebra logins"]
    assert listed(api, ann, "?sort=-name") == ["Zebra logins", "Mid", "alpha errors"]
    assert listed(api, ann, "?q=LOGIN") == ["Zebra logins"]                    # the name
    assert listed(api, ann, "?q=status") == ["alpha errors"]                   # the query
    assert listed(api, ann, "?q=server%20side") == ["alpha errors"]            # the description
    assert listed(api, ann, "?q=network") == ["Mid"]                           # a tag
    found = data(api("GET", "/v1/saved-queries?q=nothing-like-it", principal=ann))
    assert found == {"items": [], "total": 0, "next": None}
    response = api("GET", "/v1/saved-queries?sort=owner", principal=ann)
    assert response.status == 400 and data(response)["error"]["field"] == "sort"


@pytest.mark.parametrize("body, code, field", [
    ({"query": "x"}, "invalid_request", "name"),
    ({"name": "", "query": "x"}, "invalid_request", "name"),
    ({"name": "   ", "query": "x"}, "invalid_request", "name"),
    ({"name": "n" * 128, "query": "x"}, "invalid_request", "name"),
    ({"name": "x"}, "invalid_request", "query"),
    ({"name": "x", "query": ""}, "invalid_request", "query"),
    ({"name": "x", "query": 5}, "invalid_request", "query"),
    ({"name": "x", "query": "y" * 20001}, "invalid_request", "query"),
    ({"name": "x", "query": "x", "sharing": "public"}, "invalid_request", "sharing"),
    ({"name": "x", "query": "x", "tags": "aws"}, "invalid_request", "tags"),
    ({"name": "x", "query": "x", "tags": ["ok", 5]}, "invalid_request", "tags"),
    ({"name": "x", "query": "x", "start": "whenever"}, "invalid_request", "start"),
    ({"name": "x", "query": "x", "start": 5}, "invalid_request", "start"),
    ({"name": "x", "query": "x", "start": "-1h", "end": "-2h"}, "invalid_request", "start"),
    ({"name": "x", "query": "x", "description": 5}, "invalid_request", "description"),
    ({"name": "x", "query": "eventName:("}, "invalid_query", None),
])
def test_what_cannot_be_saved(api, app, people, body, code, field):
    ann = people["ann"]
    response = api("POST", "/v1/saved-queries", body, principal=ann)
    assert response.status == 400
    error = data(response)["error"]
    assert error["code"] == code and error.get("field") == field
    assert app.store.count("saved_queries") == 0
    saved = save(api, LOGINS, ann)                 # and the same rules on replace
    assert api("PUT", "/v1/saved-queries/%s" % saved["id"], body, principal=ann).status == 400


def test_an_invalid_query_reports_its_position(api, people):
    response = api("POST", "/v1/saved-queries", {"name": "x", "query": "eventName:("},
                   principal=people["ann"])
    assert data(response)["error"]["position"] == 11


def test_permissions_for_saved_queries(api, people, user):
    rae, pusher = people["rae"], user("pusher", "ingest")
    saved = save(api, SHARED, people["ann"])
    url = "/v1/saved-queries/%s" % saved["id"]
    # A reader holds dashboards:read only: sees, cannot write.
    assert api("GET", "/v1/saved-queries", principal=rae).status == 200
    assert api("GET", url, principal=rae).status == 200
    for method, target in (("POST", "/v1/saved-queries"), ("PUT", url), ("DELETE", url)):
        response = api(method, target, SHARED if method != "DELETE" else None, principal=rae)
        assert response.status == 403, method
        assert data(response)["error"]["needs"] == ["dashboards:write"]
    for method, target in (("GET", "/v1/saved-queries"), ("GET", url),
                           ("POST", "/v1/saved-queries"), ("PUT", url), ("DELETE", url)):
        body = SHARED if method in ("POST", "PUT") else None
        assert api(method, target, body, principal=pusher).status == 403, method


def test_the_owner_is_the_user_however_they_signed_in():
    session = Principal("user", user_id="usr_1", username="ann", session_id="s1")
    key = Principal("api_key", user_id="usr_1", username="ann", key_id="key_1")
    service_key = Principal("api_key", key_id="key_2")
    assert owner_of(session) == owner_of(key) == "usr_1"
    assert owner_of(service_key) == "key_2"
    assert owner_of(Principal.system()) == "system"


def test_changes_to_saved_queries_are_audited_with_the_caller_as_actor(api, app, people):
    ann = people["ann"]
    app.store.ack_audit([event["id"] for event in app.store.drain_audit(10000)])
    saved = save(api, LOGINS, ann)
    url = "/v1/saved-queries/%s" % saved["id"]
    api("PUT", url, dict(LOGINS, name="Renamed"), principal=ann)
    api("DELETE", url, principal=ann)
    events = [event for event in app.store.drain_audit(10000)
              if str(event.get("action", "")).startswith("saved_query.")]
    assert [event["action"] for event in events] == ["saved_query.create", "saved_query.update",
                                                     "saved_query.delete"]
    assert {event["actor"]["id"] for event in events} == {ann.user_id}
    assert {event["resource"]["id"] for event in events} == {saved["id"]}
