"""The client against a scripted transport: what it sends, what it returns, how it pages
and what it raises."""

import io
import json
import urllib.error

import pytest

from trailgrep.sdk import ApiError, Client, Rows, UrllibTransport, encode_query

from sdk_testlib import FakeTransport, error_body

KEY = "tgk_" + "ab" * 16


def client_of(*answers, **options):
    transport = FakeTransport(*answers)
    return Client(transport=transport, api_key=options.pop("api_key", KEY), **options), transport


# -- requests ------------------------------------------------------------------------


def test_a_request_carries_the_key_and_the_json_body():
    client, transport = client_of((201, {"name": "cloudtrail"}))
    made = client.indexes.create("cloudtrail", profile="lean", retention_days=30)
    assert made == {"name": "cloudtrail"}
    call = transport.last
    assert (call["method"], call["path"]) == ("POST", "/v1/indexes")
    assert call["body"] == {"name": "cloudtrail", "profile": "lean", "retention_days": 30}
    assert call["headers"]["authorization"] == "Bearer " + KEY
    assert call["headers"]["accept"] == "application/json"


def test_no_key_means_no_authorization_header():
    client, transport = client_of((200, {"status": "ok"}), api_key=None, env={})
    client.healthz()
    assert "authorization" not in transport.last["headers"]


def test_the_environment_supplies_the_url_and_the_key():
    client = Client(env={"TRAILGREP_API_URL": "https://trailgrep.example.com/",
                         "TRAILGREP_API_KEY": KEY})
    assert client.base_url == "https://trailgrep.example.com"
    assert client.api_key == KEY
    assert isinstance(client.transport, UrllibTransport)
    assert Client(env={}).base_url == "http://127.0.0.1:8280"


def test_path_segments_are_quoted():
    client, transport = client_of((200, {}))
    client.entities.get("ip", "198.51.100.7/32")
    assert transport.last["path"] == "/v1/entities/ip/198.51.100.7%2F32"
    client.lookups.get("my table")
    assert transport.last["path"] == "/v1/lookup-tables/my%20table"


def test_none_filters_are_left_out_and_lists_repeat():
    client, transport = client_of((200, {"items": [], "next": None}))
    client.alerts.list(status=["open", "acknowledged"], severity=None, limit=5)
    assert transport.last["query"] == {"status": ["open", "acknowledged"], "limit": 5}
    assert encode_query(transport.last["query"]) == "status=open&status=acknowledged&limit=5"
    assert encode_query({"refresh": True, "q": None, "n": 0}) == "refresh=true&n=0"
    assert encode_query(None) == ""


def test_an_empty_response_is_none_and_a_file_is_bytes():
    client, transport = client_of((204, None), (200, b"a,b\n1,2\n", {"content-type": "text/csv"}))
    assert client.storage_accounts.delete("sa_1") is None
    assert client.query.export("team=a", format="csv") == b"a,b\n1,2\n"
    assert transport.last["body"] == {"query": "team=a", "format": "csv"}


def test_a_rule_given_as_text_is_sent_as_yaml():
    client, transport = client_of((201, {"id": "r1"}))
    client.rules.create("id: r1\nname: R\n")
    assert transport.last["body"] == {"yaml": "id: r1\nname: R\n"}
    client.rules.create({"id": "r1", "name": "R"})
    assert transport.last["body"] == {"id": "r1", "name": "R"}


def test_a_lookup_upload_sends_bytes_with_a_content_type():
    client, transport = client_of((201, {"name": "iocs"}))
    client.lookups.put("iocs", data=b"ip,note\n198.51.100.9,scanner\n", format="csv",
                       key_type="cidr")
    call = transport.last
    assert (call["method"], call["path"]) == ("PUT", "/v1/lookup-tables/iocs")
    assert call["body"] == b"ip,note\n198.51.100.9,scanner\n"
    assert call["headers"]["content-type"] == "text/csv"
    assert call["query"] == {"format": "csv", "key_type": "cidr"}
    client.lookups.put("iocs", rows=[{"ip": "198.51.100.9"}], description="hunt")
    assert transport.last["body"] == {"rows": [{"ip": "198.51.100.9"}], "description": "hunt"}
    with pytest.raises(TypeError):
        client.lookups.put("iocs")


def test_rule_sync_sends_the_archive_as_base64():
    client, transport = client_of((200, {"applied": True}))
    client.rules.sync(b"PK\x03\x04zip", dry_run=True)
    assert transport.last["body"] == {"archive": "UEsDBHppcA=="}
    assert transport.last["query"] == {"dry_run": True, "prune": True}


# -- errors --------------------------------------------------------------------------


def test_an_api_error_carries_status_code_message_and_extra_fields():
    client, _ = client_of((400, error_body("invalid_query", "expected a value after `=`",
                                           position=5)))
    with pytest.raises(ApiError) as caught:
        client.query("team=")
    err = caught.value
    assert (err.status, err.code, err.message) == (400, "invalid_query",
                                                   "expected a value after `=`")
    assert err.details == {"position": 5}
    assert err.position == 5
    assert str(err) == "expected a value after `=`"
    assert err.to_dict() == error_body("invalid_query", "expected a value after `=`", position=5)
    with pytest.raises(AttributeError):
        err.no_such_field


def test_a_permission_error_lists_what_is_needed():
    client, _ = client_of((403, error_body("forbidden", "Your role does not allow this.",
                                           needs=["rules:promote"])))
    with pytest.raises(ApiError) as caught:
        client.rules.promote("r1")
    assert caught.value.status == 403
    assert caught.value.needs == ["rules:promote"]


def test_an_error_that_is_not_the_api_shape_still_has_a_message():
    client, _ = client_of((502, b"<html>Bad Gateway</html>", {"content-type": "text/html"}))
    with pytest.raises(ApiError) as caught:
        client.status()
    assert caught.value.status == 502
    assert caught.value.code == "http_502"
    assert "Bad Gateway" in caught.value.message
    client, _ = client_of((404, None))
    with pytest.raises(ApiError) as caught:
        client.alerts.get("alr_x")
    assert caught.value.message == "No such resource."


def test_fields_beside_the_error_object_are_kept():
    client, _ = client_of((400, {"error": {"code": "invalid_query", "message": "bad"},
                                 "ok": False, "valid": False}))
    with pytest.raises(ApiError) as caught:
        client.query.validate("| |")
    assert caught.value.details == {"ok": False, "valid": False}


def test_json_that_does_not_parse_is_reported():
    client, _ = client_of((200, b"{not json", {"content-type": "application/json"}))
    with pytest.raises(ApiError) as caught:
        client.status()
    assert caught.value.code == "bad_response"


# -- paging --------------------------------------------------------------------------


def test_paginate_follows_next_until_it_is_null():
    client, transport = client_of(
        (200, {"items": [{"id": 1}, {"id": 2}], "next": "c1"}),
        (200, {"items": [{"id": 3}], "next": "c2"}),
        (200, {"items": [], "next": None}))
    assert [item["id"] for item in client.alerts.iter(status="open")] == [1, 2, 3]
    assert [call["query"].get("cursor") for call in transport.calls] == [None, "c1", "c2"]
    assert all(call["query"]["status"] == "open" for call in transport.calls)
    assert transport.calls[0]["query"]["limit"] == 100


def test_paginate_stops_at_the_limit_without_another_request():
    client, transport = client_of(
        (200, {"items": [{"id": 1}, {"id": 2}], "next": "c1"}),
        (200, {"items": [{"id": 3}, {"id": 4}], "next": "c2"}))
    assert [item["id"] for item in client.rules.iter(limit=3)] == [1, 2, 3]
    assert len(transport.calls) == 2
    assert transport.calls[0]["query"]["limit"] == 3


def test_paginate_does_not_loop_on_a_repeated_cursor():
    """Nor does it end quietly: the list was not read to its end."""
    client, transport = client_of((200, {"items": [{"id": 1}], "next": "same"}))
    read = []
    with pytest.raises(ApiError) as caught:
        for item in client.paginate("/v1/cases"):
            read.append(item["id"])
    assert read == [1, 1] and len(transport.calls) == 2
    assert caught.value.code == "incomplete_result" and caught.value.details["rows"] == 2
    client, transport = client_of((200, {"items": [{"id": 1}], "next": "same"}))
    assert [item["id"] for item in client.paginate("/v1/cases", allow_partial=True)] == [1, 1]
    assert len(transport.calls) == 2


def test_audit_iter_reads_on_with_the_cursor_the_server_gives():
    client, transport = client_of(
        (200, {"items": [{"id": "a3", "at": "2026-12-24T09:00:00.5Z"},
                         {"id": "a2", "at": "2026-12-24T09:00:00.5Z"}],
               "truncated": True, "next": "c-1"}),
        (200, {"items": [{"id": "a1", "at": "2026-12-24T09:00:00.5Z"}],
               "truncated": False, "next": None}))
    read = [item["id"] for item in client.audit.iter(action="rule.*", start="-7d")]
    assert read == ["a3", "a2", "a1"]
    first, second = (call["query"] for call in transport.calls)
    assert first.get("cursor") is None and second["cursor"] == "c-1"
    assert second["action"] == "rule.*" and second["start"] == "-7d"
    assert second.get("end") is None        # the cursor says where to go on, not a time


def test_audit_iter_does_not_end_quietly_where_the_server_cannot_read_on():
    note = "Older audit events are not on this page, and it holds none to continue from."
    client, _ = client_of(
        (200, {"items": [{"id": "a3"}], "truncated": True, "next": "c-1"}),
        (200, {"items": [], "truncated": True, "next": None, "note": note}))
    read = []
    with pytest.raises(ApiError) as caught:
        for item in client.audit.iter():
            read.append(item["id"])
    assert read == ["a3"]                                # what came before the stop is kept
    assert caught.value.code == "incomplete_result" and note in caught.value.message

    # A server that gives the same cursor again would be asked for ever.
    client, transport = client_of(
        (200, {"items": [{"id": "a3"}], "truncated": True, "next": "c-1"}))
    with pytest.raises(ApiError) as caught:
        list(client.audit.iter())
    assert caught.value.code == "incomplete_result" and len(transport.calls) == 2


def test_audit_iter_stops_at_the_limit_asked_for():
    client, transport = client_of(
        (200, {"items": [{"id": "a3"}, {"id": "a2"}], "truncated": True, "next": "c-1"}))
    assert [item["id"] for item in client.audit.iter(limit=2, page_size=2)] == ["a3", "a2"]
    assert len(transport.calls) == 1 and transport.last["query"]["limit"] == 2


# -- queries -------------------------------------------------------------------------


def test_query_returns_events_as_rows():
    client, transport = client_of((200, {
        "columns": None, "rows": None, "events": [{"msg": "a"}, {"msg": "b"}],
        "meta": {"matched": 2, "partial": False}}))
    rows = client.query("team=a", start="-1h", limit=2)
    assert isinstance(rows, Rows) and rows == [{"msg": "a"}, {"msg": "b"}]
    assert rows.columns is None and not rows.is_table
    assert rows.meta["matched"] == 2
    assert transport.last["body"] == {"query": "team=a", "start": "-1h", "limit": 2}


def test_query_returns_a_table_as_dict_rows():
    client, _ = client_of((200, {"columns": ["team", "count"], "rows": [["a", 2], ["b", 3]],
                                 "events": None, "meta": {}}))
    rows = client.query("* | stats count() by team")
    assert rows == [{"team": "a", "count": 2}, {"team": "b", "count": 3}]
    assert rows.columns == ["team", "count"] and rows.is_table


def page(status, events, total=None, error=None):
    return (200, {"job_id": "job_1", "status": status, "total_rows": total, "error": error,
                  "result": {"columns": None, "rows": None, "events": events, "meta": {}}})


def test_query_iter_waits_for_the_job_and_pages_its_rows():
    naps = []
    client, transport = client_of(
        (202, {"job_id": "job_1", "status": "queued"}),
        page("running", []),
        page("done", [{"n": 1}, {"n": 2}], total=3),
        page("done", [{"n": 3}], total=3),
        sleep=naps.append)
    assert [row["n"] for row in client.query_iter("team=a", start="-7d", page_size=2)] == [1, 2, 3]
    assert naps == [0.5]
    paths = [(call["method"], call["path"]) for call in transport.calls]
    assert paths[0] == ("POST", "/v1/query/jobs")
    assert paths[1:] == [("GET", "/v1/query/jobs/job_1")] * 3
    assert [call["query"]["offset"] for call in transport.calls[1:]] == [0, 0, 2]
    assert transport.calls[0]["body"] == {"query": "team=a", "start": "-7d"}


def test_query_iter_raises_when_the_job_fails():
    client, transport = client_of(
        (202, {"job_id": "job_1"}),
        page("failed", [], error={"code": "engine_error", "message": "The engine went away."}),
        sleep=lambda seconds: None)
    with pytest.raises(ApiError) as caught:
        list(client.query_iter("team=a"))
    assert caught.value.code == "engine_error"
    assert caught.value.message == "The engine went away."
    assert transport.last["method"] == "GET"  # a failed job is not cancelled again


def test_query_iter_cancels_a_job_that_is_abandoned_or_too_slow():
    client, transport = client_of(
        (202, {"job_id": "job_1"}), page("running", [{"n": 1}]), (200, {"cancelled": True}),
        sleep=lambda seconds: None)
    rows = client.query_iter("team=a")
    assert next(rows) == {"n": 1}
    rows.close()
    assert (transport.last["method"], transport.last["path"]) == ("DELETE", "/v1/query/jobs/job_1")

    client, transport = client_of((202, {"job_id": "job_2"}), page("running", []),
                                  sleep=lambda seconds: None)
    with pytest.raises(ApiError) as caught:
        list(client.query_iter("team=a", timeout=1.0, poll=0.5))
    assert caught.value.code == "job_timeout"
    assert transport.last["method"] == "DELETE"


def done(events, total, more, notes=()):
    """The page of a finished job, with what the job says about its result."""
    status, body = page("done", events, total=total)
    body["more"] = more
    body["result"]["meta"] = {"more": more, "notes": list(notes)}
    return status, body


def test_query_iter_raises_after_the_rows_of_a_job_that_is_cut():
    note = "The job holds 3 events, the most it keeps; more events match."
    client, transport = client_of(
        (202, {"job_id": "job_1"}), done([{"n": 1}, {"n": 2}], 3, True, [note]),
        done([{"n": 3}], 3, True, [note]), sleep=lambda seconds: None)
    rows = client.query_iter("team=a", page_size=2)
    read = []
    with pytest.raises(ApiError) as caught:
        for row in rows:
            read.append(row["n"])
    assert read == [1, 2, 3]                             # every row the job holds comes first
    assert caught.value.code == "incomplete_result"
    assert "job_1" in caught.value.message and note in caught.value.message
    assert rows.more is True and rows.notes == [note] and rows.job_id == "job_1"
    assert transport.last["method"] == "GET"             # the job is done: nothing to cancel


def test_query_iter_with_max_rows_gives_the_rows_asked_for_and_says_that_more_match():
    note = "The job holds 2 events, the most it keeps; more events match."
    client, transport = client_of(
        (202, {"job_id": "job_1"}), done([{"n": 1}, {"n": 2}], 2, True, [note]),
        sleep=lambda seconds: None)
    rows = client.query_iter("team=a", max_rows=2)
    assert rows.more is None                             # not known before the last row
    assert [row["n"] for row in rows] == [1, 2]          # the cut the caller asked for
    assert rows.more is True and rows.notes == [note]
    assert transport.calls[0]["body"]["limit"] == 2

    # Fewer rows than asked for, and still not every row: the search stopped early.
    client, _ = client_of(
        (202, {"job_id": "job_1"}),
        done([{"n": 1}], 1, True, ["The search stopped after 200,000 events."]),
        sleep=lambda seconds: None)
    with pytest.raises(ApiError) as caught:
        list(client.query_iter("team=a", max_rows=2))
    assert caught.value.code == "incomplete_result"
    assert "The search stopped after 200,000 events." in caught.value.message


def test_query_iter_of_a_whole_job_says_so():
    client, _ = client_of(
        (202, {"job_id": "job_1"}), done([{"n": 1}], 1, False, ["Searched 1 index."]),
        sleep=lambda seconds: None)
    rows = client.query_iter("team=a")
    assert list(rows) == [{"n": 1}]
    assert rows.more is False and rows.notes == ["Searched 1 index."]
    assert rows.meta["more"] is False and rows.job_id == "job_1"


# -- HTTP ----------------------------------------------------------------------------


class Answer(object):
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {"Content-Type": "application/json"}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return False


def test_urllib_transport_builds_the_request():
    seen = {}

    def opener(request, timeout):
        seen.update(url=request.full_url, method=request.get_method(), data=request.data,
                    headers={name.lower(): value for name, value in request.header_items()},
                    timeout=timeout)
        return Answer(200, b'{"items": [], "next": null}')

    client = Client("http://127.0.0.1:8280/", api_key=KEY)
    client.transport = UrllibTransport("http://127.0.0.1:8280/", timeout=5, opener=opener)
    assert client.rules.list(status="active", limit=10) == {"items": [], "next": None}
    assert seen["url"] == "http://127.0.0.1:8280/v1/rules?status=active&limit=10"
    assert seen["method"] == "GET" and seen["data"] is None and seen["timeout"] == 5
    assert seen["headers"]["authorization"] == "Bearer " + KEY
    client.indexes.create("main")
    assert seen["method"] == "POST" and json.loads(seen["data"]) == {"name": "main"}
    assert seen["headers"]["content-type"] == "application/json"


def test_urllib_transport_turns_http_errors_into_api_errors():
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found",
                                     {"Content-Type": "application/json"},
                                     io.BytesIO(b'{"error": {"code": "not_found", '
                                                b'"message": "No such alert."}}'))

    client = Client(transport=UrllibTransport("http://127.0.0.1:8280", opener=refuse))
    with pytest.raises(ApiError) as caught:
        client.alerts.get("alr_x")
    assert (caught.value.status, caught.value.code) == (404, "not_found")

    def unreachable(request, timeout):
        raise urllib.error.URLError("Connection refused")

    client = Client(transport=UrllibTransport("http://127.0.0.1:8280", opener=unreachable))
    with pytest.raises(ApiError) as caught:
        client.status()
    assert caught.value.status == 0 and caught.value.code == "unreachable"
    assert "http://127.0.0.1:8280" in caught.value.message


def test_a_url_that_is_not_http_is_refused():
    with pytest.raises(ValueError):
        UrllibTransport("127.0.0.1:8280")
    with pytest.raises(ValueError):
        Client("ftp://example.com")


# -- headers, sessions, exports and the newer routes ---------------------------------


SESSION = {"set-cookie": "trailgrep_session=pls_abc123; Path=/; HttpOnly; SameSite=Lax"}
HALF = {"set-cookie": "trailgrep_mfa=half-1; Path=/v1/auth; HttpOnly"}
MFA_REQUIRED = {"error": {"code": "mfa_required", "message": "A code is needed."},
                "mfa": {"csrf_token": "csrf-1"}}


def test_default_headers_go_with_every_request():
    client, transport = client_of((200, {"items": [], "next": None}),
                                  headers={"X-Trailgrep-Client": "cli"})
    client.rules.list()
    client.indexes.create("main")
    assert [call["headers"]["x-trailgrep-client"] for call in transport.calls] == ["cli", "cli"]
    assert transport.last["headers"]["authorization"] == "Bearer " + KEY
    # A header given for one request wins over the default of the same name.
    client.request("GET", "/v1/status", headers={"x-trailgrep-client": "notebook"})
    assert transport.last["headers"]["x-trailgrep-client"] == "notebook"


def test_login_keeps_the_session_and_sends_it_as_a_bearer():
    client, transport = client_of((200, {"user": {"username": "dana"}}, SESSION),
                                  (200, {"user": {"username": "dana"}}),
                                  (200, {"ok": True}), (200, {"status": "ok"}), api_key="")
    assert client.login("dana", "a long passphrase 42")["user"]["username"] == "dana"
    first = transport.calls[0]
    assert (first["method"], first["path"]) == ("POST", "/v1/auth/login")
    assert first["body"] == {"username": "dana", "password": "a long passphrase 42"}
    assert "authorization" not in first["headers"]
    assert client.session_token == "pls_abc123"
    client.me()
    assert transport.last["headers"]["authorization"] == "Bearer pls_abc123"
    client.logout()
    assert (transport.last["method"], transport.last["path"]) == ("POST", "/v1/auth/logout")
    assert client.session_token is None
    client.healthz()
    assert "authorization" not in transport.last["headers"]


def test_login_with_a_code_does_the_second_step():
    client, transport = client_of((403, MFA_REQUIRED, HALF),
                                  (200, {"user": {"username": "dana"}}, SESSION),
                                  api_key="")
    client.login("dana", "a long passphrase 42", code="123456")
    second = transport.calls[1]
    assert (second["method"], second["path"]) == ("POST", "/v1/auth/mfa/verify")
    assert second["body"] == {"code": "123456"}
    assert second["headers"]["cookie"] == "trailgrep_mfa=half-1"
    assert second["headers"]["x-csrf-token"] == "csrf-1"
    assert "authorization" not in second["headers"]
    assert client.session_token == "pls_abc123"


def test_login_without_a_code_raises_and_the_second_step_can_follow():
    client, transport = client_of((403, MFA_REQUIRED, HALF),
                                  (200, {"user": {"username": "dana"}}, SESSION),
                                  api_key="")
    with pytest.raises(ApiError) as caught:
        client.login("dana", "a long passphrase 42")
    assert caught.value.code == "mfa_required" and client.session_token is None
    client.auth.mfa_verify("654321")
    assert transport.last["body"] == {"code": "654321"}
    assert client.session_token == "pls_abc123"


def test_a_second_step_without_a_sign_in_is_refused_before_any_request():
    client, transport = client_of((200, {}), api_key="")
    with pytest.raises(ApiError) as caught:
        client.auth.mfa_verify("123456")
    assert caught.value.status == 0 and transport.calls == []


def test_a_wrong_password_raises_and_keeps_no_session():
    client, _ = client_of((401, error_body("unauthenticated", "invalid user name or "
                                                               "password")), api_key="")
    with pytest.raises(ApiError) as caught:
        client.login("dana", "not it")
    assert caught.value.status == 401 and client.session_token is None


def test_urllib_transport_keeps_every_set_cookie_header():
    class Cookies(object):
        def items(self):
            return [("Content-Type", "application/json"),
                    ("Set-Cookie", "trailgrep_session=pls_abc123; Path=/"),
                    ("Set-Cookie", "trailgrep_csrf=tok; Path=/")]

    def opener(request, timeout):
        return Answer(200, b'{"user": {"username": "dana"}}', Cookies())

    client = Client("http://127.0.0.1:8280", api_key="")
    client.transport = UrllibTransport("http://127.0.0.1:8280", opener=opener)
    client.login("dana", "a long passphrase 42")
    assert client.session_token == "pls_abc123"


def test_query_sends_the_index_and_reports_what_was_cut():
    client, transport = client_of((200, {"events": [{"team": "a"}], "meta": {
        "more": True, "indexes": ["main", "other"],
        "notes": ["Only the first 1 events are shown."]}}))
    rows = client.query("team=a", start="all", index=["main", "other"], limit=1)
    assert transport.last["body"] == {"query": "team=a", "start": "all", "limit": 1,
                                      "index": ["main", "other"]}
    assert rows.more is True and rows.indexes == ["main", "other"]
    assert rows.notes == ["Only the first 1 events are shown."]
    client.query("team=a", index="logs-*", start="-2w")
    assert transport.last["body"]["index"] == "logs-*"
    assert transport.last["body"]["start"] == "-2w"
    client.query("team=a")
    assert "index" not in transport.last["body"]
    client.query.validate("team=a", index="main", start="-1y")
    assert transport.last["body"] == {"query": "team=a", "index": "main", "start": "-1y"}


def test_rows_without_the_newer_meta_say_nothing_was_cut():
    client, _ = client_of((200, {"events": [{"team": "a"}], "meta": {"matched": 1}}))
    rows = client.query("team=a")
    assert rows.more is False and rows.indexes == [] and rows.notes == []


def test_export_returns_bytes_with_what_the_server_said_about_them():
    client, transport = client_of(
        (200, b"team\na\n", {"content-type": "text/csv", "x-trailgrep-more": "true",
                             "x-trailgrep-row-cap": "1",
                             "x-trailgrep-note": "Only the first row is in the file."}),
        (200, b"team\na\n", {"content-type": "text/csv", "x-trailgrep-more": "unknown"}),
        (200, b"team\na\n", {"content-type": "text/csv", "x-trailgrep-more": "false"}),
        (200, b"team\na\n", {"content-type": "text/csv"}))
    cut = client.query.export("team=a", format="csv", index="main", start="all", limit=1)
    assert cut == b"team\na\n" and isinstance(cut, bytes)
    assert cut.more is True and cut.row_cap == 1
    assert cut.note == "Only the first row is in the file."
    assert transport.last["body"]["index"] == "main" and transport.last["body"]["start"] == "all"
    assert client.query.export("team=a").more is None      # the server could not tell
    whole = client.query.export("team=a")
    assert whole.more is False and whole.note is None and whole.row_cap is None
    assert client.query.export("team=a").more is None      # an older server: no header


def test_the_bulk_backtest_sends_its_selection_and_waits_for_the_job():
    naps = []
    running = {"id": "bt_1", "state": "running"}
    client, transport = client_of((202, running), (200, running),
                                  (200, {"id": "bt_1", "state": "done", "rules": []}),
                                  sleep=naps.append)
    job = client.rules.backtest_all("-30d", rule_ids="a.one, a.two", severity=["high"],
                                    index="backfill", max_rules=5, step="15m")
    assert transport.last["body"] == {
        "start": "-30d", "end": "now", "rule_ids": ["a.one", "a.two"], "severity": ["high"],
        "index": "backfill", "max_rules": 5, "step": "15m"}
    assert "open_alerts" not in transport.last["body"], "nothing is opened unless asked"
    done = client.rules.wait_backtest(job, poll=3.0)
    assert done["state"] == "done" and naps == [3.0, 3.0]
    assert [call["path"] for call in transport.calls[1:]] == ["/v1/rules/backtest/bt_1"] * 2
    client.rules.backtest_all("-1d", open_alerts=True, notify=True, background=True)
    assert transport.last["body"] == {"start": "-1d", "end": "now", "open_alerts": True,
                                      "notify": True, "async": True}


def test_waiting_for_a_backtest_gives_up_after_the_timeout():
    client, transport = client_of((200, {"id": "bt_1", "state": "running"}),
                                  sleep=lambda seconds: None)
    with pytest.raises(ApiError) as caught:
        client.rules.wait_backtest("bt_1", poll=2.0, timeout=4.0)
    assert caught.value.code == "job_timeout"
    assert all(call["method"] == "GET" for call in transport.calls), "the job is left running"


def test_the_entity_list_takes_sort_and_cursor_and_iter_follows_next():
    page_one = {"items": [{"kind": "user", "value": "alice"}], "total": 2, "next": "c1"}
    page_two = {"items": [{"kind": "user", "value": "alicia"}], "total": 2, "next": None}
    client, transport = client_of((200, page_one), (200, page_two), (200, page_one),
                                  (200, page_two))
    first = client.entities.search(kind="user", q="ali", sort="alerts", limit=1)
    assert first["next"] == "c1"
    assert transport.last["query"] == {"kind": "user", "q": "ali", "limit": 1,
                                       "sort": "alerts"}
    second = client.entities.search(kind="user", q="ali", sort="alerts", limit=1,
                                    cursor=first["next"])
    assert transport.last["query"]["cursor"] == "c1" and second["next"] is None
    found = list(client.entities.iter(kind="user", q="ali", sort="alerts"))
    assert [item["value"] for item in found] == ["alice", "alicia"]
    assert transport.calls[-2]["query"]["sort"] == "alerts"
    assert "cursor" not in transport.calls[-2]["query"]
    assert transport.calls[-1]["query"]["cursor"] == "c1"


def test_the_entity_kinds_come_from_the_server():
    client, transport = client_of((200, {"q": "", "kind": None, "candidates": [],
                                         "kinds": ["user", "ip", "resource", "satellite"]}))
    assert client.entities.kinds() == ["user", "ip", "resource", "satellite"]
    assert (transport.last["path"], transport.last["query"]) == ("/v1/entities/resolve",
                                                                 {"q": ""})


def test_a_legal_hold_a_deletion_and_the_budget_send_what_the_routes_take():
    client, transport = client_of((200, {}))
    client.indexes.place_legal_hold("main", "Matter 42", reference="M-42")
    assert (transport.last["method"], transport.last["path"]) == \
        ("POST", "/v1/indexes/main/legal-hold")
    assert transport.last["body"] == {"reason": "Matter 42", "reference": "M-42"}
    client.indexes.release_legal_hold("main", "Matter closed")
    assert transport.last["method"] == "DELETE"
    assert transport.last["body"] == {"reason": "Matter closed"}
    client.indexes.delete_events("main", "team=a", start="-1d")
    assert transport.last["body"] == {"query": "team=a", "start": "-1d", "dry_run": True}, \
        "a deletion only counts unless it is asked to delete"
    client.indexes.delete_events("main", "team=a", reason="A test tenant", dry_run=False,
                                 confirm=3)
    assert transport.last["body"] == {"query": "team=a", "reason": "A test tenant",
                                      "dry_run": False, "confirm": 3}
    client.usage.set_budget(500, warn_at=[0.5, 1.0], on_exceed="pause")
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/usage/budget")
    assert transport.last["body"] == {"monthly_gb": 500, "warn_at": [0.5, 1.0],
                                      "on_exceed": "pause"}
    client.usage.set_budget(None)
    assert transport.last["body"] == {"monthly_gb": None}
    client.reports.run("rep_1", range={"start": "-7d", "end": "now"}, deliver=False)
    assert transport.last["body"] == {"range": {"start": "-7d", "end": "now"},
                                      "deliver": False}
    client.entities.resolve("198.51.100.7")
    assert transport.last["query"] == {"q": "198.51.100.7"}


# -- routes of the fourth round: tail, alert metrics, service accounts, secrets ----------


def test_tail_sends_the_cursor_and_follow_waits_as_long_as_each_answer_says():
    first = {"items": [{"_id": "1", "msg": "a"}], "next": "c1", "poll_after_ms": 2000}
    second = {"items": [], "next": "c2", "poll_after_ms": 250}
    third = {"items": [{"_id": "2", "msg": "b"}, {"_id": "3", "msg": "c"}], "next": "c3",
             "poll_after_ms": 2000}
    naps = []
    client, transport = client_of((200, first), (200, second), (200, third), sleep=naps.append)
    one = client.query.tail("team=a", limit=5, start="-1h", index=["main", "aws-*"])
    assert one == first
    assert (transport.last["method"], transport.last["path"]) == ("POST", "/v1/query/tail")
    assert transport.last["body"] == {"query": "team=a", "limit": 5, "start": "-1h",
                                      "index": ["main", "aws-*"]}

    client, transport = client_of((200, first), (200, second), (200, third), sleep=naps.append)
    found = list(client.query.follow("team=a", index="main", last=1, polls=3))
    assert [event["_id"] for event in found] == ["1", "2", "3"]
    assert naps == [2.0, 0.25], "the wait is the one the answer before asked for"
    assert [call["body"].get("after") for call in transport.calls] == [None, "c1", "c2"]
    assert transport.calls[0]["body"]["limit"] == 1 and "limit" not in transport.calls[1]["body"]

    # With last=0 the events that were already there are not yielded, and without `polls`
    # the generator goes on until the caller leaves the loop.
    client, transport = client_of((200, first), (200, third), sleep=naps.append)
    stream = client.query.follow("team=a")
    assert next(stream)["_id"] == "2"
    stream.close()
    assert len(transport.calls) == 2


def test_alert_metrics_and_response_targets():
    client, transport = client_of((200, {"totals": {"opened": 3}, "groups": []}),
                                  (200, {"value": {"critical": {"resolve_minutes": 240}}}),
                                  (200, {"value": None}))
    assert client.alerts.metrics(start="-7d", end="now", group_by="rule")["totals"] == \
        {"opened": 3}
    assert (transport.last["method"], transport.last["path"]) == ("GET", "/v1/alerts/metrics")
    assert transport.last["query"] == {"start": "-7d", "end": "now", "group_by": "rule"}
    client.alerts.sla()
    assert (transport.last["method"], transport.last["path"]) == ("GET", "/v1/alerts/sla")
    client.alerts.set_sla({"critical": {"resolve_minutes": 240}})
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/alerts/sla")
    assert transport.last["body"] == {"value": {"critical": {"resolve_minutes": 240}}}


def test_a_setting_is_put_with_the_version_that_was_read():
    client, transport = client_of((200, {}))
    client.settings.put("auth", {"lockout_threshold": 5})
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/settings/auth")
    assert transport.last["body"] == {"value": {"lockout_threshold": 5}}
    client.settings.put("auth", {"lockout_threshold": 6}, version=4)
    assert transport.last["body"] == {"value": {"lockout_threshold": 6}, "version": 4}


def test_service_accounts_and_their_keys():
    client, transport = client_of((200, {}))
    client.service_accounts.create("ci-sync", ["detection_engineer"],
                                   description="Rule sync from CI")
    assert (transport.last["method"], transport.last["path"]) == ("POST", "/v1/service-accounts")
    assert transport.last["body"] == {"name": "ci-sync", "roles": ["detection_engineer"],
                                      "description": "Rule sync from CI"}
    client.service_accounts.update("sa_1", ["reader"], enabled=False, version=3)
    assert (transport.last["method"], transport.last["path"]) == \
        ("PUT", "/v1/service-accounts/sa_1")
    assert transport.last["body"]["roles"] == ["reader"]
    assert transport.last["body"]["enabled"] is False
    client.service_accounts.create_key("sa_1", "ci", expires_in_days=90,
                                       allowed_cidrs=["198.51.100.0/24"])
    assert (transport.last["method"], transport.last["path"]) == \
        ("POST", "/v1/service-accounts/sa_1/keys")
    assert transport.last["body"] == {"name": "ci", "expires_in_days": 90,
                                      "allowed_cidrs": ["198.51.100.0/24"]}
    client.service_accounts.keys("sa_1")
    assert (transport.last["method"], transport.last["path"]) == \
        ("GET", "/v1/service-accounts/sa_1/keys")
    client.service_accounts.revoke_key("sa_1", "key_9")
    assert (transport.last["method"], transport.last["path"]) == \
        ("DELETE", "/v1/service-accounts/sa_1/keys/key_9")
    client.service_accounts.delete("sa_1")
    assert (transport.last["method"], transport.last["path"]) == \
        ("DELETE", "/v1/service-accounts/sa_1")
    client.keys.create("ci", ["reader"], allowed_cidrs=["203.0.113.0/24"])
    assert transport.last["body"]["allowed_cidrs"] == ["203.0.113.0/24"]


def test_secret_rotation_sends_no_key_and_no_secret():
    client, transport = client_of((200, {"rotated": 2, "old_keys_still_needed": False}))
    assert client.secrets.rotate()["rotated"] == 2
    assert (transport.last["method"], transport.last["path"]) == \
        ("POST", "/v1/admin/secrets/rotate")
    assert transport.last["body"] in (None, {}), "the keys stay in the server's environment"
    client.secrets.status(limit=10)
    assert (transport.last["method"], transport.last["path"], transport.last["query"]) == \
        ("GET", "/v1/admin/secrets", {"limit": 10})


def test_the_entity_list_filters_by_risk():
    client, transport = client_of((200, {"items": [], "next": None}))
    client.entities.search(kind="user", sort="risk", min_risk=50)
    assert transport.last["query"] == {"kind": "user", "sort": "risk", "min_risk": 50}
    assert list(client.entities.iter(sort="risk", min_risk=0)) == []
    assert transport.last["query"]["min_risk"] == 0, "zero is a value, not a missing one"


def test_rejected_records_playbook_templates_and_intake_send_what_the_routes_take():
    page_one = {"items": [{"reason": "invalid_json", "text": "{oops"}], "next": "41", "total": 2}
    page_two = {"items": [{"reason": "invalid_json", "text": "{again"}], "next": None,
                "total": 2}
    client, transport = client_of((200, page_one), (200, page_one), (200, page_two),
                                  (200, {}))
    found = client.connections.rejects("con_1", reason="invalid_json", limit=1)
    assert found["next"] == "41"
    assert (transport.last["method"], transport.last["path"], transport.last["query"]) == \
        ("GET", "/v1/connections/con_1/rejects", {"reason": "invalid_json", "limit": 1})
    texts = [item["text"] for item in client.connections.iter_rejects("con_1")]
    assert texts == ["{oops", "{again"] and transport.last["query"]["cursor"] == "41"
    client.connections.clear_rejects("con_1", "App logs")
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("DELETE", "/v1/connections/con_1/rejects", {"name": "App logs"})

    client.playbooks.templates()
    assert (transport.last["method"], transport.last["path"]) == \
        ("GET", "/v1/playbooks/templates")

    client.intake.endpoints(receiver_id="rcv_1", listener_id="lsn_1")
    assert (transport.last["path"], transport.last["query"]) == \
        ("/v1/intake/endpoints", {"receiver_id": "rcv_1", "listener_id": "lsn_1"})
    client.intake.endpoints()
    assert transport.last["query"] is None
    listener = {"name": "Firewalls", "protocol": "udp", "host": "198.51.100.10", "port": 5514,
                "receiver_id": "rcv_1", "enabled": True}
    client.intake.create_listener(listener)
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("POST", "/v1/intake/listeners", listener)
    client.intake.listeners()
    assert (transport.last["method"], transport.last["path"]) == ("GET", "/v1/intake/listeners")
    client.intake.get_listener("lsn_1")
    assert transport.last["path"] == "/v1/intake/listeners/lsn_1"
    client.intake.update_listener("lsn_1", dict(listener, enabled=False))
    assert (transport.last["method"], transport.last["body"]["enabled"]) == ("PUT", False)
    client.intake.delete_listener("lsn_1")
    assert (transport.last["method"], transport.last["path"]) == \
        ("DELETE", "/v1/intake/listeners/lsn_1")


def test_threat_feeds_send_what_the_routes_take():
    feed = {"id": "blocklist", "status": "never_fetched"}
    listed = {"items": [feed], "next": None, "total": 1, "types": ["plain", "csv"],
              "presets": [{"id": "cisa_kev", "licence": "CC0 1.0 Universal", "enabled": False}]}
    client, transport = client_of((200, listed))
    assert client.threat_feeds.list() == listed
    assert (transport.last["method"], transport.last["path"], transport.last["query"]) == \
        ("GET", "/v1/threat-feeds", None)
    assert client.threat_feeds.presets() == listed["presets"]

    client.threat_feeds.get("block list")
    assert (transport.last["method"], transport.last["path"]) == \
        ("GET", "/v1/threat-feeds/block%20list")
    definition = {"name": "blocklist", "type": "plain", "bearer_token": "tok-example",
                  "url": "https://feeds.example.com/blocklist.txt", "expire_after_seconds": None}
    client.threat_feeds.create(definition)
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("POST", "/v1/threat-feeds", definition), "null means: keep indicators for ever"
    client.threat_feeds.add_preset("cisa_kev")
    assert transport.last["body"] == {"preset": "cisa_kev"}
    client.threat_feeds.add_preset("tor_exit_nodes", interval_seconds=7200, max_age_seconds=0)
    assert transport.last["body"] == {"preset": "tor_exit_nodes", "interval_seconds": 7200,
                                      "max_age_seconds": 0}
    client.threat_feeds.update("blocklist", {"interval_seconds": 900,
                                             "expire_after_seconds": None})
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("PUT", "/v1/threat-feeds/blocklist",
         {"interval_seconds": 900, "expire_after_seconds": None})
    client.threat_feeds.refresh("blocklist")
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("POST", "/v1/threat-feeds/blocklist/refresh", None)
    client.threat_feeds.delete("blocklist")
    assert (transport.last["method"], transport.last["path"]) == \
        ("DELETE", "/v1/threat-feeds/blocklist")

    draft = {"type": "plain", "url": "https://feeds.example.com/blocklist.txt"}
    client.threat_feeds.test(draft)
    assert (transport.last["method"], transport.last["path"], transport.last["body"]) == \
        ("POST", "/v1/threat-feeds/test", draft)
    client.threat_feeds.test(preset="cisa_kev")
    assert transport.last["body"] == {"preset": "cisa_kev"}
    client.threat_feeds.test(feed_id="blocklist")
    assert transport.last["body"] == {"id": "blocklist"}
    client.threat_feeds.test({"url": "https://feeds.example.com/v2.txt"}, feed_id="blocklist")
    assert transport.last["body"] == {"id": "blocklist",
                                      "url": "https://feeds.example.com/v2.txt"}
    assert draft == {"type": "plain", "url": "https://feeds.example.com/blocklist.txt"}, \
        "the caller's mapping is not changed"


def test_a_feed_that_cannot_be_fetched_is_an_answer_and_a_refused_change_an_error():
    failed = {"ok": False, "result": None, "feed": {"id": "blocklist", "status": "failed"},
              "error": "Feed blocklist: https://feeds.example.com/blocklist.txt answered "
                       "HTTP 503."}
    client, _ = client_of((200, failed))
    assert client.threat_feeds.refresh("blocklist") == failed

    client, _ = client_of((409, error_body(
        "managed_by_configuration", "The feed partner comes from the server's configuration "
        "(the threat_feeds setting), so it is changed there.")))
    for change in (lambda: client.threat_feeds.update("partner", {"interval_seconds": 60}),
                   lambda: client.threat_feeds.delete("partner")):
        with pytest.raises(ApiError) as caught:
            change()
        assert (caught.value.status, caught.value.code) == (409, "managed_by_configuration")


def test_removing_the_demo_returns_what_stays_behind():
    answer = {"removed": {"rules": 12, "indexes": 1},
              "left": [{"what": "_audit", "count": None,
                        "why": "An audit log is not edited."}],
              "line": "Demo data removed: 1 index, 12 rules. Its documents in the built-in "
                      "indexes _audit stay until the retention of each index removes them: "
                      "built-in indexes take no deletions."}
    client, transport = client_of((200, answer))
    assert client.demo.remove() == answer
    assert (transport.last["method"], transport.last["path"]) == ("DELETE", "/v1/demo")
