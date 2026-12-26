"""`POST /v1/collect/otlp/{receiver_id}/v1/logs`: who may send, what comes back."""

import base64
import gzip
import json

import pytest

from intake_testlib import bearer, export_request, indexed, log_record, make_push
from trailgrep.connections.receivers import PushRejected
from trailgrep.intake import otlp
from trailgrep.intake import protobuf as pb

T1 = 1797767990123456789   # 2026-12-20T11:59:50.123456789Z
PROTOBUF = {"Content-Type": "application/x-protobuf"}
JSON = {"Content-Type": "application/json"}


def url(receiver_id):
    return "/v1/collect/otlp/%s/v1/logs" % (receiver_id,)


def one(body="hello", **fields):
    return export_request([log_record(time=T1, body=body, **fields)],
                          {"service.name": "checkout"}, ("app", "1.0"))


def as_json(body="hello"):
    return json.dumps({"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name",
                                     "value": {"stringValue": "checkout"}}]},
        "scopeLogs": [{"logRecords": [{"timeUnixNano": str(T1),
                                       "body": {"stringValue": body}}]}]}]}).encode("utf-8")


def status_message(response):
    """The message of a `google.rpc.Status` answer, whichever encoding it is in."""
    if response.content_type == "application/json":
        return response.json_body()["message"]
    data = response.data()
    for number, wire, value in pb.fields(data):
        if number == 2:
            return pb.text(data, value, "message")
    return ""


def test_protobuf_is_stored_and_answered_with_an_empty_response(app, api, svc, push, clock):
    made, token, receiver = push
    sent = api("POST", url(receiver), body=one(severity_text="INFO", severity_number=9,
                                               attrs={"http.method": "GET"}),
               headers=dict(bearer(token), **PROTOBUF))
    assert (sent.status, sent.data(), sent.content_type) == (200, b"", "application/x-protobuf")
    (event,) = indexed(app, svc, clock)
    assert event["body"] == "hello" and event["severity_text"] == "INFO"
    assert event["attributes"] == {"http.method": "GET"}
    assert event["resource"] == {"service.name": "checkout"}
    assert event["scope_name"] == "app" and event["scope_version"] == "1.0"
    assert event["time"] == "2026-12-20T11:59:50.123456789Z"
    assert event["_time"].startswith("2026-12-20T11:59:50.123")   # the record's own time
    assert event["_type"] == "custom:json"


def test_json_is_stored_and_answered_with_an_empty_object(app, api, svc, push, clock):
    made, token, receiver = push
    sent = api("POST", url(receiver), body=as_json(), headers=dict(bearer(token), **JSON))
    assert (sent.status, sent.data(), sent.content_type) == (200, b"{}", "application/json")
    (event,) = indexed(app, svc, clock)
    assert event["body"] == "hello" and event["resource"] == {"service.name": "checkout"}
    usage = [row for row in app.usage_log if row["metric"] == "events_collected"]
    assert [row["amount"] for row in usage] == [1]
    assert usage[0]["connection_id"] == made["id"]


def test_gzip_is_read_whether_or_not_the_server_already_inflated_it(app, api, svc, push, clock):
    made, token, receiver = push
    packed = dict(bearer(token), **{"Content-Encoding": "gzip"})
    # As a request dispatched in process arrives: still compressed.
    first = api("POST", url(receiver), body=gzip.compress(one("still gzip")),
                headers=dict(packed, **PROTOBUF))
    # As the HTTP server hands it over: inflated, with the header left in place.
    second = api("POST", url(receiver), body=one("already inflated"),
                 headers=dict(packed, **PROTOBUF))
    third = api("POST", url(receiver), body=gzip.compress(as_json("json gzip")),
                headers=dict(packed, **JSON))
    # gzip without the header is recognised by its first bytes.
    fourth = api("POST", url(receiver), body=gzip.compress(one("no header")),
                 headers=dict(bearer(token), **PROTOBUF))
    assert [r.status for r in (first, second, third, fourth)] == [200] * 4
    assert sorted(event["body"] for event in indexed(app, svc, clock)) == [
        "already inflated", "json gzip", "no header", "still gzip"]


@pytest.mark.parametrize("style", ["bearer", "splunk", "basic", "header", "lower"])
def test_every_way_the_http_push_takes_a_token_works_here(api, push, style):
    made, token, receiver = push
    headers = {
        "bearer": {"Authorization": "Bearer %s" % token},
        "splunk": {"Authorization": "Splunk %s" % token},
        "basic": {"Authorization": "Basic " + base64.b64encode(
            ("anyone:%s" % token).encode()).decode()},
        "header": {"X-Trailgrep-Token": token},
        "lower": {"authorization": "bearer %s" % token},
    }[style]
    sent = api("POST", url(receiver), body=one(), headers=dict(headers, **PROTOBUF))
    assert sent.status == 200, sent.data()


def test_the_token_alone_finds_the_receiver(app, api, svc, push, clock):
    made, token, receiver = push
    sent = api("POST", "/v1/collect/otlp/v1/logs", body=one("no id in the url"),
               headers=dict(bearer(token), **PROTOBUF))
    assert sent.status == 200
    assert [event["body"] for event in indexed(app, svc, clock)] == ["no id in the url"]


def test_requests_without_a_usable_token_get_401_and_the_token_is_never_echoed(
        app, api, push):
    made, token, receiver = push
    other, other_token, other_receiver = make_push(api, "Another")
    wrong = "trailgrep_push_" + "0" * 40
    refused = [
        api("POST", url(receiver), body=one(), headers=PROTOBUF),
        api("POST", url(receiver), body=one(), headers=dict(bearer(wrong), **PROTOBUF)),
        api("POST", url(receiver), body=one(), headers=dict(bearer(other_token), **PROTOBUF)),
        api("POST", url(other_receiver), body=one(), headers=dict(bearer(token), **PROTOBUF)),
        api("POST", url("cr_missing"), body=one(), headers=dict(bearer(token), **PROTOBUF)),
        api("POST", url(receiver), body=as_json(),
            headers=dict({"Authorization": "Digest abc"}, **JSON)),
        api("POST", url(receiver) + "?token=%s" % token, body=as_json(), headers=JSON),
    ]
    for response in refused:
        assert response.status == 401, response.data()
        shown = response.data().decode("utf-8", "replace")
        for secret in (token, other_token, wrong):
            assert secret not in shown
        assert status_message(response)       # a sentence, in the request's encoding
    assert refused[0].content_type == "application/x-protobuf"
    assert refused[-1].content_type == "application/json"
    assert refused[-1].json_body()["code"] == 16
    assert "Tokens in the URL are not accepted" in refused[-1].json_body()["message"]
    assert "Authorization" in status_message(refused[0])
    logged = "\n".join(app.logs)
    assert token not in logged and other_token not in logged and wrong not in logged


def test_a_paused_connection_answers_503_with_retry_after(app, api, svc, push, clock):
    made, token, receiver = push
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    sent = api("POST", url(receiver), body=one(), headers=dict(bearer(token), **PROTOBUF))
    assert sent.status == 503
    assert dict(sent.headers)["Retry-After"] == "5"
    assert "paused" in status_message(sent) and "/resume" in status_message(sent)
    assert indexed(app, svc, clock) == []


def test_storage_trouble_answers_503_and_stores_nothing(app, api, svc, push, monkeypatch):
    made, token, receiver = push

    def refuse(*args, **kwargs):
        raise PushRejected(503, "storage_unavailable", "Trailgrep could not store the events "
                           "just now, so none were accepted. Send the request again.")
    monkeypatch.setattr(svc.receivers, "_keep", refuse)
    sent = api("POST", url(receiver), body=as_json(), headers=dict(bearer(token), **JSON))
    assert sent.status == 503 and dict(sent.headers)["Retry-After"] == "5"
    assert sent.json_body() == {"code": 14, "message": "Trailgrep could not store the events "
                                "just now, so none were accepted. Send the request again."}


def test_without_the_connections_service_the_answer_is_503(app, api, push):
    made, token, receiver = push
    del app.services["connections"]
    sent = api("POST", url(receiver), body=one(), headers=dict(bearer(token), **PROTOBUF))
    assert sent.status == 503 and dict(sent.headers)["Retry-After"] == "5"


@pytest.mark.parametrize("content_type", [None, "text/plain", "application/x-www-form-urlencoded"])
def test_another_content_type_is_415_and_says_which_to_send(api, push, content_type):
    made, token, receiver = push
    headers = dict(bearer(token))
    if content_type:
        headers["Content-Type"] = content_type
    sent = api("POST", url(receiver), body=one(), headers=headers)
    assert sent.status == 415
    assert "application/x-protobuf" in sent.json_body()["message"]


def test_malformed_bodies_are_400_in_the_encoding_of_the_request(app, api, svc, push, clock):
    made, token, receiver = push
    broken = api("POST", url(receiver), body=one()[:-3],
                 headers=dict(bearer(token), **PROTOBUF))
    assert broken.status == 400 and broken.content_type == "application/x-protobuf"
    assert broken.data()[:2] == b"\x08\x03"                  # Status.code = INVALID_ARGUMENT
    assert "ExportLogsServiceRequest" in status_message(broken)
    not_json = api("POST", url(receiver), body=b"{\"resourceLogs\": [",
                   headers=dict(bearer(token), **JSON))
    assert not_json.status == 400 and not_json.json_body()["code"] == 3
    assert "does not parse" in not_json.json_body()["message"]
    bad_gzip = api("POST", url(receiver), body=b"\x1f\x8b not gzip at all",
                   headers=dict(bearer(token), **PROTOBUF))
    assert bad_gzip.status == 400 and "gzip" in status_message(bad_gzip)
    assert indexed(app, svc, clock) == []


def test_a_body_over_the_limit_is_413_before_and_after_decompression(
        api, push, monkeypatch):
    made, token, receiver = push
    monkeypatch.setattr(otlp, "MAX_BODY_BYTES", 4096)
    plain = api("POST", url(receiver), body=one("x" * 5000),
                headers=dict(bearer(token), **PROTOBUF))
    bomb = api("POST", url(receiver), body=gzip.compress(one("x" * 200000)),
               headers=dict(bearer(token), **PROTOBUF))
    assert len(gzip.compress(one("x" * 200000))) < 4096
    for response in (plain, bomb):
        assert response.status == 413
        assert "smaller batches" in status_message(response)


def test_rejected_records_come_back_as_a_partial_success(app, api, svc, push, clock):
    made, token, receiver = push
    huge = "x" * (1024 * 1024 + 10)
    request = export_request([log_record(body="kept"), log_record(body=huge),
                              log_record(body="also kept")])
    sent = api("POST", url(receiver), body=request, headers=dict(bearer(token), **PROTOBUF))
    assert sent.status == 200
    data = sent.data()
    (number, wire, span), = pb.fields(data)
    assert number == 1                                       # partial_success
    inner = {field: value for field, _, value in pb.fields(data, span[0], span[1])}
    assert inner[1] == 1                                     # rejected_log_records
    assert "larger than 1024 KB" in pb.text(data, inner[2], "error_message")
    assert sorted(event["body"] for event in indexed(app, svc, clock)) == ["also kept", "kept"]

    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [
        {"body": {"stringValue": "fine"}}, {"body": "not an AnyValue"}]}]}]}
    sent = api("POST", url(receiver), json_body=body, headers=bearer(token))
    assert sent.status == 200
    assert sent.json_body()["partialSuccess"]["rejectedLogRecords"] == "1"
    assert "1 of 2 log records" in sent.json_body()["partialSuccess"]["errorMessage"]


def test_a_request_where_every_record_is_rejected_stores_nothing(app, api, svc, push, clock):
    made, token, receiver = push
    body = {"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": 1}, {"body": 2}]}]}]}
    sent = api("POST", url(receiver), json_body=body, headers=bearer(token))
    assert sent.status == 200
    assert sent.json_body()["partialSuccess"]["rejectedLogRecords"] == "2"
    assert indexed(app, svc, clock) == []


def test_an_empty_export_is_fine(api, push):
    made, token, receiver = push
    assert api("POST", url(receiver), body=b"", headers=dict(bearer(token), **PROTOBUF)
               ).status == 200
    assert api("POST", url(receiver), body=b"{}", headers=dict(bearer(token), **JSON)
               ).data() == b"{}"
