"""The Elasticsearch bulk-compatible door: the bulk syntax, the answers clients check,
and the calls they make around sending."""

import base64
import gzip
import json

import pytest

from intake_testlib import bearer, indexed, make_push
from trailgrep.connections.receivers import PushRejected
from trailgrep.intake import elastic

PRODUCT = ("X-Elastic-Product", "Elasticsearch")


def base(receiver_id):
    return "/v1/collect/elastic/%s" % (receiver_id,)


def ndjson(*lines):
    return b"".join(json.dumps(line).encode("utf-8") + b"\n" for line in lines)


def api_key(token, ident="filebeat"):
    return {"Authorization": "ApiKey " + base64.b64encode(
        ("%s:%s" % (ident, token)).encode()).decode()}


def basic(token, user="trailgrep"):
    return {"Authorization": "Basic " + base64.b64encode(
        ("%s:%s" % (user, token)).encode()).decode()}


# -- the bulk syntax ---------------------------------------------------------------------


def test_index_and_create_actions_become_events():
    bulk = elastic.parse_bulk(ndjson(
        {"index": {"_index": "logs-app", "_id": "a1"}}, {"message": "one"},
        {"create": {}}, {"message": "two", "@timestamp": "2026-12-20T11:59:00Z"}))
    assert bulk.events == [
        {"message": "one", "elastic": {"index": "logs-app", "id": "a1"}},
        {"message": "two", "@timestamp": "2026-12-20T11:59:00Z"}]
    assert bulk.errors == 0
    first, second = bulk.items
    assert first["index"]["status"] == 201 and first["index"]["_id"] == "a1"
    assert first["index"]["_index"] == "logs-app" and first["index"]["result"] == "created"
    assert second["create"]["status"] == 201 and second["create"]["_id"]


def test_the_index_of_the_url_is_the_default_and_never_overrides_the_action():
    bulk = elastic.parse_bulk(ndjson({"index": {}}, {"m": 1},
                                     {"index": {"_index": "own"}}, {"m": 2}), "from-url")
    assert [event["elastic"]["index"] for event in bulk.events] == ["from-url", "own"]


def test_a_document_with_its_own_elastic_field_keeps_it():
    bulk = elastic.parse_bulk(ndjson(
        {"index": {"_index": "logs"}}, {"elastic": {"index": "theirs", "agent": "x"}},
        {"index": {"_index": "logs"}}, {"elastic": "a plain value"}))
    assert bulk.events == [{"elastic": {"index": "theirs", "agent": "x"}},
                           {"elastic": "a plain value"}]


def test_update_and_delete_are_answered_per_item_and_nothing_is_stored_for_them():
    bulk = elastic.parse_bulk(ndjson(
        {"index": {}}, {"message": "kept"},
        {"update": {"_id": "1", "_index": "logs"}}, {"doc": {"x": 1}},
        {"delete": {"_id": "2", "_index": "logs"}},
        {"create": {}}, {"message": "kept too"}))
    assert [event["message"] for event in bulk.events] == ["kept", "kept too"]
    assert bulk.errors == 2
    statuses = [list(item.values())[0]["status"] for item in bulk.items]
    assert statuses == [201, 400, 400, 201]
    update = bulk.items[1]["update"]
    assert update["_id"] == "1" and update["_index"] == "logs"
    assert update["error"]["type"] == "illegal_argument_exception"
    assert "update action is not supported" in update["error"]["reason"]
    assert "index or create" in bulk.items[2]["delete"]["error"]["reason"]


@pytest.mark.parametrize("document, why", [
    (b"{not json", "not valid JSON"),
    (b"[1, 2]", "must be a JSON object"),
    (b"\"text\"", "must be a JSON object"),
    (b"{}", "is empty"),
    (b"{\"m\": \"\xff\xfe\"}", "not valid JSON"),
])
def test_a_document_that_cannot_be_used_fails_alone(document, why):
    body = b"{\"index\":{}}\n" + document + b"\n" + ndjson({"index": {}}, {"m": "fine"})
    bulk = elastic.parse_bulk(body)
    assert bulk.events == [{"m": "fine"}] and bulk.errors == 1
    failed = bulk.items[0]["index"]
    assert failed["status"] == 400 and why in failed["error"]["reason"]
    assert failed["error"]["type"] == "mapper_parsing_exception"
    assert bulk.items[1]["index"]["status"] == 201


def test_a_document_over_the_size_limit_fails_alone():
    body = ndjson({"index": {}}, {"m": "x" * 5000}, {"index": {}}, {"m": "small"})
    bulk = elastic.parse_bulk(body, max_event_bytes=2048)
    assert bulk.events == [{"m": "small"}]
    assert "larger than 2 KB" in bulk.items[0]["index"]["error"]["reason"]


@pytest.mark.parametrize("body, why", [
    (b"not json\n{}\n", "line [1]"),
    # A document where an action belongs.
    (b"{\"index\":{}}\n{\"m\":1}\n{\"m\":2}\n", "line [3]"),
    (b"{\"index\":{},\"create\":{}}\n{}\n", "line [1]"),
    (b"{\"search\":{}}\n{}\n", "found [search]"),
    (b"{\"index\":[]}\n{}\n", "must be an object"),
    (b"[]\n", "line [1]"),
    (b"{\"index\":{}}\n", "no document line"),
    (b"{\"index\":{}}\n\n\n", "no document line"),
    (b"\xff\xfe\n", "line [1]"),
])
def test_a_body_that_is_not_bulk_syntax_is_refused_as_a_whole(body, why):
    with pytest.raises(elastic.BulkError) as caught:
        elastic.parse_bulk(body)
    assert caught.value.status == 400 and why in caught.value.reason
    assert caught.value.kind == "illegal_argument_exception"


def test_blank_lines_a_missing_last_newline_and_crlf_are_tolerated():
    body = b"\n{\"index\":{}}\r\n{\"m\":1}\r\n\r\n{\"create\":{}}\n{\"m\":2}"
    assert elastic.parse_bulk(body).events == [{"m": 1}, {"m": 2}]


def test_more_actions_than_the_limit_is_too_large():
    body = ndjson(*([{"index": {}}, {"m": 1}] * 4))
    with pytest.raises(elastic.BulkError) as caught:
        elastic.parse_bulk(body, max_events=3)
    assert caught.value.status == 413


def test_the_answer_is_compact_with_the_keys_in_the_order_clients_look_for():
    good = elastic.parse_bulk(ndjson({"index": {}}, {"m": 1})).response(7)
    assert good.startswith(b'{"took":7,"errors":false,"items":[{"index":{')
    bad = elastic.parse_bulk(ndjson({"delete": {"_id": "1"}})).response()
    assert b'"errors":true' in bad and b" " not in bad.split(b'"reason"')[0]
    parsed = json.loads(good)
    assert list(parsed) == ["took", "errors", "items"]
    assert parsed["items"][0]["index"]["_shards"] == {"total": 1, "successful": 1, "failed": 0}


def test_many_errors_keep_their_status_but_not_every_text():
    body = ndjson(*([{"delete": {"_id": "x"}}] * (elastic.MAX_ERRORS + 5)))
    bulk = elastic.parse_bulk(body)
    assert bulk.errors == elastic.MAX_ERRORS + 5
    assert all(item["delete"]["status"] == 400 for item in bulk.items)
    assert bulk.items[-1]["delete"]["error"]["reason"] == "see the first errors"


# -- the routes --------------------------------------------------------------------------


@pytest.mark.parametrize("style", ["api_key", "raw_api_key", "basic", "bearer"])
def test_bulk_stores_the_documents_with_each_way_to_send_the_token(
        app, api, svc, push, clock, style):
    made, token, receiver = push
    headers = {"api_key": api_key(token), "raw_api_key": {"Authorization": "ApiKey " + token},
               "basic": basic(token), "bearer": bearer(token)}[style]
    body = ndjson({"index": {"_index": "filebeat-9.0.0"}},
                  {"@timestamp": "2026-12-20T11:59:00.000Z", "message": "from a beat",
                   "host": {"name": "web-1"}},
                  {"create": {"_index": "logs-generic-default"}},
                  {"@timestamp": "2026-12-20T11:59:01.000Z", "message": "from logstash"})
    sent = api("POST", base(receiver) + "/_bulk", body=body,
               headers=dict(headers, **{"Content-Type": "application/x-ndjson"}))
    assert sent.status == 200, sent.data()
    assert PRODUCT in sent.headers
    answer = sent.json_body()
    assert answer["errors"] is False and len(answer["items"]) == 2
    events = indexed(app, svc, clock)
    assert [event["message"] for event in events] == ["from a beat", "from logstash"]
    assert events[0]["elastic"] == {"index": "filebeat-9.0.0"}
    assert events[0]["host"] == {"name": "web-1"}
    assert events[0]["_time"].startswith("2026-12-20T11:59:00")
    # The index name does not choose the destination: the connection's index does.
    assert app.engine.events("filebeat-9.0.0") == []


def test_the_index_in_the_path_gzip_and_put(app, api, svc, push, clock):
    made, token, receiver = push
    body = gzip.compress(ndjson({"index": {}}, {"message": "zipped"}))
    sent = api("POST", base(receiver) + "/my-index/_bulk?filter_path=errors,items.*.status",
               body=body, headers=dict(bearer(token), **{"Content-Encoding": "gzip"}))
    assert sent.status == 200 and sent.json_body()["items"][0]["index"]["_index"] == "my-index"
    again = api("PUT", base(receiver) + "/_bulk", body=ndjson({"index": {}}, {"message": "put"}),
                headers=bearer(token))
    assert again.status == 200
    events = indexed(app, svc, clock)
    assert sorted(event["message"] for event in events) == ["put", "zipped"]
    assert [event["elastic"] for event in events if event["message"] == "zipped"] == [
        {"index": "my-index"}]


def test_a_bulk_with_only_refused_actions_is_200_with_errors_and_stores_nothing(
        app, api, svc, push, clock):
    made, token, receiver = push
    sent = api("POST", base(receiver) + "/_bulk", headers=bearer(token),
               body=ndjson({"delete": {"_id": "1"}}, {"update": {"_id": "2"}}, {"doc": {}}))
    assert sent.status == 200 and sent.json_body()["errors"] is True
    assert indexed(app, svc, clock) == []


def test_whole_request_errors_have_elasticsearchs_shape(api, push):
    made, token, receiver = push
    sent = api("POST", base(receiver) + "/_bulk", body=b"hello\n", headers=bearer(token))
    assert sent.status == 400 and PRODUCT in sent.headers
    body = sent.json_body()
    assert body["status"] == 400
    assert body["error"]["type"] == "illegal_argument_exception"
    assert body["error"]["root_cause"] == [{"type": body["error"]["type"],
                                            "reason": body["error"]["reason"]}]
    empty = api("POST", base(receiver) + "/_bulk", body=b"\n\n", headers=bearer(token))
    assert empty.status == 400 and "is empty" in empty.json_body()["error"]["reason"]


def test_requests_without_a_usable_token_get_401_in_elasticsearchs_shape(app, api, push):
    made, token, receiver = push
    other, other_token, other_receiver = make_push(api, "Another")
    body = ndjson({"index": {}}, {"m": 1})
    refused = [
        api("POST", base(receiver) + "/_bulk", body=body),
        api("POST", base(receiver) + "/_bulk", body=body, headers=api_key(other_token)),
        api("POST", base(receiver) + "/_bulk", body=body, headers=basic("wrong-password")),
        api("POST", base(receiver) + "/_bulk", body=body,
            headers={"Authorization": "ApiKey " + base64.b64encode(b"id-without-key").decode()}),
        api("GET", base(receiver)),
        api("GET", base(receiver) + "/_cluster/health", headers=basic(other_token)),
        api("GET", base(other_receiver) + "/_license", headers=bearer(token)),
        api("PUT", base(receiver) + "/_index_template/filebeat", body=b"{}"),
    ]
    for response in refused:
        assert response.status == 401, response.data()
        assert PRODUCT in response.headers
        error = response.json_body()
        assert error["status"] == 401 and error["error"]["type"] == "security_exception"
        shown = response.data().decode("utf-8")
        assert token not in shown and other_token not in shown
    logged = "\n".join(app.logs)
    assert token not in logged and other_token not in logged


def test_what_clients_ask_before_they_send(api, push):
    made, token, receiver = push
    info = api("GET", base(receiver), headers=api_key(token))
    assert info.status == 200 and PRODUCT in info.headers
    shown = info.json_body()
    assert shown["version"]["number"] == elastic.VERSION
    assert tuple(int(part) for part in shown["version"]["number"].split(".")) >= (7, 14, 0)
    assert shown["version"]["build_flavor"] == "default"
    assert shown["tagline"] == "You Know, for Search"
    assert shown["cluster_uuid"] == api("GET", base(receiver) + "/", headers=api_key(token)
                                        ).json_body()["cluster_uuid"]
    # HEAD is routed as GET; the HTTP server drops the body.
    assert api("HEAD", base(receiver), headers=basic(token)).status == 200

    health = api("GET", base(receiver) + "/_cluster/health", headers=basic(token))
    assert health.status == 200 and health.json_body()["status"] == "green"
    assert PRODUCT in health.headers

    held = api("GET", base(receiver) + "/_license", headers=api_key(token)).json_body()
    assert held["license"]["status"] == "active" and held["license"]["type"] == "basic"
    assert held["license"]["uid"]

    xpack = api("GET", base(receiver) + "/_xpack", headers=api_key(token)).json_body()
    assert xpack["features"]["ilm"] == {"available": False, "enabled": False}
    assert xpack["license"]["status"] == "active"


@pytest.mark.parametrize("method, path, expected", [
    ("HEAD", "/_index_template/filebeat-9.0.0", {}),
    ("GET", "/_index_template/filebeat-9.0.0", {}),
    ("GET", "/_template/logstash", {}),
    ("GET", "/_ilm/policy/filebeat", {}),
    ("GET", "/_data_stream/filebeat-9.0.0", {}),
    ("HEAD", "/_alias/filebeat-9.0.0", {}),
    ("GET", "/_ingest/pipeline/x", {}),
    ("PUT", "/_index_template/filebeat-9.0.0", {"acknowledged": True}),
    ("PUT", "/_ilm/policy/filebeat", {"acknowledged": True}),
    ("PUT", "/_data_stream/filebeat-9.0.0", {"acknowledged": True}),
    ("POST", "/_aliases", {"acknowledged": True}),
    ("PUT", "/_ingest/pipeline/x", {"acknowledged": True}),
    ("DELETE", "/_index_template/old", {"acknowledged": True}),
])
def test_setup_calls_are_answered_and_change_nothing(app, api, svc, push, clock, method, path,
                                                     expected):
    made, token, receiver = push
    sent = api(method, base(receiver) + path, body=b'{"index_patterns":["x-*"]}',
               headers=api_key(token))
    assert sent.status == 200 and sent.json_body() == expected
    assert PRODUCT in sent.headers
    assert indexed(app, svc, clock) == []


@pytest.mark.parametrize("method, path, status", [
    ("GET", "/_search", 404),
    ("GET", "/logs/_doc/1", 404),
    ("GET", "/_bulk", 404),
    ("POST", "/logs/_search", 400),
    ("POST", "/logs/_doc", 400),
    ("DELETE", "/logs", 400),
    ("PUT", "/logs", 400),
])
def test_everything_else_says_what_the_endpoint_is_for(api, push, method, path, status):
    made, token, receiver = push
    sent = api(method, base(receiver) + path, body=b"{}", headers=bearer(token))
    assert sent.status == status and PRODUCT in sent.headers
    assert "_bulk" in sent.json_body()["error"]["reason"]


def test_a_paused_connection_and_storage_trouble_answer_503(api, svc, push, monkeypatch):
    made, token, receiver = push
    body = ndjson({"index": {}}, {"m": 1})

    def refuse(*args, **kwargs):
        raise PushRejected(503, "storage_unavailable", "Send the request again.")
    monkeypatch.setattr(svc.receivers, "_keep", refuse)
    sent = api("POST", base(receiver) + "/_bulk", body=body, headers=bearer(token))
    assert sent.status == 503 and dict(sent.headers)["Retry-After"] == "5"
    assert sent.json_body()["status"] == 503
    monkeypatch.undo()
    assert api("POST", "/v1/connections/%s/pause" % made["id"]).status == 200
    paused = api("POST", base(receiver) + "/_bulk", body=body, headers=bearer(token))
    assert paused.status == 503 and "paused" in paused.json_body()["error"]["reason"]
    assert api("GET", base(receiver), headers=bearer(token)).status == 503


def test_a_body_over_the_limit_is_413(api, push, monkeypatch):
    made, token, receiver = push
    monkeypatch.setattr(elastic, "MAX_BODY_BYTES", 2048)
    body = ndjson({"index": {}}, {"m": "x" * 4000})
    sent = api("POST", base(receiver) + "/_bulk", body=body, headers=bearer(token))
    assert sent.status == 413 and sent.json_body()["status"] == 413
    bomb = api("POST", base(receiver) + "/_bulk", headers=bearer(token),
               body=gzip.compress(ndjson({"index": {}}, {"m": "x" * 100000})))
    assert bomb.status == 413
