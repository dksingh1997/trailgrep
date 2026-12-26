"""Snowflake SQL API collectors against a fake transport."""

import gzip
import json
import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError
from trailgrep.collect.snowflake import (SnowflakeAccessCollector, SnowflakeLoginCollector,
                                      SnowflakeQueryCollector)
from trailgrep.sources import get_source

NOW = 1797768000  # 2026-12-20T12:00:00Z
CONFIG = {"account": "myorg-myaccount", "token": "example-snowflake-pat-0001",
          "warehouse": "TRAILGREP_WH", "role": "TRAILGREP_READER"}
HOST = "https://myorg-myaccount.snowflakecomputing.com"
HANDLE = "01b9a3f2-0403-8d7e-0000-4a1900e1b0c6"
LOGIN_COLUMNS = [("EVENT_ID", "fixed"), ("EVENT_TIMESTAMP", "timestamp_ltz"),
                 ("USER_NAME", "text"), ("IS_SUCCESS", "text")]


def login(ident, when, user="JSMITH", ok="YES"):
    return [str(ident), when, user, ok]


def result(rows, columns=LOGIN_COLUMNS, partitions=1, handle=HANDLE, code="090001"):
    return {
        "resultSetMetaData": {
            "numRows": len(rows), "format": "jsonv2",
            "rowType": [{"name": name, "type": kind, "nullable": True}
                        for name, kind in columns],
            "partitionInfo": [{"rowCount": len(rows), "uncompressedSize": 100}] * partitions},
        "data": rows, "code": code, "sqlState": "00000",
        "message": "Statement executed successfully.", "statementHandle": handle,
        "statementStatusUrl": "/api/v2/statements/" + handle}


def running(handle=HANDLE):
    return {"code": "333334", "message": "Asynchronous execution in progress.",
            "statementHandle": handle, "statementStatusUrl": "/api/v2/statements/" + handle}


def test_first_poll_submits_one_bound_statement(build, transport):
    transport.add(200, result([login(7, "2026-12-20 09:30:00.250 +0000")]))
    events, cursor = build(SnowflakeLoginCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.method == "POST" and request.url == HOST + "/api/v2/statements"
    assert request.headers["Authorization"] == "Bearer example-snowflake-pat-0001"
    assert request.headers["Content-Type"] == "application/json"
    assert request.headers["Accept"] == "application/json"
    assert request.headers["User-Agent"] == "trailgrep-collector/1.0"
    assert "X-Snowflake-Authorization-Token-Type" not in request.headers
    assert request.timeout == 60.0
    body = transport.json(0)
    assert body["statement"] == (
        "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY WHERE EVENT_TIMESTAMP >= ? "
        "AND EVENT_TIMESTAMP < ? ORDER BY EVENT_TIMESTAMP, EVENT_ID")
    # From 24 hours back up to two hours ago, which is how far the view lags behind.
    assert body["bindings"] == {
        "1": {"type": "TIMESTAMP_LTZ", "value": "%d000000000" % (NOW - 86400)},
        "2": {"type": "TIMESTAMP_LTZ", "value": "%d000000000" % (NOW - 7200)}}
    assert body["warehouse"] == "TRAILGREP_WH" and body["role"] == "TRAILGREP_READER"
    assert body["timeout"] == 180 and body["parameters"]["timezone"] == "UTC"
    assert "example-snowflake-pat" not in request.url + request.body.decode()
    assert events == [{"EVENT_ID": "7", "EVENT_TIMESTAMP": "2026-12-20 09:30:00.250 +0000",
                       "USER_NAME": "JSMITH", "IS_SUCCESS": "YES"}]
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T09:15:00.250Z"  # newest row minus 15 minutes
    assert [ident for _, ident in state["seen"]] == ["7"]


def test_each_view_has_its_own_time_column_and_lag(build, transport):
    transport.add(200, result([], [("QUERY_ID", "text"), ("END_TIME", "timestamp_ltz")]))
    build(SnowflakeQueryCollector, {"account": "myorg-myaccount", "token": "t0ken"}).poll(None)
    body = transport.json(0)
    assert "ACCOUNT_USAGE.QUERY_HISTORY WHERE END_TIME >= ? AND END_TIME < ?" in body["statement"]
    assert body["bindings"]["2"]["value"] == "%d000000000" % (NOW - 2700)
    assert "warehouse" not in body and "role" not in body  # the user's defaults apply

    transport.add(200, result([], [("QUERY_ID", "text")]))
    build(SnowflakeAccessCollector, CONFIG).poll(None)
    body = transport.json(1)
    assert "ACCOUNT_USAGE.ACCESS_HISTORY WHERE QUERY_START_TIME >= ?" in body["statement"]
    assert body["bindings"]["2"]["value"] == "%d000000000" % (NOW - 10800)


def test_later_partitions_are_fetched_and_unzipped(build, transport):
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")], partitions=3))
    packed = gzip.compress(json.dumps({"data": [login(2, "2026-12-20 08:10:00.000 +0000")]})
                           .encode("utf-8"))
    transport.add(200, raw=packed, headers={"Content-Encoding": "gzip"})
    transport.add(200, [login(3, "2026-12-20 08:20:00.000 +0000")])  # a bare array
    events, cursor = build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert [event["EVENT_ID"] for event in events] == ["1", "2", "3"]
    assert events[1]["USER_NAME"] == "JSMITH"  # named with the first partition's columns
    urls = [request.url for request in transport.requests[1:]]
    assert urls == [HOST + "/api/v2/statements/%s?partition=1" % HANDLE,
                    HOST + "/api/v2/statements/%s?partition=2" % HANDLE]
    assert all(request.method == "GET" for request in transport.requests[1:])
    assert "resume" not in cursor["streams"]["events"]


def test_restart_between_partitions_reloads_the_columns(build, transport, roundtrip):
    collector = build(SnowflakeLoginCollector, CONFIG)
    collector.max_pages = 1
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")], partitions=2))
    events, cursor = collector.poll(None)
    state = cursor["streams"]["events"]
    assert len(events) == 1
    assert state["resume"]["page"] == {"handle": HANDLE, "partition": 1}

    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")], partitions=2))
    transport.add(200, {"data": [login(2, "2026-12-20 08:10:00.000 +0000")]})
    events, cursor = build(SnowflakeLoginCollector, CONFIG).poll(roundtrip(cursor))
    assert [request.url for request in transport.requests[1:]] == [
        HOST + "/api/v2/statements/" + HANDLE,
        HOST + "/api/v2/statements/%s?partition=1" % HANDLE]
    assert events == [{"EVENT_ID": "2", "EVENT_TIMESTAMP": "2026-12-20 08:10:00.000 +0000",
                       "USER_NAME": "JSMITH", "IS_SUCCESS": "YES"}]
    assert "resume" not in cursor["streams"]["events"]


@pytest.mark.parametrize("status", [404, 422])
def test_statement_that_is_gone_is_run_again(build, transport, roundtrip, status):
    saved = {"version": 1, "streams": {"events": {
        "since": "2026-12-20T07:00:00.000Z", "seen": [[1797753600000, "1"]],
        "resume": {"page": {"handle": HANDLE, "partition": 1},
                   "until": "2026-12-20T09:55:00.000Z", "newest": None}}}}
    transport.add(status, {"code": "000709", "message": "Statement %s not found" % HANDLE})
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000"),
                               login(2, "2026-12-20 08:10:00.000 +0000")]))
    collector = build(SnowflakeLoginCollector, CONFIG)
    events, cursor = collector.poll(roundtrip(saved))
    assert [event["EVENT_ID"] for event in events] == ["2"]
    assert transport.requests[1].method == "POST" and collector.errors == []
    assert transport.json(1)["bindings"]["1"]["value"] == "1797750000000000000"  # 07:00


def test_overlap_drops_rows_already_delivered(build, transport, clock, roundtrip):
    collector = build(SnowflakeLoginCollector, CONFIG)
    transport.add(200, result([login(1, "2026-12-20 09:40:00.000 +0000"),
                               login(2, "2026-12-20 09:50:00.000 +0000")]))
    _, cursor = collector.poll(None)
    clock.now = NOW + 900
    transport.add(200, result([login(1, "2026-12-20 09:40:00.000 +0000"),
                               login(9, "2026-12-20 09:45:00.000 +0000", "LATE_USER"),
                               login(2, "2026-12-20 09:50:00.000 +0000"),
                               login(3, "2026-12-20 10:05:00.000 +0000")]))
    events, _ = collector.poll(roundtrip(cursor))
    assert [event["EVENT_ID"] for event in events] == ["9", "3"]
    bound = transport.json()["bindings"]
    assert bound["1"]["value"] == "%d000000000" % (NOW - 8700)   # 09:35, newest minus 15 min
    assert bound["2"]["value"] == "%d000000000" % (NOW - 6300)   # 10:15, two hours ago


def test_statement_still_running_is_waited_for(build, transport, sleeps):
    transport.add(202, running()).add(202, running())
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")]))
    events, _ = build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [2.0, 4.0]
    assert [request.method for request in transport.requests] == ["POST", "GET", "GET"]
    assert transport.requests[1].url == HOST + "/api/v2/statements/" + HANDLE

    del sleeps[:]
    for _ in range(8):
        transport.add(202, running())
    with pytest.raises(CollectorError) as err:
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert "still running" in str(err.value) and sum(sleeps) == 120.0
    transport.add(202, {"statementHandle": "../../oauth/token"})
    with pytest.raises(CollectorError) as err:
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert "handle" in str(err.value)


def test_failed_statement_reports_snowflakes_message(build, transport):
    transport.add(422, {"code": "002003", "sqlState": "42S02", "statementHandle": HANDLE,
                        "message": "SQL compilation error: Object "
                                   "'SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY' does not exist "
                                   "or not authorized."})
    with pytest.raises(HttpError) as err:
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert err.value.status == 422 and "not authorized" in str(err.value)
    transport.add(408, {"code": "000630", "message": "Statement reached its timeout"})
    with pytest.raises(HttpError):
        build(SnowflakeLoginCollector, CONFIG).poll(None)


def test_tokens(build, transport):
    # A programmatic access token cannot be renewed: a refusal is final.
    transport.add(401, {"code": "390303", "message": "Invalid OAuth access token."})
    with pytest.raises(AuthError):
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert len(transport.requests) == 1
    # An OAuth token from a provider is replaced once when it is refused.
    tokens = ["first-oauth-token", "first-oauth-token", "second-oauth-token"]
    collector = build(SnowflakeLoginCollector, {"account": "myorg-myaccount",
                                                "token_type": "oauth"},
                      token_provider=lambda: tokens.pop(0) if len(tokens) > 1 else tokens[0])
    transport.add(200, result([])).add(401, {"code": "390318", "message": "token expired"})
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")]))
    collector.poll(None)
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer second-oauth-token"
    assert transport.requests[-1].headers["X-Snowflake-Authorization-Token-Type"] == "OAUTH"


def test_rate_limit_and_server_error_part_way(build, transport, sleeps):
    collector = build(SnowflakeLoginCollector, CONFIG)
    transport.add(429, {"code": "390505", "message": "Too many requests."})
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")], partitions=2))
    for _ in range(4):
        transport.add(503, raw=b"Service Unavailable")
    events, cursor = collector.poll(None)
    assert [event["EVENT_ID"] for event in events] == ["1"]
    assert sleeps == [2.0, 2.0, 4.0, 8.0]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 503
    state = cursor["streams"]["events"]
    assert state["resume"]["page"] == {"handle": HANDLE, "partition": 1}
    assert state["since"] == "2026-12-20T07:45:00.000Z"  # oldest first: may move per page


def test_result_cut_short_continues_from_the_last_row(build, transport, clock, roundtrip):
    collector = build(SnowflakeLoginCollector, CONFIG)
    transport.add(200, result([login(1, "2026-12-20 03:00:00.000 +0000")], code="391908"))
    events, cursor = collector.poll(None)
    assert len(events) == 1 and "cut the result set short" in str(collector.errors[0])
    assert cursor["streams"]["events"]["since"] == "2026-12-20T02:45:00.000Z"


def test_semi_structured_columns_and_samples(build, transport):
    columns = [("QUERY_ID", "text"), ("QUERY_START_TIME", "timestamp_ltz"),
               ("USER_NAME", "text"), ("DIRECT_OBJECTS_ACCESSED", "array"),
               ("OBJECT_MODIFIED_BY_DDL", "object"), ("POLICIES_REFERENCED", "ARRAY")]
    row = ["a0fda135", "2026-12-20 06:17:47.388 +0000", "JSMITH",
           '[{"objectDomain": "Table", "objectName": "GOVERNANCE.TABLES.T1"}]', None, "[oops"]
    transport.add(200, result([row, "junk", ["short"]], columns))
    events, _ = build(SnowflakeAccessCollector, CONFIG).poll(None)
    assert events[0]["DIRECT_OBJECTS_ACCESSED"] == [
        {"objectDomain": "Table", "objectName": "GOVERNANCE.TABLES.T1"}]
    assert events[0]["OBJECT_MODIFIED_BY_DDL"] is None
    assert events[0]["POLICIES_REFERENCED"] == "[oops"   # left as Snowflake sent it
    assert events[1] == {"QUERY_ID": "short"}

    for collector_class in (SnowflakeLoginCollector, SnowflakeQueryCollector,
                            SnowflakeAccessCollector):
        samples = list(get_source(collector_class.source_type).samples)
        names = list(samples[0])
        kinds = ["array" if isinstance(samples[0][name], list) else "text" for name in names]
        rows = [[json.dumps(sample[name]) if isinstance(sample[name], (list, dict))
                 else sample[name] for name in names] for sample in samples]
        kinds = ["variant" if any(isinstance(sample[name], (list, dict)) for sample in samples)
                 else kind for name, kind in zip(names, kinds)]
        transport.add(200, result(rows, list(zip(names, kinds))))
        events, cursor = build(collector_class, CONFIG).poll(None)
        assert events == samples
        assert len(cursor["streams"]["events"]["seen"]) >= 1


def test_malformed_responses(build, transport):
    for body in ([], {"data": "x"}, {"message": "ok"}, result([]), {"data": []}):
        transport.add(200, body)
        assert build(SnowflakeLoginCollector, CONFIG).poll(None)[0] == []
    transport.add(200, {"data": [["1", "x"]]})
    with pytest.raises(CollectorError) as err:
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert "column metadata" in str(err.value)
    transport.add(200, raw=b"<html>proxy</html>")
    with pytest.raises(CollectorError):
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    transport.add(200, raw=b"\x1f\x8bnot really gzip")
    with pytest.raises(CollectorError) as err:
        build(SnowflakeLoginCollector, CONFIG).poll(None)
    assert "gzip" in str(err.value)
    bad_page = {"version": 1, "streams": {"events": {"since": "2026-12-20T07:00:00.000Z",
                "resume": {"page": {"handle": HANDLE, "partition": "1"}}}}}
    transport.add(200, result([]))
    assert build(SnowflakeLoginCollector, CONFIG).poll(bad_page)[0] == []
    assert transport.requests[-1].method == "POST"  # the unusable position was dropped


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(SnowflakeLoginCollector, CONFIG)
    transport.add(200, result([login(1, "2026-12-20 08:00:00.000 +0000")], partitions=2))
    transport.add(403, raw=b"token example-snowflake-pat-0001 is not allowed from this address")
    events, cursor = collector.poll(None)
    assert len(events) == 1 and isinstance(collector.errors[0], AuthError)
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-snowflake-pat-0001" not in text and "[redacted]" in text
    assert SnowflakeLoginCollector.secret_fields() == ["token"]
    transport.add(422, {"message": "bad token example-snowflake-pat-0001"})
    with pytest.raises(HttpError) as err:
        build(SnowflakeQueryCollector, CONFIG).poll(None)
    assert "example-snowflake-pat-0001" not in str(err.value)


def test_account_forms(build):
    def base(account):
        return build(SnowflakeLoginCollector, dict(CONFIG, account=account)).base_url

    assert base("myorg-my_account") == "https://myorg-my-account.snowflakecomputing.com"
    assert base("xy12345.eu-central-1") == "https://xy12345.eu-central-1.snowflakecomputing.com"
    assert base("https://myorg-myaccount.snowflakecomputing.com/") == HOST
    assert base("myorg-myaccount.privatelink.snowflakecomputing.com") == (
        "https://myorg-myaccount.privatelink.snowflakecomputing.com")


@pytest.mark.parametrize("config", [
    {"account": "myorg-myaccount"},
    dict(CONFIG, account="myorg-myaccount/api"), dict(CONFIG, account="evil.example.net/x"),
    dict(CONFIG, token_type="KEYPAIR_JWT"), dict(CONFIG, warehouse="WH; DROP"),
    dict(CONFIG, role="R\"x"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(SnowflakeLoginCollector, config)
