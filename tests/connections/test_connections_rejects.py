"""Rejected records: what a connection could not use is kept, bounded and masked, and
shown through `GET /v1/connections/{id}/rejects` and on the connection view."""

import gzip
import json
import os
import time

import pytest

from trailgrep.connections import rejects
from trailgrep.connections.state import RuntimeState
from trailgrep.engine.fake import FakeEngine

INDEX = "custom-json"
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs"}
BAD_LINE = '{"timestamp": "2026-12-20T11:00:02Z", "user": "carol@example.com", "n": 2'
EMAIL_MASK = [{"type": "redact", "patterns": ["email"]}]


def good(number):
    return json.dumps({"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60 % 60,
                                                                  number % 60),
                       "n": number, "user": "alice@example.com"}, separators=(",", ":"))


def write(folder, name, lines, pack=False):
    data = ("\n".join(lines) + "\n").encode("utf-8")
    with open(os.path.join(str(folder), name), "wb") as handle:
        handle.write(gzip.compress(data) if pack else data)
    return name


def draft(folder, **more):
    return dict({"source_type": "custom:json", "method": "s3", "name": "Audit", "prefix": "",
                 "key_regex": r"\.log(\.gz)?$", "start": "now",
                 "storage_account": {"type": "local", "path": str(folder)}}, **more)


def connect(api, folder, **more):
    reply = api("POST", "/v1/connections", draft(folder, **more))
    assert reply.status == 201, reply.json_body()
    return reply.json_body()


def listed(api, connection_id, query=""):
    reply = api("GET", "/v1/connections/%s/rejects%s" % (connection_id, query))
    assert reply.status == 200, reply.json_body()
    return reply.json_body()


def kept_rows(svc, connection_id):
    """Every row the table holds for a connection, whatever its age."""
    return svc.state.rejects(connection_id, 0, 10000)


@pytest.fixture
def push(api):
    made = api("POST", "/v1/connections", PUSH).json_body()
    return made, made["receiver"]["token"], "/v1/collect/http/%s" % made["receiver"]["id"]


def post(api, path, token, body, **headers):
    return api("POST", path, body=body,
               headers=dict({"Authorization": "Bearer %s" % token}, **headers))


# -- a bucket connection ---------------------------------------------------------------


def test_a_bad_line_in_a_bucket_file_is_kept_and_shown(app, api, svc, bucket, clock):
    made = connect(api, bucket)
    assert made["rejects"] == {"count_24h": 0, "last_at": None, "top_reasons": []}
    assert made["keep_rejects"] is True
    write(bucket, "a.log", [good(0), good(1), BAD_LINE, "[1, 2]", good(4)])
    svc.tick(clock.advance(10))

    assert sorted(event["n"] for event in app.engine.events(INDEX)) == [0, 1, 4]
    page = listed(api, made["id"])
    assert set(page) == {"items", "next", "total"}
    assert page["total"] == 2 and page["next"] is None
    newest, oldest = page["items"]            # the newest first
    assert oldest == {
        "id": oldest["id"], "at": "2026-12-20T12:00:10Z", "reason": "invalid_json",
        "message": "The record is not valid JSON.", "count": 1, "object": "a.log",
        "receiver": None, "line": 3, "offset": None, "record": None,
        "refused_by": "format:jsonl", "text": BAD_LINE, "text_status": "stored",
        "truncated": False, "replay": oldest["replay"]}
    assert (newest["reason"], newest["line"], newest["text"]) == ("not_an_object", 4, "[1, 2]")
    assert int(newest["id"]) > int(oldest["id"])
    # Single records are not replayed: the entry says how to read the object again.
    assert oldest["replay"]["per_record"] is False
    assert "POST /v1/index-rules" in oldest["replay"]["text"]
    assert "POST /v1/backfills" in oldest["replay"]["text"]

    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()
    assert shown["rejects"] == {
        "count_24h": 2, "last_at": "2026-12-20T12:00:10Z",
        "top_reasons": [
            {"reason": "invalid_json", "message": "The record is not valid JSON.",
             "count": 1},
            {"reason": "not_an_object", "count": 1,
             "message": "The record is valid JSON but not an object, so it has no fields."}]}
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["bad_records_24h"] == 2
    # The text of a record is never written to the log.
    assert "carol@example.com" not in "\n".join(app.logs)


def test_an_object_that_is_read_again_does_not_keep_its_records_twice(app, api, svc, bucket,
                                                                       clock, engine):
    made = connect(api, bucket)
    write(bucket, "a.log", [good(0), BAD_LINE, good(2)])
    engine.down = True                        # the object is read, the engine refuses
    svc.tick(clock.advance(10))
    assert listed(api, made["id"])["total"] == 1
    engine.down = False
    svc.tick(clock.advance(1000))             # read again from its start
    assert sorted(event["n"] for event in app.engine.events(INDEX)) == [0, 2]
    page = listed(api, made["id"])
    assert page["total"] == 1 and page["items"][0]["line"] == 2
    # The same file under another name is another object.
    write(bucket, "b.log", [good(0), BAD_LINE, good(2)])
    svc.tick(clock.advance(1000))
    assert [item["object"] for item in listed(api, made["id"])["items"]] == ["b.log", "a.log"]


def test_only_the_first_hundred_records_of_an_object_keep_their_text(api, svc, bucket, clock):
    made = connect(api, bucket)
    write(bucket, "a.log", [good(0)] + ["not json %d" % number for number in range(150)])
    svc.tick(clock.advance(10))
    page = listed(api, made["id"], "?limit=500")
    assert page["total"] == 101
    summary = page["items"][0]                # written last: the ones that were not kept
    assert summary["count"] == 50 and summary["reason"] == "invalid_json"
    assert summary["text"] is None and summary["text_status"] == "none"
    assert "50 more record(s) of this object" in summary["message"]
    assert [item["line"] for item in page["items"][1:]] == list(range(101, 1, -1))
    assert all(item["count"] == 1 and item["text"] == "not json %d" % (item["line"] - 2)
               for item in page["items"][1:])
    # The view counts records, not entries.
    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()
    assert shown["rejects"]["count_24h"] == 150
    assert shown["rejects"]["top_reasons"] == [{
        "reason": "invalid_json", "message": "The record is not valid JSON.", "count": 150}]


def test_a_damaged_file_is_one_entry_once_it_is_given_up_on(app, api, svc, bucket, clock):
    made = connect(api, bucket)
    whole = gzip.compress(("\n".join(good(number) for number in range(400)) + "\n")
                          .encode("utf-8"))
    with open(os.path.join(str(bucket), "cut.log.gz"), "wb") as handle:
        handle.write(whole[:len(whole) // 2])
    svc.tick(clock.advance(10))
    svc.tick(clock.advance(1000))
    assert listed(api, made["id"])["total"] == 0          # it is still tried again
    svc.tick(clock.advance(1000))                         # the third attempt is the last
    page = listed(api, made["id"])
    assert page["total"] == 1
    entry = page["items"][0]
    assert (entry["reason"], entry["object"], entry["refused_by"]) == (
        "object_unreadable", "cut.log.gz", "reader")
    assert entry["text"] is None and entry["text_status"] == "none" and entry["line"] is None
    assert "tried 3 time(s) and gave up" in entry["message"]
    assert "cut.log.gz" in entry["message"]               # the reader's own words
    svc.tick(clock.advance(1000))
    assert listed(api, made["id"])["total"] == 1
    assert len(app.engine.events(INDEX)) > 0              # what came before the damage


class Refusing(FakeEngine):
    """An engine that takes a request and says it refused some of its events."""

    refuse = 0

    def ingest(self, name, events, *args, **kwargs):
        reply = dict(FakeEngine.ingest(self, name, events, *args, **kwargs))
        reply["rejected"] = int(reply.get("rejected") or 0) + self.refuse
        # An answer accounts for every event it was given, or the runner sends them again.
        reply["ingested"] = int(reply.get("ingested") or 0) - self.refuse
        return reply


def test_events_the_engine_refused_are_one_entry_with_a_count(app, api, svc, bucket, clock):
    app._engine = engine = Refusing()
    made = connect(api, bucket)
    engine.refuse = 2
    write(bucket, "a.log", [good(number) for number in range(5)])
    svc.tick(clock.advance(10))
    write(bucket, "b.log", [good(number) for number in range(5)])
    svc.tick(clock.advance(5))                            # the same minute: one entry
    page = listed(api, made["id"])
    assert page["total"] == 1
    entry = page["items"][0]
    assert (entry["reason"], entry["count"], entry["refused_by"]) == ("engine_rejected", 4,
                                                                      "engine")
    assert entry["object"] is None and entry["text"] is None and entry["text_status"] == "none"
    assert "refused 4 event(s) sent to the index custom-json" in entry["message"]
    write(bucket, "c.log", [good(number) for number in range(5)])
    svc.tick(clock.advance(120))                          # a later minute: a second one
    assert [item["count"] for item in listed(api, made["id"])["items"]] == [2, 4]
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"][
        "top_reasons"] == [{"reason": "engine_rejected", "count": 6,
                            "message": "The search engine refused events."}]


def _old(folder, name, lines):
    """A file that was there before the connection: only a backfill reads it."""
    write(folder, name, lines)
    past = time.time() - 3600
    os.utime(os.path.join(str(folder), name), (past, past))


def _backfill(api, svc, clock, connection_id):
    started = api("POST", "/v1/backfills", {"connection_id": connection_id}).json_body()
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % started["id"]).json_body()
    assert done["status"] == "done", done["progress"]
    return done["progress"]


def test_a_backfill_keeps_what_it_refuses_for_its_connection(app, api, svc, bucket, clock):
    _old(bucket, "old.log", [good(0), BAD_LINE, good(2)])
    made = connect(api, bucket)
    svc.tick(clock.advance(10))
    assert listed(api, made["id"])["total"] == 0          # older than the connection
    assert _backfill(api, svc, clock, made["id"])["mode"] == "inline"
    assert [(item["object"], item["line"], item["text"])
            for item in listed(api, made["id"])["items"]] == [("old.log", 2, BAD_LINE)]
    # Several workers: every one of them reports what it refused.
    for number in range(8):
        _old(bucket, "more-%d.log" % number, [good(10 + number), "bad %d" % number])
    app.config["backfill_workers"] = 3
    progress = _backfill(api, svc, clock, made["id"])
    assert progress["mode"] == "threads" and progress["bad_records"] == 8
    page = listed(api, made["id"])
    assert page["total"] == 9
    assert sorted((item["object"], item["line"], item["text"]) for item in page["items"]
                  if item["object"] != "old.log") == [
        ("more-%d.log" % number, 2, "bad %d" % number) for number in range(8)]
    assert len(app.engine.events(INDEX)) == 10


def test_worker_processes_mask_and_report_what_they_refuse(app, api, svc, bucket, clock,
                                                           tmp_path):
    from test_connections_backfill_parallel import SpoolEngine
    spool = tmp_path / "spool"
    spool.mkdir()
    app._engine = SpoolEngine(spool)
    for number in range(6):
        _old(bucket, "old-%d.log" % number,
             [good(number), "broken %d from dave@example.com" % number])
    app.config["backfill_workers"] = 2
    made = connect(api, bucket, transforms=EMAIL_MASK)
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    try:
        svc.tick(clock.advance(10))
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))
    done = api("GET", "/v1/backfills/%s" % started["id"]).json_body()
    if done["progress"]["mode"] != "processes":
        pytest.skip("worker processes are not available here")
    assert done["status"] == "done", done["progress"]
    page = listed(api, made["id"])
    assert sorted((item["object"], item["text"], item["text_status"])
                  for item in page["items"]) == [
        ("old-%d.log" % number, "broken %d from [REDACTED]" % number, "masked")
        for number in range(6)]
    assert "dave@example.com" not in json.dumps(kept_rows(svc, made["id"]))


# -- a push connection -----------------------------------------------------------------


def test_a_bad_record_pushed_to_a_receiver_is_kept(app, api, svc, push, clock):
    made, token, path = push
    body = "\n".join([good(0), BAD_LINE, "[1, 2]", "{}", good(4)]).encode("utf-8")
    sent = post(api, path, token, body)
    assert sent.status == 200
    assert (sent.json_body()["accepted"], sent.json_body()["rejected"]) == (2, 3)
    svc.tick(clock.advance(10))
    assert sorted(event["n"] for event in app.engine.events(INDEX)) == [0, 4]

    page = listed(api, made["id"])
    assert page["total"] == 3
    assert [(item["record"], item["reason"], item["text"]) for item in page["items"]] == [
        (4, "empty_object", "{}"), (3, "not_an_object", "[1,2]"), (2, "invalid_json", BAD_LINE)]
    entry = page["items"][-1]
    assert (entry["receiver"], entry["refused_by"], entry["object"], entry["line"]) == (
        "http", "receiver:http", None, None)
    assert entry["text_status"] == "stored" and entry["at"] == "2026-12-20T12:00:00Z"
    assert "send the record again" in entry["replay"]["text"]
    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()
    assert shown["rejects"]["count_24h"] == 3
    assert shown["rejects"]["last_at"] == "2026-12-20T12:00:00Z"
    assert "carol@example.com" not in "\n".join(app.logs)


def test_a_push_request_that_is_refused_whole_is_kept_without_its_text(app, api, svc, push,
                                                                       clock):
    made, token, path = push
    secret = b'{"event": "the password is hunter2-EXAMPLE"} {"nothing": 1}'
    refused = post(api, "/services/collector/event", token, secret)
    assert refused.status == 400 and refused.json_body()["invalid-event-number"] == 1
    assert post(api, path, token, b"   ").status == 400
    assert post(api, path, token, b"   ").status == 400      # the same minute and reason
    page = listed(api, made["id"])
    assert page["total"] == 2
    empty, hec = page["items"]
    assert (hec["reason"], hec["receiver"], hec["record"], hec["count"]) == (
        "request_refused", "hec_event", 2, 1)
    assert hec["text"] is None and hec["text_status"] == "none"
    assert "Event field is required" in hec["message"]
    assert (empty["receiver"], empty["count"], empty["record"]) == ("http", 2, None)
    assert "The body is empty" in empty["message"]
    assert "This happened 2 times in one minute" in empty["message"]
    assert "hunter2" not in json.dumps(kept_rows(svc, made["id"]))
    # A request without the connection's token belongs to no connection.
    assert api("POST", path, body=b"not json",
               headers={"Authorization": "Bearer wrong"}).status == 403
    assert listed(api, made["id"])["total"] == 2


# -- the bounds ------------------------------------------------------------------------


def test_the_501st_entry_drops_the_oldest(api, svc, push, clock):
    made, token, path = push
    for batch in range(5):
        body = "\n".join("bad %d-%d" % (batch, number) for number in range(100))
        assert post(api, path, token, body.encode("utf-8")).status == 400
        clock.advance(1)
    assert listed(api, made["id"])["total"] == 500
    oldest = listed(api, made["id"], "?limit=500")["items"][-1]
    assert oldest["text"] == "bad 0-0"
    post(api, path, token, b"the 501st")
    page = listed(api, made["id"], "?limit=500")
    assert page["total"] == 500 and len(page["items"]) == 500 and page["next"] is None
    assert page["items"][0]["text"] == "the 501st"
    assert page["items"][-1]["text"] == "bad 0-1"               # "bad 0-0" is gone
    assert len(kept_rows(svc, made["id"])) == 500
    # A request with more than a hundred bad items: a hundred with text, one that counts.
    body = "\n".join("worse %d" % number for number in range(130))
    post(api, path, token, body.encode("utf-8"))
    newest = listed(api, made["id"], "?limit=2")["items"]
    assert newest[0]["count"] == 30 and newest[0]["text"] is None
    assert "30 more record(s) of this request" in newest[0]["message"]
    assert newest[1]["text"] == "worse 99"
    assert len(kept_rows(svc, made["id"])) == 500


def test_at_most_4_kb_of_a_record_are_kept(api, svc, bucket, clock):
    made = connect(api, bucket)
    long_line = "x" * 9000
    wide_line = "\u00e9" * 5000                 # two bytes each in UTF-8
    write(bucket, "a.log", [good(0), long_line, wide_line, "short"])
    svc.tick(clock.advance(10))
    by_line = {item["line"]: item for item in listed(api, made["id"])["items"]}
    assert by_line[2]["text"] == "x" * 4096 and by_line[2]["truncated"] is True
    assert by_line[3]["text"] == "\u00e9" * 2048 and by_line[3]["truncated"] is True
    assert (by_line[4]["text"], by_line[4]["truncated"]) == ("short", False)
    for row in kept_rows(svc, made["id"]):
        assert len(row["body"]["text"].encode("utf-8")) <= rejects.TEXT_BYTES == 4096


def test_entries_are_dropped_after_seven_days(api, svc, push, clock):
    made, token, path = push
    post(api, path, token, b"early")
    clock.advance(3 * 86400)
    post(api, path, token, b"late")
    svc.tick(clock.advance(10))
    assert [item["text"] for item in listed(api, made["id"])["items"]] == ["late", "early"]
    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"]
    assert shown["count_24h"] == 1 and len(shown["top_reasons"]) == 1   # only the late one
    # Seven days after the first: it is not shown any more, and the hourly prune drops it.
    clock.advance(4 * 86400)
    assert [item["text"] for item in listed(api, made["id"])["items"]] == ["late"]
    assert len(kept_rows(svc, made["id"])) == 2
    svc.tick(clock.advance(3600))
    assert [row["body"]["text"] for row in kept_rows(svc, made["id"])] == ["late"]
    shown = api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"]
    assert shown == {"count_24h": 0, "last_at": "2026-12-23T12:00:00Z", "top_reasons": []}
    svc.tick(clock.advance(4 * 86400))
    assert kept_rows(svc, made["id"]) == []
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"] == {
        "count_24h": 0, "last_at": None, "top_reasons": []}


# -- filter, paging, clear, delete -----------------------------------------------------


def test_filter_by_reason_and_page(api, svc, push):
    made, token, path = push
    lines = ["bad %d" % number if number % 2 else "[%d]" % number for number in range(7)]
    post(api, path, token, "\n".join(lines).encode("utf-8"))
    only = listed(api, made["id"], "?reason=not_an_object")
    assert only["total"] == 4 and only["next"] is None
    assert [item["text"] for item in only["items"]] == ["[6]", "[4]", "[2]", "[0]"]
    assert {item["reason"] for item in only["items"]} == {"not_an_object"}
    assert listed(api, made["id"], "?reason=csv_error") == {"items": [], "next": None,
                                                           "total": 0}

    seen, cursor, pages = [], "", 0
    while cursor is not None:
        page = listed(api, made["id"], "?limit=3" + ("&cursor=%s" % cursor if cursor else ""))
        assert page["total"] == 7 and len(page["items"]) <= 3
        seen.extend(item["record"] for item in page["items"])
        cursor, pages = page["next"], pages + 1
    assert seen == [7, 6, 5, 4, 3, 2, 1] and pages == 3
    paged = listed(api, made["id"], "?reason=invalid_json&limit=2")
    assert paged["total"] == 3 and [item["record"] for item in paged["items"]] == [6, 4]
    rest = listed(api, made["id"], "?reason=invalid_json&limit=2&cursor=%s" % paged["next"])
    assert [item["record"] for item in rest["items"]] == [2] and rest["next"] is None

    wrong = api("GET", "/v1/connections/%s/rejects?reason=nonsense" % made["id"])
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "reason"
    assert "invalid_json" in wrong.json_body()["error"]["allowed"]
    assert api("GET", "/v1/connections/%s/rejects?cursor=abc" % made["id"]).status == 400
    assert api("GET", "/v1/connections/con_missing/rejects").status == 404


def test_clear_needs_the_name_and_empties_the_list(app, api, svc, push):
    made, token, path = push
    post(api, path, token, b"bad one\nbad two")
    url = "/v1/connections/%s/rejects" % made["id"]
    bare = api("DELETE", url)
    assert bare.status == 400
    assert bare.json_body()["error"]["reason"] == "confirmation_required"
    assert bare.json_body()["error"]["expected"] == {"name": "App logs"}
    wrong = api("DELETE", url, {"name": "app logs"})
    assert wrong.status == 400
    assert wrong.json_body()["error"]["reason"] == "confirmation_mismatch"
    assert listed(api, made["id"])["total"] == 2
    done = api("DELETE", url, {"name": "App logs"})
    assert done.status == 200
    assert done.json_body() == {"cleared": 2, "id": made["id"], "name": "App logs"}
    assert listed(api, made["id"]) == {"items": [], "next": None, "total": 0}
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"] == {
        "count_24h": 0, "last_at": None, "top_reasons": []}
    assert api("DELETE", url, {"name": "App logs"}).json_body()["cleared"] == 0
    assert api("DELETE", "/v1/connections/con_missing/rejects", {"name": "x"}).status == 404


def test_deleting_a_connection_deletes_its_rejects(api, svc, push):
    made, token, path = push
    other = api("POST", "/v1/connections", dict(PUSH, name="Other")).json_body()
    post(api, path, token, b"bad one")
    post(api, "/v1/collect/http/%s" % other["receiver"]["id"], other["receiver"]["token"],
         b"bad two")
    assert len(kept_rows(svc, made["id"])) == 1
    assert api("DELETE", "/v1/connections/%s" % made["id"], {"name": "App logs"}).status == 200
    assert kept_rows(svc, made["id"]) == []
    assert api("GET", "/v1/connections/%s/rejects" % made["id"]).status == 404
    assert [row["body"]["text"] for row in kept_rows(svc, other["id"])] == ["bad two"]


def test_a_reader_may_list_and_may_not_clear(app, api, svc, push):
    made, token, path = push
    post(api, path, token, b"bad one")
    app.auth.create_user("reader@example.com", "correct horse battery staple 42",
                         roles=["reader"])
    _token, reader = app.auth.login("reader@example.com", "correct horse battery staple 42")
    url = "/v1/connections/%s/rejects" % made["id"]
    seen = api("GET", url, principal=reader)
    assert seen.status == 200 and seen.json_body()["items"][0]["text"] == "bad one"
    refused = api("DELETE", url, {"name": "App logs"}, principal=reader)
    assert refused.status == 403
    assert refused.json_body()["error"]["needs"] == ["connections:write"]
    assert listed(api, made["id"])["total"] == 1


# -- masking ---------------------------------------------------------------------------


def test_pattern_masks_are_applied_to_the_kept_text(app, api, svc, bucket, clock):
    made = connect(api, bucket, transforms=EMAIL_MASK)
    write(bucket, "a.log", [good(0), BAD_LINE])
    svc.tick(clock.advance(10))
    assert app.engine.events(INDEX)[0]["user"] == "[REDACTED]"     # what the step does
    entry = listed(api, made["id"])["items"][0]
    assert entry["text"] == BAD_LINE.replace("carol@example.com", "[REDACTED]")
    assert entry["text_status"] == "masked"
    assert "carol@example.com" not in json.dumps(kept_rows(svc, made["id"]))
    # The same for a pushed record.
    pushed = api("POST", "/v1/connections", dict(PUSH, transforms=EMAIL_MASK)).json_body()
    post(api, "/v1/collect/http/%s" % pushed["receiver"]["id"], pushed["receiver"]["token"],
         b"login by erin@example.com failed")
    entry = listed(api, pushed["id"])["items"][0]
    assert (entry["text"], entry["text_status"]) == ("login by [REDACTED] failed", "masked")
    assert "erin@example.com" not in json.dumps(kept_rows(svc, pushed["id"]))


def test_a_long_masked_record_loses_its_cut_end(api, svc, bucket, clock):
    """A secret that the cut goes through would not match its pattern any more, so the
    end of a record that is cut is dropped before anything is kept."""
    made = connect(api, bucket, transforms=EMAIL_MASK)
    filler = "word " * 3400                                  # 17,000 characters
    write(bucket, "a.log", [filler + "frank@example.com " + filler])
    svc.tick(clock.advance(10))
    entry = listed(api, made["id"])["items"][0]
    assert entry["truncated"] is True and entry["text_status"] == "masked"
    assert len(entry["text"]) == 4096 and "frank" not in entry["text"]


@pytest.mark.parametrize("steps", [
    [{"type": "redact", "fields": ["user"]}],
    [{"type": "hash", "fields": ["user"]}],
    [{"type": "redact", "patterns": ["email"]}, {"type": "redact", "fields": ["user"]}],
])
def test_a_connection_that_hides_whole_fields_keeps_no_text(api, svc, bucket, clock, steps):
    """A record that did not parse has no fields, so such a step cannot be applied."""
    made = connect(api, bucket, transforms=steps)
    write(bucket, "a.log", [good(0), BAD_LINE])
    svc.tick(clock.advance(10))
    entry = listed(api, made["id"])["items"][0]
    assert (entry["reason"], entry["line"], entry["object"]) == ("invalid_json", 2, "a.log")
    assert entry["text"] is None and entry["text_status"] == "withheld"
    assert entry["truncated"] is False
    assert "carol" not in json.dumps(kept_rows(svc, made["id"]))


def test_keep_rejects_false_never_stores_text(app, api, svc, bucket, push, clock):
    made = connect(api, bucket, keep_rejects=False)
    assert made["keep_rejects"] is False
    write(bucket, "a.log", [good(0), BAD_LINE])
    svc.tick(clock.advance(10))
    entry = listed(api, made["id"])["items"][0]
    assert (entry["reason"], entry["line"], entry["text"], entry["text_status"]) == (
        "invalid_json", 2, None, "off")
    assert "carol" not in json.dumps(kept_rows(svc, made["id"]))
    assert api("GET", "/v1/connections/%s" % made["id"]).json_body()["rejects"][
        "count_24h"] == 1                                    # still counted
    wrong = api("POST", "/v1/connections", dict(PUSH, name="Odd", keep_rejects="no"))
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "keep_rejects"

    # Switching it off on a connection that kept text removes the text that is there.
    pushed, token, path = push
    post(api, path, token, b"login by erin@example.com failed")
    assert listed(api, pushed["id"])["items"][0]["text"] is not None
    changed = api("PUT", "/v1/connections/%s" % pushed["id"], {"keep_rejects": False})
    assert changed.status == 200 and changed.json_body()["keep_rejects"] is False
    entry = listed(api, pushed["id"])["items"][0]
    assert (entry["text"], entry["text_status"], entry["record"]) == (None, "off", 1)
    assert "erin" not in json.dumps(kept_rows(svc, pushed["id"]))
    post(api, path, token, b"again erin@example.com")
    assert "erin" not in json.dumps(kept_rows(svc, pushed["id"]))
    back = api("PUT", "/v1/connections/%s" % pushed["id"], {"keep_rejects": True})
    assert back.json_body()["keep_rejects"] is True
    post(api, path, token, b"third")
    assert listed(api, pushed["id"])["items"][0]["text"] == "third"


def test_text_kept_before_a_mask_was_added_is_masked_afterwards(api, svc, push):
    made, token, path = push
    post(api, path, token, b"login by erin@example.com failed")
    assert listed(api, made["id"])["items"][0]["text_status"] == "stored"
    # Changing the connection rewrites what is kept.
    assert api("PUT", "/v1/connections/%s" % made["id"],
               {"transforms": EMAIL_MASK}).status == 200
    assert "erin" not in json.dumps(kept_rows(svc, made["id"]))
    entry = listed(api, made["id"])["items"][0]
    assert (entry["text"], entry["text_status"]) == ("login by [REDACTED] failed", "masked")
    # Changing the index rule behind it does not, so the masks are applied on the way out.
    rule = api("GET", "/v1/index-rules/%s" % made["index_rule_id"]).json_body()
    body = {name: value for name, value in rule.items()
            if name not in ("id", "created_at", "updated_at", "version", "created_by")}
    body["transforms"] = [{"type": "redact", "fields": ["user"]}]
    assert api("PUT", "/v1/index-rules/%s" % made["index_rule_id"], body).status == 200
    entry = listed(api, made["id"])["items"][0]
    assert (entry["text"], entry["text_status"]) == (None, "withheld")


def test_text_is_shown_only_to_a_caller_who_may_read_all_of_the_index(app, api, svc, push):
    made, token, path = push
    post(api, path, token, b"bad one")

    def caller(name, **role):
        app.store.create("roles", dict({"name": name, "permissions": [
            "connections:read", "query:run"]}, **role))
        app.auth.create_user("%s@example.com" % name, "correct horse battery staple 42",
                             roles=[name])
        return app.auth.login("%s@example.com" % name, "correct horse battery staple 42")[1]

    url = "/v1/connections/%s/rejects" % made["id"]
    cases = [(caller("whole", indexes=["custom-*"]), "bad one", "stored"),
             (caller("elsewhere", indexes=["prod-*"]), None, "hidden"),
             (caller("masked", indexes=["*"], masked_fields=["user.email"]), None, "hidden"),
             (caller("rows", indexes=["*"], restriction_filter="team=blue"), None, "hidden")]
    for principal, text, status in cases:
        entry = api("GET", url, principal=principal).json_body()["items"][0]
        assert (entry["text"], entry["text_status"]) == (text, status)
        assert (entry["reason"], entry["record"]) == ("invalid_json", 1)   # the rest is shown


# -- the list of connections stays cheap -----------------------------------------------


def test_the_list_of_connections_reads_all_summaries_in_one_query(app, api, svc, monkeypatch):
    made = []
    for number in range(11):
        one = api("POST", "/v1/connections", dict(PUSH, name="Source %02d" % number,
                                                  skip_checks=True)).json_body()
        made.append(one)
        if number % 2:
            body = "\n".join("bad %d" % item for item in range(number))
            post(api, "/v1/collect/http/%s" % one["receiver"]["id"],
                 one["receiver"]["token"], body.encode("utf-8"))
    statements = []
    svc.state._db.set_trace_callback(statements.append)
    calls = []
    real = svc.state.reject_summaries
    monkeypatch.setattr(svc.state, "reject_summaries",
                        lambda *args: calls.append(args) or real(*args))
    page = api("GET", "/v1/connections?limit=100").json_body()
    svc.state._db.set_trace_callback(None)
    assert len(page["items"]) == 11 and len(calls) == 1
    assert len([text for text in statements if "connection_rejects" in text]) == 1
    by_id = {item["id"]: item["rejects"] for item in page["items"]}
    for number, one in enumerate(made):
        assert by_id[one["id"]]["count_24h"] == (number if number % 2 else 0)
        assert by_id[one["id"]] == api("GET", "/v1/connections/%s" % one["id"]).json_body()[
            "rejects"]
    # The status filter looks at every connection and still asks once.
    del calls[:]
    assert len(api("GET", "/v1/connections?status=waiting").json_body()["items"]) == 11
    assert len(calls) == 1


def test_the_summary_is_answered_from_the_index_and_is_fast(tmp_path):
    state = RuntimeState(str(tmp_path / "connections.db"))
    ids = ["con_%02d" % number for number in range(11)]
    now = 1797768000.0
    for ident in ids:
        state.add_rejects(ident, [
            (now - number * 60, "invalid_json" if number % 3 else "csv_error", 1,
             {"object": "a.log", "line": number, "text": "x" * 4096}, None, False)
            for number in range(500)])
    plan = " ".join(row[-1] for row in state._db.execute(
        "EXPLAIN QUERY PLAN SELECT id, reason, SUM(CASE WHEN at >= ? THEN count ELSE 0 END), "
        "MAX(at) FROM connection_rejects WHERE id IN (?, ?) AND at >= ? GROUP BY id, reason",
        (0, "con_00", "con_01", 0)).fetchall())
    assert "COVERING INDEX connection_rejects_summary" in plan, plan
    assert "SCAN" not in plan.replace("USING COVERING INDEX", ""), plan
    started = time.perf_counter()
    for _ in range(20):
        found = state.reject_summaries(ids, now - 7 * 86400, now - 86400)
    each = (time.perf_counter() - started) / 20
    assert len(found) == 11 and sum(count for _r, count, _n in found["con_00"]) == 500
    assert each < 0.05, "one summary of 11 connections took %.1f ms" % (each * 1000,)
    state.close()


def test_the_table_keeps_the_newest_and_merges_what_has_no_record_of_its_own(tmp_path):
    state = RuntimeState(":memory:")
    state.add_rejects("con_a", [(float(number), "invalid_json", 1, {"n": number}, None, False)
                                for number in range(501)])
    kept = state.rejects("con_a", 0, 1000)
    assert len(kept) == 500 and kept[-1]["body"] == {"n": 1} and kept[0]["body"] == {"n": 500}
    # The same `dedupe`: ignored, or added to the count with `merge`.
    state.add_rejects("con_b", [(1.0, "invalid_json", 1, {"n": 1}, "same", False)])
    state.add_rejects("con_b", [(2.0, "invalid_json", 1, {"n": 2}, "same", False)])
    state.add_rejects("con_b", [(3.0, "engine_rejected", 4, {}, "minute", True)])
    state.add_rejects("con_b", [(4.0, "engine_rejected", 2, {}, "minute", True)])
    rows = state.rejects("con_b", 0)
    assert [(row["reason"], row["count"], row["at"], row["body"]) for row in rows] == [
        ("engine_rejected", 6, 4.0, {}), ("invalid_json", 1, 1.0, {"n": 1})]
    assert state.count_rejects("con_b", 0) == 2 and state.count_rejects("con_b", 3.5) == 1
    assert state.count_rejects("con_b", 0, "invalid_json") == 1
    assert len(state.rejects("con_a", 0, 1000)) == 500        # another connection's stay
    state.delete("con_b")
    assert state.rejects("con_b", 0) == [] and state.clear_rejects("con_a") == 500
    state.close()
