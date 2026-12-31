"""A stored event that holds half of a surrogate pair does not break the searches, the
exports and the pages whose answer holds it.

`"\\ud83d"` in JSON is what is left of an emoji that was cut in the middle: text that UTF-8
cannot hold. A line of a file read by `trailgrep ingest` is stored with it, and so is a
pushed item whose half pair is made by a step of the connection's transforms
(`parse_json_fields`), after the receiver checked the item. The server then could not
write any answer that held the event (500 for `*`, for a term that matches it, for an
export, the field list, autocomplete and the alert list).

Now the answer writer writes such a text as its escape (`\\ud83d`), which a JSON reader
reads as the same text, so the event is found, shown and exported like any other.
"""
import json

from connections_whole_server import Caller, Clock, cli, count, push_connection, start

from trailgrep.api import Request

INDEX = "app-logs"
PLAIN = [{"timestamp": "2026-12-20T11:00:00Z", "msg": "sign-in ok", "user": "ana"},
         {"timestamp": "2026-12-20T11:02:00Z", "msg": "sign-out ok", "user": "ana"}]
HALF = '{"timestamp":"2026-12-20T11:01:00Z","msg":"upload of report \\ud83d","user":"bo"}'
WHOLE = '{"timestamp":"2026-12-20T11:01:00Z","msg":"upload of report \\ud83d\\ude00","user":"bo"}'
SEARCHES = [("POST", "/v1/query", {"query": "*"}),
            ("POST", "/v1/query", {"query": "user=bo"}),
            ("POST", "/v1/query", {"query": "msg:upload"}),
            ("POST", "/v1/query", {"query": "| stats count() by msg"}),
            ("POST", "/v1/query", {"query": "| sort _time | head 2"}),
            ("POST", "/v1/query/export", {"query": "*", "format": "jsonl"}),
            ("POST", "/v1/query/export", {"query": "*", "format": "csv"})]


def ingest_file(tmp_path, line):
    logs = tmp_path / "logs"
    logs.mkdir()
    lines = [json.dumps(PLAIN[0]), line, json.dumps(PLAIN[1])]
    (logs / "app.jsonl").write_text("\n".join(lines) + "\n", encoding="ascii")
    data = tmp_path / "data"
    code, out, err = cli("--data-dir", str(data), "ingest", str(logs), "--source", "custom:json",
                         "--index", INDEX, "--json")
    assert code == 0, (out, err)
    said = json.loads(out)
    return data, said


def answers(app, logs, bodies):
    caller = Caller(app)
    found = []
    for method, path, body in SEARCHES:
        body = dict(body, start="all", index=INDEX)
        try:
            response = caller.send(method, path, body)
            payload = response.body
            if not isinstance(payload, (bytes, bytearray)):
                payload = b"".join(payload)      # an export is written as it is read
            status = response.status
            bodies[body.get("format") or body["query"]] = bytes(payload)
        except Exception as err:                 # the transfer of an export breaks off
            status = "the transfer broke off: %s" % type(err).__name__
        found.append((path.rsplit("/", 1)[-1], body.get("format") or body["query"], status))
    return found


def run(tmp_path, line):
    data, said = ingest_file(tmp_path, line)
    logs = []
    app = start(data, Clock(), logs)
    try:
        stored = count(app, INDEX)
        bodies = {}
        found = answers(app, logs, bodies)
        unhandled = [str(entry)[:160] for entry in logs if "unhandled" in str(entry).lower()]
        return said, stored, found, unhandled, bodies
    finally:
        app.close()


def test_control_a_whole_surrogate_pair_in_a_file_is_searched(tmp_path):
    said, stored, found, unhandled, bodies = run(tmp_path, WHOLE)
    assert (said["events"], said.get("bad_records"), stored) == (3, 0, 3)
    assert [status for _, _, status in found] == [200] * len(SEARCHES), found
    assert not unhandled
    assert "upload of report \U0001f600" in bodies["jsonl"].decode("utf-8")
    assert "upload of report \U0001f600" in bodies["csv"].decode("utf-8")


def test_control_a_push_leaves_the_same_line_out(tmp_path):
    """What the docs say of such text, at the door they say it of."""
    app = start(tmp_path / "data", Clock())
    try:
        receiver = push_connection(app, index=INDEX)
        body = "\n".join([json.dumps(PLAIN[0]), HALF, json.dumps(PLAIN[1])]).encode("ascii")
        answer = app.handle(Request.build(
            "POST", receiver["path"], body=body, remote_ip="198.51.100.9",
            headers={"authorization": "Bearer " + receiver["token"],
                     "content-type": "application/x-ndjson"}))
        said = answer.json_body()
        assert answer.status == 200 and (said["accepted"], said["rejected"]) == (2, 1), said
    finally:
        app.close()


def test_a_file_line_with_half_a_surrogate_pair_does_not_break_searches(tmp_path):
    said, stored, found, unhandled, bodies = run(tmp_path, HALF)
    failed = [(door, what, status) for door, what, status in found if status != 200]
    assert not failed, (
        "the file's line was stored (%d events, bad_records %r) and %d of %d searches of the "
        "index then failed: %r" % (stored, said.get("bad_records"), len(failed), len(found), failed))
    assert not unhandled
    # the event is in the answers, with the text that was stored
    assert "upload of report \ud83d" in json.dumps(json.loads(bodies["msg:upload"].decode("utf-8")),
                                                   ensure_ascii=False)
    lines = [json.loads(line) for line in bodies["jsonl"].decode("utf-8").splitlines() if line]
    assert "upload of report \ud83d" in json.dumps(lines, ensure_ascii=False)
    assert "upload of report \\ud83d" in bodies["csv"].decode("utf-8")


# -- the alert list, the field list and autocomplete ----------------------------------

def pages(tmp_path, half):
    """The same file with event times of a few minutes ago, one rule that matches the
    line, one scheduled run, and then what three pages answer."""
    import time
    now = int(time.time())

    def stamp(ago):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - ago))
    logs = tmp_path / "logs"
    logs.mkdir()
    lines = [json.dumps({"timestamp": stamp(300), "msg": "sign-in ok", "user": "ana"}),
             '{"timestamp":"%s","msg":"upload of report %s","user":"bo"}' % (stamp(290), half),
             json.dumps({"timestamp": stamp(280), "msg": "sign-out ok", "user": "ana"})]
    (logs / "app.jsonl").write_text("\n".join(lines) + "\n", encoding="ascii")
    data = tmp_path / "data"
    code, out, err = cli("--data-dir", str(data), "ingest", str(logs), "--source", "custom:json",
                         "--index", INDEX, "--json")
    assert code == 0 and json.loads(out)["events"] == 3, (out, err)
    now = int(time.time())      # read again: the events were stored before this moment
    clock = Clock(now)
    app = start(data, clock)
    try:
        caller = Caller(app)
        for ident, query in (("half.upload", "_index=%s msg:upload" % INDEX),
                             ("half.sign-in", '_index=%s msg:"sign-in"' % INDEX)):
            saved = caller.post("/v1/rules", {
                "id": ident, "name": ident, "severity": "low", "status": "active", "query": query,
                "window": "10m", "every": "10m", "dedup": "1h", "sinks": [],
                "alert": {"title": "seen {{ msg }}"}})
            assert saved.status == 201, saved.json_body()
        service = app.services["detect"]
        clock.now = now + service.evaluator.lag
        raised = len(service.tick(clock.now) or [])
        service.drain()
        return raised, [
            ("GET /v1/alerts", caller.get("/v1/alerts").status),
            ("GET /v1/indexes/%s/fields" % INDEX, caller.get("/v1/indexes/%s/fields" % INDEX).status),
            ("POST /v1/query/suggest", caller.post("/v1/query/suggest", {
                "query": "msg=", "index": INDEX, "start": "all"}).status)]
    finally:
        app.close()


def test_control_the_pages_answer_with_a_whole_pair(tmp_path):
    raised, found = pages(tmp_path, "\\ud83d\\ude00")
    assert [status for _, status in found] == [200, 200, 200], (raised, found)


def test_the_alert_list_is_read_after_a_rule_met_the_line(tmp_path):
    raised, found = pages(tmp_path, "\\ud83d")
    assert [status for _, status in found] == [200, 200, 200], (
        "after %d alerts of rules that met the stored line, %r" % (raised, found))


# -- the push door, behind a step of the connection's own transforms -------------------

def pushed(tmp_path, inner):
    """A push connection whose transforms parse the JSON text of `message`
    (`parse_json_fields`, docs/site/transform/steps.md). The pushed item is plain JSON
    whose `message` is a text; the half pair is made when the step parses that text,
    after the receiver checked the item."""
    from connections_whole_server import ok, runs
    clock = Clock()
    app = start(tmp_path / "data", clock)
    try:
        made = ok(Caller(app).post("/v1/connections", {
            "source_type": "custom:json", "method": "push", "name": "App", "index": INDEX,
            "transforms": [{"type": "parse_json_fields", "fields": ["message"]}]}))
        lines = [json.dumps({"timestamp": "2026-12-20T11:00:00Z", "message": "plain", "user": "ana"}),
                 json.dumps({"timestamp": "2026-12-20T11:01:00Z", "message": inner, "user": "bo"})]
        answer = app.handle(Request.build(
            "POST", "/" + made["receiver"]["url"].split("/", 3)[3],
            body="\n".join(lines).encode("utf-8"), remote_ip="198.51.100.9",
            headers={"authorization": "Bearer " + made["receiver"]["token"],
                     "content-type": "application/x-ndjson"}))
        said = answer.json_body()
        assert answer.status == 200 and (said["accepted"], said["rejected"]) == (2, 0), said
        runs(app, clock, times=6)
        caller = Caller(app)
        return count(app, INDEX), [
            (query, caller.post("/v1/query", {"query": query, "start": "all", "index": INDEX}).status)
            for query in ("*", "user=bo", "| stats count() by user", "| stats count() by message.note")]
    finally:
        app.close()


def test_control_a_pushed_text_with_a_whole_pair_is_parsed_and_searched(tmp_path):
    stored, found = pushed(tmp_path, '{"note":"upload of report \\ud83d\\ude00"}')
    assert stored == 2 and [status for _, status in found] == [200] * 4, found


def test_a_pushed_text_that_a_transform_parses_does_not_break_searches(tmp_path):
    stored, found = pushed(tmp_path, '{"note":"upload of report \\ud83d"}')
    assert stored == 2
    assert [status for _, status in found] == [200] * 4, (
        "the pushed item was accepted and stored (%d events) and then: %r" % (stored, found))
