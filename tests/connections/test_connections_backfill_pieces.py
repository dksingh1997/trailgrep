"""One large file is read by several workers: it is cut into byte ranges at line
boundaries, every line is indexed exactly once, and a backfill that stopped part-way is
continued, not repeated."""

import gzip
import io
import json
import os

import pytest

from trailgrep.connections import pieces
from trailgrep.ingest import DONE, FAILED
from trailgrep.ingest.pipeline import ObjectReplaced, compile_rule, process_object
from trailgrep.connections.ingestrules import build_rule
from trailgrep.objstore import LocalStore, ObjectChanged, open_listed
from test_connections_backfill_parallel import SpoolEngine

INDEX = "custom-json"
LINES = 6000


def write_lines(folder, name="audit.log", count=LINES, pack=False):
    """A file of JSON lines of uneven length. Returns its size in bytes."""
    lines = [json.dumps({"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60 % 60,
                                                                    number % 60),
                         "n": number, "user": "alice@example.com",
                         "note": "x" * (number * 7919 % 400)}, separators=(",", ":"))
             for number in range(count)]
    data = ("\n".join(lines) + "\n").encode("utf-8")
    with open(os.path.join(str(folder), name), "wb") as handle:
        handle.write(gzip.compress(data) if pack else data)
    return len(data)


def draft(folder, pattern=r"\.log$", **more):
    return dict({"source_type": "custom:json", "method": "s3", "name": "Audit", "prefix": "",
                 "key_regex": pattern,
                 "storage_account": {"type": "local", "path": str(folder)}}, **more)


def numbers(events):
    return sorted(event["n"] for event in events)


@pytest.fixture
def small_pieces(monkeypatch):
    monkeypatch.setattr(pieces, "PIECE_BYTES", 128 * 1024)


def test_every_line_belongs_to_exactly_one_piece_whatever_the_cut():
    data = b"".join(b"line-%06d %s\n" % (number, b"x" * (number * 37 % 90))
                    for number in range(3000))

    class Info(object):
        key, etag, last_modified, size = "k", "e", None, len(data)

    for size in (1, 7, 100, 4096, 65536, len(data) // 3, len(data)):
        read = b""
        for piece in pieces.cut(Info, size):
            lines = pieces.Lines(io.BytesIO(data[max(0, piece.start - 1):]), piece.start,
                                 piece.end)
            while True:
                part = lines.read(977)
                if not part:
                    break
                read += part
        assert read == data, size
    # No final newline, CRLF, one line longer than several pieces, empty lines.
    for odd in (b"a\nb\nc", b"a\r\nbb\r\n", b"x" * 5000, b"\n\n\n",
                b"a\n" + b"y" * 3000 + b"\nb\n"):
        Info.size = len(odd)
        for size in (1, 2, 3, 5, 64, 1000):
            assert b"".join(
                pieces.Lines(io.BytesIO(odd[max(0, piece.start - 1):]), piece.start,
                             piece.end).read() for piece in pieces.cut(Info, size)) == odd


def test_one_large_file_is_read_by_several_workers_exactly_once(app, api, svc, bucket, clock,
                                                                small_pieces):
    size = write_lines(bucket)
    assert size > 8 * pieces.PIECE_BYTES
    app.config["backfill_workers"] = 4
    estimate = api("POST", "/v1/connections/estimate", draft(bucket)).json_body()
    assert estimate["objects"] == 1 and estimate["workers"] == 4      # not one worker
    made = api("POST", "/v1/connections", draft(bucket, backfill=True)).json_body()
    assert svc.tick(clock.advance(10))["backfills"] == 1

    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert done["status"] == "done", done["progress"]
    progress = done["progress"]
    assert (progress["objects_total"], progress["objects_done"], progress["objects_failed"]) \
        == (1, 1, 0)
    assert progress["events"] == LINES and progress["workers"] == 4
    assert progress["mode"] == "threads"
    events = app.engine.events(INDEX)
    assert numbers(events) == list(range(LINES))                       # each line once
    assert len({event["_id"] for event in events}) == LINES            # and its own id
    assert {event["_file"] for event in events} == {"audit.log"}
    # The file has one row that is done, and one per piece.
    rule_id = made["index_rule_id"]
    info = list(LocalStore(str(bucket)).list(""))[0]
    whole = svc.file_state.get(rule_id, "audit.log", info.etag)
    assert whole.status == DONE and whole.events == LINES
    cut = pieces.cut(info, pieces.PIECE_BYTES)
    rows = [svc.file_state.get(rule_id, pieces.piece_key("audit.log", piece.start, piece.end),
                               info.etag) for piece in cut]
    assert len(cut) >= 8 and all(row.status == DONE for row in rows)
    assert sum(row.events for row in rows) == LINES
    assert sum(row["amount"] for row in app.usage_log
               if row["metric"] == "events_ingested") == LINES
    # Nothing is left for a second backfill.
    again = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    assert again["estimate"]["objects"] == 0
    svc.tick(clock.advance(10))
    assert len(app.engine.events(INDEX)) == LINES


def test_a_backfill_that_stopped_is_continued_piece_by_piece(app, api, svc, bucket, clock,
                                                             engine, small_pieces,
                                                             monkeypatch):
    write_lines(bucket)
    app.config["backfill_workers"] = 2
    made = api("POST", "/v1/connections", draft(bucket, start="now")).json_body()
    accepted = []
    real = type(engine).ingest

    def flaky(self, name, events, *args, **kwargs):
        if len(accepted) >= 3:
            self.down = True
        accepted.append(name)
        return real(self, name, events, *args, **kwargs)
    monkeypatch.setattr(type(engine), "ingest", flaky)
    first = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    svc.tick(clock.advance(10))
    stopped = api("GET", "/v1/backfills/%s" % first["id"]).json_body()
    assert stopped["status"] == "failed" and stopped["progress"]["fix"]
    partly = len(app.engine.events(INDEX))
    assert 0 < partly < LINES
    # The file's own row says it is being read in ranges, so nothing reads it whole.
    info = list(LocalStore(str(bucket)).list(""))[0]
    marked = svc.file_state.get(made["index_rule_id"], "audit.log", info.etag)
    assert marked.status == FAILED and pieces.unfinished(marked)
    svc.tick(clock.advance(400))                 # the live reader leaves it alone
    assert len(app.engine.events(INDEX)) == partly

    # The engine is back: the next backfill reads what is missing, and only that.
    monkeypatch.setattr(type(engine), "ingest", real)
    engine.down = False
    second = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    assert second["estimate"]["objects"] == 1
    svc.tick(clock.advance(10))
    finished = api("GET", "/v1/backfills/%s" % second["id"]).json_body()
    assert finished["status"] == "done", finished["progress"]
    events = app.engine.events(INDEX)
    assert numbers(events) == list(range(LINES))
    assert len({event["_id"] for event in events}) == LINES
    assert svc.file_state.get(made["index_rule_id"], "audit.log", info.etag).status == DONE


def test_worker_processes_read_the_pieces_of_one_file(app, api, svc, bucket, clock, tmp_path,
                                                      small_pieces):
    spool = tmp_path / "spool"
    spool.mkdir()
    engine = app._engine = SpoolEngine(spool)
    write_lines(bucket)
    app.config["backfill_workers"] = 3
    # The piece size reaches the workers through the configuration, not a patch.
    app.config["backfill_split_mb"] = 0.125
    made = api("POST", "/v1/connections", draft(bucket, backfill=True)).json_body()
    assert made["backfill"]["estimate"]["mode"] == "processes"
    try:
        svc.tick(clock.advance(10))
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))
    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    if done["progress"]["mode"] != "processes":
        pytest.skip("worker processes are not available here")
    assert done["status"] == "done", done["progress"]
    requests = engine.requests()
    sent = [event for request in requests for event in request["events"]]
    assert numbers(sent) == list(range(LINES))
    assert len({event["_id"] for event in sent}) == LINES
    assert len(set(request["pid"] for request in requests)) >= 2


def test_what_is_read_whole(app, svc, bucket, small_pieces):
    """Not cut: a compressed file, a format with state across lines, a store that cannot
    be opened in the middle, a single worker, or a file that is small."""
    write_lines(bucket, "audit.log")
    write_lines(bucket, "audit.log.gz", pack=True, count=40000)
    write_lines(bucket, "small.log", count=50)
    store = LocalStore(str(bucket))
    infos = {info.key: info for info in store.list("")}

    def plan_of(source_type, **rule):
        return compile_rule(build_rule("ir_test", dict(
            {"name": "t", "source_type": source_type, "index": "t", "prefix": ""}, **rule)))
    json_plan = plan_of("custom:json")
    cutter = pieces.Splitter(svc, json_plan, store, 4, 3)
    assert cutter.wants(infos["audit.log"]) and cutter.count(infos["audit.log"]) >= 8
    assert not cutter.wants(infos["small.log"]) and cutter.count(infos["small.log"]) == 1
    assert os.path.getsize(os.path.join(str(bucket), "audit.log.gz")) > 2 * pieces.PIECE_BYTES
    assert not cutter.wants(infos["audit.log.gz"])                 # its first bytes say gzip
    assert not pieces.Splitter(svc, json_plan, store, 1, 3).wants(infos["audit.log"])
    assert not pieces.Splitter(svc, json_plan, object(), 4, 3).wants(infos["audit.log"])
    assert pieces.line_wise(plan_of("custom:text"))
    assert not pieces.line_wise(plan_of("zeek:http"))              # the header is state
    assert not pieces.line_wise(plan_of("aws:cloudtrail"))         # one JSON document
    app.config["backfill_split_mb"] = 0
    assert not pieces.Splitter(svc, json_plan, store, 4, 3).wants(infos["audit.log"])


def test_a_piece_of_a_file_that_was_replaced_is_not_read(tmp_path):
    """The second review's item 6, for a file read in pieces. A piece is read long
    after its file was listed, the last one of a large file minutes after. When the
    file was replaced since, no line of the file that took its place comes out as a
    line of the listed one. Before, the piece was read from whatever was under the
    key, and the file was only looked up again after the events had gone out."""
    write_lines(tmp_path, count=400)
    store = LocalStore(str(tmp_path))
    info = next(iter(store.list("")))
    last = pieces.cut(info, info.size // 3 + 1)[-1]
    plan = compile_rule(build_rule("ir_test", {"name": "t", "source_type": "custom:json",
                                               "index": "t", "prefix": ""}))
    read = list(process_object(pieces.PieceStore(store, last), last, plan))
    assert 100 < len(read) < 200 and read[-1]["n"] == 399
    stream, confirm = open_listed(pieces.PieceStore(store, last), info)
    assert stream.read().count(b"\n") == len(read)
    confirm()

    write_lines(tmp_path, count=500)            # replaced after it was listed
    with pytest.raises(ObjectChanged):
        open_listed(pieces.PieceStore(store, last), info)
    seen = []
    with pytest.raises(ObjectReplaced):
        for event in process_object(pieces.PieceStore(store, last), last, plan):
            seen.append(event)
    assert seen == []
    # The first piece too, which is opened at the beginning of the file.
    with pytest.raises(ObjectChanged):
        open_listed(pieces.PieceStore(store, pieces.cut(info, info.size // 3 + 1)[0]), info)


def test_a_piece_behind_a_store_that_cannot_hold_a_read_is_looked_up_again(tmp_path):
    """A store of a plugin has no `open_from`: its piece is read as it is, and the
    listing is asked once more after the read, as for a whole object."""
    class Plain(object):
        def __init__(self, inner):
            self.inner = inner

        def open(self, key):
            return self.inner.open(key)

        def list(self, prefix):
            return self.inner.list(prefix)

    write_lines(tmp_path, count=400)
    store = LocalStore(str(tmp_path))
    info = next(iter(store.list("")))
    first = pieces.cut(info, info.size // 3 + 1)[0]
    stream, confirm = open_listed(pieces.PieceStore(Plain(store), first), info)
    assert stream.read().count(b"\n") > 100
    confirm()
    write_lines(tmp_path, count=500)
    stream, confirm = open_listed(pieces.PieceStore(Plain(store), first), info)
    stream.read()
    with pytest.raises(ObjectChanged):
        confirm()
