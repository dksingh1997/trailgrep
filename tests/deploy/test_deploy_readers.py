"""The readers a planner knows of: the gauges on its metrics page and the lines of
`trailgrep engine show`. An operator checks with them that the planner found every
reader it was told of.

The reader here is a real search node on the loopback address. The reader at capacity
is a small server that answers `/healthz` as such a node does.
"""

import json
import os
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from trailgrep.cluster.searchnode import SearchNode, make_server
from trailgrep.engine import open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "cli"))
from cli_testlib import Cli  # noqa: E402

KEY = b"a-key-for-these-tests-only"


def bound(make):
    """What `make` gives, or a skipped test where no port can be bound."""
    try:
        return make()
    except PermissionError as err:
        pytest.skip("a port on 127.0.0.1 cannot be bound here (%s); run this file outside "
                    "the sandbox" % (err,))


class Reader(object):
    """A search node that answers on a port of its own."""

    def __init__(self, root):
        self.engine = open_engine("chunk", root, scan_workers=0, search_nodes=())
        self.node = SearchNode(self.engine, KEY, workers=0)
        self.server = bound(lambda: make_server(self.node, "127.0.0.1", 0))
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.place = self.url[len("http://"):]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.stopped = False

    def stop(self):
        if not self.stopped:
            self.stopped = True
            self.server.shutdown()
            self.server.server_close()
            self.node.close()


class AtCapacity(object):
    """What answers `/healthz` as a search node that takes no more work for now."""

    def __init__(self, workers=4):
        said = json.dumps({"ok": True, "role": "search", "ready": False,
                           "workers": workers}).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(said)))
                self.end_headers()
                self.wfile.write(said)

            def log_message(self, *_):
                pass

        self.server = bound(lambda: HTTPServer(("127.0.0.1", 0), Handler))
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.place = self.url[len("http://"):]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def nobody():
    """An address on which nothing listens."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        bound(lambda: probe.bind(("127.0.0.1", 0)))
        return "http://127.0.0.1:%d" % probe.getsockname()[1]


@pytest.fixture
def fleet(tmp_path):
    """`(planner engine, reader, reader at capacity, address of nobody)`."""
    root = str(tmp_path / "chunks")
    reader, busy = Reader(root), AtCapacity()
    gone = nobody()
    planner = open_engine("chunk", root, scan_workers=0, cluster_key=KEY,
                          search_nodes=[reader.url, busy.url, gone])
    try:
        yield planner, reader, busy, gone
    finally:
        planner.close()
        reader.stop()
        busy.stop()


def value(page, series):
    found = re.search(r"(?m)^%s (\S+)$" % re.escape(series), page)
    return float(found.group(1)) if found else None


READY = 'trailgrep_search_readers_known{state="ready"}'
BUSY = 'trailgrep_search_readers_known{state="busy"}'
AGE = "trailgrep_search_readers_look_age_seconds"


def test_the_planner_page_counts_the_readers_its_last_look_found(tmp_path, fleet):
    planner, reader, busy, gone = fleet
    app = App({"data_dir": str(tmp_path / "data"), "engine": "chunk"}, engine=planner,
              route_modules=(), service_modules=(), env={})
    try:
        # No search has run: three addresses are named and nothing was looked for.
        page = app.metrics.render()
        assert value(page, "trailgrep_search_reader_addresses") == 3
        assert (value(page, READY), value(page, BUSY), value(page, AGE)) == (0, 0, None)

        # The look a search makes: one takes chunks, one answers and takes none.
        assert [node.place for node in planner._fanned().nodes()] == [
            ("127.0.0.1", int(reader.place.rsplit(":", 1)[1]))]
        page = app.metrics.render()
        assert (value(page, READY), value(page, BUSY)) == (1, 1)
        assert 0 <= value(page, AGE) < 60
        assert "# TYPE trailgrep_search_readers_known gauge\n" in page

        # A scrape asks nobody: the count is the one of the last look until the next.
        reader.stop()
        page = app.metrics.render()
        assert (value(page, READY), value(page, BUSY)) == (1, 1)
        assert planner._fanned().nodes(fresh=True) == []
        page = app.metrics.render()
        assert (value(page, READY), value(page, BUSY)) == (0, 1)
    finally:
        app.close()


def test_a_planner_without_search_nodes_has_no_reader_series(tmp_path):
    alone = open_engine("chunk", str(tmp_path / "chunks"), scan_workers=0, search_nodes=())
    for engine in (alone, FakeEngine()):
        app = App({"data_dir": str(tmp_path / type(engine).__name__), "engine": "chunk"},
                  engine=engine, route_modules=(), service_modules=(), env={})
        try:
            page = app.metrics.render()
        finally:
            app.close()
        for series in ("trailgrep_search_reader_addresses", "trailgrep_search_readers_known",
                       AGE):
            assert series not in page
    assert alone.search_readers() is None and alone.survey_search_nodes() is None


def test_the_survey_asks_every_named_address_now(fleet):
    planner, reader, busy, gone = fleet
    found = planner.survey_search_nodes()
    assert found == [
        {"address": reader.url, "node": reader.place, "answers": True, "ready": True,
         "workers": 1},
        {"address": busy.url, "node": busy.place, "answers": True, "ready": False,
         "workers": 4},
        {"address": gone, "node": gone[len("http://"):], "answers": False, "ready": False,
         "workers": 0}]
    # It is a question of its own: the searches were told nothing, and no look was made.
    assert planner.search_readers() == {"addresses": 3, "ready": 0, "busy": 0, "age": None}


def test_engine_show_lists_the_readers_that_answer(tmp_path, fleet):
    planner, reader, busy, gone = fleet
    cli = Cli(tmp_path, engine_factory=lambda url: planner)
    lines = cli.ok("engine", "show").out.splitlines()
    rows = [re.split(r"\s{2,}", line, 1) for line in lines]
    assert ["search nodes", "2 of 3 answer"] in rows
    assert [row[1] for row in rows if row[0] == "search node"] == [
        "%s (%s): 1 worker" % (reader.url, reader.place),
        "%s (%s): 4 workers, at capacity" % (busy.url, busy.place),
        "%s (%s): does not answer" % (gone, gone[len("http://"):])]
    shown = cli.ok("engine", "show", "--json").json()
    assert [(node["address"], node["answers"]) for node in shown["search_nodes"]] == [
        (reader.url, True), (busy.url, True), (gone, False)]

    # An engine with no search node says nothing of them.
    alone = open_engine("chunk", str(tmp_path / "alone"), scan_workers=0, search_nodes=())
    single = Cli(tmp_path / "single", engine_factory=lambda url: alone)
    assert "search node" not in single.ok("engine", "show").out
    assert "search_nodes" not in single.ok("engine", "show", "--json").json()
