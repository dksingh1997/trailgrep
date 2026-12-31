"""Search nodes: a search whose chunks are read on other processes gives the answer
one process gives, whichever of the nodes are there.

The nodes here are real ones (`cluster.searchnode`), listening on the loopback
address in this process; the engine that plans the searches reaches them over HTTP.
"""

import base64
import http.client
import json
import os
import socket
import struct
import sys
import threading
import time
from array import array
from concurrent.futures import ThreadPoolExecutor

import pytest

from trailgrep.cluster import remotefan, searchnode, signing, wire
from trailgrep.cluster.searchnode import (HEALTH_PATH, PAGE_PATH, SCAN_PATH, STATS_PATH, SearchNode,
                                          make_server)
from trailgrep.engine import EngineError, open_engine
from trailgrep.engine.fake import FakeEngine

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "engine"))
from test_chunk_fanout import BODIES, _events, _same  # noqa: E402

INDEX = "fan"
KEY = b"a-key-for-these-tests-only"
OTHER_KEY = b"another-key-for-these-tests"


def listening(node, port):
    """The HTTP server of a node, or a skipped test where no port can be bound."""
    try:
        return make_server(node, "127.0.0.1", port)
    except PermissionError as err:
        node.close()
        pytest.skip("a port on 127.0.0.1 cannot be bound here (%s); run this file outside "
                    "the sandbox" % (err,))


class Running(object):
    """A node that answers on a port of its own."""

    def __init__(self, root, workers=0, key=KEY, **options):
        options.setdefault("chunk_rows", 200)
        self.engine = open_engine("chunk", root, scan_workers=0, search_nodes=(), **options)
        self.node = SearchNode(self.engine, key, workers=workers)
        self.server = listening(self.node, 0)
        self.port = self.server.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,),
                                       daemon=True)
        self.thread.start()
        self.stopped = False

    def stop(self):
        if not self.stopped:
            self.stopped = True
            self.server.shutdown()
            self.server.server_close()
            self.node.close()

    def chunks(self):
        return self.node.stats()["chunks"]


def planner_of(root, urls, **options):
    options.setdefault("chunk_rows", 200)
    options.setdefault("scan_workers", 0)
    return open_engine("chunk", root, scan_min_rows=0, search_nodes=list(urls),
                       cluster_key=KEY, **options)


def filled(root, **options):
    """An index of several segments in `root`; the engine that reads it alone and the
    in-memory engine with the same events."""
    options.setdefault("chunk_rows", 200)
    alone = open_engine("chunk", root, scan_workers=0, search_nodes=(), **options)
    alone.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    events = _events()
    for start in range(0, len(events), 800):
        alone.ingest(INDEX, events[start:start + 800])
        fake.ingest(INDEX, events[start:start + 800])
    return alone, fake


@pytest.fixture(scope="module")
def cluster(tmp_path_factory):
    root = str(tmp_path_factory.mktemp("chunks"))
    alone, fake = filled(root)
    # One node reads in its own process, the other has worker processes.
    nodes = [Running(root, workers=0), Running(root, workers=2)]
    planner = planner_of(root, [node.url for node in nodes])
    yield alone, planner, fake, nodes
    planner.close()
    for node in nodes:
        node.stop()


@pytest.mark.parametrize("number", range(len(BODIES)))
def test_nodes_and_one_process_give_the_same_answer(cluster, number):
    alone, planner, fake, nodes = cluster
    body = BODIES[number]
    before = [node.chunks() for node in nodes]
    want = alone.search([INDEX], body)
    got = planner.search([INDEX], body)
    assert _same(want, got), body
    assert want["hits"]["total"]["value"] > 0
    assert want["hits"]["total"] == fake.search([INDEX], body)["hits"]["total"], body
    after = [node.chunks() for node in nodes]
    if number:      # the first body is answered from what the segments say of themselves
        assert all(new > old for new, old in zip(after, before)), \
            "every node read chunks of the search: %r then %r" % (before, after)


def test_the_chunks_are_shared_out_by_worker_processes(cluster):
    alone, planner, _, nodes = cluster
    before = [node.chunks() for node in nodes]
    body = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True,
            "aggs": {"names": {"terms": {"field": "eventName", "size": 20}}}}
    assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
    one, two = [node.chunks() - old for node, old in zip(nodes, before)]
    # A node without worker processes counts as one, the other as two.
    assert one + two == 12 and two == 2 * one, (one, two)
    assert planner._fan.workers == 3


def test_a_page_after_a_page_is_the_same_with_nodes(cluster):
    alone, planner, _, _ = cluster
    body = {"query": {"term": {"_type": "aws:cloudtrail"}}, "size": 40,
            "track_total_hits": True, "sort": [{"_time": "desc"}, {"_doc": "desc"}]}
    for _ in range(4):
        want = alone.search([INDEX], body)
        got = planner.search([INDEX], body)
        assert _same(want, got)
        body = dict(body, search_after=want["hits"]["hits"][-1]["sort"])


def test_a_page_without_a_total_is_the_same_with_nodes(cluster):
    alone, planner, _, nodes = cluster
    body = {"query": {"match_phrase": {"eventName": "DeleteTrail"}}, "size": 60,
            "sort": [{"_time": "desc"}, {"_doc": "desc"}]}
    before = sum(node.chunks() for node in nodes)
    want = alone.search([INDEX], body)
    got = planner.search([INDEX], body)
    assert [hit["_source"]["_id"] for hit in want["hits"]["hits"]] == \
        [hit["_source"]["_id"] for hit in got["hits"]["hits"]]
    assert sum(node.chunks() for node in nodes) > before


def _numbers(text):
    out = array("I")
    out.frombytes(base64.b64decode(text))
    return list(out)


def _listening_in(node, seen):
    """Have `seen` hold what a node was asked to scan and what it answered."""
    original = node.node.answer

    def answer(path, payload):
        reply = original(path, payload)
        if path == SCAN_PATH:
            seen.append((payload.get("weigh"), reply.get("results")))
        return reply

    node.node.answer = answer


def test_nodes_weigh_what_the_planner_aggregates(cluster):
    """Events counted by a field: a node answers with the documents of each chunk and
    the number of events each stands for, a few numbers for a chunk and not one for
    each of its events. A search without aggregations does not ask for that."""
    alone, planner, _, nodes = cluster
    seen = []
    for node in nodes:
        _listening_in(node, seen)
    try:
        body = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True,
                "aggs": {"weighed_names": {"terms": {"field": "eventName", "size": 20}}}}
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        assert seen and all(weigh is True for weigh, _ in seen)
        events = 0
        for _, results in seen:
            for count, collected, _ in results:
                assert len(collected) == 4
                codes, weights = _numbers(collected[1]), _numbers(collected[3])
                # Seven names, 200 events in a chunk.
                assert len(codes) == len(weights) <= 7 and sum(weights) == count == 200
                events += count
        assert events == 2400
        del seen[:]
        plain = {"query": {"bool": {"must": [{"match_phrase": {"eventName": "GetObject"}}],
                                    "must_not": [{"match_phrase": {"eventName": "weighed"}}]}},
                 "size": 0, "track_total_hits": True}
        assert _same(alone.search([INDEX], plain), planner.search([INDEX], plain))
        assert seen and all(weigh is None for weigh, _ in seen)
    finally:
        for node in nodes:
            del node.node.answer


def test_a_node_that_runs_older_code_is_still_understood(tmp_path):
    """A node that does not know of weighing answers with one number for each event.
    The planner takes that as well, and weighs it itself."""
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    older, newer = Running(root), Running(root)
    planner = planner_of(root, [older.url, newer.url])
    seen = []
    scan = older.node._scan
    older.node._scan = lambda body, items, footers, weigh=False: scan(body, items, footers)
    for node in (older, newer):
        _listening_in(node, seen)
    try:
        for body in (BODIES[11], BODIES[12], BODIES[13]):
            assert "aggs" in body
            assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        parts = set([len(collected) for _, results in seen for _, collected, _ in results
                     if collected is not None])
        assert parts == set([3, 4]) and all(weigh is True for weigh, _ in seen)
        assert planner._fan.counts["moved_chunks"] == 0
        assert len(planner._fan.nodes()) == 2
    finally:
        planner.close()
        older.stop()
        newer.stop()
        alone.close()


def test_what_makes_a_weighed_answer_complete():
    body = {"size": 0, "aggs": {"names": {"terms": {"field": "eventName"}}}}
    item = ("segment", 0, INDEX, False, False, False)
    keys = [(None, None, (("a",),)), (None, None, (("b",),))]

    def numbers(*values):
        return struct.pack("<%dI" % len(values), *values)

    def complete(collected, count=5, weigh=True):
        return remotefan._complete_scan(body, item, (count, collected, None), weigh)

    marks = [(1, 0)]
    assert complete((keys, numbers(0, 1), marks, numbers(3, 2)))
    assert complete((keys, numbers(0, 1, 0, 0, 1), marks))              # an older node
    assert complete((keys, numbers(0, 1, 0, 0, 1), marks), weigh=False)
    # Weights that were not asked for, that are not one for each document, that are
    # not whole numbers of four bytes, that do not add up to the events, or are none.
    assert not complete((keys, numbers(0, 1), marks, numbers(3, 2)), weigh=False)
    assert not complete((keys, numbers(0, 1), marks, numbers(5)))
    assert not complete((keys, numbers(0, 1)[:7], marks, numbers(3, 2)[:7]))
    assert not complete((keys, numbers(0, 1), marks, numbers(3, 3)))
    assert not complete((keys, numbers(0, 1), marks, numbers(5, 0)))
    assert not complete(([], numbers(0, 1), marks, numbers(3, 2)))
    assert not complete((keys, numbers(0, 1, 0), marks))


def test_the_scans_a_node_keeps_tell_weighed_from_plain(tmp_path, monkeypatch):
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    node = SearchNode(engine, KEY)
    asked = []

    def scan(body, items, footers, weigh=False):
        asked.append(weigh)
        return [[1, ["weighed" if weigh else "plain"], None] for _ in items]

    monkeypatch.setattr(node, "_scan", scan)
    try:
        weighed = dict(_scan_payload(0), weigh=True)
        assert node.scan(_scan_payload(0)) == [[1, ["plain"], None]]
        assert node.scan(weighed) == [[1, ["weighed"], None]]
        assert node.scan(_scan_payload(0)) == [[1, ["plain"], None]]
        assert node.scan(weighed) == [[1, ["weighed"], None]]
        # Anything but `true` is not asked for.
        assert node.scan(dict(_scan_payload(0), weigh=1)) == [[1, ["plain"], None]]
        assert asked == [False, True]
        assert node.stats()["scan_cache"]["entries"] == 2
    finally:
        node.close()


def test_an_asker_that_hung_up_is_counted_and_not_printed(tmp_path, capfd):
    """A planner that waits no longer for a node closes its connection. The answer
    then has nowhere to go: the node counts that and prints nothing."""
    node = Running(str(tmp_path))
    waiting, go = threading.Event(), threading.Event()

    def slow(path, body):
        waiting.set()
        assert go.wait(10)
        return b"x" * (4 << 20)

    node.node.encoded_answer = slow
    try:
        payload = wire.dumps(_scan_payload(1))
        headers = dict(signing.sign(KEY, "POST", SCAN_PATH, payload, time.time()))
        headers["Content-Length"] = str(len(payload))
        asker = socket.create_connection(("127.0.0.1", node.port), timeout=5)
        head = "POST %s HTTP/1.1\r\nHost: node\r\n%s\r\n" % (
            SCAN_PATH, "".join("%s: %s\r\n" % pair for pair in headers.items()))
        asker.sendall(head.encode("ascii") + payload)
        assert waiting.wait(5)
        # Closed at once, with what the node sends from now on refused.
        asker.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        asker.close()
        time.sleep(0.2)
        go.set()
        deadline = time.monotonic() + 5
        while node.node.stats()["hung_up"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert node.node.stats()["hung_up"] == 1
        assert "Traceback" not in capfd.readouterr().err
        # Another fault under a request is still printed, and is not counted as that.
        try:
            raise ValueError("a fault of the node itself")
        except ValueError:
            node.server.handle_error(None, ("127.0.0.1", 1))
        assert "a fault of the node itself" in capfd.readouterr().err
        assert node.node.stats()["hung_up"] == 1
        # The node goes on answering.
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
    finally:
        go.set()
        node.stop()


def test_a_node_says_what_it_did(cluster):
    _, planner, _, nodes = cluster
    said = planner._fan.stats()
    assert sorted(item["workers"] for item in said) == [1, 2]
    assert all(item["scans"] > 0 and item["refused"] == 0 for item in said)


# --------------------------------------------------------------------------- failures


def test_a_node_that_stops_is_done_without(tmp_path):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    nodes = [Running(root), Running(root)]
    planner = planner_of(root, [node.url for node in nodes])
    body = BODIES[11]
    try:
        want = alone.search([INDEX], body)
        assert _same(want, planner.search([INDEX], body))
        nodes[0].stop()
        # The planner still believes in both: the chunks of the one that is gone are
        # read by the other, in the same search.
        before = nodes[1].chunks()
        assert _same(want, planner.search([INDEX], body))
        fan = planner._fan
        assert fan.counts["failed"] == 1 and fan.counts["moved_chunks"] > 0
        assert fan.counts["local_chunks"] == 0
        assert nodes[1].chunks() - before == 12, "the node that is left read every chunk"
        assert [node.port for node in fan.nodes()] == [nodes[1].port]
        nodes[1].stop()
        # None is left: this process reads the chunks itself.
        assert _same(want, planner.search([INDEX], body))
        assert fan.counts["local_chunks"] > 0 and not fan.nodes()
        for other in BODIES[:4]:
            assert _same(alone.search([INDEX], other), planner.search([INDEX], other))
    finally:
        planner.close()
        for node in nodes:
            node.stop()


def test_without_nodes_the_worker_processes_of_this_machine_read(tmp_path):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    planner = planner_of(root, [node.url], scan_workers=2)
    body = BODIES[12]
    try:
        want = alone.search([INDEX], body)
        assert _same(want, planner.search([INDEX], body))
        assert node.chunks() > 0
        node.stop()
        assert _same(want, planner.search([INDEX], body))
        fan = planner._fan
        assert fan.counts["local_chunks"] > 0
        assert fan.local is not None and fan.local.workers == 2 and fan.workers == 2
        assert fan.remote is False
    finally:
        planner.close()
        node.stop()


def test_a_node_that_comes_back_is_used_again(tmp_path, monkeypatch):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    planner = planner_of(root, [node.url])
    body = BODIES[1]
    try:
        want = alone.search([INDEX], body)
        assert _same(want, planner.search([INDEX], body))
        node.stop()
        assert _same(want, planner.search([INDEX], body))
        assert not planner._fan.nodes()
        # The same address again, as a restarted container has.
        again = Running.__new__(Running)
        again.engine = open_engine("chunk", root, chunk_rows=200, scan_workers=0,
                                   search_nodes=())
        again.node = SearchNode(again.engine, KEY, workers=0)
        again.server = listening(again.node, node.port)
        again.port, again.url, again.stopped = node.port, node.url, False
        again.thread = threading.Thread(target=again.server.serve_forever, args=(0.05,),
                                        daemon=True)
        again.thread.start()
        try:
            assert [found.port for found in planner._fan.nodes(fresh=True)] == [node.port]
            assert _same(want, planner.search([INDEX], body))
            assert again.chunks() > 0
        finally:
            again.stop()
    finally:
        planner.close()
        node.stop()


def test_a_node_with_another_key_is_not_used(tmp_path):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    good, bad = Running(root), Running(root, key=OTHER_KEY)
    planner = planner_of(root, [bad.url, good.url])
    body = BODIES[1]
    try:
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        assert bad.chunks() == 0 and bad.node.stats()["refused"] >= 1
        assert good.chunks() == 12
        assert planner._fan.counts["failed"] == 1
    finally:
        planner.close()
        good.stop()
        bad.stop()


def _request(node, method, path, body=b"", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", node.port, timeout=10)
    try:
        connection.request(method, path, body=body or None, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.getheader(signing.SIGNATURE_HEADER), response.read()
    finally:
        connection.close()


def test_a_node_does_only_what_is_signed(cluster):
    _, _, _, nodes = cluster
    node = nodes[0]
    status, _, body = _request(node, "GET", HEALTH_PATH)
    assert status == 200
    assert json.loads(body.decode("utf-8")) == {"ok": True, "role": "search", "workers": 1}
    assert remotefan._said(body)["workers"] == 1
    payload = wire.dumps({"body": wire.pack({"query": {"match_all": {}}}), "items": []})
    assert _request(node, "POST", SCAN_PATH, payload)[0] == 401
    assert _request(node, "GET", STATS_PATH)[0] == 401
    headers = dict(signing.sign(OTHER_KEY, "POST", SCAN_PATH, payload))
    assert _request(node, "POST", SCAN_PATH, payload, headers)[0] == 401
    old = dict(signing.sign(KEY, "POST", SCAN_PATH, payload, moment=1.0))
    assert _request(node, "POST", SCAN_PATH, payload, old)[0] == 401
    headers = dict(signing.sign(KEY, "POST", SCAN_PATH, payload))
    assert _request(node, "POST", SCAN_PATH, payload + b" ", headers)[0] == 401, \
        "a body that was changed on the way"
    status, signature, body = _request(node, "POST", SCAN_PATH, payload, headers)
    assert status == 200 and wire.loads(body) == {"results": []}
    assert signing.verify_reply(KEY, headers[signing.SIGNATURE_HEADER], 200, body, signature)
    assert _request(node, "GET", "/v1/other")[0] == 404


@pytest.mark.parametrize("name", ["../other/a.tgs", "/etc/hosts", "a/b/c.tgs", "a/b.txt",
                                  "a/../b.tgs", "", 7, "tg-fan\\a.tgs"])
def test_a_node_opens_only_segments_of_its_own_indexes(cluster, name):
    _, _, _, nodes = cluster
    said = nodes[0].node.answer(SCAN_PATH, {"body": wire.pack({"query": {"match_all": {}}}),
                                           "items": [[name, 0, 0, INDEX, False, False,
                                                      False]]})
    assert said["error"]["kind"] == "wire", said


def test_a_segment_that_is_gone_is_said_as_it_is(cluster):
    _, planner, _, nodes = cluster
    said = nodes[0].node.answer(SCAN_PATH, {"body": wire.pack({"query": {"match_all": {}}}),
                                           "items": [["tg-none/0123456789abcdef.tgs", 0, 0,
                                                      INDEX, False, False, False]]})
    assert said["error"]["kind"] in ("vanished", "engine"), said


# --------------------------------------------------------------------------- settings


def test_nodes_without_the_key_are_an_error_that_says_so(tmp_path, monkeypatch):
    root = str(tmp_path / "chunks")
    filled(root)
    monkeypatch.delenv(signing.KEY_VARIABLE, raising=False)
    engine = open_engine("chunk", root, search_nodes=["http://127.0.0.1:9"], scan_workers=0)
    with pytest.raises(EngineError) as caught:
        engine.search([INDEX], {"query": {"match_all": {}}, "size": 0})
    assert signing.KEY_VARIABLE in str(caught.value)
    monkeypatch.setenv(signing.KEY_VARIABLE, "short")
    with pytest.raises(EngineError) as caught:
        engine.search([INDEX], {"query": {"match_all": {}}, "size": 0})
    assert "16" in str(caught.value)


def test_the_nodes_are_read_from_the_environment(tmp_path, monkeypatch):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    monkeypatch.setenv(remotefan.NODES_VARIABLE, node.url)
    monkeypatch.setenv(signing.KEY_VARIABLE, KEY.decode("ascii"))
    monkeypatch.setenv("TRAILGREP_CHUNK_SCAN_MIN_ROWS", "0")
    planner = open_engine("chunk", root, chunk_rows=200, scan_workers=0)
    try:
        assert planner.search_nodes == [node.url]
        body = BODIES[2]
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        assert node.chunks() > 0
    finally:
        planner.close()
        node.stop()


@pytest.mark.parametrize("text", ["10.0.0.5:8291", "ftp://host:1", "http://host:1/path",
                                  "http://user@host:1", "http://host:port", "http://"])
def test_an_address_that_is_not_one(text, tmp_path):
    with pytest.raises(ValueError):
        remotefan.parse_nodes(text)
    with pytest.raises(EngineError):
        open_engine("chunk", str(tmp_path / "chunks"), search_nodes=text)


def test_addresses_are_told_apart_by_commas_or_spaces():
    assert remotefan.parse_nodes(" http://a:1,http://b:2  https://c http://a:1/ ") == \
        ["http://a:1", "http://b:2", "https://c"]
    assert remotefan.parse_nodes("") == [] and remotefan.parse_nodes(None) == []


def test_a_copy_in_another_process_does_not_ask_the_nodes(tmp_path):
    import pickle

    engine = open_engine("chunk", str(tmp_path / "chunks"),
                         search_nodes=["http://127.0.0.1:9"], cluster_key=KEY)
    copy = pickle.loads(pickle.dumps(engine))
    assert engine.search_nodes and copy.search_nodes == [] and copy.cluster_key is None


def test_a_search_node_is_for_the_chunk_engine():
    with pytest.raises(ValueError):
        SearchNode(FakeEngine(), KEY)
    with pytest.raises(ValueError):
        SearchNode(open_engine("chunk", "unused-folder", search_nodes=()), b"")


# --------------------------------------------------------------------------- a bucket


def test_nodes_read_an_index_in_a_bucket(tmp_path):
    """The index in a bucket (a folder behind the object store interface): every
    process has a cache of its own and fetches what it reads itself."""
    root = str(tmp_path / "bucket")
    alone, fake = filled(root, as_bucket=True, cache_dir=str(tmp_path / "cache-alone"))
    nodes = [Running(root, as_bucket=True, cache_dir=str(tmp_path / ("cache-%d" % number)))
             for number in range(2)]
    planner = planner_of(root, [node.url for node in nodes], as_bucket=True,
                         cache_dir=str(tmp_path / "cache-planner"))
    try:
        for body in BODIES:
            want = alone.search([INDEX], body)
            assert _same(want, planner.search([INDEX], body)), body
            assert want["hits"]["total"] == fake.search([INDEX], body)["hits"]["total"]
        assert all(node.chunks() > 0 for node in nodes)
        read_by_nodes = [node.node.stats()["bucket"]["bytes_read"] for node in nodes]
        assert all(read > 0 for read in read_by_nodes), read_by_nodes
        nodes[0].stop()
        nodes[1].stop()
        for body in BODIES:
            assert _same(alone.search([INDEX], body), planner.search([INDEX], body)), body
    finally:
        planner.close()
        for node in nodes:
            node.stop()


def _small_ends(monkeypatch):
    """Read so little of the end of a segment that the segments of these tests are
    larger, and have the object that holds their footers written with every ingest."""
    from trailgrep.engine.chunk import remote

    monkeypatch.setattr(remote, "TAIL_BYTES", 700)
    monkeypatch.setattr(remote, "FOOTERS_SECONDS", 0)
    return remote


def test_a_node_fetches_the_footers_of_a_bucket_with_one_request(tmp_path, monkeypatch):
    """The planner says with the chunks which object holds the footers of the segments
    of their index. A node with an empty cache fetches that object, and not the end of
    every segment it is sent chunks of."""
    remote = _small_ends(monkeypatch)
    root = str(tmp_path / "bucket")
    alone, fake = filled(root, as_bucket=True, cache_dir=str(tmp_path / "cache-alone"))
    folder = alone._folder(INDEX)
    segments = folder.live()
    name, size = alone.bucket.footers[folder.group]
    assert len(segments) == 3
    assert name == remote.footers_name(segment.id for segment in segments)
    told = []
    real = remotefan.RemoteFan._with_footers

    def run(tell):
        monkeypatch.setattr(remotefan.RemoteFan, "_with_footers",
                            real if tell else lambda self, payload, share: payload)
        node = Running(root, as_bucket=True, cache_dir=str(tmp_path / ("node-%d" % tell)))
        planner = planner_of(root, [node.url], as_bucket=True,
                             cache_dir=str(tmp_path / ("planner-%d" % tell)))
        asked = node.node.answer

        def answer(path, payload):
            told.append(payload.get("footers"))
            return asked(path, payload)

        node.node.answer = answer
        try:
            for body in BODIES:
                assert _same(alone.search([INDEX], body), planner.search([INDEX], body)), body
            assert node.chunks() > 0
            mine = remote.open_bucket(node.engine.bucket.spec)
            return (node.node.stats()["bucket"]["gets"],
                    mine.cache.has(folder.group, "footers", name),
                    sorted(mine._footers_read))
        finally:
            planner.close()
            node.stop()

    gets, kept, read = run(True)
    assert kept and read == [folder.group]
    assert told and all(said == {folder.group: [name, size]} for said in told), told
    del told[:]
    plain, kept, read = run(False)
    assert not kept and read == [] and told and not any(told)
    # One request for the object where there was at least one for each segment.
    assert gets <= plain - (len(segments) - 1), (gets, plain)


@pytest.mark.parametrize("said", [
    ["footers.3-0123abcd.tgf", 10], "footers.3-0123abcd.tgf", 7,
    {"GROUP": "footers.3-0123abcd.tgf"}, {"GROUP": ["footers.3-0123abcd.tgf"]},
    {"GROUP": ["footers.3-0123abcd.tgf", 10, 1]}, {"GROUP": ["../other/a.tgf", 10]},
    {"GROUP": ["footers.3-0123ABCD.tgf", 10]}, {"GROUP": ["footers.3-0123abcd.tgs", 10]},
    {"GROUP": ["footers.x-0123abcd.tgf", 10]}, {"GROUP": ["a/footers.3-0123abcd.tgf", 10]},
    {"GROUP": ["footers.3-0123abcd.tgf", -1]}, {"GROUP": ["footers.3-0123abcd.tgf", "10"]},
    {"GROUP": ["footers.3-0123abcd.tgf", True]}, {"GROUP": ["footers.3-0123abcd.tgf", 1.5]},
    {"GROUP": [7, 10]}, {"GROUP": None}])
def test_a_node_takes_only_the_name_of_a_footers_object(tmp_path, monkeypatch, said):
    _small_ends(monkeypatch)
    root = str(tmp_path / "bucket")
    alone, fake = filled(root, as_bucket=True, cache_dir=str(tmp_path / "cache-alone"))
    folder = alone._folder(INDEX)
    node = Running(root, as_bucket=True, cache_dir=str(tmp_path / "node"))
    try:
        if isinstance(said, dict):
            said = dict((folder.group, value) for value in said.values())
        segment = folder.live()[0]
        key, size = segment.locator[2], segment.locator[3]
        payload = {"body": wire.pack({"query": {"match_all": {}}}),
                   "items": [[key, size, 0, INDEX, False, False, False]], "footers": said}
        answer = node.node.answer(SCAN_PATH, payload)
        assert answer["error"]["kind"] == "wire", answer
        # What is said of another index is not looked at, and an object that is not
        # there is done without.
        payload["footers"] = {"tg-other": "anything"}
        assert "results" in node.node.answer(SCAN_PATH, payload)
        payload["footers"] = {folder.group: ["footers.9-0123abcd.tgf", 10]}
        assert "results" in node.node.answer(SCAN_PATH, payload)
    finally:
        node.stop()


def test_nodes_of_an_index_in_a_folder_are_told_nothing_of_footers(cluster):
    alone, planner, _, nodes = cluster
    fan = planner._fanned()
    assert fan is not None and fan.footers is None
    payload = {"items": []}
    assert fan._with_footers(payload, []) is payload and payload == {"items": []}


def _scan_payload(*ordinals):
    return {"body": wire.pack(BODIES[1]),
            "items": [["tg-fan/one.tgs", 0, n, INDEX, False, False, False] for n in ordinals]}


@pytest.mark.parametrize("fail", [False, True])
def test_overlapping_scans_share_work_and_release_waiters_on_error(tmp_path, monkeypatch, fail):
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    node = SearchNode(engine, KEY)
    first, second = threading.Event(), threading.Event()
    calls = []

    def scan(body, items, footers, weigh=False):
        group = [item[1] for item in items]
        calls.append(group)
        if len(calls) == 1:
            first.set()
            assert second.wait(5)
            if fail:
                raise EngineError("unreadable chunk")
        else:
            second.set()
        return [[ordinal + 1, None, None] for ordinal in group]

    monkeypatch.setattr(node, "_scan", scan)
    try:
        with ThreadPoolExecutor(2) as pool:
            left = pool.submit(node.answer, SCAN_PATH, _scan_payload(0, 1))
            assert first.wait(5)
            right = pool.submit(node.answer, SCAN_PATH, _scan_payload(1, 2))
            one, two = left.result(5), right.result(5)
        assert calls == [[0, 1], [2]]
        if fail:
            assert one["error"]["kind"] == two["error"]["kind"] == "engine"
        else:
            assert [row[0] for row in one["results"]] == [1, 2]
            assert [row[0] for row in two["results"]] == [2, 3]
            one["results"][0][0] = -1  # a caller cannot poison a later hit
        assert [row[0] for row in node.scan(_scan_payload(2, 0, 1))] == [3, 1, 2]
        assert calls == ([[0, 1], [2], [0, 1]] if fail else [[0, 1], [2]])
        stats = node.stats()["scan_cache"]
        assert stats["shared"] == 1 and stats["entries"] == 3 and not stats["pending"]
    finally:
        node.close()


def test_scan_cache_identity_and_both_size_limits(tmp_path, monkeypatch):
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    node = SearchNode(engine, KEY)
    monkeypatch.setattr(searchnode, "_SCAN_ENTRIES", 2)
    monkeypatch.setattr(node, "_scan", lambda body, items, footers, weigh=False:
                        [[1, None, None] for _ in items])
    try:
        node.scan(_scan_payload(0, 1))
        node.scan(_scan_payload(0, 2))  # 0 stays, 1 is evicted
        node.scan(_scan_payload(0, 1))
        stats = node.stats()["scan_cache"]
        assert (stats["entries"], stats["misses"], stats["hits"]) == (2, 4, 2)
        for field, value in enumerate(["tg-fan/two.tgs", 44, 3, "other", True, True, True]):
            request = _scan_payload(0)
            request["items"][0][field] = value
            node.scan(request)
        node.scan(dict(_scan_payload(0), body=wire.pack(BODIES[2])))
        assert node.stats()["scan_cache"]["misses"] == 12
        monkeypatch.setattr(searchnode, "_SCAN_BYTES", 1)
        node.scan(_scan_payload(4))
        assert node.stats()["scan_cache"]["bytes"] == 0
        assert node.stats()["scan_cache"]["entries"] == 0
    finally:
        node.close()


@pytest.mark.parametrize("failure", ["page", "malformed", "keys", "aggregation", "weights"])
def test_incomplete_signed_answers_are_reassigned(tmp_path, failure):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    broken, healthy = Running(root), Running(root)
    planner = planner_of(root, [broken.url, healthy.url])
    original = broken.node.answer
    body = BODIES[11] if failure in ("aggregation", "weights") else BODIES[2]
    damaged = []

    def answer(path, payload):
        reply = original(path, payload)
        if path == PAGE_PATH and failure in ("page", "malformed"):
            damaged.append(path)
            if failure == "page":
                reply["results"][0].pop()
            else:
                reply["results"] = None
        if path == SCAN_PATH and failure in ("keys", "aggregation"):
            for result in reply["results"]:
                if result[0]:
                    damaged.append(path)
                    result[2 if failure == "keys" else 1] = None
                    break
        if path == SCAN_PATH and failure == "weights":
            for result in reply["results"]:
                if result[0]:
                    # One event more than the chunk has.
                    damaged.append(path)
                    weights = _numbers(result[1][3])
                    weights[0] += 1
                    result[1][3] = base64.b64encode(
                        array("I", weights).tobytes()).decode("ascii")
                    break
        return reply

    broken.node.answer = answer
    try:
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        assert damaged and planner._fan.counts["moved_chunks"] > 0
        assert planner._fan.counts["local_chunks"] == 0
        assert [node.port for node in planner._fan.nodes()] == [healthy.port]
    finally:
        planner.close()
        broken.stop()
        healthy.stop()
        alone.close()


@pytest.mark.parametrize("bucket", [False, True])
def test_appending_newest_chunk_keeps_warm_readers_and_original_order(tmp_path, bucket):
    fan = remotefan.RemoteFan(["http://a", "http://b"], KEY, root=str(tmp_path))
    nodes = [remotefan._Node(host, host, 80, False, weight)
             for host, weight in (("a", 1), ("b", 2))]
    fan.nodes = lambda: nodes
    assignments = {}

    def ask(node, method, path, payload, timeout, call=None):
        results = []
        for name, _, ordinal, *_ in payload["items"]:
            assignments[(name, ordinal)] = node.host
            results.append([int(name.split("/")[1][0]) * 10 + ordinal, None, None])
        return results

    def item(segment, ordinal):
        name = "tg-fan/%d.tgs" % segment
        locator = ("bucket", (), name, 123) if bucket else str(tmp_path / name)
        return locator, ordinal, INDEX, False, False, False

    fan._ask = ask
    try:
        items = [item(segment, ordinal) for segment in (3, 2, 1) for ordinal in (1, 0)]
        assert [result[0] for result in fan.scan(BODIES[1], items)] == [31, 30, 21, 20, 11, 10]
        before = dict(assignments)
        assert list(before.values()).count("a") == 2
        assert list(before.values()).count("b") == 4
        assignments.clear()
        after = fan.scan(BODIES[1], [item(4, 0)] + items)
        assert [result[0] for result in after] == [40, 31, 30, 21, 20, 11, 10]
        assert all(assignments[key] == host for key, host in before.items())
    finally:
        fan.close()


def test_concurrent_cold_searches_wait_for_the_same_discovery():
    fan = remotefan.RemoteFan(["http://reader"], KEY)
    started, release, waiting = threading.Event(), threading.Event(), threading.Event()
    calls = []

    def health(place):
        calls.append(place)
        started.set()
        assert release.wait(5)
        return remotefan._Node(*place, 2)

    def second():
        waiting.set()
        return fan.workers

    fan._places = lambda: [("reader", "reader", 80, False)]
    fan._health = health
    try:
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(fan.nodes)
            assert started.wait(5)
            other = pool.submit(second)
            try:
                assert waiting.wait(5)
                assert not other.done()
            finally:
                release.set()
            assert first.result(5)[0].workers == other.result(5) == 2
            assert len(calls) == 1
    finally:
        fan.close()


def test_exact_reply_is_authenticated_and_signed_for_each_request(tmp_path, monkeypatch):
    node = Running(str(tmp_path))
    payload = wire.dumps(_scan_payload(1))
    calls = []

    def scan(body, items, footers, weigh=False):
        calls.append(items)
        return [[1, None, None]]

    monkeypatch.setattr(node.node, "_scan", scan)
    try:
        for offset in (0, -10):
            headers = dict(signing.sign(KEY, "POST", SCAN_PATH, payload, time.time() + offset))
            status, signature, data = _request(node, "POST", SCAN_PATH, payload, headers)
            assert status == 200 and wire.loads(data) == {"results": [[1, None, None]]}
            assert signing.verify_reply(KEY, headers[signing.SIGNATURE_HEADER], 200, data, signature)
        assert _request(node, "POST", SCAN_PATH, payload)[0] == 401
        assert len(calls) == 1
        stats = node.node.stats()
        assert stats["reply_cache"]["hits"] == 1 and stats["refused"] == 1
        assert stats["scans"] == stats["chunks"] == 2
    finally:
        node.stop()


def test_exact_reply_identity_and_failure_recovery(tmp_path, monkeypatch):
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    node = SearchNode(engine, KEY)
    calls = []

    def answer(path, payload):
        calls.append(path)
        if len(calls) == 1:
            return {"error": {"kind": "engine", "message": "retry"}}
        if len(calls) == 2:
            return {"results": [[]]}  # Short page, must be retried.
        if path == SCAN_PATH:
            return {"results": [[1, None, None]]}
        return {"results": wire.pack([[({"n": n}, n) for n in payload["items"][0][4]]])}

    monkeypatch.setattr(node, "answer", answer)
    item = ["tg-fan/one.tgs", 1024, 1, INDEX, [7, 8]]
    payload = wire.dumps({"items": [item]})
    try:
        assert "error" in wire.loads(node.encoded_answer(PAGE_PATH, payload))
        assert wire.loads(node.encoded_answer(PAGE_PATH, payload)) == {"results": [[]]}
        complete = node.encoded_answer(PAGE_PATH, payload)
        assert node.encoded_answer(PAGE_PATH, payload) == complete
        assert len(calls) == 3
        for field, value in enumerate(["tg-fan/two.tgs", 42, 2, "other", [8, 7]]):
            changed = list(item)
            changed[field] = value
            node.encoded_answer(PAGE_PATH, wire.dumps({"items": [changed]}))
        node.encoded_answer(PAGE_PATH, wire.dumps({"items": [item], "footers": {}}))
        node.encoded_answer(SCAN_PATH, payload)
        assert len(calls) == 10
        assert node.stats()["reply_cache"]["hits"] == 1
        for _ in range(2):
            assert "error" in wire.loads(node.encoded_answer(SCAN_PATH, b"invalid"))
    finally:
        node.close()


def test_reply_limits_and_duplicate_fills(monkeypatch):
    cache = searchnode._Replies()
    one, two, three = [(SCAN_PATH, bytes([n])) for n in range(3)]
    monkeypatch.setattr(searchnode, "_REPLY_ENTRIES", 2)
    monkeypatch.setattr(searchnode, "_REPLY_BYTES", 8)
    monkeypatch.setattr(searchnode, "_REPLY_ITEM_BYTES", 6)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: cache.put(one, b"one", 1), range(20)))
    assert cache.stats()["bytes"] == 3
    cache.put(two, b"two", 1)
    assert cache.get(one) == (b"one", 1)
    cache.put(three, b"3", 1)
    assert cache.get(two) is None and cache.stats()["bytes"] == 4
    cache.put(two, b"1234567", 1)
    assert cache.get(two) is None
    cache.put(two, b"123456", 1)
    assert cache.get(one) is None and cache.stats()["bytes"] == 7


@pytest.mark.parametrize("value, limit", [(None, 8 << 20), ("0", 0), ("64KiB", 64 << 10),
                                          ("1048576", 1 << 20), (" 2 MiB ", 2 << 20)])
def test_the_size_of_the_reply_cache_is_a_setting(tmp_path, monkeypatch, value, limit):
    """`TRAILGREP_CHUNK_REPLY_CACHE_BYTES`, written as the size of the disk cache is. A
    node answers the same with any size; with 0 it keeps no reply at all."""
    if value is None:
        monkeypatch.delenv(searchnode.REPLY_CACHE_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(searchnode.REPLY_CACHE_VARIABLE, value)
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    planner = planner_of(root, [node.url])
    try:
        assert node.node.stats()["reply_cache"]["limit"] == limit
        for _ in range(3):
            for body in BODIES[:5]:
                assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        kept = node.node.stats()["reply_cache"]
        assert kept["bytes"] <= limit and kept["misses"] > 0
        if limit:
            assert kept["hits"] > 0 and kept["entries"] > 0
        else:
            assert kept["hits"] == kept["entries"] == kept["bytes"] == 0
            # The scans of each chunk are still shared: that is another cache.
            assert node.node.stats()["scan_cache"]["hits"] > 0
    finally:
        planner.close()
        node.stop()
        alone.close()


def test_a_node_given_a_size_keeps_that_and_not_what_the_variable_says(tmp_path, monkeypatch):
    monkeypatch.setenv(searchnode.REPLY_CACHE_VARIABLE, "4MiB")
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    node = SearchNode(engine, KEY, reply_cache_bytes=0)
    try:
        assert node.stats()["reply_cache"]["limit"] == 0
    finally:
        node.close()


@pytest.mark.parametrize("value", ["-1", "many", "8 furlongs", "nan"])
def test_a_size_of_the_reply_cache_that_is_none_is_an_error(tmp_path, monkeypatch, value):
    monkeypatch.setenv(searchnode.REPLY_CACHE_VARIABLE, value)
    engine = open_engine("chunk", str(tmp_path), scan_workers=0, search_nodes=())
    try:
        with pytest.raises(EngineError):
            SearchNode(engine, KEY)
    finally:
        engine.close()


def test_warm_replies_stay_true_through_deletions_and_a_compaction(tmp_path):
    """Events are deleted and segments are merged while a node holds replies about the
    segments that were there: every search after it gives what the engine alone gives.
    A deletion and a merge write new segments under new names, and the planner asks
    for those."""
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    planner = planner_of(root, [node.url])

    def agree():
        for _ in range(2):
            for body in BODIES:
                assert _same(alone.search([INDEX], body), planner.search([INDEX], body))

    try:
        agree()
        warm = node.node.stats()["reply_cache"]["hits"]
        assert warm > 0
        before = alone.search([INDEX], BODIES[0])["hits"]["total"]["value"]
        alone.delete_matching(INDEX, 'eventName:"GetObject"')
        assert alone.search([INDEX], BODIES[0])["hits"]["total"]["value"] < before
        agree()
        alone.compact(INDEX)
        agree()
        alone.delete_matching(INDEX, 'user.name:"user5"')
        agree()
        assert node.node.stats()["reply_cache"]["hits"] > warm
    finally:
        planner.close()
        node.stop()
        alone.close()


def test_warm_replies_do_not_hide_new_writes_or_a_recreated_index(tmp_path):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    node = Running(root)
    planner = planner_of(root, [node.url])
    body = BODIES[2]
    try:
        for _ in range(2):
            assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        assert node.node.stats()["reply_cache"]["hits"] > 0
        alone.ingest(INDEX, _events()[:800])
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
        alone.delete_index(INDEX)
        alone.create_index(INDEX)
        alone.ingest(INDEX, _events()[-800:])
        assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
    finally:
        planner.close()
        node.stop()
        alone.close()


# --------------------------------------------------------------------------- a node that
# takes a request and does not answer it


def _settled(test, seconds=5.0):
    """Wait until `test()` is true: what another thread does in a moment."""
    until = time.monotonic() + seconds
    while not test() and time.monotonic() < until:
        time.sleep(0.01)
    return test()


class Fleet(object):
    """A fan whose nodes are told what to answer, so that the order of what happens is
    the test's: `fleet.told[host]` is called with the items of each request, in a
    thread of the fan, and returns when the node is to answer."""

    def __init__(self, tmp_path, hosts=("a", "b"), **options):
        options.setdefault("probe", 0)
        options.setdefault("hedge", 0)
        self.root = tmp_path
        self.fan = remotefan.RemoteFan(["http://%s" % host for host in hosts], KEY,
                                       root=str(tmp_path), **options)
        self.nodes = [remotefan._Node(host, host, 80, False, 1) for host in hosts]
        self.fan.nodes = lambda: [node for node in self.nodes if node.host not in self.gone]
        self.fan._ask = self.ask
        self.fan._alive = lambda node: node.host not in self.silent
        self.gone, self.silent = set(), set()
        self.told = {}
        self.asked = []             # (host, the chunks) of every request, as they come
        self.calls = {}             # host: the `_Call` of each of its requests
        self.lock = threading.Lock()

    def ask(self, node, method, path, payload, timeout, call=None):
        chunks = [int(name.split("/")[1][0]) * 10 + ordinal
                  for name, _, ordinal, *_ in payload["items"]]
        with self.lock:
            self.asked.append((node.host, chunks))
            self.calls.setdefault(node.host, []).append(call)
        said = self.told.get(node.host)
        if said is not None:
            said(chunks)
        return [[chunk, None, None] for chunk in chunks]

    def item(self, segment, ordinal):
        return (str(self.root / ("tg-fan/%d.tgs" % segment)), ordinal, INDEX, False, False,
                False)

    def scan(self):
        items = [self.item(segment, ordinal) for segment in (1, 2) for ordinal in (0, 1)]
        found = self.fan.scan(BODIES[1], items)
        return None if found is None else [result[0] for result in found]

    def of(self, host):
        return [chunks for name, chunks in self.asked if name == host]


def waits(event, seconds=20.0):
    def told(chunks):
        assert event.wait(seconds), "the test did not let the node answer"
    return told


def fails(text="the node broke"):
    def told(chunks):
        raise remotefan._Down(text)
    return told


def test_a_fleet_that_answers_is_asked_once_and_not_looked_after(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05, hedge=0.05)
    fleet.fan._alive = lambda node: pytest.fail("a node that answers at once is not asked")
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        assert sorted(fleet.asked) == [("a", [10, 20]), ("b", [11, 21])]
        counts = fleet.fan.counts
        assert (counts["failed"], counts["given_up"], counts["hedged_chunks"],
                counts["moved_chunks"]) == (0, 0, 0, 0)
    finally:
        fleet.fan.close()


def test_what_a_slow_node_owes_is_also_asked_of_one_that_answered(tmp_path):
    fleet = Fleet(tmp_path, hedge=0.1)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    try:
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        assert time.monotonic() - began < 5
        # The chunks of the slow node were asked of the other, which had answered.
        assert fleet.of("a") == [[10, 20]] and fleet.of("b") == [[11, 21], [10, 20]]
        counts = fleet.fan.counts
        assert counts["hedged_chunks"] == 2
        # The slow node did nothing wrong: it is not dropped, and nothing was "moved".
        assert (counts["failed"], counts["given_up"], counts["moved_chunks"]) == (0, 0, 0)
        # Its request is given up: the thread that waits for it is woken.
        assert fleet.calls["a"][0].given_up is True
        assert fleet.calls["b"][1].given_up is False
    finally:
        release.set()
        fleet.fan.close()


def test_the_first_of_two_answers_for_the_same_chunks_is_used(tmp_path):
    fleet = Fleet(tmp_path, hedge=0.1)
    first, second = threading.Event(), threading.Event()
    seen = []

    def slow(chunks):
        assert first.wait(20)

    def other(chunks):
        seen.append(chunks)
        if len(seen) == 2:          # the second request of this node: the hedge
            first.set()             # now the slow node answers after all
            assert second.wait(20)

    fleet.told.update(a=slow, b=other)
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.of("b") == [[11, 21], [10, 20]]
        # The answer of the slow node came first; the second request is given up.
        assert fleet.calls["b"][1].given_up is True and fleet.calls["a"][0].given_up is False
        assert fleet.fan.counts["failed"] == 0
    finally:
        first.set()
        second.set()
        fleet.fan.close()


def test_a_slow_node_that_then_fails_leaves_its_chunks_to_the_second_request(tmp_path):
    fleet = Fleet(tmp_path, hedge=0.1)
    hedged, release = threading.Event(), threading.Event()
    seen = []

    def breaks(chunks):
        assert hedged.wait(20)
        raise remotefan._Down("it broke after all")

    def other(chunks):
        seen.append(chunks)
        if len(seen) == 2:
            hedged.set()
            assert release.wait(20)

    fleet.told.update(a=breaks, b=other)
    try:
        threading.Timer(0.6, release.set).start()
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.fan.counts["failed"] == 1          # the node that broke
        assert fleet.of("b") == [[11, 21], [10, 20]], "its chunks were not asked for again"
        assert fleet.fan.counts["moved_chunks"] == 0
    finally:
        release.set()
        fleet.fan.close()


def test_a_second_request_that_fails_does_not_end_the_first(tmp_path):
    fleet = Fleet(tmp_path, hedge=0.1)
    release = threading.Event()
    seen = []

    def slow(chunks):
        assert release.wait(20)

    def other(chunks):
        seen.append(chunks)
        if len(seen) == 2:
            threading.Timer(0.3, release.set).start()
            raise remotefan._Down("the second request failed")

    fleet.told.update(a=slow, b=other)
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.of("a") == [[10, 20]], "the slow node answered and was asked once"
        assert fleet.fan.counts["failed"] == 1 and fleet.fan.counts["hedged_chunks"] == 2
    finally:
        release.set()
        fleet.fan.close()


def test_what_two_silent_nodes_owe_is_asked_of_a_third(tmp_path):
    """The node that is asked as well can be one that hangs too: it answered its own
    chunks from what it had kept, and reads nothing new. The chunks were then asked for
    twice and no more, and the search waited for the slower of two nodes that hang."""
    fleet = Fleet(tmp_path, hosts=("a", "b", "c"), hedge=0.15)
    release = threading.Event()
    seen = []

    def second(chunks):
        seen.append(chunks)
        if len(seen) == 2:          # asked for the chunks of `a`: it hangs as well
            assert release.wait(20)

    def third(chunks):
        if chunks == [20]:
            time.sleep(0.05)        # it answers after `b`: `b` is asked before it

    fleet.told.update(a=waits(release), b=second, c=third)
    try:
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        assert time.monotonic() - began < 5
        assert fleet.of("a") == [[10, 21]]
        assert fleet.of("b") == [[11], [10, 21]] and fleet.of("c") == [[20], [10, 21]]
        counts = fleet.fan.counts
        assert counts["hedged_chunks"] == 4, "asked of a second node and of a third"
        assert (counts["failed"], counts["given_up"], counts["moved_chunks"]) == (0, 0, 0)
        # Both requests that were not answered are given up, the one that was is not.
        assert fleet.calls["a"][0].given_up and fleet.calls["b"][1].given_up
        assert fleet.calls["c"][1].given_up is False
        # No node is asked for the same chunks twice.
        assert len(fleet.asked) == 5
    finally:
        release.set()
        fleet.fan.close()


def test_a_node_that_was_waited_for_is_the_last_to_be_asked_for_what_another_owes(tmp_path):
    fleet = Fleet(tmp_path, hosts=("a", "b", "c"), hedge=0.15)
    release, later = threading.Event(), threading.Event()
    try:
        # `a` hangs: its chunks are asked of another, and it is remembered as slow.
        fleet.told["a"] = waits(release)
        assert fleet.scan() == [10, 11, 20, 21]
        release.set()
        assert _settled(lambda: len(fleet.of("a")) == 1)
        slow = [place for place in fleet.fan._slow]
        assert slow == [("a", 80)]
        del fleet.asked[:]
        # Now `c` hangs, and `a` is the first to answer: `b`, which answers after it,
        # is still the one that is asked for the chunks of `c`.
        fleet.told.update(a=None, b=lambda chunks: time.sleep(0.05), c=waits(later))
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.of("a") == [[10, 21]] and fleet.of("c") == [[20]]
        assert sorted(fleet.of("b")) == [[11], [20]]
        assert sorted(fleet.fan._slow) == [("a", 80), ("c", 80)]
    finally:
        release.set()
        later.set()
        fleet.fan.close()


def test_a_node_that_was_asked_alone_and_hangs_has_its_chunks_asked_of_another(tmp_path):
    """A few chunks all go to one node. No other node answers in that round, so none
    had shown that it is faster, and the search waited for the timeout of a node that
    was there."""
    fleet = Fleet(tmp_path, hosts=("a", "b", "c"), hedge=0.15)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    try:
        began = time.monotonic()
        found = fleet.fan.scan(BODIES[1], [fleet.item(1, 0)])
        assert [result[0] for result in found] == [10]
        assert time.monotonic() - began < 5
        assert fleet.asked[0] == ("a", [10]) and len(fleet.asked) == 2
        assert fleet.asked[1][0] in ("b", "c") and fleet.asked[1][1] == [10]
        counts = fleet.fan.counts
        assert counts["hedged_chunks"] == 1
        assert (counts["failed"], counts["given_up"], counts["moved_chunks"]) == (0, 0, 0)
    finally:
        release.set()
        fleet.fan.close()


def test_chunks_are_asked_for_a_second_time_only_once_a_node_answered(tmp_path):
    fleet = Fleet(tmp_path, hedge=0.05)
    release = threading.Event()
    fleet.told.update(a=waits(release), b=waits(release))
    try:
        threading.Timer(0.5, release.set).start()
        assert fleet.scan() == [10, 11, 20, 21]
        # Both were slow: nobody had shown that it is faster.
        assert sorted(fleet.asked) == [("a", [10, 20]), ("b", [11, 21])]
        assert fleet.fan.counts["hedged_chunks"] == 0
    finally:
        release.set()
        fleet.fan.close()


def test_a_node_that_is_no_longer_there_is_not_waited_for(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    fleet.silent.add("a")
    looks = []
    alive = fleet.fan._alive
    fleet.fan._alive = lambda node: looks.append(node.host) or alive(node)
    try:
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        assert time.monotonic() - began < 5
        counts = fleet.fan.counts
        assert (counts["given_up"], counts["failed"], counts["moved_chunks"]) == (1, 1, 2)
        assert counts["hedged_chunks"] == 0 and counts["local_chunks"] == 0
        assert fleet.of("b") == [[11, 21], [10, 20]]
        assert fleet.calls["a"][0].given_up is True
        # Asked `PROBE_MISSES` times, and only the node the search waited for.
        assert looks == ["a"] * remotefan.PROBE_MISSES
    finally:
        release.set()
        fleet.fan.close()


def test_silent_nodes_are_asked_side_by_side(tmp_path):
    """Three of four nodes take a request and go silent. Asking whether they are
    there takes as long as one of them takes to not say so, not three times that."""
    fleet = Fleet(tmp_path, hosts=("a", "b", "c", "d"), probe=0.05)
    release = threading.Event()
    looks = []

    def alive(node):
        looks.append((node.host, time.monotonic()))
        time.sleep(0.4)
        return False

    fleet.fan._alive = alive
    for host in "abc":
        fleet.told[host] = waits(release)
    try:
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        # Two looks of 0.4 seconds; one node after the other would be six of them.
        assert time.monotonic() - began < 1.9
        assert fleet.fan.counts["given_up"] == 3
        first = sorted(looks, key=lambda look: look[1])[:3]
        assert sorted(host for host, _ in first) == ["a", "b", "c"]
        assert first[-1][1] - first[0][1] < 0.3
    finally:
        release.set()
        fleet.fan.close()


def test_a_node_that_could_not_be_asked_is_not_counted_against(tmp_path, monkeypatch):
    """Every thread that asks is held by a look that does not come back (a name that
    is not resolved): of the nodes that could not be asked nothing is known, and
    they are not given up for it."""
    monkeypatch.setattr(remotefan, "_LOOKERS", 1)
    monkeypatch.setattr(remotefan, "_HEALTH_TIMEOUT", 0.1)
    monkeypatch.setattr(remotefan, "_TICK", 0.05)
    fleet = Fleet(tmp_path)
    held = threading.Event()
    fleet.fan._alive = lambda node: held.wait(20) and False
    try:
        nodes = fleet.nodes
        # The first look holds the only thread: "a" has not said it is there, "b"
        # could not be asked.
        assert fleet.fan._there(nodes) == set([nodes[1].place])
        assert fleet.fan._there(nodes) == set([node.place for node in nodes])
        held.set()
        assert _settled(lambda: fleet.fan._there(nodes) == set())
        # A look that breaks is a miss. Threads that were stopped under a search
        # (the engine is being closed) give no one up.
        fleet.fan._alive = lambda node: 1 // 0
        assert fleet.fan._there(nodes) == set()
        fleet.fan._lookers.shutdown(wait=False)
        assert fleet.fan._there(nodes) == set([node.place for node in nodes])
    finally:
        held.set()
        fleet.fan.close()


def test_a_node_that_missed_one_look_and_then_answers_is_kept(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    looks = []

    def alive(node):
        looks.append(node.host)
        if len(looks) == 3:
            release.set()
        return len(looks) != 1      # the first look fails, every later one does not

    fleet.fan._alive = alive
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        assert len(looks) >= 3 and fleet.fan.counts["given_up"] == 0
        assert sorted(fleet.asked) == [("a", [10, 20]), ("b", [11, 21])]
    finally:
        release.set()
        fleet.fan.close()


def test_a_node_that_missed_a_look_is_given_up_once_another_answered_for_it(tmp_path):
    """A frozen node takes requests and says nothing. A search of several rounds would
    wait in each of them until a second node is asked: the first round that sees it
    miss a look, and has its chunks from another, gives it up."""
    fleet = Fleet(tmp_path, probe=0.3, hedge=30)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    fleet.silent.add("a")
    looks = []
    alive = fleet.fan._alive
    fleet.fan._alive = lambda node: looks.append(node.host) or alive(node)
    try:
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        # Not after the 30 seconds a slow node is given: one that does not say it is
        # there is not slow, it is missing, and its chunks are asked of another at once.
        assert time.monotonic() - began < 5
        assert fleet.of("b") == [[11, 21], [10, 20]]
        counts = fleet.fan.counts
        assert (counts["hedged_chunks"], counts["given_up"], counts["failed"]) == (2, 1, 1)
        assert (counts["moved_chunks"], counts["local_chunks"]) == (0, 0)
        assert looks == ["a"], "one missed look and the answer of another were enough"
        assert fleet.calls["a"][0].given_up is True
    finally:
        release.set()
        fleet.fan.close()


def test_a_node_that_says_it_is_there_again_is_kept_when_another_answers_for_it(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05, hedge=30)
    release, there = threading.Event(), threading.Event()
    looks, seen = [], []

    def alive(node):
        looks.append(node.host)
        if len(looks) >= 2:
            there.set()
        return len(looks) != 1      # the first look fails, every later one does not

    def other(chunks):
        seen.append(chunks)
        if len(seen) == 2:          # the chunks of the node that missed a look ...
            assert there.wait(20)   # ... which says it is there before they are answered

    fleet.fan._alive = alive
    fleet.told.update(a=waits(release), b=other)
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        counts = fleet.fan.counts
        assert counts["hedged_chunks"] == 2 and fleet.of("b") == [[11, 21], [10, 20]]
        # It was slow and it is there: it stays in the fleet.
        assert (counts["given_up"], counts["failed"], counts["moved_chunks"]) == (0, 0, 0)
    finally:
        release.set()
        there.set()
        fleet.fan.close()


def test_a_node_that_is_there_is_kept_when_another_answers_for_it(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05, hedge=0.2)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    looks = []
    alive = fleet.fan._alive
    fleet.fan._alive = lambda node: looks.append(node.host) or alive(node)
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        counts = fleet.fan.counts
        assert looks and counts["hedged_chunks"] == 2
        assert (counts["given_up"], counts["failed"], counts["moved_chunks"]) == (0, 0, 0)
    finally:
        release.set()
        fleet.fan.close()


def test_the_only_node_gone_silent_leaves_the_chunks_to_this_machine(tmp_path):
    fleet = Fleet(tmp_path, hosts=("a",), probe=0.05, hedge=0.05)
    release = threading.Event()
    fleet.told["a"] = waits(release)
    fleet.silent.add("a")
    try:
        # No node and no worker process of this machine: the caller reads them.
        assert fleet.scan() is None
        assert fleet.fan.counts["given_up"] == 1 and fleet.fan.counts["local_chunks"] == 4
    finally:
        release.set()
        fleet.fan.close()


def test_what_a_node_says_of_the_index_ends_the_call_and_the_other_requests(tmp_path):
    fleet = Fleet(tmp_path, probe=0.05, hedge=0.05)
    release = threading.Event()

    def damaged(chunks):
        raise EngineError("the index is damaged", status=500)

    fleet.told.update(a=damaged, b=waits(release))
    try:
        with pytest.raises(EngineError, match="the index is damaged"):
            fleet.scan()
        assert _settled(lambda: "b" in fleet.calls)
        assert fleet.calls["b"][0].given_up is True
        assert fleet.fan.counts["failed"] == 0
    finally:
        release.set()
        fleet.fan.close()


def test_without_looks_and_second_requests_a_node_is_waited_for(tmp_path):
    fleet = Fleet(tmp_path)         # probe 0 and hedge 0
    release = threading.Event()
    fleet.told["a"] = waits(release)
    fleet.silent.add("a")
    fleet.fan._alive = lambda node: pytest.fail("no look was asked for")
    try:
        threading.Timer(0.4, release.set).start()
        began = time.monotonic()
        assert fleet.scan() == [10, 11, 20, 21]
        assert time.monotonic() - began >= 0.3
        assert sorted(fleet.asked) == [("a", [10, 20]), ("b", [11, 21])]
        assert fleet.fan.counts["given_up"] == 0
    finally:
        release.set()
        fleet.fan.close()


@pytest.mark.parametrize("said, connect, probe, hedge", [
    ({}, remotefan.DEFAULT_CONNECT, remotefan.DEFAULT_PROBE, remotefan.DEFAULT_HEDGE),
    ({"CONNECT": "0.5", "PROBE": "1.5", "HEDGE": "9"}, 0.5, 1.5, 9.0),
    ({"CONNECT": "0", "PROBE": "0", "HEDGE": "0"}, 0.1, 0.0, 0.0),
    ({"CONNECT": "-4", "PROBE": "-1", "HEDGE": "-1"}, 0.1, 0.0, 0.0),
    ({"CONNECT": "soon", "PROBE": "", "HEDGE": "nan"}, remotefan.DEFAULT_CONNECT,
     remotefan.DEFAULT_PROBE, remotefan.DEFAULT_HEDGE),
    # A connection is never waited for longer than an answer.
    ({"CONNECT": "500", "TIMEOUT": "7"}, 7.0, remotefan.DEFAULT_PROBE,
     remotefan.DEFAULT_HEDGE),
])
def test_how_long_a_node_is_waited_for_is_a_setting(monkeypatch, said, connect, probe, hedge):
    names = {"CONNECT": remotefan.CONNECT_VARIABLE, "PROBE": remotefan.PROBE_VARIABLE,
             "HEDGE": remotefan.HEDGE_VARIABLE, "TIMEOUT": remotefan.TIMEOUT_VARIABLE}
    for name in names.values():
        monkeypatch.delenv(name, raising=False)
    for short, value in said.items():
        monkeypatch.setenv(names[short], value)
    fan = remotefan.RemoteFan(["http://a"], KEY)
    try:
        assert (fan.connect, fan.probe, fan.hedge) == (connect, probe, hedge)
        assert fan.timeout == float(said.get("TIMEOUT", remotefan.DEFAULT_TIMEOUT))
    finally:
        fan.close()
    # What is given to the fan itself is what counts.
    fan = remotefan.RemoteFan(["http://a"], KEY, connect=2, probe=0.25, hedge=0.75)
    try:
        assert (fan.connect, fan.probe, fan.hedge) == (2.0, 0.25, 0.75)
    finally:
        fan.close()


def test_a_connection_is_waited_for_less_long_than_an_answer(monkeypatch):
    seen = []

    class Answer(object):
        status = 200

        def getheader(self, name):
            return None

        def read(self):
            return b"{}"

    class Socket(object):
        def settimeout(self, seconds):
            seen.append(("answer", seconds))

    class Connection(object):
        def __init__(self, host, port, timeout=None):
            seen.append(("connect", timeout))
            self.sock = None

        def connect(self):
            self.sock = Socket()

        def request(self, method, path, body=None, headers=None):
            assert headers["Connection"] == "close"
            seen.append(("sent", path))

        def getresponse(self):
            return Answer()

        def close(self):
            seen.append(("closed",))

    monkeypatch.setattr(remotefan.http.client, "HTTPConnection", Connection)
    fan = remotefan.RemoteFan(["http://a"], KEY, timeout=40, connect=1.5)
    try:
        assert fan._request("a", 80, False, "POST", "/x", b"", {}, fan.timeout)[0] == 200
        assert seen == [("connect", 1.5), ("answer", 40.0), ("sent", "/x"), ("closed",)]
        # A look at a node is short in both.
        del seen[:]
        fan._request("a", 80, False, "GET", HEALTH_PATH, b"", {}, 0.5)
        assert seen[:2] == [("connect", 0.5), ("answer", 0.5)]
        # A request that was given up while it connected is not sent.
        del seen[:]
        call = remotefan._Call()
        call.give_up()
        with pytest.raises(remotefan._Down):
            fan._request("a", 80, False, "POST", "/x", b"", {}, fan.timeout, call)
        assert seen == [("connect", 1.5), ("closed",)]
    finally:
        fan.close()


def test_a_request_that_is_given_up_wakes_the_thread_that_waits_for_its_answer():
    import socket

    listener = socket.socket()
    try:
        listener.bind(("127.0.0.1", 0))
    except PermissionError as err:
        listener.close()
        pytest.skip("a port on 127.0.0.1 cannot be bound here (%s)" % (err,))
    listener.listen(4)
    fan = remotefan.RemoteFan(["http://127.0.0.1:%d" % listener.getsockname()[1]], KEY,
                              timeout=60)
    node = remotefan._Node("silent", "127.0.0.1", listener.getsockname()[1], False, 1)
    call = remotefan._Call()
    ended = []

    def ask():
        try:
            fan._ask(node, "POST", SCAN_PATH, {"items": []}, fan.timeout, call)
        except remotefan._Down as err:
            ended.append(str(err))

    thread = threading.Thread(target=ask, daemon=True)
    try:
        # The listener takes the connection (its system does) and never answers.
        thread.start()
        assert _settled(lambda: call._connection is not None and
                        getattr(call._connection, "sock", None) is not None)
        time.sleep(0.2)
        assert thread.is_alive(), "it waits for an answer that does not come"
        began = time.monotonic()
        call.give_up()
        thread.join(5)
        assert not thread.is_alive() and time.monotonic() - began < 5
        assert len(ended) == 1 and ended[0].startswith("silent: ")
    finally:
        listener.close()
        fan.close()


def test_a_node_that_freezes_under_a_search_is_given_up_within_seconds(tmp_path, monkeypatch):
    monkeypatch.setenv(remotefan.PROBE_VARIABLE, "0.2")
    monkeypatch.setenv(remotefan.HEDGE_VARIABLE, "0")
    monkeypatch.setattr(remotefan, "_HEALTH_TIMEOUT", 0.3)
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    frozen, healthy = Running(root), Running(root)
    planner = planner_of(root, [frozen.url, healthy.url])
    release = threading.Event()

    def stuck(*args):
        release.wait(60)
        raise RuntimeError("the node was frozen")

    try:
        assert _same(alone.search([INDEX], BODIES[1]), planner.search([INDEX], BODIES[1]))
        assert frozen.chunks() > 0 and healthy.chunks() > 0
        # From here the node takes connections and says nothing, as a process that is
        # stopped does: the system it runs on still takes the connection.
        frozen.node.encoded_answer = stuck
        frozen.node.health = stuck
        before = healthy.chunks()
        began = time.monotonic()
        assert _same(alone.search([INDEX], BODIES[11]), planner.search([INDEX], BODIES[11]))
        took = time.monotonic() - began
        assert took < 15, "the search waited %.1f s for a node that is not there" % (took,)
        fan = planner._fan
        assert fan.timeout == remotefan.DEFAULT_TIMEOUT
        assert fan.counts["given_up"] == 1 and fan.counts["moved_chunks"] > 0
        assert fan.counts["local_chunks"] == 0
        assert healthy.chunks() - before == 12, "the node that is left read every chunk"
        assert [node.port for node in fan.nodes()] == [healthy.port]
        # The next search does not ask the frozen node at all.
        began = time.monotonic()
        assert _same(alone.search([INDEX], BODIES[12]), planner.search([INDEX], BODIES[12]))
        assert time.monotonic() - began < 5 and fan.counts["given_up"] == 1
    finally:
        release.set()
        planner.close()
        frozen.stop()
        healthy.stop()
        alone.close()


def test_a_frozen_node_is_waited_for_in_one_round_and_not_in_each(tmp_path, monkeypatch):
    """With second requests on (the default), the chunks of a frozen node come from
    another before the node has missed two looks. It is given up all the same: the
    searches after this one, and the later rounds of this one, do not ask it."""
    monkeypatch.setenv(remotefan.PROBE_VARIABLE, "0.2")
    monkeypatch.setenv(remotefan.HEDGE_VARIABLE, "30")
    monkeypatch.setattr(remotefan, "_HEALTH_TIMEOUT", 0.3)
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    frozen, healthy = Running(root), Running(root)
    planner = planner_of(root, [frozen.url, healthy.url])
    release = threading.Event()

    def stuck(*args):
        release.wait(60)
        raise RuntimeError("the node was frozen")

    try:
        assert _same(alone.search([INDEX], BODIES[1]), planner.search([INDEX], BODIES[1]))
        frozen.node.encoded_answer = stuck
        frozen.node.health = stuck
        before = healthy.chunks()
        began = time.monotonic()
        assert _same(alone.search([INDEX], BODIES[11]), planner.search([INDEX], BODIES[11]))
        took = time.monotonic() - began
        assert took < 15, "the search waited %.1f s for a node that is not there" % (took,)
        fan = planner._fan
        assert fan.counts["given_up"] == 1 and fan.counts["local_chunks"] == 0
        assert healthy.chunks() - before == 12, "the node that is left read every chunk"
        assert [node.port for node in fan.nodes()] == [healthy.port]
        asked_twice = fan.counts["hedged_chunks"]
        for body in (BODIES[12], BODIES[13], BODIES[1]):
            began = time.monotonic()
            assert _same(alone.search([INDEX], body), planner.search([INDEX], body))
            assert time.monotonic() - began < 5
        assert fan.counts["given_up"] == 1 and fan.counts["hedged_chunks"] == asked_twice
    finally:
        release.set()
        planner.close()
        frozen.stop()
        healthy.stop()
        alone.close()


def test_a_request_that_hangs_on_a_node_that_is_there_is_asked_of_another(tmp_path,
                                                                           monkeypatch):
    monkeypatch.setenv(remotefan.HEDGE_VARIABLE, "0.3")
    monkeypatch.setenv(remotefan.PROBE_VARIABLE, "0.2")
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    hung, healthy = Running(root), Running(root)
    planner = planner_of(root, [hung.url, healthy.url])
    release = threading.Event()
    answer = hung.node.encoded_answer

    def stuck(path, body):
        release.wait(60)            # one request hangs; the node still says it is there
        return answer(path, body)

    try:
        assert _same(alone.search([INDEX], BODIES[1]), planner.search([INDEX], BODIES[1]))
        hung.node.encoded_answer = stuck
        before = healthy.chunks()
        began = time.monotonic()
        assert _same(alone.search([INDEX], BODIES[11]), planner.search([INDEX], BODIES[11]))
        took = time.monotonic() - began
        assert took < 15, "the search waited %.1f s for a request that hangs" % (took,)
        fan = planner._fan
        assert fan.counts["hedged_chunks"] > 0 and fan.counts["given_up"] == 0
        assert fan.counts["failed"] == 0 and fan.counts["local_chunks"] == 0
        assert healthy.chunks() - before == 12
        # It answers `/healthz`, so it stays in the fleet.
        assert sorted(node.port for node in fan.nodes()) == sorted([hung.port, healthy.port])
    finally:
        release.set()
        planner.close()
        hung.stop()
        healthy.stop()
        alone.close()


def test_a_node_whose_workers_were_killed_while_it_was_idle_reads_with_new_ones(tmp_path,
                                                                                monkeypatch):
    """Found by a failure drill on 24 GB: a worker process of a search node was killed
    between two searches. The node went on saying it was there, never read a chunk in a
    worker process again, and every search that needed one was asked of another node
    after `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS`, for as long as the node ran."""
    import signal

    from trailgrep.engine.chunk import fanout

    if not hasattr(signal, "SIGKILL"):
        pytest.skip("needs a process to kill")
    monkeypatch.setenv(remotefan.HEDGE_VARIABLE, "60")
    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    struck, other = Running(root, workers=2), Running(root, workers=2)
    planner = planner_of(root, [struck.url, other.url])
    try:
        assert _same(alone.search([INDEX], BODIES[1]), planner.search([INDEX], BODIES[1]))
        pool = struck.node._fan._pool if struck.node._fan is not None else None
        if pool is None:
            pytest.skip("no worker processes here")
        time.sleep(0.3)             # its workers wait for a task; one holds the lock
        first = fanout._workers_of(pool)
        for process in list(pool._pool):
            os.kill(process.pid, signal.SIGKILL)
        assert _settled(lambda: len(fanout._workers_of(pool)) == 2
                        and not (fanout._workers_of(pool) & first), 10)
        before = struck.chunks()
        began = time.monotonic()
        assert _same(alone.search([INDEX], BODIES[11]), planner.search([INDEX], BODIES[11]))
        took = time.monotonic() - began
        assert took < 20, "the search waited %.1f s for worker processes" % (took,)
        fan = planner._fan
        assert fan.counts["hedged_chunks"] == 0 and fan.counts["failed"] == 0
        assert struck.chunks() > before, "the node read its share"
        assert struck.node._fan.replaced == 1 and struck.node._fan.workers == 2
        assert struck.node._fan._pool is not pool
    finally:
        planner.close()
        struck.stop()
        other.stop()
        alone.close()


def test_expired_search_stops_waiting_and_abandons_all_shares(tmp_path):
    from trailgrep import searchguard

    fleet = Fleet(tmp_path)
    release = threading.Event()
    fleet.told.update(a=waits(release), b=waits(release))
    try:
        with searchguard.budget(0.25):
            with pytest.raises(searchguard.SearchTimeout):
                fleet.scan()
        assert len(fleet.calls) == 2
        assert all(calls[0].given_up for calls in fleet.calls.values())
        assert fleet.fan.counts["failed"] == 0
    finally:
        release.set()
        fleet.fan.close()


def test_cold_discovery_outlives_short_request_but_is_shared():
    from trailgrep import searchguard

    fan = remotefan.RemoteFan(["http://reader"], KEY)
    release = threading.Event()
    calls = []

    def lookup():
        calls.append(True)
        assert release.wait(5)
        return []

    fan._places = lookup
    try:
        with searchguard.budget(0.1):
            with pytest.raises(searchguard.SearchTimeout):
                fan.nodes()
        release.set()
        assert fan.nodes() == []
        assert len(calls) == 1
    finally:
        release.set()
        fan.close()


def test_reader_liveness_readiness_read_only_metrics_and_load_shedding(tmp_path, monkeypatch):
    token = "a-read-only-test-token"
    monkeypatch.setenv("TRAILGREP_METRICS_TOKEN", token)
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "0")
    node = Running(str(tmp_path))
    try:
        auth = {"Authorization": "Bearer " + token}
        assert _request(node, "GET", "/metrics")[0] == 401
        assert _request(node, "GET", STATS_PATH, headers=auth)[0] == 401
        assert _request(node, "GET", "/readyz")[0] == 200
        with node.node.admission.request(1):
            assert _request(node, "GET", "/readyz")[0] == 503
            status, _, health = _request(node, "GET", HEALTH_PATH)
            assert status == 200 and json.loads(health)["ready"] is False
            payload = wire.dumps(_scan_payload())
            signature = dict(signing.sign(KEY, "POST", SCAN_PATH, payload))
            assert _request(node, "POST", SCAN_PATH, payload, signature)[0] == 429
            status, _, body = _request(node, "GET", "/metrics", headers=auth)
            assert status == 200
            assert b"trailgrep_node_ready" in body and token.encode() not in body
        assert node.node.stats()["pool"]["rejected_total"] == 1
        assert _request(node, "GET", "/readyz")[0] == 200
        assert _request(node, "POST", SCAN_PATH, payload, signature)[0] == 200
        assert node.node.stats()["last_progress_timestamp_seconds"] > 0
    finally:
        node.stop()


def test_reader_deadline_unblocks_serialized_work(tmp_path):
    node = Running(str(tmp_path))
    try:
        payload = wire.dumps(_scan_payload(1))
        headers = dict(signing.sign(KEY, "POST", SCAN_PATH, payload, budget="50"))
        with searchnode._SERIAL:
            assert _request(node, "POST", SCAN_PATH, payload, headers)[0] == 504
        stats = node.node.stats()
        assert stats["pool"]["timed_out_total"] == 1
        assert stats["scan_cache"]["pending"] == stats["pool"]["active"] == 0
    finally:
        node.stop()


def test_waiting_for_a_shared_scan_respects_own_deadline(tmp_path, monkeypatch):
    from trailgrep import searchguard

    node = Running(str(tmp_path))
    entered, finish = threading.Event(), threading.Event()

    def held(body, items, footers, weigh=False):
        entered.set()
        assert finish.wait(5)
        return [[3, None, None]]

    monkeypatch.setattr(node.node, "_scan", held)
    try:
        with ThreadPoolExecutor(1) as executor:
            future = executor.submit(node.node.scan, _scan_payload(0))
            assert entered.wait(1)
            try:
                with searchguard.budget(0.05), pytest.raises(searchguard.SearchTimeout):
                    node.node.scan(_scan_payload(0))
            finally:
                finish.set()
            assert future.result(timeout=1) == [[3, None, None]]
            assert node.node.stats()["scan_cache"]["pending"] == 0
    finally:
        node.stop()


def test_busy_reader_keeps_its_membership_for_the_next_query(tmp_path, monkeypatch):
    from trailgrep import measurements

    monkeypatch.setattr(measurements, "_events", {})
    fleet = Fleet(tmp_path)

    def busy(chunks):
        raise remotefan._Busy("saturated")

    fleet.told["a"] = busy
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.fan.counts["failed"] == 0
        assert fleet.fan.counts["moved_chunks"] == 2
        fleet.told.clear()
        assert fleet.scan() == [10, 11, 20, 21]
        assert fleet.of("a") == [[10, 20], [10, 20]]
        assert "search_recovery_seconds" not in measurements._events
    finally:
        fleet.fan.close()


def test_cancelled_owner_of_shared_scan_does_not_cancel_another_planner():
    from trailgrep import searchguard

    cache = searchnode._Scans()
    started, release = threading.Event(), threading.Event()

    def owner(items):
        started.set()
        assert release.wait(3)
        raise searchguard.SearchCancelled("a faster reader answered")

    def second(items):
        assert items == [1]
        return [[42, None, None]]

    with ThreadPoolExecutor(2) as executor:
        first = executor.submit(cache.read, _scan_payload(1), [1], owner)
        assert started.wait(1)
        other = executor.submit(cache.read, _scan_payload(1), [1], second)
        try:
            assert _settled(lambda: cache.stats()["shared"] == 1, seconds=1)
        finally:
            release.set()
        with pytest.raises(searchguard.SearchCancelled):
            first.result(1)
        assert other.result(1) == [[42, None, None]]
    assert cache.stats()["pending"] == 0


def test_reader_with_metrics_disabled_keeps_probes_but_never_serves_counters(tmp_path, monkeypatch):
    monkeypatch.delenv("TRAILGREP_METRICS_TOKEN", raising=False)
    node = Running(str(tmp_path))
    try:
        for token in ("", "Bearer ", "Bearer " + KEY.decode()):
            status, _, body = _request(node, "GET", "/metrics", headers={"Authorization": token})
            assert status == 401 and b"trailgrep_" not in body
        assert _request(node, "GET", "/readyz")[0] == 200
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
    finally:
        node.stop()


@pytest.mark.parametrize("budget", ["", "500"])
def test_fast_reader_reply_keeps_the_socket_timeout_unless_budget_is_shorter(monkeypatch, budget):
    import io
    from types import SimpleNamespace

    from trailgrep.cluster import searchnode
    from trailgrep.cluster.readerpool import ReaderPool

    # This handler starts with the server's 10 s timeout and a complete request.
    changes, replies = [], []
    node = SimpleNamespace(key=KEY, admission=ReaderPool(), encoded_answer=lambda *_: b"{}")
    handler = object.__new__(searchnode._Handler)
    handler.server = SimpleNamespace(node=node)
    handler.connection = SimpleNamespace(gettimeout=lambda: 10.0, settimeout=changes.append)
    handler.path = SCAN_PATH
    handler.rfile = io.BytesIO(b"{}")
    handler.headers = dict(signing.sign(KEY, "POST", SCAN_PATH, b"{}", budget=budget))
    handler.headers["Content-Length"] = "2"
    handler._send = lambda code, *args: replies.append(code)
    monkeypatch.setattr(searchnode, "time", SimpleNamespace(monotonic=lambda: 1.0))
    handler.do_POST()
    assert replies == [200]
    if budget:
        assert len(changes) == 1 and 0 < changes[0] <= 0.5
    else:
        assert not changes


def test_buffered_reader_flushes_while_the_request_still_owns_capacity():
    import io
    from types import SimpleNamespace

    from trailgrep.cluster.readerpool import ReaderPool

    pool = ReaderPool()
    flushed = []

    class Output(io.BytesIO):
        def flush(self):
            flushed.append((pool.stats()["active"], self.getvalue()))

    handler = object.__new__(searchnode._Handler)
    handler.server = SimpleNamespace(node=SimpleNamespace(
        admission=pool, key=KEY, encoded_answer=lambda *_: b"verified"))
    handler.connection = SimpleNamespace(gettimeout=lambda: 10.0)
    handler.path = SCAN_PATH
    handler.request_version = "HTTP/1.1"
    handler.requestline = "POST /v1/scan HTTP/1.1"
    handler.headers = dict(signing.sign(KEY, "POST", SCAN_PATH, b"{}"))
    handler.headers["Content-Length"] = "2"
    handler.rfile = io.BytesIO(b"{}")
    handler.wfile = Output()
    handler.do_POST()
    assert len(flushed) == 1 and flushed[0][0] == 1 and flushed[0][1].endswith(b"\r\n\r\nverified")
    assert pool.stats()["active"] == 0


def test_only_signed_complete_reader_connections_can_change_owners(tmp_path, monkeypatch):
    node = Running(str(tmp_path))
    fan = remotefan.RemoteFan([node.url], KEY)
    monkeypatch.setattr(node.node, "_scan", lambda *_: [[1, None, None]])
    from trailgrep import measurements

    def counts():
        return next(rows for name, _, rows in measurements.snapshot("planner")
                    if name == "search_reader_connections_total")

    original = remotefan._IDLE_SECONDS
    before = counts()
    try:
        target = fan.nodes()[0]
        key = target.host, target.port, target.secure

        def scan(call):
            return fan._ask(target, "POST", SCAN_PATH, _scan_payload(1), 3, call)

        call = remotefan._Call()
        assert scan(call) == [[1, None, None]]
        first = fan._idle[key][2]
        assert call._connection is None
        call.give_up()  # A losing hedge must never shut down the next request.
        assert scan(remotefan._Call()) == [[1, None, None]]
        assert fan._idle[key][2] is first
        after = counts()
        for kind in ("new", "reused"):
            label = (("kind", kind),)
            assert after[label] == before[label] + 1
        monkeypatch.setattr(remotefan, "_IDLE_SECONDS", 0)
        assert scan(remotefan._Call()) == [[1, None, None]]
        assert first.sock is None and fan._idle[key][2] is not first
        monkeypatch.setattr(remotefan, "_IDLE_SECONDS", original)
        # Corrupt only the outgoing header. Both sides use the same signer.
        send = searchnode._Handler._send

        def bad_header(handler, status, body, signature):
            send(handler, status, body, "bad")

        monkeypatch.setattr(searchnode._Handler, "_send", bad_header)
        with pytest.raises(remotefan._Down, match="not signed"):
            scan(remotefan._Call())
        assert not fan._idle
    finally:
        fan.close()
        node.stop()


def test_late_cancel_cannot_release_a_cancelled_socket_to_another_search():
    call = remotefan._Call()
    call.attach(http.client.HTTPConnection("unused"))
    call.give_up()
    assert not call.detach()
    assert call._connection is None


def test_reader_spare_sockets_are_bounded_and_closed_on_shutdown(tmp_path, monkeypatch):
    node = Running(str(tmp_path))
    fans = [remotefan.RemoteFan([node.url], KEY) for _ in range(2)]
    monkeypatch.setattr(node.node, "_scan", lambda *_: [[1, None, None]])
    node.server._keep_limit = 1
    try:
        for fan in fans:
            target = fan.nodes()[0]
            assert fan._ask(target, "POST", SCAN_PATH, _scan_payload(1),
                            3, remotefan._Call()) == [[1, None, None]]
        assert len(fans[0]._idle) == 1 and not fans[1]._idle
        assert len(node.server._keepers) == 1
        key, (_, _, conn) = next(iter(fans[0]._idle.items()))
        node.stop()
        assert not node.server._keepers
        assert _settled(lambda: remotefan._stale(conn.sock))
        assert fans[0]._borrow(key)[1] is None
        assert conn.sock is None
    finally:
        for fan in fans:
            fan.close()
        node.stop()


@pytest.fixture
def high_descriptors():
    """What is opened next gets a descriptor numbered 1024 or more, as late in a long run
    of a program that holds many files and sockets. select() refuses such a number."""
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 2048
    if soft != resource.RLIM_INFINITY and soft < wanted:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE,
                               (wanted if hard == resource.RLIM_INFINITY
                                else min(wanted, hard), hard))
        except (ValueError, OSError):
            pass
    held = []
    try:
        try:
            while not held or held[-1] < 1100:
                held.append(os.open(os.devnull, os.O_RDONLY))
        except OSError as err:
            pytest.skip("no descriptor numbered 1024 or more can be had here (%s)" % (err,))
        yield
    finally:
        for number in held:
            os.close(number)
        if soft != resource.RLIM_INFINITY and soft < wanted:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            except (ValueError, OSError):
                pass


def test_a_spare_socket_with_a_high_descriptor_is_used_again(tmp_path, monkeypatch,
                                                              high_descriptors):
    node = Running(str(tmp_path))
    fan = remotefan.RemoteFan([node.url], KEY)
    monkeypatch.setattr(node.node, "_scan", lambda *_: [[1, None, None]])
    try:
        target = fan.nodes()[0]
        key = target.host, target.port, target.secure
        for _ in range(4):
            assert fan._ask(target, "POST", SCAN_PATH, _scan_payload(1),
                            3, remotefan._Call()) == [[1, None, None]]
            first = fan._idle[key][2] if _ == 0 else first
            assert first.sock.fileno() >= 1024
            # One connection for all four requests: it was not thrown away as broken.
            assert fan._idle[key][2] is first
    finally:
        fan.close()
        node.stop()


def test_a_spare_socket_with_a_high_descriptor_that_the_node_closed_is_not_used(
        tmp_path, monkeypatch, high_descriptors):
    node = Running(str(tmp_path))
    fan = remotefan.RemoteFan([node.url], KEY)
    monkeypatch.setattr(node.node, "_scan", lambda *_: [[1, None, None]])
    try:
        target = fan.nodes()[0]
        key = target.host, target.port, target.secure
        assert fan._ask(target, "POST", SCAN_PATH, _scan_payload(1),
                        3, remotefan._Call()) == [[1, None, None]]
        conn = fan._idle[key][2]
        assert conn.sock.fileno() >= 1024
        assert not remotefan._stale(conn.sock)
        node.stop()
        assert _settled(lambda: remotefan._stale(conn.sock))
        assert fan._borrow(key)[1] is None
        assert conn.sock is None
    finally:
        fan.close()
        node.stop()


@pytest.mark.parametrize("without_poll", [False, True])
def test_a_spare_socket_with_bytes_nobody_asked_for_is_not_used(monkeypatch, without_poll):
    if without_poll:
        monkeypatch.delattr(remotefan.select, "poll", raising=False)
    ours, theirs = socket.socketpair()
    try:
        if without_poll and ours.fileno() >= 1024:
            # select() cannot be asked about this one. `_borrow` closes such a socket.
            with pytest.raises(ValueError):
                remotefan._stale(ours)
            return
        assert not remotefan._stale(ours)
        theirs.sendall(b"x")
        assert _settled(lambda: remotefan._stale(ours))
        assert ours.recv(1) == b"x" and not remotefan._stale(ours)
        theirs.close()
        assert _settled(lambda: remotefan._stale(ours))
    finally:
        ours.close()
        theirs.close()


def test_a_spare_socket_that_cannot_be_looked_at_is_closed_and_not_used():
    fan = remotefan.RemoteFan(["http://127.0.0.1:9"], KEY)
    try:
        key = ("127.0.0.1", 9, False)
        gone = http.client.HTTPConnection("127.0.0.1", 9)       # never connected: no socket
        fan._idle[key] = time.monotonic(), time.monotonic(), gone
        assert fan._borrow(key)[1] is None and key not in fan._idle
        ours, theirs = socket.socketpair()
        theirs.close()
        shut = http.client.HTTPConnection("127.0.0.1", 9)
        shut.sock = ours
        ours.close()                                            # a descriptor of -1
        fan._idle[key] = time.monotonic(), time.monotonic(), shut
        assert fan._borrow(key)[1] is None and shut.sock is None
    finally:
        fan.close()


@pytest.mark.parametrize("prefix", [b"GET /health", b"GET /healthz HTTP/1.1\r\nX-Info: "])
def test_reader_request_line_and_headers_cannot_extend_their_deadline(tmp_path, monkeypatch, prefix):
    monkeypatch.setenv("TRAILGREP_READER_TASK_TIMEOUT_SECONDS", "1")
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as slow:
            slow.sendall(prefix)
            assert _settled(lambda: len(node.server._pending) == 1, seconds=.5)
            for _ in range(3):
                time.sleep(.21)
                slow.sendall(b"x")
            # The last byte did not buy another second.
            assert _settled(lambda: not node.server._claimed, seconds=.8)
            assert slow.recv(1) == b""
            assert _request(node, "GET", HEALTH_PATH)[0] == 200
    finally:
        node.stop()


def test_many_incomplete_headers_cannot_crowd_out_planner_or_probes(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "8")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "32")
    node = Running(str(tmp_path))
    connections = []
    try:
        for _ in range(56):
            peer = socket.create_connection(("127.0.0.1", node.port), timeout=2)
            connections.append(peer)
            peer.sendall(b"POST /v1/scan HTTP/1.1\r\nX-Info: ")
        assert _settled(lambda: node.node.stats()["refused"] >= 16, seconds=2)
        assert 0 < len(node.server._pending) <= node.server._peer_limit
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
        assert _request(node, "GET", "/readyz")[0] == 200
        payload = wire.dumps(_scan_payload())
        signed = dict(signing.sign(KEY, "POST", SCAN_PATH, payload))
        assert _request(node, "POST", SCAN_PATH, payload, signed)[0] == 200
    finally:
        for peer in connections:
            peer.close()
        node.stop()


def test_incomplete_headers_leave_probe_capacity_with_signed_work_in_flight(tmp_path, monkeypatch):
    # One active and eight queued requests occupy all nine slots outside
    # this server's per-peer limit. Incomplete headers must give way first.
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "12")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_TIMEOUT_MS", "10000")
    monkeypatch.setattr(searchnode.telemetry, "pressure", lambda: False)
    node = Running(str(tmp_path))
    monkeypatch.setattr(node.node, "encoded_answer", lambda path, body: b"complete")
    work, slow = [], []
    server = node.server
    try:
        headers = signing.sign(KEY, "POST", SCAN_PATH, b"{}")
        for _ in range(9):
            work.append(socket.create_connection(("127.0.0.1", node.port), timeout=3))
            _send_reader_headers(work[-1], headers, 2)
        assert _settled(lambda: node.node.admission.stats()["queued"] == 8, seconds=1)
        for _ in range(server._peer_limit):
            slow.append(socket.create_connection(("127.0.0.1", node.port), timeout=3))
            slow[-1].sendall(b"GET /healthz HTTP/1.1\r\nX-Info: ")
        assert _settled(lambda: len(server._pending) + node.node.stats()["refused"] >= len(slow),
                        seconds=1)
        assert _settled(lambda: node.node.stats()["refused"] == len(slow) - 9, seconds=1)
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
        assert _request(node, "GET", "/readyz")[0] == 200
        for peer in work:
            peer.sendall(b"{}")
        for peer in work:
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200 and response.read() == b"complete"
    finally:
        for peer in work + slow:
            peer.close()
        node.stop()


def test_reader_caps_header_bytes_and_closes_unnegotiated_connections(tmp_path):
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as peer:
            peer.sendall(b"GET /healthz HTTP/1.1\r\nX-Info: " + b"x" * (32 << 10) + b"\r\n\r\n")
            try:
                assert peer.recv(1) == b""
            except ConnectionResetError:
                pass
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as peer:
            peer.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200 and response.will_close
            response.read()
            assert peer.recv(1) == b""
    finally:
        node.stop()


def _send_reader_headers(sock, headers, length, extra=""):
    text = "POST /v1/scan HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n" % length
    text += "".join("%s: %s\r\n" % item for item in headers.items())
    sock.sendall((text + extra + "\r\n").encode("ascii"))


@pytest.mark.parametrize("invalid", ["unsigned", "no-digest", "other-key", "altered-digest"])
def test_unsigned_body_refused_before_read_or_admission(tmp_path, monkeypatch, invalid):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT_BYTES", "1024")
    node = Running(str(tmp_path))
    try:
        key = OTHER_KEY if invalid == "other-key" else KEY
        headers = dict(signing.sign(key, "POST", SCAN_PATH, b"{}"))
        if invalid == "unsigned":
            headers.clear()
        elif invalid == "no-digest":
            del headers[signing.BODY_HEADER]
        elif invalid == "altered-digest":
            headers[signing.BODY_HEADER] = "0" * 64
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as slow:
            _send_reader_headers(slow, headers, searchnode.MAX_REQUEST_BYTES)
            # Send none of the 64 MiB body. Requiring an immediate authentication
            # error also proves the reader did not first reserve capacity (429).
            response = http.client.HTTPResponse(slow)
            response.begin()
            assert response.status == 401 and response.will_close
            response.read()
            assert slow.recv(1) == b""
        stats = node.node.admission.stats()
        assert stats["active"] == stats["inflight_bytes"] == stats["rejected_total"] == 0
        payload = wire.dumps(_scan_payload())
        signed = dict(signing.sign(KEY, "POST", SCAN_PATH, payload))
        assert _request(node, "POST", SCAN_PATH, payload, signed)[0] == 200
    finally:
        node.stop()


@pytest.mark.parametrize("extra", [
    "Transfer-Encoding: chunked", "Transfer-Encoding:", "Content-Length: 2",
    signing.TIME_HEADER + ": 1", signing.SIGNATURE_HEADER + ": x",
    signing.BODY_HEADER + ": x", "X-Trailgrep-Reuse: 1", "X-Trailgrep-Budget-Ms: 20",
])
def test_ambiguous_headers_are_rejected_before_admission(tmp_path, extra):
    node = Running(str(tmp_path))
    try:
        headers = signing.sign(KEY, "POST", SCAN_PATH, b"{}", budget="500", reuse="1")
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as peer:
            _send_reader_headers(peer, headers, 2, extra + "\r\n")
            assert b"400" in peer.recv(500)
        assert not node.node.admission.stats()["active"]
    finally:
        node.stop()


def test_signed_slow_body_is_charged_until_its_deadline_and_then_released(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT_BYTES", "5000")
    node = Running(str(tmp_path))
    try:
        headers = signing.sign(KEY, "POST", SCAN_PATH, b"x" * 5000, budget="750")
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as slow:
            _send_reader_headers(slow, headers, 5000)
            pool = node.node.admission
            assert _settled(lambda: pool.stats()["inflight_bytes"] == 5000, seconds=.5)
            assert _request(node, "GET", HEALTH_PATH)[0] == 200
            assert _request(node, "POST", SCAN_PATH, b"x" * 5000, dict(headers))[0] == 429
            for _ in range(3):
                time.sleep(.1)
                slow.sendall(b"x")
            assert b"504" in slow.recv(500)
        stats = pool.stats()
        assert stats["active"] == stats["inflight_bytes"] == 0
        assert stats["timed_out_total"] == 1
    finally:
        node.stop()


def test_waiting_for_signed_body_consumes_the_search_deadline(tmp_path, monkeypatch):
    from trailgrep import searchguard

    node = Running(str(tmp_path))
    observed = []

    def answer(*args):
        observed.append(searchguard.remaining())
        return b"{}"

    monkeypatch.setattr(node.node, "encoded_answer", answer)
    try:
        headers = signing.sign(KEY, "POST", SCAN_PATH, b"{}", budget="2000")
        with socket.create_connection(("127.0.0.1", node.port), timeout=3) as peer:
            _send_reader_headers(peer, headers, 2)
            assert _settled(lambda: node.node.admission.stats()["inflight_bytes"] == 2, seconds=1)
            time.sleep(.1)
            peer.sendall(b"{}")
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200 and response.read() == b"{}"
        assert len(observed) == 1 and 0 < observed[0] < 1.95
    finally:
        node.stop()


def test_signed_budget_reuse_and_verified_byte_capacity(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT_BYTES", "1")
    node = Running(str(tmp_path))
    try:
        body = wire.dumps(_scan_payload())
        headers = dict(signing.sign(KEY, "POST", SCAN_PATH, body, budget="200", reuse="1"))
        for key in ("X-Trailgrep-Budget-Ms", "X-Trailgrep-Reuse"):
            wrong = dict(headers)
            wrong[key] = "2"
            assert _request(node, "POST", SCAN_PATH, body, wrong)[0] == 401
        assert node.node.admission.stats()["rejected_total"] == 0
        assert _request(node, "POST", SCAN_PATH, body, headers)[0] == 429
        assert node.node.admission.stats()["rejected_total"] == 1
    finally:
        node.stop()


def test_real_busy_reader_stays_live_and_does_not_force_a_serial_scan(tmp_path, monkeypatch):
    from trailgrep import searchguard
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "0")
    node = Running(str(tmp_path))
    fan = remotefan.RemoteFan([node.url], KEY, root=str(tmp_path))
    try:
        target = fan.nodes()[0]
        # Active searches and idle keep-alives must leave control connections.
        assert node.server._max_connections >= 1 + node.server._keep_limit + 8
        with node.node.admission.request(1):
            assert _request(node, "GET", HEALTH_PATH)[0] == 200
            assert _request(node, "GET", "/readyz")[0] == 503
            with pytest.raises(remotefan._Busy):
                fan._ask(target, "POST", SCAN_PATH, _scan_payload(), 1, remotefan._Call())
            assert fan._alive(target)
            with pytest.raises(searchguard.SearchBusy):
                fan._spread(SCAN_PATH, [1], lambda _: _scan_payload(), lambda x: x,
                            lambda *_: True, lambda _: pytest.fail("unconfigured local scan"))
            assert fan.nodes() == [target] and fan.counts["failed"] == 0
            assert fan.nodes(fresh=True) == []
            with pytest.raises(searchguard.SearchBusy):
                fan.worth(100, 100000)
        assert fan.nodes(fresh=True)
    finally:
        fan.close()
        node.stop()


@pytest.mark.parametrize("status", [429, 503, 504])
def test_planner_passes_remaining_budget_and_distinguishes_slow_from_down(monkeypatch, status):
    from trailgrep import searchguard
    fan = remotefan.RemoteFan(["http://reader"], KEY)
    target = remotefan._Node("reader", "reader", 80, False, 1)
    observed = []
    def capture(host, port, secure, method, path, body, headers, timeout, *args, **kw):
        observed.append((int(headers["X-Trailgrep-Budget-Ms"]), timeout))
        return status, None, b""
    asked = []
    ask = fan._ask

    def checked_ask(node, method, path, payload, timeout, call=None):
        asked.append(timeout)
        return ask(node, method, path, payload, timeout, call)

    monkeypatch.setattr(fan, "_ask", checked_ask)
    monkeypatch.setattr(fan, "_request", capture)
    with searchguard.budget(0.5):
        call = remotefan._Call()
        assert call.deadline is not None
        assert isinstance(fan._answer(target, SCAN_PATH, {}, lambda x: x, call), remotefan._Busy)
    assert 0 < asked[0] <= 0.5
    assert 0 < observed[0][0] <= 500 and 0 < observed[0][1] <= 0.5
    fan.close()


@pytest.mark.parametrize("ok,ready,alive", [(False, True, False), (True, False, True)])
def test_discovery_and_liveness_differ_on_readiness(monkeypatch, ok, ready, alive):
    fan = remotefan.RemoteFan(["http://reader"], KEY)
    target = remotefan._Node("reader", "reader", 80, False, 1)
    body = json.dumps(dict(role="search", ok=ok, ready=ready, workers=1)).encode()
    monkeypatch.setattr(fan, "_request", lambda *args: (200, None, body))
    assert fan._health(("reader", "reader", 80, False)) is None
    assert fan._alive(target) is alive
    fan.close()


def test_reader_loss_starts_recovery_timing_at_failure(tmp_path, monkeypatch):
    from trailgrep import measurements
    monkeypatch.setattr(measurements, "_events", {})
    from types import SimpleNamespace
    now = [100.0]
    monkeypatch.setattr(remotefan, "time", SimpleNamespace(monotonic=lambda: now[0]))
    fleet = Fleet(tmp_path)

    def lost(_):
        now[0] += 20.0
        raise remotefan._Down("lost")
    fleet.told["a"] = lost
    try:
        assert fleet.scan() == [10, 11, 20, 21]
        count, elapsed = measurements._events["search_recovery_seconds"][()][-2:]
        assert count == 1 and elapsed == 0
    finally:
        fleet.fan.close()


@pytest.mark.parametrize("phase", ["dispatch", "encode", "receive"])
def test_planner_deadline_does_not_mark_a_reader_down(monkeypatch, phase):
    from types import SimpleNamespace

    clock = [20.]
    monkeypatch.setattr(remotefan, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    fan = remotefan.RemoteFan(["http://reader"], KEY)
    target = remotefan._Node("reader", "reader", 80, False, 1)
    call = remotefan._Call()
    call.deadline = clock[0] if phase == "dispatch" else clock[0] + .5
    encoded = []
    sent = []

    def encode(payload):
        encoded.append(payload)
        if phase == "encode":
            clock[0] += 1
        return b"{}"

    def request(*args, **kwargs):
        sent.append(True)
        clock[0] += 1
        raise socket.timeout()

    monkeypatch.setattr(wire, "dumps", encode)
    monkeypatch.setattr(fan, "_request", request)
    try:
        answer = fan._answer(target, SCAN_PATH, {}, lambda x: x, call)
        assert isinstance(answer, remotefan._Busy)
        assert bool(encoded) == (phase != "dispatch")
        assert bool(sent) == (phase == "receive")
    finally:
        fan.close()


def test_stale_reused_connection_gets_one_fresh_attempt(tmp_path, monkeypatch):
    node = Running(str(tmp_path))
    fan = remotefan.RemoteFan([node.url], KEY)
    try:
        target = fan.nodes()[0]
        def invoke():
            return fan._ask(target, "POST", SCAN_PATH, _scan_payload(), 2, remotefan._Call())
        assert invoke() == []
        connection = next(iter(fan._idle.values()))[2]
        from trailgrep import searchguard
        original = searchnode._Handler.do_POST
        budgets = []

        def record(handler):
            budgets.append(int(handler.headers["X-Trailgrep-Budget-Ms"]))
            return original(handler)

        def stale(*args, **kwargs):
            budgets.append(int(kwargs["headers"]["X-Trailgrep-Budget-Ms"]))
            time.sleep(.03)
            raise ConnectionResetError("stale")

        monkeypatch.setattr(searchnode._Handler, "do_POST", record)
        monkeypatch.setattr(connection, "request", stale)
        with searchguard.budget(2):
            assert invoke() == []
        assert len(budgets) == 2 and 0 < budgets[1] < budgets[0] <= 2000
        assert connection.sock is None and fan.counts["failed"] == 0
    finally:
        fan.close()
        node.stop()


# ------------------------------------------------- the limits of a reader, rule by rule
#
# Each of these fails when one rule of the search node's server is taken out. A review
# that changed the code one rule at a time found them unguarded.


def test_a_body_that_fails_its_signed_digest_is_refused_and_counted(tmp_path):
    node = Running(str(tmp_path))
    try:
        headers = dict(signing.sign(KEY, "POST", SCAN_PATH, b"{}"))
        assert _request(node, "POST", SCAN_PATH, b"[]", headers)[0] == 401
        assert node.node.stats()["refused"] == 1
        stats = node.node.admission.stats()
        assert stats["active"] == stats["inflight_bytes"] == 0
    finally:
        node.stop()


def test_an_unsigned_probe_cannot_negotiate_socket_reuse(tmp_path):
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=2) as peer:
            peer.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\nX-Trailgrep-Reuse: 1\r\n\r\n")
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200 and response.will_close
            assert response.getheader("X-Trailgrep-Reuse") is None
            response.read()
            assert peer.recv(1) == b""
    finally:
        node.stop()


def _end_of(peer, seconds):
    """What the peer reads within `seconds`: b"" when the node closed the connection,
    None when it did not."""
    peer.settimeout(seconds)
    try:
        return peer.recv(1)
    except socket.timeout:
        return None
    except ConnectionResetError:
        return b""


def test_shutdown_closes_connections_that_are_still_sending_headers(tmp_path):
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=5) as slow:
            slow.sendall(b"GET /healthz HTTP/1.1\r\nX-Info: ")
            assert _settled(lambda: len(node.server._pending) == 1, seconds=1)
            node.stop()
            assert _end_of(slow, 1.5) == b""
    finally:
        node.stop()


@pytest.mark.parametrize("sent", [b"", b"GET"])
def test_peers_that_close_before_a_request_line_are_forgotten(tmp_path, monkeypatch, sent):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "0")
    node = Running(str(tmp_path))
    try:
        for _ in range(7):
            with socket.create_connection(("127.0.0.1", node.port), timeout=2) as peer:
                if sent:
                    peer.sendall(sent)
                time.sleep(.05)
            time.sleep(.05)
        assert node.node.stats()["refused"] == 0
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
    finally:
        node.stop()


def test_a_few_incomplete_connections_of_one_peer_are_not_retired(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "0")
    node = Running(str(tmp_path))
    peers = []
    try:
        for _ in range(3):
            peers.append(socket.create_connection(("127.0.0.1", node.port), timeout=2))
            peers[-1].sendall(b"GET /healthz HTTP/1.1\r\nX-Info: ")
            time.sleep(.05)
        assert node.node.stats()["refused"] == 0
        for peer in peers:
            peer.sendall(b"x\r\n\r\n")
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200
            response.read()
    finally:
        for peer in peers:
            peer.close()
        node.stop()


def test_one_peer_holds_at_most_sixty_four_incomplete_connections(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "8")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "100")
    node = Running(str(tmp_path))
    peers = []
    try:
        for _ in range(70):
            peers.append(socket.create_connection(("127.0.0.1", node.port), timeout=2))
            peers[-1].sendall(b"GET /healthz HTTP/1.1\r\nX-Info: ")
        assert _settled(lambda: node.node.stats()["refused"] >= 6, seconds=2)
        assert _request(node, "GET", HEALTH_PATH)[0] == 200
    finally:
        for peer in peers:
            peer.close()
        node.stop()


def test_a_peer_below_its_own_limit_is_not_retired_for_others(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "0")
    node = Running(str(tmp_path))

    class Peer(object):
        closed = False

        def shutdown(self, how):
            self.closed = True

    try:
        monkeypatch.setattr(searchnode.NodeServer, "process_request", lambda *args: None)
        server = node.server
        for _ in range(server._peer_limit):
            server.process_request(Peer(), ("192.0.2.1", 1))
        first, second = Peer(), Peer()
        server.process_request(first, ("192.0.2.2", 1))
        server.process_request(second, ("192.0.2.2", 2))
        assert not first.closed and node.node.stats()["refused"] == 0
    finally:
        node.stop()


def test_the_time_to_send_a_body_includes_the_time_spent_queued(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_READER_MAX_INFLIGHT", "1")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_SIZE", "4")
    monkeypatch.setenv("TRAILGREP_READER_QUEUE_TIMEOUT_MS", "10000")
    monkeypatch.setattr(searchnode.telemetry, "pressure", lambda: False)
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=6) as first, \
                socket.create_connection(("127.0.0.1", node.port), timeout=6) as second:
            _send_reader_headers(first, signing.sign(KEY, "POST", SCAN_PATH, b"{}",
                                                     budget="1000"), 2)
            assert _settled(lambda: node.node.admission.stats()["active"] == 1, seconds=1)
            started = time.monotonic()
            _send_reader_headers(second, signing.sign(KEY, "POST", SCAN_PATH, b"{}",
                                                      budget="2000"), 2)
            response = http.client.HTTPResponse(second)
            response.begin()
            assert response.status == 504
            assert time.monotonic() - started < 2.5
    finally:
        node.stop()


def test_an_idle_reused_socket_is_closed_after_a_second(tmp_path):
    node = Running(str(tmp_path))
    try:
        body = wire.dumps(_scan_payload())
        headers = signing.sign(KEY, "POST", SCAN_PATH, body, reuse="1")
        with socket.create_connection(("127.0.0.1", node.port), timeout=5) as peer:
            _send_reader_headers(peer, headers, len(body))
            peer.sendall(body)
            response = http.client.HTTPResponse(peer)
            response.begin()
            assert response.status == 200 and response.getheader("X-Trailgrep-Reuse") == "1"
            response.read()
            assert _end_of(peer, 2) == b""
    finally:
        node.stop()


def test_an_incomplete_first_request_is_dropped_after_three_seconds(tmp_path):
    node = Running(str(tmp_path))
    try:
        with socket.create_connection(("127.0.0.1", node.port), timeout=5) as slow:
            slow.sendall(b"GET /healthz HTTP/1.1\r\nX-Info: ")
            assert _end_of(slow, 4.5) == b""
    finally:
        node.stop()


def test_a_plain_refusal_is_one_send_that_does_not_block(tmp_path):
    node = Running(str(tmp_path))

    class Request(object):
        def __init__(self):
            self.timeouts, self.sent = [], b""

        def settimeout(self, value):
            self.timeouts.append(value)

        def sendall(self, data):
            self.sent += data

        def shutdown(self, how):
            pass

        def close(self):
            pass

    request = Request()
    try:
        node.server.refuse(request)
        assert request.timeouts == [0.0]
        assert request.sent.startswith(b"HTTP/1.1 503 ")
    finally:
        node.stop()
