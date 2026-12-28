"""Search nodes: a search whose chunks are read on other processes gives the answer
one process gives, whichever of the nodes are there.

The nodes here are real ones (`cluster.searchnode`), listening on the loopback
address in this process; the engine that plans the searches reaches them over HTTP.
"""

import http.client
import json
import os
import sys
import threading
import time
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

    def scan(body, items, footers):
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
    monkeypatch.setattr(node, "_scan", lambda body, items, footers:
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


@pytest.mark.parametrize("failure", ["page", "malformed", "keys", "aggregation"])
def test_incomplete_signed_answers_are_reassigned(tmp_path, failure):
    root = str(tmp_path / "chunks")
    alone, _ = filled(root)
    broken, healthy = Running(root), Running(root)
    planner = planner_of(root, [broken.url, healthy.url])
    original = broken.node.answer
    body = BODIES[11] if failure == "aggregation" else BODIES[2]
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

    def ask(node, method, path, payload, timeout):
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

    def scan(body, items, footers):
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
