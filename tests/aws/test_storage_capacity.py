import io
import threading
from types import SimpleNamespace

import pytest

from trailgrep.aws import capacity
from trailgrep.aws.http import Request, Response, TransportError


@pytest.fixture
def bound(monkeypatch):
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_READS", "1")
    capacity.limits.cache_clear()
    capacity._semaphore.cache_clear()
    yield
    capacity.limits.cache_clear()
    capacity._semaphore.cache_clear()


def call(method="GET"):
    return capacity.send(Request(method, "https://unused.test/path", timeout=0.03),
                         lambda _: Response(200, {"Content-Length": "5"},
                                            stream=io.BytesIO(b"abcde")))


def test_held_until_read_or_abandon(bound):
    one = call()
    with pytest.raises(TransportError, match="admission"):
        call()
    assert one.stream.read(2) == b"ab"
    with pytest.raises(TransportError, match="admission"):
        call()
    assert one.stream.read(3) == b"cde"
    two = call()
    one.close()
    two.close()
    call().close()
    assert capacity._inflight == 0


def test_other_pool_and_error_release(bound):
    one = call()
    call("PUT").close()
    one.close()
    with pytest.raises(RuntimeError):
        capacity.send(Request("GET", "https://unused.test"), lambda _: fail())
    call().close()
    assert capacity._inflight == 0


def fail():
    raise RuntimeError("failed transport")


@pytest.mark.parametrize("invalid", ["0", "٠١", "0000000000001", "1025", "+1"])
def test_invalid_limits(bound, monkeypatch, invalid):
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_READS", invalid)
    with pytest.raises(ValueError, match="MAX_READS"):
        capacity.limits()


@pytest.mark.parametrize("status", [301, 403, 503])
def test_error_body_holds_its_slot_and_counts_as_error_once(bound, monkeypatch, status):
    outcomes = []

    def count(name, **kwargs):
        if name == "storage_requests_total":
            outcomes.append(kwargs["labels"]["outcome"])

    monkeypatch.setattr(capacity.measurements, "inc", count)
    request = Request("GET", "https://unused.test/path", timeout=0.03)
    response = capacity.send(request, lambda _: Response(
        status, {"Content-Length": "5"}, stream=io.BytesIO(b"error")))
    assert response.stream.read(1) == b"e"
    with pytest.raises(TransportError, match="admission"):
        call()
    assert response.stream.read() == b"rror"
    response.close()
    response.close()
    assert outcomes == ["server_error" if status >= 500 else "client_error"]
    assert capacity._inflight == 0
    call().close()


@pytest.mark.parametrize("status,expected", [
    (200, "ok"), (304, "conditional"), (404, "not_found"), (412, "conditional"),
    (403, "client_error"), (503, "server_error"),
])
def test_storage_outcomes_and_defaults(monkeypatch, bound, status, expected):
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_READS", "")
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_CONTROL", "3")
    assert capacity.limits()["reads"] == 32 and capacity.limits()["control"] == 3
    events = []
    monkeypatch.setattr(capacity.measurements, "inc", lambda name, **kw: events.append(kw))
    request = Request("HEAD", "https://unused.test/path")
    capacity.send(request, lambda _: Response(status, {})).close()
    assert [e["labels"]["outcome"] for e in events] == [expected]


def test_real_pooled_transport_honours_permits_and_explicit_lease_reserve(bound, monkeypatch):
    from trailgrep.aws import pool
    calls = []
    def transport(request):
        calls.append(request.method)
        return Response(200, {"Content-Length": "1"}, stream=io.BytesIO(b"x"))
    monkeypatch.setattr(pool._POOL, "send", transport)
    req = Request("GET", "https://unused.test/object", timeout=0.05)
    one = pool.pooled_transport(req)
    try:
        with pytest.raises(TransportError, match="admission"):
            pool.pooled_transport(req)
        with capacity.control_requests():
            pool.pooled_transport(req).close()
        assert calls == ["GET", "GET"]
        with pytest.raises(TransportError, match="admission"):
            pool.pooled_transport(req)
    finally:
        one.close()
    assert capacity._inflight == 0


def test_renewer_uses_reserved_capacity_while_writes_are_full(bound, monkeypatch):
    from trailgrep.objstore.lease import Renewer

    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_WRITES", "1")
    reports = []

    class Lease:
        seconds = 3
        valid_until = 3

        def clock(self):
            return 1

        def renew(self):
            call("PUT").close()
            return True

    keeper = Renewer(Lease(), reports.append)
    steps = iter((False, True))
    monkeypatch.setattr(keeper._done, "wait", lambda timeout: next(steps))
    held = call("PUT")
    try:
        with pytest.raises(TransportError, match="admission"):
            call("PUT")
        keeper._run()
        assert reports == ["lease_renewals_total"]
        with pytest.raises(TransportError, match="admission"):
            call("PUT")
    finally:
        held.close()
    assert capacity._inflight == 0


def test_read_failure_and_early_close_release_once(bound, monkeypatch):
    class Broken(io.BytesIO):
        def read(self, size=-1):
            raise OSError("broken")
    outcomes = []
    monkeypatch.setattr(capacity.measurements, "inc",
                        lambda name, labels: outcomes.append(labels["outcome"]))
    first = capacity.send(Request("GET", "https://unused.test/path"),
                          lambda _: Response(200, {}, stream=Broken()))
    with pytest.raises(OSError):
        first.stream.read()
    assert capacity._inflight == 0
    first.close()
    second = call()
    second.stream.read(1)
    second.close()
    second.close()
    third = call()
    assert third.stream.read() == b"abcde"
    # Response.close() suppresses OS errors. A repeat read must also be safe
    # after EOF, before close and without a second permit release.
    assert third.stream.read() == b""
    third.close()
    assert outcomes == ["error", "aborted", "ok"] and capacity._inflight == 0


def test_fifo_waiters_cannot_be_overtaken(bound):
    import time
    import threading
    gate = capacity._queues["reads"]
    order = []
    def acquire(number):
        release = capacity._take("reads", time.monotonic() + 4)
        order.append(number)
        release()
    held = call()
    workers = [threading.Thread(target=acquire, args=(i,)) for i in range(4)]
    try:
        for i, worker in enumerate(workers, 1):
            worker.start()
            until = time.monotonic() + 1
            while len(gate.waiters) < i and time.monotonic() < until:
                time.sleep(0.005)
            assert len(gate.waiters) == i
    finally:
        held.close()
    for worker in workers:
        worker.join(5)
    assert order == list(range(4))


def test_short_body_releases_once_and_reports_the_truncation(bound, monkeypatch):
    from trailgrep import measurements

    monkeypatch.setattr(measurements, "_events", {})
    before = {name: values for name, _, values in measurements.snapshot("reader")}
    assert before["storage_rejected_total"][()] == 0
    response = capacity.send(Request("GET", "https://unused.test/path"),
                             lambda _: Response(200, {"Content-Length": "9"},
                                                stream=io.BytesIO(b"short")))
    with pytest.raises(TransportError, match="admission"):
        call()
    assert response.stream.read() == b"short"
    response.close()
    after = {name: values for name, _, values in measurements.snapshot("reader")}
    assert after["storage_rejected_total"][()] == 1
    assert after["storage_requests_total"] == {(("operation", "get"), ("outcome", "error")): 1}
    assert after["storage_inflight"][()] == 0


def _read_in_process(folder, pipe):
    import time
    capacity._folder = lambda: folder
    release = capacity._take("reads", time.monotonic() + 5)
    try:
        pipe.send("holding")
        assert pipe.poll(5)
        pipe.recv()
    finally:
        release()
        pipe.close()


@pytest.mark.skipif(capacity.fcntl is None, reason="POSIX cross-process permits")
def test_cross_process_contention_and_handoff(bound, tmp_path, monkeypatch):
    import multiprocessing
    from concurrent.futures import ThreadPoolExecutor
    import time

    monkeypatch.setattr(capacity, "_folder", lambda: str(tmp_path))
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=_read_in_process, args=(str(tmp_path), child))
    proc.start()
    child.close()
    try:
        assert parent.poll(10) and parent.recv() == "holding"
        with pytest.raises(TransportError, match="admission"):
            call()
        with ThreadPoolExecutor(max_workers=2) as executor:
            def acquire():
                release = capacity._take("reads", time.monotonic() + 4)
                release()
            peers = [executor.submit(acquire) for _ in range(2)]
            parent.send("release")
            for peer in peers:
                peer.result(timeout=5)
        proc.join(5)
        assert proc.exitcode == 0
    finally:
        parent.close()
        if proc.is_alive():
            proc.terminate()
        proc.join(5)
        proc.close()


def test_cancelling_the_head_wakes_its_successor_without_a_local_release(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    import time
    from trailgrep import searchguard

    queue = capacity._Queue()
    monkeypatch.setitem(capacity._queues, "reads", queue)
    monkeypatch.setattr(capacity, "fcntl", None)
    cancelled = threading.Event()
    attempted = threading.Event()

    def attempt(pool):
        if not cancelled.is_set():
            attempted.set()
            return None
        return lambda: None

    monkeypatch.setattr(queue, "attempt", attempt)

    def wait_first():
        with searchguard.budget(5, cancelled.is_set), pytest.raises(searchguard.SearchCancelled):
            capacity._take("reads", time.monotonic() + 5)

    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(wait_first)
        assert attempted.wait(2)
        second = workers.submit(capacity._take, "reads", time.monotonic() + 4)
        until = time.monotonic() + 2
        while len(queue.waiters) != 2 and time.monotonic() < until:
            time.sleep(.005)
        assert len(queue.waiters) == 2
        cancelled.set()
        first.result(timeout=2)
        release = second.result(timeout=2)
        release()
    assert not queue.waiters


def _waits_of_a_starved_head(monkeypatch, held, seconds=0.5):
    """The waits of the head of the queue when it never gets a permit, on a clock
    that only those waits move. `held`: the permits this process holds itself."""
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_READS", "64")
    capacity.limits.cache_clear()
    queue = capacity._Queue()
    queue.held.update(held)
    monkeypatch.setitem(capacity._queues, "reads", queue)
    monkeypatch.setattr(queue, "attempt", lambda pool: None)
    clock, waits = [100.0], []

    class Recording(threading.Condition):
        def wait(self, timeout=None):
            waits.append(round(timeout, 6))
            clock[0] += timeout
            return False

    monkeypatch.setattr(capacity, "threading", SimpleNamespace(Condition=Recording))
    monkeypatch.setattr(capacity, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    with pytest.raises(TransportError, match="admission"):
        capacity._take("reads", clock[0] + seconds)
    return waits


@pytest.mark.skipif(capacity.fcntl is None, reason="permits of other processes need fcntl")
def test_a_starved_head_probes_quickly_a_bounded_number_of_times_and_then_backs_off(
        bound, monkeypatch):
    """Another process holds the permits and cannot wake this one. The head looks
    again every millisecond, eight times for 64 permits, and then backs off to 20
    milliseconds: a slow store must not be probed a thousand times a second."""
    waits = _waits_of_a_starved_head(monkeypatch, ())
    assert waits[:12] == [0.001] * 8 + [0.006, 0.012, 0.02, 0.02]
    assert waits.count(0.001) == 8 and max(waits) <= 0.02


@pytest.mark.skipif(capacity.fcntl is None, reason="permits of other processes need fcntl")
def test_with_a_holder_in_this_process_the_head_backs_off_without_quick_probes(
        bound, monkeypatch):
    """A permit held here is given back here, and that wakes the head at once."""
    waits = _waits_of_a_starved_head(monkeypatch, {0})
    assert waits[:4] == [0.006, 0.012, 0.02, 0.02]


@pytest.mark.skipif(capacity.fcntl is None, reason="permits of other processes need fcntl")
def test_the_head_does_not_probe_while_this_process_holds_every_permit(bound, monkeypatch):
    """No other process can free one: the head sleeps until its time is up."""
    assert _waits_of_a_starved_head(monkeypatch, set(range(64))) == [0.5]
