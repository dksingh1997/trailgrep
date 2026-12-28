import io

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


def test_invalid_limits(bound, monkeypatch):
    monkeypatch.setenv("TRAILGREP_STORAGE_MAX_READS", "0")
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
    assert outcomes == ["error"]
    assert capacity._inflight == 0
    call().close()
