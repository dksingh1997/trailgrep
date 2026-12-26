"""Fakes shared by the collector tests. Nothing here opens a network connection."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.collect.errors import TransportError
from trailgrep.collect.transport import Response

# 2026-12-20T12:00:00Z
NOW = 1797768000.0


class FakeTransport:
    """Answers requests from a queue, in order, and records every request it was sent."""

    def __init__(self):
        self.requests = []
        self.queue = []

    def add(self, status=200, body=None, headers=None, raw=None):
        """Queue a response. `body` is encoded as JSON; `raw` is sent as bytes."""
        if raw is None:
            raw = b"" if body is None else json.dumps(body).encode("utf-8")
        lowered = {name.lower(): str(value) for name, value in (headers or {}).items()}
        self.queue.append(Response(status, lowered, raw))
        return self

    def fail(self, message="connection reset"):
        """Queue a network failure."""
        self.queue.append(TransportError(message))
        return self

    def __call__(self, request):
        self.requests.append(request)
        if not self.queue:
            raise AssertionError("unexpected request: %s %s" % (request.method, request.url))
        answer = self.queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def query(self, index=-1):
        """The query parameters of a recorded request, as a flat dict."""
        parsed = parse_qs(urlsplit(self.requests[index].url).query, keep_blank_values=True)
        return {name: values[0] for name, values in parsed.items()}

    def path(self, index=-1):
        return urlsplit(self.requests[index].url).path

    def json(self, index=-1):
        """The JSON body of a recorded request."""
        return json.loads(self.requests[index].body.decode("utf-8"))


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def transport():
    return FakeTransport()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sleeps():
    """The pauses a collector asked for, in seconds."""
    return []


@pytest.fixture
def build(transport, clock, sleeps):
    """Create a collector wired to the fake transport, clock and sleep."""

    def make(collector_class, config, **kwargs):
        return collector_class(config, transport=transport, clock=clock, sleep=sleeps.append,
                               **kwargs)

    return make


@pytest.fixture
def roundtrip():
    """Pass a cursor through JSON, as a store would between polls."""

    def through_json(cursor):
        return json.loads(json.dumps(cursor))

    return through_json
