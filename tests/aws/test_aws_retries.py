"""How often a request to a bucket is sent and how long the client waits: the settings.

Until 28 December 2026 the numbers were constants of the S3 client. A replay with the
store down for five seconds failed calls, because the waits of five attempts add up to
between 3.75 and 7.5 seconds. They are read from the environment now. No network.
"""

import io

import pytest
from fakes_aws import KEYS, Clock, FakeS3, Sleeps, error, timeout

from trailgrep.aws import retries, s3
from trailgrep.aws.http import Response, TransportError
from trailgrep.aws.retries import Retries
from trailgrep.aws.s3 import IncompleteBody, S3Client, S3Error, StreamingBody

HOME = {"HOME": "/nonexistent"}


def make(environ=None, server=None, rand=1.0, **options):
    server = server or FakeS3(region="us-east-1")
    sleeps = Sleeps()
    options.setdefault("region", "us-east-1")
    options.setdefault("credentials", KEYS)
    client = S3Client(transport=server, sleep=sleeps, clock=Clock(), rand=lambda: rand,
                      environ=dict(HOME, **(environ or {})), **options)
    return client, server, sleeps


# -- the numbers -------------------------------------------------------------------------


def test_nothing_set_gives_the_numbers_that_were_in_the_code():
    assert Retries() == (5, 0.5, 20.0, 60.0, 3)
    assert retries.settings({}) == Retries()
    assert (s3.MAX_ATTEMPTS, s3.BACKOFF_BASE, s3.BACKOFF_CAP, s3.BODY_RESUMES) == (
        5, 0.5, 20.0, 3)
    client, _, _ = make()
    assert client.retries == Retries()
    assert (client.max_attempts, client.timeout) == (5, 60.0)


def test_the_five_settings_are_read_from_the_environment():
    found = retries.settings({
        "TRAILGREP_BUCKET_ATTEMPTS": "8", "TRAILGREP_BUCKET_RETRY_SECONDS": "0.25",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "45", "TRAILGREP_BUCKET_REQUEST_SECONDS": "15",
        "TRAILGREP_BUCKET_BODY_RESUMES": "6"})
    assert found == Retries(8, 0.25, 45.0, 15.0, 6)
    assert (found.attempts, found.retry_seconds, found.retry_max_seconds,
            found.request_seconds, found.body_resumes) == (8, 0.25, 45.0, 15.0, 6)
    assert retries.settings({" unrelated ": "1", "TRAILGREP_BUCKET_ATTEMPTS": " 7 "}) == (
        Retries(attempts=7))


def test_the_names_of_the_settings():
    assert (retries.ATTEMPTS_VARIABLE, retries.RETRY_SECONDS_VARIABLE,
            retries.RETRY_MAX_SECONDS_VARIABLE, retries.REQUEST_SECONDS_VARIABLE,
            retries.BODY_RESUMES_VARIABLE) == (
        "TRAILGREP_BUCKET_ATTEMPTS", "TRAILGREP_BUCKET_RETRY_SECONDS",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS", "TRAILGREP_BUCKET_REQUEST_SECONDS",
        "TRAILGREP_BUCKET_BODY_RESUMES")


@pytest.mark.parametrize("name, field, default", [
    ("TRAILGREP_BUCKET_ATTEMPTS", "attempts", 5),
    ("TRAILGREP_BUCKET_RETRY_SECONDS", "retry_seconds", 0.5),
    ("TRAILGREP_BUCKET_RETRY_MAX_SECONDS", "retry_max_seconds", 20.0),
    ("TRAILGREP_BUCKET_REQUEST_SECONDS", "request_seconds", 60.0),
    ("TRAILGREP_BUCKET_BODY_RESUMES", "body_resumes", 3),
])
@pytest.mark.parametrize("text", ["", "   ", "five", "1e", "nan", "NaN", "0x10", "1,5", "--2"])
def test_what_is_not_a_number_counts_as_the_default(name, field, default, text):
    assert getattr(retries.settings({name: text}), field) == default


@pytest.mark.parametrize("name, field, low, least, high, most", [
    ("TRAILGREP_BUCKET_ATTEMPTS", "attempts", "0", 1, "21", 20),
    ("TRAILGREP_BUCKET_ATTEMPTS", "attempts", "-3", 1, "1000000", 20),
    ("TRAILGREP_BUCKET_RETRY_SECONDS", "retry_seconds", "0", 0.01, "61", 60.0),
    ("TRAILGREP_BUCKET_RETRY_SECONDS", "retry_seconds", "-1", 0.01, "inf", 60.0),
    ("TRAILGREP_BUCKET_RETRY_MAX_SECONDS", "retry_max_seconds", "0", 0.01, "601", 600.0),
    ("TRAILGREP_BUCKET_RETRY_MAX_SECONDS", "retry_max_seconds", "-inf", 0.01, "1e9", 600.0),
    ("TRAILGREP_BUCKET_REQUEST_SECONDS", "request_seconds", "0.5", 1.0, "3601", 3600.0),
    ("TRAILGREP_BUCKET_REQUEST_SECONDS", "request_seconds", "-60", 1.0, "inf", 3600.0),
    ("TRAILGREP_BUCKET_BODY_RESUMES", "body_resumes", "-1", 0, "21", 20),
])
def test_a_number_outside_its_range_counts_as_the_nearest_end(name, field, low, least, high,
                                                             most):
    assert getattr(retries.settings({name: low}), field) == least
    assert getattr(retries.settings({name: high}), field) == most
    assert (least, most) == {
        "attempts": (retries.LEAST_ATTEMPTS, retries.MOST_ATTEMPTS),
        "retry_seconds": (retries.LEAST_RETRY_SECONDS, retries.MOST_RETRY_SECONDS),
        "retry_max_seconds": (retries.LEAST_RETRY_MAX_SECONDS,
                              retries.MOST_RETRY_MAX_SECONDS),
        "request_seconds": (retries.LEAST_REQUEST_SECONDS, retries.MOST_REQUEST_SECONDS),
        "body_resumes": (0, retries.MOST_BODY_RESUMES)}[field]


def test_the_ends_of_the_ranges_are_taken_as_they_are():
    assert retries.settings({
        "TRAILGREP_BUCKET_ATTEMPTS": "1", "TRAILGREP_BUCKET_RETRY_SECONDS": "0.01",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "0.01", "TRAILGREP_BUCKET_REQUEST_SECONDS": "1",
        "TRAILGREP_BUCKET_BODY_RESUMES": "0"}) == Retries(1, 0.01, 0.01, 1.0, 0)
    assert retries.settings({
        "TRAILGREP_BUCKET_ATTEMPTS": "20", "TRAILGREP_BUCKET_RETRY_SECONDS": "60",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "600",
        "TRAILGREP_BUCKET_REQUEST_SECONDS": "3600",
        "TRAILGREP_BUCKET_BODY_RESUMES": "20"}) == Retries(20, 60.0, 600.0, 3600.0, 20)


def test_the_environment_of_the_process_is_read_when_none_is_given(monkeypatch):
    for name in (retries.ATTEMPTS_VARIABLE, retries.RETRY_SECONDS_VARIABLE,
                 retries.RETRY_MAX_SECONDS_VARIABLE, retries.REQUEST_SECONDS_VARIABLE,
                 retries.BODY_RESUMES_VARIABLE):
        monkeypatch.delenv(name, raising=False)
    assert retries.settings() == Retries()
    monkeypatch.setenv("TRAILGREP_BUCKET_ATTEMPTS", "9")
    monkeypatch.setenv("TRAILGREP_BUCKET_REQUEST_SECONDS", "12.5")
    assert retries.settings() == Retries(attempts=9, request_seconds=12.5)
    client = S3Client(region="us-east-1", credentials=KEYS, transport=FakeS3())
    assert (client.max_attempts, client.timeout) == (9, 12.5)


# -- the waits ---------------------------------------------------------------------------


def test_each_wait_is_twice_the_one_before_up_to_the_longest():
    plain = Retries()
    assert [plain.longest(retry) for retry in range(8)] == [
        0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 20.0, 20.0]
    quick = Retries(retry_seconds=0.1, retry_max_seconds=1.0)
    assert [quick.longest(retry) for retry in range(6)] == pytest.approx(
        [0.1, 0.2, 0.4, 0.8, 1.0, 1.0])
    # A longest wait below the first one: every wait is the longest.
    flat = Retries(retry_seconds=5.0, retry_max_seconds=2.0)
    assert [flat.longest(retry) for retry in range(3)] == [2.0, 2.0, 2.0]
    # Many attempts do not make a number too large to handle.
    assert Retries(retry_seconds=60.0, retry_max_seconds=600.0).longest(5000) == 600.0


@pytest.mark.parametrize("rand, share", [(0.0, 0.5), (0.5, 0.75), (0.999999, 0.9999995),
                                         (1.0, 1.0)])
def test_a_wait_is_drawn_between_half_of_the_longest_and_the_whole(rand, share):
    for found in (Retries(), Retries(8, 0.25, 45.0, 15.0, 6)):
        for retry in range(9):
            assert found.delay(retry, rand) == pytest.approx(found.longest(retry) * share)


@pytest.mark.parametrize("attempts, least, most", [
    (1, 0.0, 0.0), (2, 0.25, 0.5), (3, 0.75, 1.5), (4, 1.75, 3.5), (5, 3.75, 7.5),
    (6, 7.75, 15.5), (7, 15.75, 31.5), (8, 25.75, 51.5), (9, 35.75, 71.5), (10, 45.75, 91.5),
    (20, 145.75, 291.5),
])
def test_what_the_waits_of_a_call_add_up_to(attempts, least, most):
    """The table of `docs/site/operations/chunk-engine.md`, and the 3.75 to 7.5 seconds
    of five attempts that the replay with a store down for five seconds ran out of."""
    assert Retries(attempts=attempts).span() == (least, most)


def test_the_span_follows_the_other_two_numbers_as_well():
    assert Retries(4, 2.0, 5.0).span() == (5.5, 11.0)       # 2 + 4 + 5
    assert Retries(6, 1.0, 600.0).span() == (15.5, 31.0)    # 1 + 2 + 4 + 8 + 16


@pytest.mark.parametrize("header, expected", [
    ("7", 7.0), ("1", 3.0), ("0", 3.0), ("-5", 3.0), ("19.5", 19.5), ("20", 20.0),
    ("120", 20.0), ("inf", 20.0), ("1e9", 20.0),
    ("", 3.0), (None, 3.0), ("soon", 3.0), ("nan", 3.0),
    ("Wed, 21 Oct 2026 07:28:00 GMT", 3.0),
])
def test_what_is_taken_from_a_retry_after(header, expected):
    assert Retries().asked(3.0, header) == expected


def test_the_longest_wait_bounds_what_is_taken_from_a_retry_after():
    assert Retries(retry_max_seconds=90.0).asked(3.0, "120") == 90.0
    assert Retries(retry_max_seconds=90.0).asked(3.0, "60") == 60.0
    # The wait of the client itself is never shortened by it.
    assert Retries(retry_max_seconds=1.0).asked(3.0, "120") == 3.0


# -- the S3 client -----------------------------------------------------------------------


def test_the_client_sends_a_request_as_often_as_the_setting_says():
    client, server, sleeps = make({"TRAILGREP_BUCKET_ATTEMPTS": "8"})
    server.failures += [error(503, "SlowDown", "Please reduce your request rate.")] * 8
    with pytest.raises(S3Error) as caught:
        client.list_objects_v2(Bucket="my-bucket")
    assert caught.value.code == "SlowDown"
    assert len(server.requests) == 8
    assert sleeps == [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 20.0]
    assert sum(sleeps) == client.retries.span()[1]


def test_one_attempt_never_waits_and_never_sends_again():
    client, server, sleeps = make({"TRAILGREP_BUCKET_ATTEMPTS": "1"})
    server.objects[("my-bucket", "k")] = b"data"
    server.failures.append(timeout())
    with pytest.raises(TransportError, match="timed out"):
        client.get_object(Bucket="my-bucket", Key="k")
    assert len(server.requests) == 1 and sleeps == []
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"


def test_the_waits_of_the_client_follow_the_settings():
    client, server, sleeps = make({
        "TRAILGREP_BUCKET_ATTEMPTS": "7", "TRAILGREP_BUCKET_RETRY_SECONDS": "0.1",
        "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "1"})
    server.objects[("my-bucket", "k")] = b"data"
    server.failures += [timeout()] * 6
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"
    assert sleeps == pytest.approx([0.1, 0.2, 0.4, 0.8, 1.0, 1.0])
    assert len(server.requests) == 7


def test_the_shortest_draw_waits_half_as_long():
    client, server, sleeps = make({"TRAILGREP_BUCKET_ATTEMPTS": "6"}, rand=0.0)
    server.objects[("my-bucket", "k")] = b"data"
    server.failures += [timeout()] * 5
    assert client.get_object(Bucket="my-bucket", Key="k")["Body"].read() == b"data"
    assert sleeps == [0.25, 0.5, 1.0, 2.0, 4.0]
    assert sum(sleeps) == client.retries.span()[0]


@pytest.mark.parametrize("method", ["get", "put", "head", "list", "delete"])
def test_a_store_that_is_away_for_six_attempts(method):
    """What the setting is for. With the five attempts of before the call fails; with
    eight it waits and is answered. A write is sent whole again, from its start."""
    def call(client):
        if method == "get":
            return client.get_object(Bucket="my-bucket", Key="k")["Body"].read()
        if method == "put":
            return client.put_object(Bucket="my-bucket", Key="new",
                                     Body=io.BytesIO(b"stream body"))
        if method == "head":
            return client.head_object(Bucket="my-bucket", Key="k")["ContentLength"]
        if method == "list":
            return [entry["Key"] for entry in
                    client.list_objects_v2(Bucket="my-bucket").get("Contents", [])]
        return client.delete_object(Bucket="my-bucket", Key="k")

    away = [TransportError("GET https://my-bucket.s3.us-east-1.amazonaws.com/k failed: "
                           "[Errno 111] Connection refused")] * 6
    client, server, sleeps = make()
    server.objects[("my-bucket", "k")] = b"data"
    server.failures += away
    with pytest.raises(TransportError, match="Connection refused"):
        call(client)
    assert len(server.requests) == 5 and sleeps == [0.5, 1.0, 2.0, 4.0]
    assert ("my-bucket", "new") not in server.objects

    client, server, sleeps = make({"TRAILGREP_BUCKET_ATTEMPTS": "8"})
    server.objects[("my-bucket", "k")] = b"data"
    server.failures += away
    answer = call(client)
    assert len(server.requests) == 7 and sleeps == [0.5, 1.0, 2.0, 4.0, 8.0, 16.0]
    if method == "get":
        assert answer == b"data"
    elif method == "put":
        assert server.objects[("my-bucket", "new")] == b"stream body"
    elif method == "head":
        assert answer == 4
    elif method == "list":
        assert answer == ["k"]
    else:
        assert ("my-bucket", "k") not in server.objects


def test_an_error_that_is_not_the_store_being_busy_is_still_not_sent_again():
    client, server, sleeps = make({"TRAILGREP_BUCKET_ATTEMPTS": "12"})
    server.failures.append(error(403, "AccessDenied", "Access Denied"))
    with pytest.raises(S3Error) as caught:
        client.list_objects_v2(Bucket="my-bucket")
    assert caught.value.code == "AccessDenied"
    with pytest.raises(S3Error) as caught:
        client.get_object(Bucket="my-bucket", Key="missing")
    assert caught.value.code == "NoSuchKey"
    assert len(server.requests) == 2 and sleeps == []


def test_one_attempt_may_wait_as_long_as_the_setting_says():
    client, server, _ = make({"TRAILGREP_BUCKET_REQUEST_SECONDS": "7.5"})
    client.put_object(Bucket="my-bucket", Key="k", Body=b"data")
    client.get_object(Bucket="my-bucket", Key="k")["Body"].read()
    assert client.timeout == 7.5
    assert [request.timeout for request in server.requests] == [7.5, 7.5]
    plain, server, _ = make()
    plain.put_object(Bucket="my-bucket", Key="k", Body=b"data")
    assert [request.timeout for request in server.requests] == [60.0]


def test_what_is_given_to_the_client_comes_before_the_environment():
    environ = {"TRAILGREP_BUCKET_ATTEMPTS": "8", "TRAILGREP_BUCKET_REQUEST_SECONDS": "7.5",
               "TRAILGREP_BUCKET_RETRY_SECONDS": "0.1"}
    client, server, sleeps = make(environ, max_attempts=2, timeout=3.0)
    assert (client.max_attempts, client.timeout) == (2, 3.0)
    server.failures += [timeout()] * 2
    with pytest.raises(TransportError):
        client.head_object(Bucket="my-bucket", Key="k")
    assert len(server.requests) == 2 and sleeps == pytest.approx([0.1])
    assert server.requests[0].timeout == 3.0
    # A whole set of numbers given to the client: the environment is not read at all.
    client, server, sleeps = make(environ, retries=Retries(3, 2.0, 3.0, 9.0, 0))
    assert (client.max_attempts, client.timeout, client.retries.body_resumes) == (3, 9.0, 0)
    server.failures += [timeout()] * 3
    with pytest.raises(TransportError):
        client.head_object(Bucket="my-bucket", Key="k")
    assert sleeps == [2.0, 3.0]
    # And the two older arguments come before that set.
    client, _, _ = make(environ, retries=Retries(3, 2.0, 3.0, 9.0, 0), max_attempts=4,
                        timeout=11.0)
    assert (client.max_attempts, client.timeout) == (4, 11.0)
    # Less than one attempt is one attempt, as it was.
    client, _, _ = make(max_attempts=0)
    assert client.max_attempts == 1


def test_a_retry_after_of_the_store_is_followed_up_to_the_longest_wait():
    client, server, sleeps = make()
    server.failures.append(Response(503, {"retry-after": "120"}, b""))
    client.put_object(Bucket="my-bucket", Key="k", Body=b"data")
    assert sleeps == [20.0]
    client, server, sleeps = make({"TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "90"})
    server.failures += [Response(503, {"retry-after": "120"}, b""),
                        Response(503, {"retry-after": "30"}, b""),
                        Response(503, {"retry-after": "nan"}, b""),
                        Response(503, {"retry-after": "later"}, b"")]
    client.put_object(Bucket="my-bucket", Key="k", Body=b"data")
    assert sleeps == [90.0, 30.0, 2.0, 4.0]
    assert server.objects[("my-bucket", "k")] == b"data"


# -- a body that breaks off ----------------------------------------------------------------


class Dropping(io.RawIOBase):
    """A body whose connection closes after `good` bytes."""

    def __init__(self, data, good):
        io.RawIOBase.__init__(self)
        self.data, self.good, self.sent = data, good, 0

    def read(self, size=-1):
        if self.sent >= self.good:
            return b""
        piece = self.data[self.sent:min(self.good, self.sent + (size if size > 0 else self.good))]
        self.sent += len(piece)
        return piece


def breaking(client, server, data, breaks):
    """Queue answers for `k` so that its body breaks off `breaks` times, each time 1000
    bytes further on, and open it."""
    server.objects[("my-bucket", "k")] = data
    etag = client.head_object(Bucket="my-bucket", Key="k")["ETag"]
    for index in range(breaks):
        offset = index * 1000
        if index == 0:
            head = {"content-length": str(len(data)), "etag": etag}
            server.failures.append(Response(200, head, stream=Dropping(data, 1000)))
        else:
            head = {"content-length": str(len(data) - offset), "etag": etag,
                    "content-range": "bytes %d-%d/%d" % (offset, len(data) - 1, len(data))}
            server.failures.append(Response(206, head, stream=Dropping(data[offset:], 1000)))
    return client.get_object(Bucket="my-bucket", Key="k")["Body"]


@pytest.mark.parametrize("resumes, breaks, whole", [
    (None, 3, True), (None, 4, False),      # nothing set: three, as before
    ("0", 0, True), ("0", 1, False),
    ("1", 1, True), ("1", 2, False),
    ("6", 6, True), ("6", 7, False),
])
def test_the_rest_of_a_body_is_asked_for_as_often_as_the_setting_says(resumes, breaks, whole):
    environ = {} if resumes is None else {"TRAILGREP_BUCKET_BODY_RESUMES": resumes}
    client, server, _ = make(environ)
    data = bytes(range(256)) * 40
    body = breaking(client, server, data, breaks)
    before = len(server.requests)
    if whole:
        assert body.read() == data
        assert len(server.requests) - before == breaks
    else:
        with pytest.raises(IncompleteBody, match="object body ended after"):
            body.read()
        assert len(server.requests) - before == client.retries.body_resumes
    ranges = [request.headers["Range"] for request in server.requests[before:]]
    assert ranges == ["bytes=%d-" % (1000 * (index + 1),) for index in range(len(ranges))]


def test_a_body_of_its_own_asks_three_times_unless_told_otherwise():
    """`StreamingBody` is used by the Azure client as well, and by code that opens one
    itself: without the new argument it behaves as it did."""
    def body(resumes=None):
        calls = []

        def reopen(offset):
            calls.append(offset)
            return io.BytesIO(b"")

        if resumes is None:
            return StreamingBody(io.BytesIO(b"abc"), 10, reopen), calls
        return StreamingBody(io.BytesIO(b"abc"), 10, reopen, resumes), calls

    for resumes, expected in ((None, 3), (0, 0), (1, 1), (5, 5), (-2, 0)):
        stream, calls = body(resumes)
        with pytest.raises(IncompleteBody):
            stream.read()
        assert calls == [3] * expected
