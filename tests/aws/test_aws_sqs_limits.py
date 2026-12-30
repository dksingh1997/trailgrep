"""A queue message is text from outside: whoever may send to the queue, or to the topic
that feeds it, decides what it holds. Whatever that is, reading it takes no time worth
the name, has one answer on every Python, and never stops the reader of the queue."""

import json
import time

import pytest
from fakes_aws import Clock

from trailgrep.aws import sqs
from trailgrep.aws.sqs import NotificationError, S3EventSource, S3Object, parse_s3_notification
from trailgrep.core import jsondepth
from trailgrep.streams import decode

MILLION = 1000000
#: The most digits of a size that is read, written out so that the cases can be listed.
SIZE_DIGITS = 18


def notification(size="@size", key="logs/a.json", **more):
    """The text of a notification of one object. `@size` and the members of `more` whose
    value starts with `@` are left as marks for `put` to replace with raw JSON."""
    record = {"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
              "s3": {"bucket": {"name": "amzn-s3-demo-bucket"},
                     "object": {"key": key, "size": size, "eTag": "\"abc\""}}}
    record.update(more)
    return json.dumps({"Records": [record]})


def put(text, **raw):
    for name, value in raw.items():
        mark = json.dumps("@" + name)
        assert text.count(mark) == 1
        text = text.replace(mark, value)
    return text


def spent(call):
    """`(result, processor seconds)` of a call: what the machine does besides is not
    counted, so the figure holds on a machine that is busy."""
    started = time.process_time()
    result = call()
    return result, time.process_time() - started


def nested(levels):
    return "[" * levels + "]" * levels


# -- depth ---------------------------------------------------------------------------------


def test_a_body_nested_deeper_than_the_limit_is_refused_and_one_at_the_limit_is_read():
    # The member is not one the reader looks at. `{"Records": [{"more": [[...]]}]}`: the
    # arrays are inside an object, an array and an object, so they may be three fewer
    # than the limit.
    most = jsondepth.MAX_DEPTH - 3
    at_limit = put(notification(size=5, more="@more"), more=nested(most))
    assert parse_s3_notification(at_limit) == [
        S3Object("amzn-s3-demo-bucket", "logs/a.json", 5, "abc")]
    for levels in (most + 1, 300, 900, 5000, 200000):
        too_deep = put(notification(size=5, more="@more"), more=nested(levels))
        with pytest.raises(NotificationError, match="nested too deep"):
            parse_s3_notification(too_deep)
        # The same through the envelope of a topic, whose message is JSON as text.
        wrapped = json.dumps({"Type": "Notification", "TopicArn": "arn:aws:sns:x",
                              "Message": too_deep})
        with pytest.raises(NotificationError, match="nested too deep"):
            parse_s3_notification(wrapped)


def test_json_value_is_the_decoder_of_a_record_for_one_value():
    json_value = decode.json_value
    assert json_value('{"a": [1, 2.5, "x", null, true]}') == {"a": [1, 2.5, "x", None, True]}
    with pytest.raises(jsondepth.TooDeep):
        json_value(nested(jsondepth.MAX_DEPTH + 1))
    assert json_value(nested(jsondepth.MAX_DEPTH)) is not None
    with pytest.raises(ValueError):
        json_value("{not json")
    assert json_value('{"n": %s, "m": -%s, "k": %s}' % ("7" * 400, "7" * 400, "7" * 300)) == {
        "n": None, "m": None, "k": int("7" * 300)}


# -- numbers -------------------------------------------------------------------------------


@pytest.mark.parametrize("label, text", [
    ("the size, as text", put(notification(), size='"%s"' % ("7" * MILLION))),
    ("the size, as a number", put(notification(), size="7" * MILLION)),
    ("a member that is not read", put(notification(size=5, more="@more"), more="7" * MILLION)),
])
def test_a_million_digits_in_a_message_are_not_read(label, text):
    # A message may be a mebibyte. `int()` of a million digits takes more than three
    # seconds on Python 3.9, and the reader holds its lock for as long.
    found, seconds = spent(lambda: parse_s3_notification(text))
    # The time first: when the digits were read, saying what was found takes minutes.
    assert seconds < 1.0, "%s took %.2f s of processor time" % (label, seconds)
    assert found == [S3Object("amzn-s3-demo-bucket", "logs/a.json",
                              5 if "not read" in label else None, "abc")]


@pytest.mark.parametrize("raw, size", [
    ("1024", 1024), ('"1024"', 1024), ('" 77 "', 77), ("1024.0", 1024), ("0", 0),
    ("9" * SIZE_DIGITS, int("9" * SIZE_DIGITS)),
    ('"%s"' % ("9" * SIZE_DIGITS), int("9" * SIZE_DIGITS)),
    # No object has these sizes, so they are no size.
    ("1e999", None), ("-1e999", None), ("Infinity", None), ("-Infinity", None), ("NaN", None),
    ("1e30", None), ("-1", None), ('"-1"', None), ("-0.5", None),
    ("7" * (SIZE_DIGITS + 1), None), ('"%s"' % ("7" * (SIZE_DIGITS + 1)), None),
    ("7" * 400, None), ('"%s"' % ("7" * 400), None), ('"1_000"', None), ('"0x10"', None),
    ('"\u0663\u0664"', None), ('"12abc"', None), ('""', None),
    ("true", None), ("null", None), ("[1]", None), ('{"bytes": 1}', None),
])
def test_the_size_of_an_object_is_a_count_of_bytes_or_nothing(raw, size):
    assert parse_s3_notification(put(notification(), size=raw)) == [
        S3Object("amzn-s3-demo-bucket", "logs/a.json", size, "abc")]
    through_eventbridge = put(json.dumps({
        "source": "aws.s3", "detail-type": "Object Created",
        "detail": {"bucket": {"name": "b"}, "object": {"key": "k", "size": "@size"}}}), size=raw)
    assert parse_s3_notification(through_eventbridge) == [S3Object("b", "k", size, "")]


def test_the_digits_of_a_size_are_those_of_the_cases_above():
    assert sqs.MOST_SIZE_DIGITS == SIZE_DIGITS


# -- shape ---------------------------------------------------------------------------------


def _record(s3):
    return json.dumps({"Records": [{"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
                                    "s3": s3}]})


def _event(detail):
    return json.dumps({"source": "aws.s3", "detail-type": "Object Created", "detail": detail})


@pytest.mark.parametrize("body", [
    _record("text"), _record(["bucket", "object"]), _record(5), _record(None),
    _record({"bucket": "text", "object": {"key": "k"}}),
    _record({"bucket": ["name"], "object": {"key": "k"}}),
    _record({"bucket": {"name": "b"}, "object": "text"}),
    _record({"bucket": {"name": "b"}, "object": ["key"]}),
    _record({"bucket": {"name": "b"}, "object": {"key": 5}}),
    _record({"bucket": {"name": "b"}, "object": {"key": ["k"]}}),
    _record({"bucket": {"name": "b"}, "object": {"key": {"k": 1}}}),
    _record({"bucket": {"name": 5}, "object": {"key": "k"}}),
    _record({"bucket": {"name": ["b"]}, "object": {"key": "k"}}),
    _record({"bucket": {"name": {"b": 1}}, "object": {"key": "k"}}),
    _event({"bucket": "text", "object": {"key": "k"}}),
    _event({"bucket": {"name": "b"}, "object": "text"}),
    _event({"bucket": {"name": "b"}, "object": ["key"]}),
    _event({"bucket": {"name": ["b"]}, "object": {"key": "k"}}),
    _event({"bucket": {"name": "b"}, "object": {"key": ["k"]}}),
])
def test_a_message_in_another_shape_is_refused_as_one(body):
    with pytest.raises(NotificationError, match="without a bucket or key"):
        parse_s3_notification(body)


def test_an_etag_or_an_event_name_that_is_not_text_is_left_out():
    odd = json.dumps({"Records": [
        {"eventSource": "aws:s3", "eventName": ["ObjectCreated:Put"],
         "s3": {"bucket": {"name": "b"}, "object": {"key": "skipped"}}},
        {"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
         "s3": {"bucket": {"name": "b"}, "object": {"key": "kept", "eTag": ["e"]}}}]})
    assert parse_s3_notification(odd) == [S3Object("b", "kept", None, "")]


# -- the reader of the queue ---------------------------------------------------------------


class Queue(object):
    """An SQS client that hands out the given bodies once."""

    def __init__(self, bodies):
        self.bodies = list(bodies)
        self.deleted = []

    def receive_message(self, max_messages=10, wait_seconds=0, visibility_timeout=None):
        bodies, self.bodies = self.bodies, []
        return [{"MessageId": "msg-%d" % number, "ReceiptHandle": "receipt-%d" % number,
                 "Body": body} for number, body in enumerate(bodies)]

    def delete_message_batch(self, receipt_handles):
        self.deleted.extend(receipt_handles)
        return []

    def change_message_visibility(self, receipt_handle, timeout):
        pass


def test_no_message_stops_the_poll_it_arrives_in(caplog):
    bodies = [
        notification(size=1, key="first"),
        put(notification(key="size-is-infinite"), size="1e999"),
        _record("text"),
        put(notification(size=5, key="deep", more="@more"), more=nested(900)),
        _record({"bucket": {"name": "b"}, "object": ["key"]}),
        put(notification(key="size-is-long"), size='"%s"' % ("7" * 5000)),
        notification(size=2, key="last"),
    ]
    queue = Queue(bodies)
    source = S3EventSource(queue, wait_seconds=0, clock=Clock())
    events = source.poll()
    assert [(event.key, event.size) for event in events] == [
        ("first", 1), ("size-is-infinite", None), ("size-is-long", None), ("last", 2)]
    assert source.unparseable == 3 and source.in_flight == 4
    for number in (2, 3, 4):
        assert "msg-%d" % number in caplog.text
    for event in events:
        source.ack(event)
    source.close()
    # Those that are no notification stay on the queue, for its dead-letter queue.
    assert sorted(queue.deleted) == ["receipt-0", "receipt-1", "receipt-5", "receipt-6"]
