"""Amazon SQS, and the S3 event notifications that arrive through it.

`SqsClient` covers the three calls Trailgrep needs. `parse_s3_notification` reads an S3
event notification in each of the shapes it can arrive in. `S3EventSource` joins the two:
it hands out the objects named in queue messages and deletes a message only after every
object in it was confirmed as ingested, so a crash never loses an object (at-least-once;
the same object can be announced twice).
"""

from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional
from urllib.parse import unquote_plus, urlsplit

from trailgrep.streams.decode import json_value

from .jsonapi import AwsApiError, JsonClient

log = logging.getLogger("trailgrep.aws.sqs")

_QUEUE_HOST = re.compile(r"^sqs\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?$")
_LEGACY_HOST = re.compile(r"^([a-z0-9-]+)\.queue\.amazonaws\.com(\.cn)?$")
MAX_BATCH = 10
MAX_DEPTH = 4  # how many envelopes (SNS inside SNS ...) are unwrapped
#: A size is read when it has no more digits than this. The largest object S3 keeps has
#: fourteen digits of bytes. Reading very many digits takes long: a million of them, which
#: fit in one message, take seconds.
MOST_SIZE_DIGITS = 18
_SIZE = re.compile(r"[0-9]{1,%d}\Z" % MOST_SIZE_DIGITS)


def queue_region(queue_url: str) -> Optional[str]:
    """The region in an SQS queue URL, or None when the host does not name one."""
    host = urlsplit(queue_url).hostname or ""
    for pattern in (_QUEUE_HOST, _LEGACY_HOST):
        found = pattern.match(host)
        if found:
            return found.group(1)
    return "us-east-1" if host == "queue.amazonaws.com" else None


class SqsClient(object):
    """One SQS queue.

    queue_url: for example `https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-s3`.
    region: taken from the queue URL when omitted. Other arguments as for `JsonClient`.
    """

    def __init__(self, queue_url: str, region: Optional[str] = None, **options: Any):
        parts = urlsplit(queue_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("an SQS queue URL must be an http or https URL")
        self.queue_url = queue_url
        region = region or queue_region(queue_url)
        if queue_region(queue_url) is None:  # an emulator or a private endpoint
            options.setdefault("endpoint", "%s://%s" % (parts.scheme, parts.netloc))
        self._api = JsonClient("sqs", "AmazonSQS", "1.0", region=region, **options)

    def __repr__(self) -> str:
        return "SqsClient(%r)" % (self.queue_url,)

    def receive_message(self, max_messages: int = MAX_BATCH, wait_seconds: int = 20,
                        visibility_timeout: Optional[int] = None) -> List[Dict[str, Any]]:
        """Receive up to `max_messages` (1 to 10) messages.

        wait_seconds: long polling; the call returns as soon as a message is there, or
            empty after this many seconds (0 to 20).
        visibility_timeout: seconds the messages stay hidden from other receivers.
        Each message has `MessageId`, `ReceiptHandle`, `Body` and `Attributes`.
        """
        payload: Dict[str, Any] = {
            "QueueUrl": self.queue_url,
            "MaxNumberOfMessages": max(1, min(MAX_BATCH, int(max_messages))),
            "WaitTimeSeconds": max(0, min(20, int(wait_seconds))),
            "MessageSystemAttributeNames": ["ApproximateReceiveCount", "SentTimestamp"],
        }
        if visibility_timeout is not None:
            payload["VisibilityTimeout"] = int(visibility_timeout)
        # The HTTP timeout must outlast the long poll.
        reply = self._api.call("ReceiveMessage", payload,
                               timeout=payload["WaitTimeSeconds"] + 15.0)
        return list(reply.get("Messages") or [])

    def delete_message_batch(self, receipt_handles: List[str]) -> List[Dict[str, Any]]:
        """Delete messages by receipt handle, ten per call. Returns the entries that failed,
        each with `ReceiptHandle`, `Code` and `Message`."""
        failed: List[Dict[str, Any]] = []
        for start in range(0, len(receipt_handles), MAX_BATCH):
            chunk = receipt_handles[start:start + MAX_BATCH]
            entries = [{"Id": str(i), "ReceiptHandle": handle} for i, handle in enumerate(chunk)]
            reply = self._api.call("DeleteMessageBatch",
                                   {"QueueUrl": self.queue_url, "Entries": entries})
            for item in reply.get("Failed") or []:
                try:
                    handle = chunk[int(item.get("Id"))]
                except (TypeError, ValueError, IndexError):
                    continue
                failed.append({"ReceiptHandle": handle, "Code": item.get("Code"),
                               "Message": item.get("Message")})
        return failed

    def change_message_visibility(self, receipt_handle: str, timeout: int) -> None:
        """Hide a received message for `timeout` more seconds, counted from now."""
        self._api.call("ChangeMessageVisibility", {
            "QueueUrl": self.queue_url, "ReceiptHandle": receipt_handle,
            "VisibilityTimeout": int(timeout)})


class S3Object(NamedTuple):
    """One object named by a notification."""

    bucket: str
    key: str
    size: Optional[int]
    etag: str


class NotificationError(ValueError):
    """A message body is not an S3 event notification in any known shape."""


def _size(value: Any) -> Optional[int]:
    """The size of an object in bytes as a notification gives it: a whole number, or
    its digits as text. None for anything else, and for a number that no object has
    (below zero, or of more than `MOST_SIZE_DIGITS` digits). The size only shares the
    work out; the object is read whatever the message says of it."""
    kind = type(value)
    if kind is str:
        text = value.strip()
        value = int(text) if _SIZE.match(text) else None
    elif kind is float:
        # Not `int()` first: of infinity it is an OverflowError, of NaN a ValueError.
        value = int(value) if 0.0 <= value < 1e18 else None
    elif kind is not int:
        return None             # null, true, a list, an object
    if value is None or not 0 <= value < 10 ** MOST_SIZE_DIGITS:
        return None
    return value


def _named(value: Any) -> bool:
    """Whether a bucket or a key is given: text that is not empty. A number, a list or
    an object in its place names nothing that can be read."""
    return isinstance(value, str) and value != ""


def _etag(value: Any) -> str:
    return value.strip('"') if isinstance(value, str) else ""


def _member(holder: Any, name: str) -> Any:
    """`holder[name]` when the holder is a JSON object, None when it is anything else:
    a message is not ours to trust to have the shape of a notification."""
    return holder.get(name) if isinstance(holder, dict) else None


def parse_s3_notification(body: Any, _depth: int = 0) -> List[S3Object]:
    """Return the objects that a notification says were created.

    Understands a notification delivered straight to the queue, one wrapped by SNS (with
    or without raw message delivery) and one routed through EventBridge. The S3 test
    message and events that do not create an object (deletes, restores, part uploads)
    give an empty list. Raises NotificationError for anything else: a body that is not
    JSON, one nested deeper than JSON from outside may be (`trailgrep.core.jsondepth`),
    one that has another shape. No other error leaves this function whatever the body
    holds, so one message cannot stop the reader of its queue.

    Keys in S3 notifications are form-encoded (`a b+c` arrives as `a+b%2Bc`) and are
    decoded here. Keys in EventBridge events arrive as they are and are left alone.
    """
    data = body
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8", "replace")
    if isinstance(data, str):
        try:
            data = json_value(data)
        except RecursionError:
            # Nested deeper than the limit, or than the decoder goes. The limit is the
            # same on every Python; how deep a decoder goes is not.
            raise NotificationError("message body is nested too deep to be a notification")
        except ValueError:
            raise NotificationError("message body is not JSON")
    if not isinstance(data, dict):
        raise NotificationError("message body is not a JSON object")
    if data.get("Event") == "s3:TestEvent":
        return []
    # SNS envelope: the notification is a JSON string in `Message`.
    if "Message" in data and ("TopicArn" in data or data.get("Type") == "Notification"):
        if _depth >= MAX_DEPTH:
            raise NotificationError("message is wrapped too many times")
        return parse_s3_notification(data["Message"], _depth + 1)
    # EventBridge envelope.
    if "detail-type" in data and isinstance(data.get("detail"), dict):
        if data.get("source") != "aws.s3" or data["detail-type"] != "Object Created":
            return []
        detail = data["detail"]
        bucket = _member(detail.get("bucket"), "name")
        item = detail.get("object")
        key = _member(item, "key")
        if not _named(bucket) or not _named(key):
            raise NotificationError("EventBridge S3 event without a bucket or key")
        return [S3Object(bucket, key, _size(item.get("size")), _etag(item.get("etag")))]
    records = data.get("Records")
    if not isinstance(records, list):
        raise NotificationError("message is not an S3 event notification")
    found = []
    for record in records:
        if not isinstance(record, dict) or record.get("eventSource") != "aws:s3":
            continue
        name = record.get("eventName")
        if not isinstance(name, str) or not name.startswith("ObjectCreated:"):
            continue
        s3 = record.get("s3")
        bucket = _member(_member(s3, "bucket"), "name")
        item = _member(s3, "object")
        key = _member(item, "key")
        if not _named(bucket) or not _named(key):
            raise NotificationError("S3 event record without a bucket or key")
        found.append(S3Object(bucket, unquote_plus(key), _size(item.get("size")),
                              _etag(item.get("eTag"))))
    return found


class S3Event(object):
    """An object waiting to be ingested. Unpacks as `(bucket, key, size, etag)`."""

    __slots__ = ("bucket", "key", "size", "etag", "_receipt")

    def __init__(self, item: S3Object, receipt: str):
        self.bucket, self.key, self.size, self.etag = item
        self._receipt = receipt

    def __iter__(self) -> Iterator[Any]:
        return iter((self.bucket, self.key, self.size, self.etag))

    def __repr__(self) -> str:
        return "S3Event(bucket=%r, key=%r, size=%r, etag=%r)" % tuple(self)


class _InFlight(object):
    """A received message whose objects are still being ingested."""

    __slots__ = ("receipt", "pending", "failed", "deadline", "lost")

    def __init__(self, receipt: str, pending: int, deadline: float):
        self.receipt = receipt
        self.pending = pending
        self.failed = False
        self.deadline = deadline
        self.lost = False


class S3EventSource(object):
    """Turns a queue of S3 event notifications into objects to ingest, at least once.

    Typical use:

        for event in source.poll():
            bucket, key, size, etag = event
            ...ingest the object...
            source.ack(event)      # or source.fail(event) to have it delivered again

    A message is deleted only when every object in it was acknowledged. While objects are
    in flight, `heartbeat()` keeps their messages hidden from other receivers; call it
    during long work, or let `start_heartbeat()` run it on a thread.

    visibility_timeout: seconds a received message stays hidden; extended as needed.
    retry_delay: seconds before a failed message is delivered again.
    Messages that announce nothing to ingest (the S3 test message, deletes) are deleted.
    Messages that cannot be parsed are left alone, so a dead-letter queue can catch them.
    """

    def __init__(self, client: SqsClient, visibility_timeout: int = 300,
                 wait_seconds: int = 20, max_messages: int = MAX_BATCH,
                 retry_delay: int = 60, clock: Callable[[], float] = time.time):
        self.client = client
        self.visibility_timeout = int(visibility_timeout)
        self.wait_seconds = wait_seconds
        self.max_messages = max_messages
        self.retry_delay = int(retry_delay)
        self._clock = clock
        self._lock = threading.RLock()
        self._in_flight: Dict[str, _InFlight] = {}
        self._to_delete: List[str] = []
        self.unparseable = 0

    @property
    def in_flight(self) -> int:
        """Number of received messages that are not yet acknowledged or failed."""
        return len(self._in_flight)

    def poll(self) -> List[S3Event]:
        """Receive once (a long poll) and return the objects the messages announce."""
        self.flush()
        self.heartbeat()
        messages = self.client.receive_message(self.max_messages, self.wait_seconds,
                                               self.visibility_timeout)
        now = self._clock()
        events: List[S3Event] = []
        with self._lock:
            for message in messages:
                receipt = message.get("ReceiptHandle")
                if not receipt:
                    continue
                try:
                    objects = parse_s3_notification(message.get("Body"))
                except NotificationError as err:
                    self.unparseable += 1
                    log.warning("SQS message %s is not an S3 notification and was left on "
                                "the queue: %s", message.get("MessageId"), err)
                    continue
                if not objects:
                    self._to_delete.append(receipt)
                    continue
                self._in_flight[receipt] = _InFlight(receipt, len(objects),
                                                     now + self.visibility_timeout)
                events.extend(S3Event(item, receipt) for item in objects)
        return events

    def __iter__(self) -> Iterator[S3Event]:
        """Poll for ever, yielding objects as they are announced."""
        while True:
            for event in self.poll():
                yield event

    def notifications(self) -> Iterator[Optional[S3Event]]:
        """Poll for ever, yielding objects, and None after each poll that found nothing.

        This is the shape `trailgrep.ingest.runner.IngestRunner.watch` reads: None tells it
        that the queue is quiet, so events that are waiting for a full request are sent.
        Pass `ack=source.ack` there.
        """
        while True:
            events = self.poll()
            if not events:
                yield None
            for event in events:
                yield event

    def ack(self, event: S3Event) -> None:
        """Confirm that the object was ingested. Deletes the message once all its
        objects are confirmed."""
        self._settle(event, failed=False)

    def fail(self, event: S3Event) -> None:
        """Report that the object was not ingested, so its message is delivered again."""
        self._settle(event, failed=True)

    def _settle(self, event: S3Event, failed: bool) -> None:
        release = None
        with self._lock:
            message = self._in_flight.get(event._receipt)
            if message is None:
                return  # settled before
            message.pending -= 1
            message.failed = message.failed or failed
            if message.pending > 0:
                return
            del self._in_flight[message.receipt]
            if message.failed:
                release = message
            else:
                self._to_delete.append(message.receipt)
            full = len(self._to_delete) >= MAX_BATCH
        if full:
            self.flush()
        if release is not None and not release.lost:
            try:
                self.client.change_message_visibility(release.receipt, self.retry_delay)
            except Exception as err:  # it will reappear anyway once the timeout passes
                log.info("could not shorten the visibility of a failed message: %s", err)

    def flush(self) -> bool:
        """Delete the messages whose objects are all confirmed. Returns False when the
        delete call failed; it is tried again at the next poll."""
        with self._lock:
            handles, self._to_delete = self._to_delete, []
        if not handles:
            return True
        try:
            failed = self.client.delete_message_batch(handles)
        except Exception as err:
            with self._lock:  # keep them for the next attempt
                self._to_delete = handles + self._to_delete
            log.warning("could not delete %d confirmed SQS messages yet: %s",
                        len(handles), err)
            return False
        for item in failed:
            # Usually an expired receipt handle: the message comes back and the ingest
            # state recognises its objects as done.
            log.warning("SQS message could not be deleted (%s); it will be delivered "
                        "again", item.get("Code"))
        return True

    def heartbeat(self) -> int:
        """Extend the visibility of messages whose work is taking long. Returns how many
        were extended."""
        extended = 0
        with self._lock:
            due = [m for m in self._in_flight.values() if not m.lost
                   and m.deadline - self._clock() <= self.visibility_timeout / 2.0]
        for message in due:
            try:
                self.client.change_message_visibility(message.receipt, self.visibility_timeout)
            except AwsApiError as err:
                if not err.throttled and err.status < 500:
                    message.lost = True  # expired or past the 12 hour limit
                log.warning("could not extend SQS message visibility (%s); the message "
                            "may be delivered again", err.code)
                continue
            except Exception as err:
                log.warning("could not extend SQS message visibility: %s", err)
                continue
            message.deadline = self._clock() + self.visibility_timeout
            extended += 1
        return extended

    def start_heartbeat(self, interval: Optional[float] = None) -> Callable[[], None]:
        """Run `heartbeat()` on a daemon thread every `interval` seconds (a quarter of
        the visibility timeout by default). Returns a function that stops the thread."""
        interval = interval or max(1.0, self.visibility_timeout / 4.0)
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(interval):
                try:
                    self.heartbeat()
                except Exception:  # never let the thread die silently mid-ingest
                    log.exception("SQS heartbeat failed")

        thread = threading.Thread(target=loop, name="trailgrep-sqs-heartbeat", daemon=True)
        thread.start()

        def cancel() -> None:
            stop.set()
            thread.join(timeout=5.0)

        return cancel

    def close(self) -> None:
        """Delete what is confirmed. Unconfirmed messages reappear after their timeout."""
        self.flush()


__all__ = ["NotificationError", "S3Event", "S3EventSource", "S3Object", "SqsClient",
           "parse_s3_notification", "queue_region"]
