"""Shared by the sources that reach S3 through CloudWatch Logs and Amazon Data Firehose.

A CloudWatch Logs subscription filter sends Firehose one gzip-compressed JSON document
per batch:

    {"messageType": "DATA_MESSAGE", "owner": "111122223333", "logGroup": "...",
     "logStream": "...", "subscriptionFilters": ["..."],
     "logEvents": [{"id": "...", "timestamp": 1797760800000, "message": "..."}]}

Firehose writes the documents one after another into an S3 object. The source types here
set `unwrap=("logEvents",)`, so every log event becomes one record that also carries the
`owner`, `logGroup` and `logStream` of its batch.

Document shape: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/SubscriptionFilters.html

The leading underscore keeps `load_builtin` from treating this module as a source.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ._common import json_object, text

UNWRAP = ("logEvents",)
FORMAT = "json_concat"
# Firehose names objects <prefix>YYYY/MM/DD/HH/<stream>-<version>-YYYY-MM-DD-HH-MM-SS-<uuid>,
# with `.gz` added when the stream compresses its output. The name says nothing about the
# log group, so each kind of log needs a Firehose stream (or at least a prefix) of its own.
KEY_REGEX = (r"(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-"
             r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$")

SETUP_DELIVERY = """\
{first}. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `{prefix}`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
{second}. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
{third}. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
{fourth}. In Trailgrep add an S3 source of type `{source}` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
"""


def delivery_steps(first: int, source: str, prefix: str) -> str:
    """The setup steps from "create a Firehose stream" on, numbered from `first`."""
    return SETUP_DELIVERY.format(first=first, second=first + 1, third=first + 2,
                                 fourth=first + 3, source=source, prefix=prefix)


def envelope(owner: str, log_group: str, log_stream: str, events: List[Dict[str, Any]],
             filters: Any = ("trailgrep",)) -> Dict[str, Any]:
    """One subscription document, as tests and documentation need it."""
    return {"messageType": "DATA_MESSAGE", "owner": owner, "logGroup": log_group,
            "logStream": log_stream, "subscriptionFilters": list(filters),
            "logEvents": events}


def log_event(owner: str, log_group: str, log_stream: str, event_id: str, timestamp: int,
              message: str) -> Dict[str, Any]:
    """One log event after `unwrap`: the event plus the fields of its batch."""
    return {"id": event_id, "timestamp": timestamp, "message": message,
            "messageType": "DATA_MESSAGE", "owner": owner, "logGroup": log_group,
            "logStream": log_stream, "subscriptionFilters": ["trailgrep"]}


def message_text(event: Dict[str, Any]) -> Optional[str]:
    """The log line of an event, when it is still text."""
    value = event.get("message")
    return value if isinstance(value, str) else None


def message_object(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The JSON object in an event's `message`, whether or not it was parsed already."""
    value = event.get("message")
    if isinstance(value, dict):
        return value
    return json_object(value)


def json_or_text(line: Any) -> Optional[Dict[str, Any]]:
    """A `parse_line` for logs that are JSON objects when structured and text otherwise.

    The fields of a JSON object become the fields of the event. Any other line is kept
    as `{"message": line}`. A blank line gives None.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    return json_object(line) or {"message": line}


def cloud_fields(event: Dict[str, Any]) -> Dict[str, Any]:
    """The `ecs` cloud fields every CloudWatch event has."""
    owner = text(event.get("owner"))
    return {
        "cloud.provider": "aws",
        # Control messages carry the name of the service in place of an account id.
        "cloud.account.id": owner if owner and owner.isdigit() else None,
    }
