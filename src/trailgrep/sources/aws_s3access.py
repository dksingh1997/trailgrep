"""Amazon S3 server access logs (`aws:s3access`).

One space-separated line per request, in the format of
https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html. `parse_line` names
the fields in snake case after the headings of that page and adds `timestamp`, the
request time as RFC 3339. AWS appends new fields at the end of the line from time to
time; fields beyond the ones known here are kept in `extra`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (clf_time, ecs, email, integer, ip, line_of, named_fields, request_parts,
                      safe, split_fields, status_outcome, text, url_parts)

FIELDS = (
    "bucket_owner", "bucket", "time", "remote_ip", "requester", "request_id", "operation",
    "key", "request_uri", "http_status", "error_code", "bytes_sent", "object_size",
    "total_time", "turn_around_time", "referer", "user_agent", "version_id", "host_id",
    "signature_version", "cipher_suite", "authentication_type", "host_header", "tls_version",
    "access_point_arn", "acl_required", "source_region",
)
_NUMERIC = frozenset(("http_status", "bytes_sent", "object_size", "total_time",
                      "turn_around_time"))
# The first 17 fields have been there since the format began.
_MIN_FIELDS = 17
_REGION = re.compile(r"\.s3[.-]([a-z]{2}(?:-[a-z]+)+-\d)\.amazonaws\.com")


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Split one access log record into named fields.

    Returns None for a blank line and `{"message": line}` for a line that is not an
    access log record.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    parts = split_fields(line)
    stamp = clf_time(parts[2]) if len(parts) > 2 else None
    if len(parts) < _MIN_FIELDS or stamp is None:
        return {"message": line}
    out = named_fields(FIELDS, parts, _NUMERIC)
    out["timestamp"] = stamp
    if len(parts) > len(FIELDS):
        out["extra"] = parts[len(FIELDS):]
    return out


def _requester(value: Optional[str]) -> Optional[str]:
    """The role session, user or role name at the end of a requester ARN."""
    if value and value.startswith("arn:"):
        return value.rsplit("/", 1)[-1] if "/" in value else value.rsplit(":", 1)[-1]
    return value


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one access log record to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None and "operation" not in event:
        fields = parse_line(line) or {}
    operation = text(fields.get("operation"))
    if operation is None:
        return {}
    status = integer(fields.get("http_status"))
    outcome = status_outcome(status)
    method, target, _ = request_parts(fields.get("request_uri"))
    bucket = text(fields.get("bucket"))
    key = text(fields.get("key"))
    requester = text(fields.get("requester"))
    host = text(fields.get("host_header"))
    region = _REGION.search(host or "")
    name = _requester(requester)
    return ecs({
        "event.action": operation,
        "event.outcome": outcome,
        "event.provider": "s3.amazonaws.com",
        "user.name": name,
        "user.id": requester,
        "user.email": email(name),
        "source.ip": ip(fields.get("remote_ip")),
        "user_agent.original": text(fields.get("user_agent")),
        "url.domain": host,
        "url.path": url_parts(target)[1],
        "http.request.method": method,
        "http.response.status_code": status,
        "cloud.provider": "aws",
        "cloud.region": region.group(1) if region else None,
        "resource.name": "%s/%s" % (bucket, key) if bucket and key else bucket,
        "resource.type": ("AWS::S3::Object" if key else "AWS::S3::Bucket") if bucket else None,
        "error.code": text(fields.get("error_code")) or (text(status) if outcome == "failure"
                                                         else None),
    })


SETUP = """\
1. In the S3 console open the bucket you want to watch, choose **Properties > Server
   access logging > Edit** and turn it on.
2. Choose a different bucket as the destination and a prefix such as `s3-access/`.
   Logging a bucket into itself makes every delivered log file produce more log
   records.
3. The destination bucket needs a bucket policy that lets the service principal
   `logging.s3.amazonaws.com` call `s3:PutObject` under that prefix. The console adds
   it for you.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the destination bucket.
5. In Trailgrep add an S3 source of type `aws:s3access` with the destination bucket and
   the prefix. The files are plain text and are not compressed.
6. Delivery is best effort and usually takes a few hours, so recent requests appear
   late and a few records may never arrive.
"""

_OWNER = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"

# The records of the example log on the AWS page above, with the account id in the
# access point ARN replaced. The last one adds the assumed-role requester that the page
# shows under "Requester".
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": _OWNER + " amzn-s3-demo-bucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 "
                   + _OWNER + " 3E57427F3EXAMPLE REST.GET.VERSIONING - "
                   "\"GET /amzn-s3-demo-bucket1?versioning HTTP/1.1\" 200 - 113 - 7 - \"-\" "
                   "\"S3Console/0.4\" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3"
                   "/eTPFvsiP/XV/VLi31234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader "
                   "amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com TLSV1.2 "
                   "arn:aws:s3:us-west-1:111122223333:accesspoint/example-AP Yes us-east-1"
    },
    {
        "message": _OWNER + " amzn-s3-demo-bucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 "
                   + _OWNER + " A1206F460EXAMPLE REST.GET.BUCKETPOLICY - "
                   "\"GET /amzn-s3-demo-bucket1?policy HTTP/1.1\" 404 NoSuchBucketPolicy 297 - "
                   "38 - \"-\" \"S3Console/0.4\" - BNaBsXZQQDbssi6xMBdBU2sLt+Yf5kZDmeBUP35sFoKa3"
                   "sLLeMC78iwEIWxs99CRUrbS4n11234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 "
                   "AuthHeader amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com TLSV1.2 - Yes "
                   "us-east-1"
    },
    {
        "message": _OWNER + " amzn-s3-demo-bucket1 [06/Feb/2019:00:01:57 +0000] 192.0.2.3 "
                   "arn:aws:sts::111122223333:assumed-role/roleName/test-role "
                   "DD6CC733AEXAMPLE REST.PUT.OBJECT s3-dg.pdf "
                   "\"PUT /amzn-s3-demo-bucket1/s3-dg.pdf HTTP/1.1\" 200 - - 4406583 41754 28 "
                   "\"-\" \"S3Console/0.4\" - 10S62Zv81kBW7BB6SX4XJ48o6kpcl6LPwEoizZQQxJd5qDSCTL"
                   "X0TgS37kYUBKQW3+bPdrg1234= SigV4 ECDHE-RSA-AES128-SHA AuthHeader "
                   "amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com TLSV1.2 - Yes us-east-1"
    },
)

SOURCE = register(SourceType(
    id="aws:s3access",
    title="AWS S3 server access logs",
    category="cloud",
    connection=("s3",),
    default_format="text",
    default_compression="none",
    # <prefix>YYYY-MM-DD-HH-MM-SS-<16 hex characters>, with or without the date-based
    # folders that S3 can add in front of it.
    key_regex=r"\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9A-F]{16}$",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
