"""AWS VPC Flow Logs in the version 2 default format (`aws:vpcflow`).

Flow logs delivered to S3 as text are space-separated lines with a header line. The
text reader yields each line as `{"message": "<line>"}`. The source type's `line_parser`
turns the lines of one file into named fields, using the file's header line, so a custom
log format works as well as the default one. `parse_line` does the same for a single
default-format line. normalize also accepts a raw line, and records that are already
split into fields (Parquet files, or a CSV reader), with either `-` or `_` in the names.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, HeaderedLines, ecs, integer, ip, protocol_name,
                      safe, text)

# Field order of the version 2 default format.
FIELDS = (
    "version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport",
    "protocol", "packets", "bytes", "start", "end", "action", "log-status",
)
_NUMERIC = frozenset(("version", "srcport", "dstport", "protocol", "packets", "bytes",
                      "start", "end"))
# Numeric fields of the later versions, for files whose header lists a custom format.
_NUMERIC_ALL = _NUMERIC | frozenset(("tcp-flags", "pkt-srcport", "pkt-dstport", "traffic-path"))
# Keys under which a text reader may hand over the raw line.
_LINE_KEYS = ("message", "line", "raw", "text")
_OUTCOMES = {"ACCEPT": SUCCESS, "REJECT": FAILURE}


def parse_line(line: Any) -> Dict[str, Any]:
    """Split one default-format flow log line into named fields.

    Returns an empty dict for the header line, a blank line, or a line that does not
    have the 14 default fields. A `-` placeholder leaves the field out. Numbers become
    integers.
    """
    if not isinstance(line, str):
        return {}
    parts = line.split()
    if len(parts) != len(FIELDS) or parts[0] == "version":
        return {}
    out: Dict[str, Any] = {}
    for name, value in zip(FIELDS, parts):
        if value == "-":
            continue
        if name in _NUMERIC:
            number = integer(value)
            out[name] = number if number is not None else value
        else:
            out[name] = value
    return out


def line_event(line: str) -> Optional[Dict[str, Any]]:
    """The `parse_line` hook: one default-format line as an event.

    Returns None for the header line and for a blank line, and `{"message": line}` for a
    line that does not have the 14 default fields (a custom format read without its
    header), so that the line is still searchable.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    parsed = parse_line(line)
    if parsed:
        return parsed
    return None if line.split()[0] == "version" else {"message": line}


def new_line_parser() -> HeaderedLines:
    """The `line_parser` hook: a parser for one file that follows the file's header line."""
    return HeaderedLines(FIELDS, _NUMERIC_ALL)


def _fields(event: Dict[str, Any]) -> Dict[str, Any]:
    """Named flow fields from either a raw line or an already-split record."""
    for key in _LINE_KEYS:
        if isinstance(event.get(key), str):
            parsed = parse_line(event[key])
            if parsed:
                return parsed
    return event


def _get(fields: Dict[str, Any], name: str) -> Any:
    """Read a field by its text-format name or its Parquet name (`account_id`)."""
    value = fields.get(name)
    if value is None:
        value = fields.get(name.replace("-", "_"))
    return None if value == "-" else value


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one flow record to the `ecs` object."""
    fields = _fields(event)
    interface = text(_get(fields, "interface-id"))
    if interface is None and text(_get(fields, "srcaddr")) is None:
        return {}  # header line or something that is not a flow record
    action = text(_get(fields, "action"))
    status = text(_get(fields, "log-status"))
    return ecs({
        "event.action": action,
        "event.outcome": _OUTCOMES.get(action.upper(), UNKNOWN) if action else UNKNOWN,
        "event.provider": "vpc-flow-logs.amazonaws.com",
        "source.ip": ip(_get(fields, "srcaddr")),
        "source.port": integer(_get(fields, "srcport")),
        "destination.ip": ip(_get(fields, "dstaddr")),
        "destination.port": integer(_get(fields, "dstport")),
        "network.transport": protocol_name(_get(fields, "protocol")),
        "cloud.provider": "aws",
        "cloud.account.id": text(_get(fields, "account-id")),
        "cloud.region": text(_get(fields, "region")),
        "resource.name": interface,
        "resource.type": "AWS::EC2::NetworkInterface" if interface else None,
        # NODATA and SKIPDATA records say that no traffic was captured in the window.
        "error.code": status if status and status.upper() != "OK" else None,
    })


SETUP = """\
1. In the AWS console open **VPC > Your VPCs** (or a subnet or a network interface),
   choose **Flow logs > Create flow log**.
2. Set the filter to **All**, the destination to **Amazon S3**, and enter the bucket
   ARN. The AWS default record format (version 2) is enough; a custom format also
   works, because Trailgrep reads the field names from the header line of each file.
3. Choose the text file format. Parquet with the same fields also works if you set the
   source's format to `parquet`.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:vpcflow` with the bucket and the prefix that
   contains `AWSLogs/`.
6. Flow logs are high volume. Start with one VPC and check the daily size before adding
   the rest.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": "2 111122223333 eni-0a1b2c3d4e5f60718 10.0.1.25 198.51.100.24 443 51822 "
                   "6 18 5120 1797760800 1797760860 ACCEPT OK"
    },
    {
        "message": "2 111122223333 eni-0a1b2c3d4e5f60718 203.0.113.80 10.0.1.25 44321 22 "
                   "6 3 180 1797760805 1797760865 REJECT OK"
    },
    {
        "message": "2 111122223333 eni-0f9e8d7c6b5a40312 - - - - - - - 1797760800 1797760860 "
                   "- NODATA"
    },
    {
        "version": 2,
        "account_id": "111122223333",
        "interface_id": "eni-0f9e8d7c6b5a40312",
        "srcaddr": "2001:db8:0:1::25",
        "dstaddr": "2001:db8:ffff::53",
        "srcport": 53211,
        "dstport": 53,
        "protocol": 17,
        "packets": 1,
        "bytes": 76,
        "start": 1797760810,
        "end": 1797760870,
        "action": "ACCEPT",
        "log_status": "OK",
    },
)

SOURCE = register(SourceType(
    id="aws:vpcflow",
    title="AWS VPC Flow Logs",
    category="network",
    connection=("s3",),
    default_format="text",
    default_compression="gzip",
    # AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/<file>.log.gz
    key_regex=r"(^|/)AWSLogs/\d{12}/vpcflowlogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$",
    timestamp_paths=("start", "end"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=line_event,
    line_parser=new_line_parser,
))
