"""AWS Transit Gateway Flow Logs in the default format (`aws:tgwflow`).

Like VPC flow logs these are space-separated lines under a header line that names the
fields, and S3 stores them under the same `AWSLogs/<account>/vpcflowlogs/` folder with
the same file names. The object key therefore cannot tell the two apart: send transit
gateway flow logs to a bucket or prefix of their own and give the index rule that
prefix. The source type's `line_parser` reads the header of each file, so a custom log
format works as well as the default one.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, HeaderedLines, ecs, integer, ip, line_of,
                      named_fields, protocol_name, safe, text)

# Field order of the default format: every version 2 to version 6 field, in the order of
# the "Available fields" table.
FIELDS = (
    "version", "resource-type", "account-id", "tgw-id", "tgw-attachment-id",
    "tgw-src-vpc-account-id", "tgw-dst-vpc-account-id", "tgw-src-vpc-id", "tgw-dst-vpc-id",
    "tgw-src-subnet-id", "tgw-dst-subnet-id", "tgw-src-eni", "tgw-dst-eni", "tgw-src-az-id",
    "tgw-dst-az-id", "tgw-pair-attachment-id", "srcaddr", "dstaddr", "srcport", "dstport",
    "protocol", "packets", "bytes", "start", "end", "log-status", "type",
    "packets-lost-no-route", "packets-lost-blackhole", "packets-lost-mtu-exceeded",
    "packets-lost-ttl-expired", "tcp-flags", "region", "flow-direction",
    "pkt-src-aws-service", "pkt-dst-aws-service",
)
_NUMERIC = frozenset((
    "version", "srcport", "dstport", "protocol", "packets", "bytes", "start", "end",
    "packets-lost-no-route", "packets-lost-blackhole", "packets-lost-mtu-exceeded",
    "packets-lost-ttl-expired", "packets-lost-no-policy", "tcp-flags",
))
# Why packets were dropped, in the order the fields appear.
_LOSSES = ("no-route", "blackhole", "mtu-exceeded", "ttl-expired", "no-policy")


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Split one default-format line into named fields.

    Returns None for the header line and a blank line, and `{"message": line}` for a line
    that does not have the 36 default fields.
    """
    if not isinstance(line, str):
        return None
    parts = line.split()
    if not parts or parts[0] == "version":
        return None
    if len(parts) != len(FIELDS):
        return {"message": line}
    return named_fields(FIELDS, parts, _NUMERIC) or {"message": line}


def new_line_parser() -> HeaderedLines:
    """A parser for one file that follows the file's header line."""
    return HeaderedLines(FIELDS, _NUMERIC)


def _get(fields: Dict[str, Any], name: str) -> Any:
    """Read a field by its text name or its Parquet name (`tgw_id`)."""
    value = fields.get(name)
    if value is None:
        value = fields.get(name.replace("-", "_"))
    return None if value == "-" else value


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one flow record to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None:
        parsed = parse_line(line)
        if parsed and "message" not in parsed:
            fields = parsed
    gateway = text(_get(fields, "tgw-id"))
    if gateway is None and text(_get(fields, "srcaddr")) is None:
        return {}  # the header line, or something that is not a flow record
    status = text(_get(fields, "log-status"))
    lost = next((reason for reason in _LOSSES
                 if (integer(_get(fields, "packets-lost-" + reason)) or 0) > 0), None)
    if status and status.upper() != "OK":
        outcome, code = UNKNOWN, status  # NODATA or SKIPDATA: nothing was captured
    elif lost:
        outcome, code = FAILURE, lost
    else:
        outcome, code = SUCCESS, None
    return ecs({
        # A transit gateway routes or drops; it has no ACCEPT and REJECT like a VPC.
        "event.action": text(_get(fields, "flow-direction")),
        "event.outcome": outcome,
        "event.provider": "transitgateway.amazonaws.com",
        "source.ip": ip(_get(fields, "srcaddr")),
        "source.port": integer(_get(fields, "srcport")),
        "destination.ip": ip(_get(fields, "dstaddr")),
        "destination.port": integer(_get(fields, "dstport")),
        "network.transport": protocol_name(_get(fields, "protocol")),
        "cloud.provider": "aws",
        "cloud.account.id": text(_get(fields, "account-id")),
        "cloud.region": text(_get(fields, "region")),
        "resource.name": gateway,
        "resource.type": "AWS::EC2::TransitGateway" if gateway else None,
        "error.code": code,
    })


SETUP = """\
1. In the AWS console open **VPC > Transit gateways**, select the gateway (or one
   attachment) and choose **Flow logs > Create flow log**.
2. Set the destination to **Amazon S3** and enter the bucket ARN with a folder that
   only transit gateway flow logs use, for example `arn:aws:s3:::example-logs/tgw/`.
   AWS stores them under `AWSLogs/<account>/vpcflowlogs/`, the same folder name as VPC
   flow logs, so a separate folder is the only way to tell the two apart.
3. Keep the default record format and the text file format. A custom format also
   works, because Trailgrep reads the field names from the header line of each file.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:tgwflow` with the bucket and that folder as
   the prefix.
"""

# The AWS guide lists the fields and their order but shows no example record, so these
# lines are written out from that table:
# https://docs.aws.amazon.com/vpc/latest/tgw/tgw-flow-logs.html#flow-log-records
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": "6 TransitGateway 111122223333 tgw-0a1b2c3d4e5f60718 "
                   "tgw-attach-0a1b2c3d4e5f60718 111122223333 111122223333 "
                   "vpc-0a1b2c3d4e5f60718 vpc-0f9e8d7c6b5a40312 subnet-0a1b2c3d4e5f60718 "
                   "subnet-0f9e8d7c6b5a40312 eni-0a1b2c3d4e5f60718 eni-0f9e8d7c6b5a40312 "
                   "use1-az1 use1-az2 tgw-attach-0f9e8d7c6b5a40312 10.0.1.25 10.2.0.14 "
                   "51822 5432 6 12 3180 1797764400 1797764460 OK IPv4 0 0 0 0 18 us-east-1 "
                   "ingress - -"
    },
    {
        "message": "6 TransitGateway 111122223333 tgw-0a1b2c3d4e5f60718 "
                   "tgw-attach-0a1b2c3d4e5f60718 111122223333 - vpc-0a1b2c3d4e5f60718 - "
                   "subnet-0a1b2c3d4e5f60718 - eni-0a1b2c3d4e5f60718 - use1-az1 - - "
                   "10.0.1.25 192.0.2.61 44321 443 6 4 240 1797764405 1797764465 OK IPv4 "
                   "4 0 0 0 2 us-east-1 ingress - -"
    },
    {
        "message": "6 TransitGateway 111122223333 tgw-0a1b2c3d4e5f60718 "
                   "tgw-attach-0f9e8d7c6b5a40312 - - - - - - - - - - - - - - - - - - "
                   "1797764400 1797764460 NODATA - - - - - - us-east-1 - - -"
    },
)

SOURCE = register(SourceType(
    id="aws:tgwflow",
    title="AWS Transit Gateway Flow Logs",
    category="network",
    connection=("s3",),
    default_format="text",
    default_compression="gzip",
    # AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/<file>.log.gz, the layout VPC flow
    # logs use too.
    key_regex=r"(^|/)AWSLogs/\d{12}/vpcflowlogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$",
    timestamp_paths=("start", "end"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    line_parser=new_line_parser,
))
