"""Amazon CloudFront standard access logs (`aws:cloudfront`).

Tab-separated lines under two header lines, `#Version: 1.0` and `#Fields: ...`, as
described in
https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logs-reference.html.
The field names of the header are kept, with `(`, `)` and `-` turned into `_` and letters
lowered, because the query language reads `-` as minus inside expressions: `c-ip` is
`c_ip`, `cs(User-Agent)` is `cs_user_agent`. Values are URL-decoded, `-` means "no
value", and `timestamp` joins `date` and `time` as RFC 3339.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Sequence, Tuple
from urllib.parse import unquote

from . import SourceType, register
from ._common import ecs, integer, ip, line_of, make_time, safe, status_outcome, text

# The 33 fields of a standard log file, in order; newer files add fields at the end.
HEADER = (
    "date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status "
    "cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id "
    "x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher "
    "x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port "
    "time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len "
    "sc-range-start sc-range-end"
)
_NUMERIC = frozenset(("sc_bytes", "sc_status", "cs_bytes", "c_port", "sc_content_len",
                      "sc_range_start", "sc_range_end", "fle_encrypted_fields"))
_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_TIME = re.compile(r"^(\d{2}):(\d{2}):(\d{2})$")
_NAME = re.compile(r"[^a-z0-9]+")


def field_name(header_name: str) -> str:
    """`cs(User-Agent)` -> `cs_user_agent`, `x-edge-location` -> `x_edge_location`."""
    return _NAME.sub("_", header_name.lower()).strip("_")


FIELDS = tuple(field_name(name) for name in HEADER.split())


class LogLines(object):
    """Line parser for one standard log file. Follows the file's `#Fields:` line."""

    def __init__(self, fields: Sequence[str] = FIELDS):
        self.fields = tuple(fields)

    def __call__(self, line: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(line, str) or not line.strip():
            return None
        if line.startswith("#"):
            if line.lower().startswith("#fields:"):
                names = [field_name(name) for name in line[8:].split()]
                if names:
                    self.fields = tuple(names)
            return None
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < min(len(self.fields), 9):
            return {"message": line}
        named = dict(zip(self.fields, parts))
        date = _DATE.match(named.get("date", ""))
        clock = _TIME.match(named.get("time", ""))
        if not date or not clock:
            return {"message": line}
        out: Dict[str, Any] = {}
        for name, value in zip(self.fields, parts):
            value = value.strip()
            if value in ("-", ""):
                continue
            if name in _NUMERIC:
                number = integer(value)
                out[name] = number if number is not None else value
            else:
                # CloudFront percent-encodes spaces and other characters; twice in some fields.
                out[name] = unquote(value) if "%" in value else value
        stamp = make_time(*(date.groups() + clock.groups()))
        if stamp:
            out["timestamp"] = stamp
        return out


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Split one line using the standard field order. Header lines give None."""
    return LogLines()(line)


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one request to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None and "cs_method" not in event:
        fields = parse_line(line) or {}
    method = text(fields.get("cs_method"))
    distribution = text(fields.get("cs_host"))
    if method is None and distribution is None:
        return {}
    status = integer(fields.get("sc_status"))
    # 000 means the viewer went away before CloudFront could answer.
    outcome = status_outcome(status) if status else "unknown"
    detail = text(fields.get("x_edge_detailed_result_type"))
    failed = outcome == "failure" or text(fields.get("x_edge_result_type")) == "Error"
    return ecs({
        "event.action": method,
        "event.outcome": outcome,
        "event.provider": "cloudfront.amazonaws.com",
        "source.ip": ip(fields.get("c_ip")),
        "source.port": integer(fields.get("c_port")),
        "user_agent.original": text(fields.get("cs_user_agent")),
        "url.domain": text(fields.get("x_host_header")) or distribution,
        "url.path": text(fields.get("cs_uri_stem")),
        "http.request.method": method,
        "http.response.status_code": status,
        "cloud.provider": "aws",
        "resource.name": distribution,
        "resource.type": "AWS::CloudFront::Distribution" if distribution else None,
        "error.code": (detail if detail and detail != "Error" else text(status)) if failed
                      else None,
    })


SETUP = """\
1. In the CloudFront console open the distribution and choose **Logging > Standard
   log destinations > Add > Amazon S3**. Pick the bucket and a prefix such as
   `cloudfront/`. For standard logging (legacy) the bucket needs ACLs enabled, because
   CloudFront writes the files through the `awslogsdelivery` account.
2. Leave cookie logging off unless you need the cookies in your logs.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:cloudfront` with the bucket and the prefix.
5. CloudFront delivers files several times an hour; some records arrive up to a day
   late. Search by event time, not by the time a file was delivered.
"""

_UA = ("Mozilla/5.0%20(Windows%20NT%2010.0;%20Win64;%20x64)%20AppleWebKit/537.36%20(KHTML,"
       "%20like%20Gecko)%20Chrome/78.0.3904.108%20Safari/537.36")

# Records of the example log file on the AWS page above, unchanged (the addresses are in a
# documentation range already).
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": "2019-12-04\t21:02:31\tLAX1\t392\t192.0.2.100\tGET\t"
                   "d111111abcdef8.cloudfront.net\t/index.html\t200\t-\t" + _UA + "\t-\t-\tHit\t"
                   "SOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==\t"
                   "d111111abcdef8.cloudfront.net\thttps\t23\t0.001\t-\tTLSv1.2\t"
                   "ECDHE-RSA-AES128-GCM-SHA256\tHit\tHTTP/2.0\t-\t-\t11040\t0.001\tHit\t"
                   "text/html\t78\t-\t-"
    },
    {
        "message": "2019-12-13\t22:36:27\tSEA19-C1\t900\t192.0.2.200\tGET\t"
                   "d111111abcdef8.cloudfront.net\t/favicon.ico\t502\thttp://www.example.com/\t"
                   + _UA + "\t-\t-\tError\t"
                   "1pkpNfBQ39sYMnjjUQjmH2w1wdJnbHYTbag21o_3OfcQgPzdL2RSSQ==\twww.example.com\t"
                   "http\t675\t0.102\t-\t-\t-\tError\tHTTP/1.1\t-\t-\t25260\t0.102\t"
                   "OriginDnsError\ttext/html\t507\t-\t-"
    },
    {
        "message": "2019-12-13\t22:37:02\tSEA19-C2\t900\t192.0.2.200\tGET\t"
                   "d111111abcdef8.cloudfront.net\t/\t502\t-\tcurl/7.55.1\t-\t-\tError\t"
                   "kBkDzGnceVtWHqSCqBUqtA_cEs2T3tFUBbnBNkB9El_uVRhHgcZfcw==\twww.example.com\t"
                   "http\t387\t0.103\t-\t-\t-\tError\tHTTP/1.1\t-\t-\t12644\t0.103\t"
                   "OriginDnsError\ttext/html\t507\t-\t-"
    },
)

SOURCE = register(SourceType(
    id="aws:cloudfront",
    title="AWS CloudFront access logs",
    category="network",
    connection=("s3",),
    default_format="text",
    default_compression="gzip",
    # <prefix>/<distribution id>.YYYY-MM-DD-HH.<unique id>.gz
    key_regex=r"(^|/)E[A-Z0-9]{6,}\.\d{4}-\d{2}-\d{2}-\d{2}\.[0-9A-Za-z]+\.gz$",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    line_parser=LogLines,
))
