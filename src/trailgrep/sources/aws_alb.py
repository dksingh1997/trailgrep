"""Application Load Balancer access logs (`aws:alb`).

One space-separated line per request, in the format of
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html.
`parse_line` names the fields after the syntax table of that page. `client:port` and
`target:port` are split into `client_ip`, `client_port`, `target_ip` and `target_port`,
and the request line into `request_method`, `request_url` and `request_protocol`. AWS
appends new fields at the end of the line; fields beyond the ones known here are kept
in `extra`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (ecs, host_port, integer, line_of, named_fields, request_parts, safe,
                      split_fields, status_outcome, text, url_parts)

FIELDS = (
    "type", "time", "elb", "client", "target", "request_processing_time",
    "target_processing_time", "response_processing_time", "elb_status_code",
    "target_status_code", "received_bytes", "sent_bytes", "request", "user_agent",
    "ssl_cipher", "ssl_protocol", "target_group_arn", "trace_id", "domain_name",
    "chosen_cert_arn", "matched_rule_priority", "request_creation_time", "actions_executed",
    "redirect_url", "error_reason", "target_port_list", "target_status_code_list",
    "classification", "classification_reason", "conn_trace_id", "transformed_host",
    "transformed_uri", "request_transform_status", "ip_address", "target_error_code",
    "elb_error_code",
)
_NUMERIC = frozenset(("elb_status_code", "target_status_code", "received_bytes", "sent_bytes",
                      "matched_rule_priority"))
_TYPES = frozenset(("http", "https", "h2", "grpcs", "ws", "wss"))
# The first 12 fields are needed to call a line an access log entry.
_MIN_FIELDS = 12
# arn:aws:elasticloadbalancing:<region>:<account>:targetgroup/...
_ARN = re.compile(r"^arn:aws[a-z-]*:elasticloadbalancing:([a-z0-9-]+):(\d{12}):")


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Split one access log entry into named fields.

    Returns None for a blank line and `{"message": line}` for a line that is not an
    access log entry.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    parts = split_fields(line)
    if len(parts) < _MIN_FIELDS or parts[0] not in _TYPES:
        return {"message": line}
    out = named_fields(FIELDS, parts, _NUMERIC)
    for name in ("client", "target"):
        address, port = host_port(out.pop(name, None))
        if address:
            out[name + "_ip"] = address
        if port is not None:
            out[name + "_port"] = port
    method, url, protocol = request_parts(out.get("request"))
    for name, value in (("request_method", method), ("request_url", url),
                        ("request_protocol", protocol)):
        if value and value != "-":
            out[name] = value
    if len(parts) > len(FIELDS):
        out["extra"] = parts[len(FIELDS):]
    return out


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one access log entry to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None and "elb" not in event:
        fields = parse_line(line) or {}
    balancer = text(fields.get("elb"))
    if balancer is None:
        return {}
    status = integer(fields.get("elb_status_code"))
    outcome = status_outcome(status)
    domain, path = url_parts(fields.get("request_url"))
    arn = _ARN.match(text(fields.get("target_group_arn")) or "")
    reason = text(fields.get("error_reason"))
    return ecs({
        "event.action": text(fields.get("request_method")),
        "event.outcome": outcome,
        "event.provider": "elasticloadbalancing.amazonaws.com",
        "source.ip": text(fields.get("client_ip")),
        "source.port": integer(fields.get("client_port")),
        "destination.ip": text(fields.get("target_ip")),
        "destination.port": integer(fields.get("target_port")),
        "user_agent.original": text(fields.get("user_agent")),
        "url.domain": domain,
        "url.path": path,
        "http.request.method": text(fields.get("request_method")),
        "http.response.status_code": status,
        "cloud.provider": "aws",
        "cloud.account.id": arn.group(2) if arn else None,
        "cloud.region": arn.group(1) if arn else None,
        "resource.name": balancer,
        "resource.type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "error.code": reason or (text(status) if outcome == "failure" else None),
    })


SETUP = """\
1. In the EC2 console open **Load balancers**, select the Application Load Balancer and
   choose **Attributes > Edit**. Under **Monitoring** turn on **Access logs** and enter
   the S3 bucket and an optional prefix.
2. The bucket must be in the load balancer's Region and needs a bucket policy that lets
   Elastic Load Balancing write to it: the service principal
   `logdelivery.elasticloadbalancing.amazonaws.com`, or in older Regions the Elastic
   Load Balancing account of that Region.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:alb` with the bucket and the prefix that
   contains `AWSLogs/`.
5. Each load balancer node writes a file every five minutes. The key pattern matches
   Application Load Balancers only; Network Load Balancer files (`_net.`) have a
   different format and are skipped.
"""

_GROUP = ("arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/my-targets/"
          "73e2d6bc24d8a067")

# The example entries of the AWS page above (HTTPS, HTTP/2 redirect, failed Lambda
# target), joined onto one line each, with the account id replaced.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": "https 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 "
                   "192.168.131.39:2817 10.0.0.1:80 0.086 0.048 0.037 200 200 0 57 "
                   "\"GET https://www.example.com:443/ HTTP/1.1\" \"curl/7.46.0\" "
                   "ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 " + _GROUP + " "
                   "\"Root=1-58337281-1d84f3d73c47ec4e58577259\" \"www.example.com\" "
                   "\"arn:aws:acm:us-east-2:111122223333:certificate/"
                   "12345678-1234-1234-1234-1234567890ab\" 1 2018-07-02T22:22:48.364000Z "
                   "\"authenticate,forward\" \"-\" \"-\" \"10.0.0.1:80\" \"200\" \"-\" \"-\" "
                   "TID_1234abcd5678ef90 \"m.example.com\" \"-\" \"TransformSuccess\""
    },
    {
        "message": "h2 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 "
                   "10.0.1.252:48160 10.0.0.66:9000 0.000 0.002 0.000 200 200 5 257 "
                   "\"GET https://10.0.2.105:773/ HTTP/2.0\" \"curl/7.46.0\" "
                   "ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 " + _GROUP + " "
                   "\"Root=1-58337327-72bd00b0343d75b906739c42\" \"-\" \"-\" 1 "
                   "2018-07-02T22:22:48.364000Z \"redirect\" \"https://example.com:80/\" \"-\" "
                   "\"10.0.0.66:9000\" \"200\" \"-\" \"-\" TID_1234abcd5678ef90 \"-\" \"-\" \"-\""
    },
    {
        "message": "http 2018-11-30T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 "
                   "192.168.131.39:2817 - 0.000 0.001 0.000 502 - 34 366 "
                   "\"GET http://www.example.com:80/ HTTP/1.1\" \"curl/7.46.0\" - - "
                   + _GROUP + " \"Root=1-58337364-23a8c76965a2ef7629b185e3\" \"-\" \"-\" 0 "
                   "2018-11-30T22:22:48.364000Z \"forward\" \"-\" \"LambdaInvalidResponse\" "
                   "\"-\" \"-\" \"-\" \"-\" TID_1234abcd5678ef90 \"-\" \"-\" \"-\""
    },
)

SOURCE = register(SourceType(
    id="aws:alb",
    title="AWS Application Load Balancer access logs",
    category="network",
    connection=("s3",),
    default_format="text",
    default_compression="gzip",
    # AWSLogs/<account>/elasticloadbalancing/<region>/YYYY/MM/DD/
    # <account>_elasticloadbalancing_<region>_app.<load balancer id>_<end time>_<ip>_<random>.log.gz
    key_regex=(r"(^|/)AWSLogs/\d{12}/elasticloadbalancing/[^/]+/\d{4}/\d{2}/\d{2}/"
               r"\d{12}_elasticloadbalancing_[^/_]+_app\.[^/]+\.log\.gz$"),
    timestamp_paths=("time", "request_creation_time"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
