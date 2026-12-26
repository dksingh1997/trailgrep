"""Amazon Route 53 Resolver query logs (`aws:route53resolver`)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, dns_name, ecs, integer, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one resolver query record to the `ecs` object."""
    name = dns_name(event.get("query_name"))
    rcode = text(event.get("rcode"))
    rcode = rcode.upper() if rcode else None
    firewall = text(event.get("firewall_rule_action"))
    blocked = firewall is not None and firewall.upper() == "BLOCK"
    outcome = None
    if blocked:
        outcome = FAILURE
    elif rcode is not None:
        outcome = SUCCESS if rcode == "NOERROR" else FAILURE
    transport = text(event.get("transport"))
    return ecs({
        "event.action": "dns.query" if name else None,
        "event.outcome": outcome,
        "event.provider": "route53resolver.amazonaws.com",
        "source.ip": ip(event.get("srcaddr")),
        "source.port": integer(event.get("srcport")),
        "network.transport": transport.lower() if transport else None,
        "dns.question.name": name,
        "dns.question.type": text(event.get("query_type")),
        "dns.response_code": rcode,
        "cloud.provider": "aws",
        "cloud.account.id": text(event.get("account_id")),
        "cloud.region": text(event.get("region")),
        "resource.name": name,
        "resource.type": "domain" if name else None,
        # A DNS Firewall block is reported as such; otherwise the response code says why.
        "error.code": ("BLOCK" if blocked else rcode) if outcome == FAILURE else None,
    })


SETUP = """\
1. In the AWS console open **Route 53 > Resolver > Query logging** and create a query
   logging configuration with an S3 bucket as the destination.
2. Associate the configuration with every VPC whose DNS queries you want to see. Logs
   are regional, so repeat this in each region; the configurations can share a bucket.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:route53resolver` with the bucket and the
   prefix that contains `AWSLogs/`.
5. If you use Route 53 Resolver DNS Firewall, its allow, alert and block decisions
   appear in the same records.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "version": "1.100000",
        "account_id": "111122223333",
        "region": "eu-west-1",
        "vpc_id": "vpc-0a1b2c3d4e5f60718",
        "query_timestamp": "2026-12-20T10:40:00Z",
        "query_name": "app.example.com.",
        "query_type": "A",
        "query_class": "IN",
        "rcode": "NOERROR",
        "answers": [{"Rdata": "192.0.2.10", "Type": "A", "Class": "IN"}],
        "srcaddr": "10.0.1.25",
        "srcport": "52345",
        "transport": "UDP",
        "srcids": {"instance": "i-0a1b2c3d4e5f60718"},
    },
    {
        "version": "1.100000",
        "account_id": "111122223333",
        "region": "eu-west-1",
        "vpc_id": "vpc-0a1b2c3d4e5f60718",
        "query_timestamp": "2026-12-20T10:41:10Z",
        "query_name": "x7f3k2q9.tunnel.example.net.",
        "query_type": "TXT",
        "query_class": "IN",
        "rcode": "NXDOMAIN",
        "answers": [],
        "srcaddr": "10.0.1.25",
        "srcport": "40118",
        "transport": "UDP",
        "srcids": {"instance": "i-0a1b2c3d4e5f60718"},
    },
    {
        "version": "1.100000",
        "account_id": "111122223333",
        "region": "eu-west-1",
        "vpc_id": "vpc-0a1b2c3d4e5f60718",
        "query_timestamp": "2026-12-20T10:42:31Z",
        "query_name": "malware-test.example.org.",
        "query_type": "AAAA",
        "query_class": "IN",
        "rcode": "NODATA",
        "answers": [],
        "srcaddr": "2001:db8:0:1::25",
        "srcport": "53977",
        "transport": "TCP",
        "srcids": {"instance": "i-0f9e8d7c6b5a40312"},
        "firewall_rule_action": "BLOCK",
        "firewall_rule_group_id": "rslvr-frg-0a1b2c3d4e5f6071",
        "firewall_domain_list_id": "rslvr-fdl-0a1b2c3d4e5f6071",
    },
)

SOURCE = register(SourceType(
    id="aws:route53resolver",
    title="Amazon Route 53 Resolver query logs",
    category="network",
    connection=("s3",),
    default_format="jsonl",
    default_compression="gzip",
    # AWSLogs/<account>/vpcdnsquerylogs/<vpc>/YYYY/MM/DD/<file>.log.gz
    key_regex=r"(^|/)AWSLogs/\d{12}/vpcdnsquerylogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$",
    timestamp_paths=("query_timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
