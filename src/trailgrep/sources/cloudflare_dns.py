"""Cloudflare DNS logs from Logpush (`cloudflare:dns`).

Covers the authoritative `dns_logs` dataset and tolerates the Zero Trust `gateway_dns`
dataset, which names the same things differently (`SrcIP`, `RCode`, `Datetime`).

Logpush names the files of every dataset alike, so the key pattern matches the Logpush
file name and refuses a key that has a folder named after the HTTP datasets (`http`,
`http_requests`, `gateway_http`). See `cloudflare_http` for the full explanation. A key
without such a folder matches both source types; the index rule's prefix must then be
the path of the DNS job.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._cloudflare import LOGPUSH_FILE, not_under
from ._common import (DNS_RCODES, DNS_TYPES, FAILURE, SUCCESS, dns_name, ecs, email, first,
                      integer, ip, safe, text)


def _named(value: Any, table: Dict[int, str]) -> Optional[str]:
    """The name of a numeric DNS code, or the value itself when it is already a name."""
    number = integer(value)
    if number is not None:
        return table.get(number, str(number))
    found = text(value)
    return found.upper() if found else None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one DNS query record to the `ecs` object."""
    name = dns_name(event.get("QueryName"))
    rcode = _named(first(event.get("ResponseCode"), event.get("RCode")), DNS_RCODES)
    decision = text(event.get("ResolverDecision"))
    blocked = decision is not None and "block" in decision.lower()
    outcome = None
    if blocked:
        outcome = FAILURE
    elif rcode is not None:
        outcome = SUCCESS if rcode == "NOERROR" else FAILURE
    user = first(event.get("Email"), event.get("UserID"))
    return ecs({
        "event.action": "dns.query" if name else None,
        "event.outcome": outcome,
        "event.provider": "cloudflare",
        "user.name": user,
        "user.id": text(event.get("UserID")),
        "user.email": email(event.get("Email")),
        "source.ip": ip(event.get("SourceIP")) or ip(event.get("SrcIP")),
        "dns.question.name": name,
        "dns.question.type": first(event.get("QueryTypeName"))
                             or _named(event.get("QueryType"), DNS_TYPES),
        "dns.response_code": rcode,
        "resource.name": name,
        "resource.type": "domain" if name else None,
        "error.code": (decision if blocked else rcode) if outcome == FAILURE else None,
    })


SETUP = """\
1. Logpush needs a Cloudflare Enterprise plan. In the dashboard open **Analytics & Logs
   > Logpush** and create a job for the **DNS logs** dataset of the zone. For Zero Trust
   resolver logs choose the account-level **Gateway DNS** dataset instead.
2. Choose **Amazon S3** as the destination, enter the bucket and a path, and complete
   the ownership challenge.
3. Select all fields. Keep the timestamp format as RFC 3339.
4. Give the job a path of its own, for example `cloudflare/dns/`. Every Logpush
   dataset uses the same file names, so the path is the only thing that tells DNS
   files from HTTP request files.
5. In Trailgrep add an S3 source of type `cloudflare:dns` with the bucket and that path
   as the prefix.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "ColoCode": "DUB",
        "EDNSSubnet": "198.51.100.0",
        "EDNSSubnetLength": 24,
        "QueryName": "app.example.com",
        "QueryType": 1,
        "ResponseCached": False,
        "ResponseCode": 0,
        "SourceIP": "198.51.100.24",
        "Timestamp": "2026-12-20T10:22:00Z",
    },
    {
        "ColoCode": "AMS",
        "EDNSSubnet": "",
        "EDNSSubnetLength": 0,
        "QueryName": "x7f3k2q9.tunnel.example.com",
        "QueryType": 16,
        "ResponseCached": False,
        "ResponseCode": 3,
        "SourceIP": "2001:db8:1f0a::4c2",
        "Timestamp": "2026-12-20T10:22:04Z",
    },
    {
        "Datetime": "2026-12-20T10:23:11Z",
        "DeviceID": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "DeviceName": "laptop-example-01",
        "Email": "bob@example.com",
        "Location": "Dublin office",
        "MatchedCategoryNames": ["Malware"],
        "Policy": "Block security threats",
        "PolicyID": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
        "QueryName": "malware-test.example.net",
        "QueryType": 28,
        "QueryTypeName": "AAAA",
        "RCode": 0,
        "ResolverDecision": "blockedByCategory",
        "SrcIP": "192.0.2.61",
        "SrcPort": 53211,
        "UserID": "2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f",
    },
)

SOURCE = register(SourceType(
    id="cloudflare:dns",
    title="Cloudflare DNS logs",
    category="network",
    connection=("s3", "push"),
    default_format="jsonl",
    default_compression="gzip",
    key_regex=not_under("http", "http_requests", "gateway_http") + LOGPUSH_FILE,
    timestamp_paths=("Timestamp", "Datetime"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
