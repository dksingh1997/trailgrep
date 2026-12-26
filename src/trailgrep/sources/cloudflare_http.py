"""Cloudflare HTTP request logs from Logpush, dataset `http_requests` (`cloudflare:http`).

Logpush gives the files of every dataset the same name, `<start>_<end>_<id>.log.gz`, and
the folder above them is whatever path the job was given, so the object key alone
cannot say which dataset a file holds. The key pattern therefore does two things: it
matches the Logpush file name, and it refuses a key that has a folder named after
another dataset (`dns`, `dns_logs`, `gateway_dns`, `dns_firewall_logs`). A key without
such a folder matches both `cloudflare:http` and `cloudflare:dns`; in that case the
index rule's prefix must be the path of the HTTP job.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._cloudflare import LOGPUSH_FILE, not_under
from ._common import country, ecs, first, integer, ip, safe, status_outcome, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one HTTP request record to the `ecs` object.

    Logpush jobs choose their own field list, so every field is optional.
    """
    status = integer(event.get("EdgeResponseStatus"))
    outcome = status_outcome(status)
    host = text(event.get("ClientRequestHost"))
    path = first(event.get("ClientRequestPath"), event.get("ClientRequestURI"))
    if path and "?" in path:
        path = path.split("?", 1)[0]
    return ecs({
        "event.action": text(event.get("ClientRequestMethod")),
        "event.outcome": outcome,
        "event.provider": "cloudflare",
        "source.ip": ip(event.get("ClientIP")),
        "source.port": integer(event.get("ClientSrcPort")),
        "source.geo.country_iso_code": country(event.get("ClientCountry")),
        "user_agent.original": text(event.get("ClientRequestUserAgent")),
        "destination.ip": ip(event.get("OriginIP")),
        "url.domain": host,
        "url.path": path,
        "http.request.method": text(event.get("ClientRequestMethod")),
        "http.response.status_code": status,
        "resource.name": host,
        "resource.type": "host" if host else None,
        "error.code": text(status) if outcome == "failure" else None,
    })


SETUP = """\
1. Logpush needs a Cloudflare Enterprise plan. In the dashboard open **Analytics & Logs
   > Logpush** for the zone and create a job for the **HTTP requests** dataset.
2. Choose **Amazon S3** as the destination and enter the bucket and a path. Cloudflare
   asks you to add a bucket policy that lets its IAM user write, then proves ownership
   with a challenge file.
3. Select the fields to send. Include at least `ClientIP`, `ClientRequestHost`,
   `ClientRequestMethod`, `ClientRequestURI`, `ClientRequestUserAgent`, `ClientCountry`,
   `EdgeResponseStatus`, `EdgeStartTimestamp` and `RayID`.
4. Keep the timestamp format as RFC 3339. Unix seconds and nanoseconds also work.
5. Give the job a path of its own, for example `cloudflare/http/`. Every Logpush
   dataset uses the same file names, so the path is the only thing that tells HTTP
   request files from DNS files.
6. In Trailgrep add an S3 source of type `cloudflare:http` with the bucket and that path
   as the prefix. Logpush can also post to an HTTP endpoint; use a Trailgrep push
   receiver for that.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "CacheCacheStatus": "dynamic",
        "ClientASN": 64496,
        "ClientCountry": "ie",
        "ClientDeviceType": "desktop",
        "ClientIP": "198.51.100.24",
        "ClientRequestHost": "app.example.com",
        "ClientRequestMethod": "POST",
        "ClientRequestPath": "/api/v1/login",
        "ClientRequestProtocol": "HTTP/2",
        "ClientRequestReferer": "https://app.example.com/login",
        "ClientRequestScheme": "https",
        "ClientRequestURI": "/api/v1/login?next=%2Fdashboard",
        "ClientRequestUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                                  "Chrome/131.0.0.0 Safari/537.36",
        "ClientSSLProtocol": "TLSv1.3",
        "ClientSrcPort": 51822,
        "EdgeColoCode": "DUB",
        "EdgeEndTimestamp": "2026-12-20T10:20:00.214Z",
        "EdgeResponseBytes": 1843,
        "EdgeResponseStatus": 200,
        "EdgeStartTimestamp": "2026-12-20T10:20:00.102Z",
        "OriginIP": "192.0.2.10",
        "OriginResponseStatus": 200,
        "RayID": "8f2a1b3c4d5e6f70",
        "SecurityAction": "",
        "WAFAttackScore": 92,
        "ZoneName": "example.com",
    },
    {
        "CacheCacheStatus": "unknown",
        "ClientASN": 64500,
        "ClientCountry": "nl",
        "ClientDeviceType": "desktop",
        "ClientIP": "203.0.113.80",
        "ClientRequestHost": "app.example.com",
        "ClientRequestMethod": "GET",
        "ClientRequestPath": "/wp-admin/install.php",
        "ClientRequestProtocol": "HTTP/1.1",
        "ClientRequestReferer": "",
        "ClientRequestScheme": "https",
        "ClientRequestURI": "/wp-admin/install.php?step=1",
        "ClientRequestUserAgent": "python-requests/2.31.0",
        "ClientSSLProtocol": "TLSv1.2",
        "ClientSrcPort": 44321,
        "EdgeColoCode": "AMS",
        "EdgeEndTimestamp": "2026-12-20T10:21:05.009Z",
        "EdgeResponseBytes": 4521,
        "EdgeResponseStatus": 403,
        "EdgeStartTimestamp": "2026-12-20T10:21:05.001Z",
        "OriginIP": "",
        "OriginResponseStatus": 0,
        "RayID": "8f2a1b9d0e1f2a3b",
        "SecurityAction": "block",
        "SecurityRuleID": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "SecuritySources": ["firewallManaged"],
        "WAFAttackScore": 4,
        "ZoneName": "example.com",
    },
)

SOURCE = register(SourceType(
    id="cloudflare:http",
    title="Cloudflare HTTP requests",
    category="network",
    connection=("s3", "push"),
    default_format="jsonl",
    default_compression="gzip",
    # Logpush names files <start>_<end>_<id>.log.gz, for example
    # 20261220/20261220T102000Z_20261220T102100Z_a1b2c3d4.log.gz
    key_regex=not_under("dns", "dns_logs", "gateway_dns", "dns_firewall_logs") + LOGPUSH_FILE,
    timestamp_paths=("EdgeStartTimestamp", "EdgeEndTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
