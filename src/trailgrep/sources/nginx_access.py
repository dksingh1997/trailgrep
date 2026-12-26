"""nginx access logs in the predefined `combined` format (`nginx:access`).

    log_format combined '$remote_addr - $remote_user [$time_local] '
                        '"$request" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent"';

Format: https://nginx.org/en/docs/http/ngx_http_log_module.html#log_format
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._accesslog import SETUP_SHIPPING, normalize_access, parse_combined
from ._common import safe


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one request to the `ecs` object."""
    return normalize_access(event, "nginx")


SETUP = """\
1. Keep nginx on its default access log format, or set it explicitly in the `http`
   block: `access_log /var/log/nginx/access.log combined;`.
""" + SETUP_SHIPPING.format(first=2, second=3, third=4, source="nginx:access")

# Lines in the `combined` format defined on the nginx page above. nginx writes a request
# it cannot parse (here a TLS handshake sent to a plain HTTP port) with status 400.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": '198.51.100.24 - alice [20/Dec/2026:11:10:00 +0000] '
                   '"GET /admin/users?page=2 HTTP/1.1" 200 5120 '
                   '"https://app.example.com/admin" "Mozilla/5.0 (X11; Linux x86_64) '
                   'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"'
    },
    {
        "message": '203.0.113.80 - - [20/Dec/2026:11:10:04 +0000] '
                   '"POST /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31.0"'
    },
    {
        "message": '203.0.113.80 - - [20/Dec/2026:11:10:09 +0000] '
                   '"\\x16\\x03\\x01\\x02\\x00\\x01\\x00\\x01\\xFC\\x03\\x03" 400 157 "-" "-"'
    },
)

SOURCE = register(SourceType(
    id="nginx:access",
    title="nginx access logs",
    category="network",
    connection=("s3",),
    default_format="text",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_combined,
))
