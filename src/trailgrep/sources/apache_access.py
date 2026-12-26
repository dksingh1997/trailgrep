"""Apache HTTP Server access logs in the Combined Log Format (`apache:access`).

    LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-agent}i\\"" combined

The Common Log Format (the same line without the last two fields) and `vhost_combined`
(with `%v:%p` in front) are read too.

Format: https://httpd.apache.org/docs/2.4/logs.html#accesslog
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._accesslog import SETUP_SHIPPING, normalize_access, parse_combined
from ._common import safe


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one request to the `ecs` object."""
    return normalize_access(event, "apache")


SETUP = """\
1. Make sure the virtual host logs in the combined format:
   `CustomLog "logs/access_log" combined`. Debian and Ubuntu packages use
   `vhost_combined` for the default site, which also works.
""" + SETUP_SHIPPING.format(first=2, second=3, third=4, source="apache:access")

# The first sample is the Combined Log Format example of the Apache page above, with the
# loopback client address replaced. The others show a failed request and `vhost_combined`.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": '198.51.100.24 - frank [10/Oct/2000:13:55:36 -0700] '
                   '"GET /apache_pb.gif HTTP/1.0" 200 2326 '
                   '"http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"'
    },
    {
        "message": '203.0.113.80 - - [20/Dec/2026:11:12:30 +0000] '
                   '"GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh HTTP/1.1" 403 199 "-" '
                   '"curl/8.4.0"'
    },
    {
        "message": 'www.example.com:443 198.51.100.24 - - [20/Dec/2026:11:12:41 +0000] '
                   '"POST /login HTTP/1.1" 302 - "https://www.example.com/login" '
                   '"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"'
    },
)

SOURCE = register(SourceType(
    id="apache:access",
    title="Apache HTTP Server access logs",
    category="network",
    connection=("s3",),
    default_format="text",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_combined,
))
