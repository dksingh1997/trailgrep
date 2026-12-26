"""Zeek HTTP log, `http.log` (`zeek:http`).

One record per HTTP request and its response that Zeek saw in clear text: method, host,
URI, user agent and status code.
Reference: https://docs.zeek.org/en/master/logs/http.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _zeek

PATH = "http"
normalize = _zeek.normalizer(PATH)
parse_line = _zeek.parse_line(PATH)

SETUP = _zeek.setup(PATH, "zeek:http",
                    "It holds clear-text HTTP only. Requests inside TLS are in `ssl.log`.")

# The first sample is the JSON example of the Zeek http.log page with the server address
# and host name replaced. The second uses the same fields for a request that was refused.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": '{"ts":1591367999.512593,"uid":"C5bLoe2Mvxqhawzqqd","id.orig_h":"192.168.4.76",'
                '"id.orig_p":46378,"id.resp_h":"203.0.113.133","id.resp_p":80,"trans_depth":1,'
                '"method":"GET","host":"www.example.com","uri":"/","version":"1.1",'
                '"user_agent":"curl/7.47.0","request_body_len":0,"response_body_len":39,'
                '"status_code":200,"status_msg":"OK","tags":[],'
                '"resp_fuids":["FEEsZS1w0Z0VJIb5x4"],"resp_mime_types":["text/plain"]}'},
    {"message": '{"ts":1797767472.004118,"uid":"CUM0KZ3MLUfNB0cl11","id.orig_h":"198.51.100.24",'
                '"id.orig_p":51822,"id.resp_h":"10.0.1.25","id.resp_p":8080,"trans_depth":1,'
                '"method":"POST","host":"intranet.example.com","uri":"/admin/login?next=%2F",'
                '"version":"1.1","user_agent":"python-requests/2.32.3","request_body_len":44,'
                '"response_body_len":162,"status_code":403,"status_msg":"Forbidden","tags":[],'
                '"username":"admin","resp_mime_types":["text/html"]}'},
)

SOURCE = register(SourceType(
    id="zeek:http",
    title="Zeek HTTP log",
    category="network",
    connection=("s3",),
    default_format="text",
    default_compression="auto",
    key_regex=_zeek.key_regex(PATH),
    timestamp_paths=("ts",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    line_parser=_zeek.line_parser(PATH),
))
