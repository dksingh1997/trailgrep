"""Zeek connection log, `conn.log` (`zeek:conn`).

One record per connection or flow that Zeek saw: the endpoints, the protocol, the service
it recognized, byte and packet counts, and `conn_state`, which says how the connection
ended.
Reference: https://docs.zeek.org/en/master/logs/conn.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _zeek

PATH = "conn"
normalize = _zeek.normalizer(PATH)
parse_line = _zeek.parse_line(PATH)

SETUP = _zeek.setup(PATH, "zeek:conn", "It is the largest Zeek log: every flow has a record.")

# The first sample is the JSON example of the Zeek conn.log page and the second the
# tab-separated example of the log formats page, both with the public address replaced.
# The third uses the same fields for a connection attempt that was rejected.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": '{"ts":1591367999.430166,"uid":"C5bLoe2Mvxqhawzqqd","id.orig_h":"192.168.4.76",'
                '"id.orig_p":46378,"id.resp_h":"203.0.113.133","id.resp_p":80,"proto":"tcp",'
                '"service":"http","duration":0.25411510467529297,"orig_bytes":77,'
                '"resp_bytes":295,"conn_state":"SF","missed_bytes":0,"history":"ShADadFf",'
                '"orig_pkts":6,"orig_ip_bytes":397,"resp_pkts":4,"resp_ip_bytes":511,'
                '"ip_proto":6}'},
    {"message": "1747147647.668533\tCgnovV3tXhiyU385S\t192.168.1.8\t52917\t203.0.113.212\t80\t"
                "tcp\thttp\t0.098478\t71\t377\tSF\tT\tF\t0\tShADadFf\t6\t335\t4\t549\t-\t6"},
    {"message": '{"ts":1797767400.118204,"uid":"CmES5u32sYpV7JYN","id.orig_h":"198.51.100.24",'
                '"id.orig_p":40112,"id.resp_h":"10.0.1.25","id.resp_p":3389,"proto":"tcp",'
                '"duration":0.000021,"orig_bytes":0,"resp_bytes":0,"conn_state":"REJ",'
                '"local_orig":false,"local_resp":true,"missed_bytes":0,"history":"Sr",'
                '"orig_pkts":1,"orig_ip_bytes":44,"resp_pkts":1,"resp_ip_bytes":40,'
                '"ip_proto":6}'},
)

SOURCE = register(SourceType(
    id="zeek:conn",
    title="Zeek connection log",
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
