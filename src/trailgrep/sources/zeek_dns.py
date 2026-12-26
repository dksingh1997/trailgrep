"""Zeek DNS log, `dns.log` (`zeek:dns`).

One record per DNS query that Zeek saw on the wire, joined with its response: the name
asked for, the record type, the response code and the answers.
Reference: https://docs.zeek.org/en/master/logs/dns.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _zeek

PATH = "dns"
normalize = _zeek.normalizer(PATH)
parse_line = _zeek.parse_line(PATH)

SETUP = _zeek.setup(PATH, "zeek:dns", "It holds every DNS query and its response.")

# The first two samples are the JSON examples of the Zeek dns.log page with the resolver
# address, the queried name and the answers replaced. The third uses the same fields for
# a name that does not exist.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": '{"ts":1774911641.78917,"uid":"CHhAvVGS1DHFjwGM9","id.orig_h":"172.17.0.2",'
                '"id.orig_p":36844,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp",'
                '"trans_id":54060,"query":"example.org","qclass":1,"qclass_name":"C_INTERNET",'
                '"qtype":28,"qtype_name":"AAAA","rcode":0,"rcode_name":"NOERROR","AA":false,'
                '"TC":false,"RD":true,"RA":false,"Z":2,"rejected":false,"opcode":0,'
                '"opcode_name":"query"}'},
    {"message": '{"ts":1774911641.803041,"uid":"CHhAvVGS1DHFjwGM9","id.orig_h":"172.17.0.2",'
                '"id.orig_p":36844,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp",'
                '"trans_id":20661,"rtt":0.03837108612060547,"query":"example.org","qclass":1,'
                '"qclass_name":"C_INTERNET","qtype":1,"qtype_name":"A","rcode":0,'
                '"rcode_name":"NOERROR","AA":false,"TC":false,"RD":true,"RA":true,"Z":2,'
                '"answers":["203.0.113.150","203.0.113.212"],"TTLs":[60.0,60.0],'
                '"rejected":false,"opcode":0,"opcode_name":"query"}'},
    {"message": '{"ts":1797767430.552019,"uid":"CtPZjS20MLrsMUOJi2","id.orig_h":"10.0.1.25",'
                '"id.orig_p":53211,"id.resp_h":"10.0.0.2","id.resp_p":53,"proto":"udp",'
                '"trans_id":16000,"rtt":0.012,"query":"x7f3k2q9.tunnel.example.com","qclass":1,'
                '"qclass_name":"C_INTERNET","qtype":16,"qtype_name":"TXT","rcode":3,'
                '"rcode_name":"NXDOMAIN","AA":false,"TC":false,"RD":true,"RA":true,"Z":0,'
                '"rejected":false,"opcode":0,"opcode_name":"query"}'},
)

SOURCE = register(SourceType(
    id="zeek:dns",
    title="Zeek DNS log",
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
