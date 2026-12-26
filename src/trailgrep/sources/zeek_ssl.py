"""Zeek TLS log, `ssl.log` (`zeek:ssl`).

One record per TLS handshake that Zeek saw: protocol version, cipher, the server name
the client asked for and whether the handshake completed.
Reference: https://docs.zeek.org/en/master/logs/ssl.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _zeek

PATH = "ssl"
normalize = _zeek.normalizer(PATH)
parse_line = _zeek.parse_line(PATH)

SETUP = _zeek.setup(PATH, "zeek:ssl",
                    "It records TLS handshakes; the encrypted content is not visible to Zeek.")

# The first sample is the JSON example of the Zeek ssl.log page with the server address,
# the server name and the certificate subject replaced. The second uses the same fields
# for a handshake that did not complete.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": '{"ts":1598377391.921726,"uid":"CsukF91Bx9mrqdEaH9","id.orig_h":"192.168.4.49",'
                '"id.orig_p":56718,"id.resp_h":"203.0.113.10","id.resp_p":443,'
                '"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",'
                '"curve":"secp256r1","server_name":"www.example.com","resumed":false,'
                '"next_protocol":"h2","established":true,'
                '"cert_chain_fuids":["F2XEvj1CahhdhtfvT4","FZ7ygD3ERPfEVVohG9",'
                '"F7vklpOKI4yX9wmvh","FAnbnR32nIIr2j9XV"],"client_cert_chain_fuids":[],'
                '"subject":"CN=www.example.com","issuer":"CN=Amazon,OU=Server CA 1B,O=Amazon,'
                'C=US"}'},
    {"message": '{"ts":1797767560.331507,"uid":"CNBx9t2ZuSIVlOhBRl","id.orig_h":"10.0.1.25",'
                '"id.orig_p":49812,"id.resp_h":"203.0.113.80","id.resp_p":8443,'
                '"version":"TLSv10","server_name":"c2.example.net","resumed":false,'
                '"established":false,"cert_chain_fuids":[],"client_cert_chain_fuids":[]}'},
)

SOURCE = register(SourceType(
    id="zeek:ssl",
    title="Zeek TLS log",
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
