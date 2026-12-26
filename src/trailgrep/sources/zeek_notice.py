"""Zeek notices, `notice.log` (`zeek:notice`).

A notice is Zeek's way of saying that a script found something worth a look: password
guessing, an invalid certificate, a scan. `note` names the kind, `msg` and `sub` explain
it, and `src`, `dst` and `p` name the hosts when there is no single connection.
Reference: https://docs.zeek.org/en/master/frameworks/notice.html
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _zeek

PATH = "notice"
normalize = _zeek.normalizer(PATH)
parse_line = _zeek.parse_line(PATH)

SETUP = _zeek.setup(PATH, "zeek:notice",
                    "It is small, and the Zeek log that is closest to an alert feed.")

# The first sample is the tab-separated example of the Zeek notice framework page,
# unchanged. The second uses the same fields, as JSON, for a certificate notice on one
# connection.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": "1427726759.303199\t-\t-\t-\t-\t-\t-\t-\t-\t-\tSSH::Password_Guessing\t"
                "192.168.56.1 appears to be guessing SSH passwords (seen in 10 connections).\t"
                "Sampled servers:  192.168.56.103, 192.168.56.103, 192.168.56.103, "
                "192.168.56.103, 192.168.56.103\t192.168.56.1\t-\t-\t-\t-\t"
                "Notice::ACTION_EMAIL,Notice::ACTION_LOG\tssh_alerts@example.net\t3600.000000\t"
                "F\t-\t-\t-\t-\t-"},
    {"message": '{"ts":1797767585.770214,"uid":"CNBx9t2ZuSIVlOhBRl","id.orig_h":"10.0.1.25",'
                '"id.orig_p":49812,"id.resp_h":"203.0.113.80","id.resp_p":8443,"proto":"tcp",'
                '"note":"SSL::Invalid_Server_Cert","msg":"SSL certificate validation failed '
                'with (self signed certificate)","sub":"CN=c2.example.net","src":"10.0.1.25",'
                '"dst":"203.0.113.80","p":8443,"actions":["Notice::ACTION_LOG"],'
                '"suppress_for":3600.0}'},
)

SOURCE = register(SourceType(
    id="zeek:notice",
    title="Zeek notices",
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
