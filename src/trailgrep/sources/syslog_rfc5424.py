"""Syslog lines in the format of RFC 5424 (`syslog:rfc5424`).

    <34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed ...

The newer syslog format: a full RFC 3339 time with zone, separate fields for the
application, process id and message id, and optional structured data in square brackets.
RFC: https://www.rfc-editor.org/rfc/rfc5424
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _syslog

parse_line = _syslog.parse_line_5424
normalize = _syslog.normalizer(parse_line)

SETUP = """\
1. Make your syslog daemon write RFC 5424 lines to a file. rsyslog: use the template
   `RSYSLOG_SyslogProtocol23Format` on the file action. syslog-ng: add
   `flags(syslog-protocol)` to the destination.
2. Structured data, the part in square brackets, becomes the object
   `structured_data`, with one object per element and one field per parameter. An
   element id that contains `@` needs backticks in a query, for example
   `` `structured_data.exampleSDID@32473.eventID`=1011 ``.
""" + _syslog.SETUP_SHIPPING % {"source": "syslog:rfc5424"}

# The first three samples are examples 1, 2 and 3 of RFC 5424, section 6.5, each on
# one line and without the byte order mark. The last one is an OpenSSH message in the
# same format.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - "
                "'su root' failed for lonvick on /dev/pts/8"},
    {"message": "<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - "
                "%% It's time to make the do-nuts."},
    {"message": '<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 '
                '[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] '
                'An application event log entry...'},
    {"message": "<86>1 2026-12-20T11:58:40.218304+00:00 bastion-01 sshd 20131 - - "
                "Accepted publickey for alice from 198.51.100.24 port 42146 ssh2: ED25519 "
                "SHA256:examplekeyfingerprint"},
)

SOURCE = register(SourceType(
    id="syslog:rfc5424",
    title="Syslog (RFC 5424)",
    category="endpoint",
    connection=("s3", "push"),
    default_format="text",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
