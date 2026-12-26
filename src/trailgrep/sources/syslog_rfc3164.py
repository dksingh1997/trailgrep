"""Syslog lines in the BSD format of RFC 3164 (`syslog:rfc3164`).

    <34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8

This is what `/var/log/messages`, `/var/log/auth.log` and most network devices produce.
Files written by a syslog daemon leave the `<priority>` out, which is accepted. The time
has no year and no zone: see `parse_3164` for how Trailgrep fills them in.
RFC: https://www.rfc-editor.org/rfc/rfc3164
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _syslog

parse_line = _syslog.parse_line_3164
normalize = _syslog.normalizer(parse_line)

SETUP = """\
1. Find the file your syslog daemon writes, for example `/var/log/auth.log` or
   `/var/log/secure` for logins and `/var/log/messages` or `/var/log/syslog` for
   everything else. Network devices send the same format to a syslog collector, which
   writes it to a file.
2. The classic time, `Dec 20 11:58:02`, has no year and no time zone. Trailgrep reads it
   as UTC and picks the latest year that does not put the event in the future. If your
   hosts do not run in UTC, or you load files that are more than a year old, switch
   the daemon to RFC 3339 times first (rsyslog: `RSYSLOG_FileFormat`), which Trailgrep
   reads in the same position, or use `syslog:rfc5424`.
""" + _syslog.SETUP_SHIPPING % {"source": "syslog:rfc3164"}

# The first two samples are examples from RFC 3164, sections 5.4 and 5.3. The others
# are in the same format, as OpenSSH and sudo write them to the authentication log.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"},
    {"message": "<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!"},
    {"message": "Dec 20 11:58:02 bastion-01 sshd[20114]: Failed password for invalid user "
                "admin from 203.0.113.80 port 51822 ssh2"},
    {"message": "Dec 20 11:58:40 bastion-01 sshd[20131]: Accepted publickey for alice from "
                "198.51.100.24 port 42146 ssh2: ED25519 SHA256:examplekeyfingerprint"},
    {"message": "Dec 20 11:59:05 bastion-01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; "
                "USER=root ; COMMAND=/usr/bin/cat /etc/shadow"},
)

SOURCE = register(SourceType(
    id="syslog:rfc3164",
    title="Syslog (RFC 3164)",
    category="endpoint",
    connection=("s3", "push"),
    default_format="text",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
