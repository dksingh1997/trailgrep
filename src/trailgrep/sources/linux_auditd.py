"""Linux audit daemon records, `audit.log` (`linux:auditd`).

    type=SYSCALL msg=audit(1234874638.599:5207): arch=c000003e syscall=2 success=yes ...

Every line is one record: a type, a time and serial number, then `key=value` pairs. One
audited action writes several records (`SYSCALL`, `CWD`, `PATH`, ...) that share the
serial number. Trailgrep keeps each record as its own event; `serial` joins them.
Format: https://documentation.suse.com/sles/15-SP6/html/SLES-all/cha-audit-comp.html
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, ecs, first, integer, ip, line_of, safe, text, utc_text

_RECORD = re.compile(r"^(?:node=(\S+) )?type=(\S+) msg=audit\((\d{1,12})(?:\.(\d{1,6}))?:(\d+)\):"
                     r" ?(.*)$", re.S)
_PAIR = re.compile(r"""([A-Za-z0-9_.\-]+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)""")
_HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
_UNSET_ID = 4294967295  # the kernel's "no login user"

_NUMERIC = frozenset((
    "pid", "ppid", "uid", "gid", "auid", "euid", "suid", "fsuid", "egid", "sgid", "fsgid",
    "ouid", "ogid", "ses", "exit", "items", "item", "syscall", "inode", "argc"))
# Fields whose value the kernel writes in hexadecimal when it holds a space or a quote.
_ENCODED = frozenset(("proctitle", "comm", "exe", "name", "cwd", "cmd", "acct", "key", "data",
                      "path", "dir", "exe_path"))
_ENCODED_ARGUMENT = re.compile(r"^a\d+$")


def _value(name: str, raw: str, encoded_arguments: bool) -> Any:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    if name in _NUMERIC:
        number = integer(raw)
        if number is not None:
            return number
    if (name in _ENCODED or (encoded_arguments and _ENCODED_ARGUMENT.match(name))) \
            and _HEX.match(raw):
        decoded = bytes.fromhex(raw).replace(b"\x00", b" ").decode("utf-8", "replace")
        return decoded.strip()
    return raw


def _pairs(body: str, event: Dict[str, Any], encoded_arguments: bool) -> None:
    for name, raw in _PAIR.findall(body):
        if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
            # USER_* records wrap their own pairs in msg='...'.
            inner = raw[1:-1]
            if _PAIR.search(inner):
                _pairs(inner, event, encoded_arguments)
            else:
                event[name] = inner
            continue
        event.setdefault(name, _value(name, raw, encoded_arguments))


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Fields of one audit record.

    Returns None for a blank line and `{"message": line}` for a line that is not an
    audit record. Never raises.
    """
    if not isinstance(line, str):
        return None
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    try:
        match = _RECORD.match(line.lstrip())
        if match is None:
            return {"message": line}
        node, kind, seconds, fraction, serial, body = match.groups()
        stamp = _epoch_text(int(seconds), int((fraction or "0").ljust(6, "0")))
        if stamp is None:
            return {"message": line}
        event: Dict[str, Any] = {"type": kind, "timestamp": stamp, "serial": int(serial)}
        if node:
            event["node"] = node
        # With log_format = ENRICHED the resolved names follow a group separator.
        raw, _, enriched = body.partition("\x1d")
        _pairs(raw, event, kind == "EXECVE")
        _pairs(enriched, event, False)
        return event
    except Exception:  # noqa: BLE001 - a bad line must not stop the file
        return {"message": line}


def _epoch_text(seconds: int, micro: int) -> Optional[str]:
    """RFC 3339 text for the record's time, or None when it is past the year 9999."""
    days, rest = divmod(seconds, 86400)
    if days > 2932896:
        return None
    return utc_text(datetime(1970, 1, 1, tzinfo=timezone.utc)
                    + timedelta(days=days, seconds=rest, microseconds=micro))


def _outcome(event: Dict[str, Any]) -> Optional[str]:
    success = text(event.get("success"))
    if success in ("yes", "no"):
        return SUCCESS if success == "yes" else FAILURE
    result = text(event.get("res"))
    if result in ("success", "1"):
        return SUCCESS
    if result in ("failed", "0"):
        return FAILURE
    return None


def _login_id(event: Dict[str, Any]) -> Optional[str]:
    """The login user id; the process user id when there is no login and no account."""
    # In a record about an account (`acct`), `uid` is the daemon that wrote it.
    for key in ("auid",) if "acct" in event else ("auid", "uid"):
        value = integer(event.get(key))
        if value is not None and value != _UNSET_ID:
            return text(value)
    return None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit record to the `ecs` object."""
    if "type" not in event or "serial" not in event:
        parsed = parse_line(line_of(event))
        if not parsed or "serial" not in parsed:
            return {}
        event = parsed
    kind = text(event.get("type"))
    outcome = _outcome(event)
    path = text(event.get("name")) if kind == "PATH" else None
    program = text(event.get("exe"))
    host = first(event.get("node"))
    if path:
        resource, resource_type = path, "file"
    elif program:
        resource, resource_type = program, "process"
    else:
        resource, resource_type = host, "host" if host else None
    name = first(event.get("acct"), event.get("AUID"), event.get("UID"))
    return ecs({
        "event.action": first(event.get("op"), event.get("SYSCALL"), kind),
        "event.outcome": outcome,
        "event.provider": "auditd",
        "user.name": None if name in ("unset", "?") else name,
        "user.id": _login_id(event),
        "source.ip": ip(event.get("addr")),
        "resource.name": resource,
        "resource.type": resource_type,
        "error.code": text(event.get("exit")) if outcome == FAILURE and kind == "SYSCALL"
        else None,
    })


SETUP = """\
1. Make sure `auditd` runs and that your rules are loaded (`auditctl -l`). Records go
   to `/var/log/audit/audit.log`.
2. In `/etc/audit/auditd.conf` set `log_format = ENRICHED` if you can. The records
   then carry user and system call names (`AUID`, `UID`, `SYSCALL`) next to the
   numbers, and Trailgrep uses them for `ecs.user.name` and `ecs.event.action`.
3. Ship the file to S3 with the log forwarder you already run, or post the lines to
   a Trailgrep push receiver. Keep one record per line, exactly as auditd wrote it.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source (or a push receiver) of type `linux:auditd`.
6. One action writes several records. To see all of them, search for the serial
   number of one, for example `_type=linux:auditd serial=5207`. Trailgrep does not
   merge them into one event.
"""

# The first three samples are the records of one event from the SUSE page above. The
# last two use the same format for a failed and a successful login record; the fifth is
# in the ENRICHED format, whose resolved names follow a group separator character.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {"message": "type=SYSCALL msg=audit(1234874638.599:5207): arch=c000003e syscall=2 "
                "success=yes exit=4 a0=62fb60 a1=0 a2=31 a3=0 items=1 ppid=25400 pid=25616 "
                "auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts1 "
                'ses=1164 comm="less" exe="/usr/bin/less" key="doc_log"'},
    {"message": 'type=CWD msg=audit(1234874638.599:5207):  cwd="/root"'},
    {"message": 'type=PATH msg=audit(1234874638.599:5207): item=0 '
                'name="/var/log/audit/audit.log" inode=1219041 dev=08:06 mode=0100644 ouid=0 '
                "ogid=0 rdev=00:00"},
    {"message": "type=USER_AUTH msg=audit(1797767882.412:8841): pid=20114 uid=0 "
                "auid=4294967295 ses=4294967295 msg='op=PAM:authentication "
                'grantors=? acct="admin" exe="/usr/sbin/sshd" hostname=203.0.113.80 '
                "addr=203.0.113.80 terminal=ssh res=failed'"},
    {"message": "type=SYSCALL msg=audit(1797767945.027:8850): arch=c000003e syscall=257 "
                "success=no exit=-13 a0=ffffff9c a1=7ffd4c2a1f70 a2=0 a3=0 items=1 ppid=20140 "
                "pid=20152 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 "
                'egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=12 comm="cat" exe="/usr/bin/cat" '
                'key="shadow_read"\x1dARCH=x86_64 SYSCALL=openat AUID="alice" UID="alice" '
                'GID="alice" EUID="alice" SUID="alice" FSUID="alice" EGID="alice" '
                'SGID="alice" FSGID="alice"'},
)

SOURCE = register(SourceType(
    id="linux:auditd",
    title="Linux auditd",
    category="endpoint",
    connection=("s3", "push"),
    default_format="text",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
