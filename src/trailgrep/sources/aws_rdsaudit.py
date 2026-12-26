"""Amazon Aurora and RDS database audit logs (`aws:rdsaudit`).

Three line formats are read:

- Aurora MySQL Advanced Auditing: `timestamp,serverhost,username,host,connectionid,
  queryid,operation,database,object,retcode`, where the timestamp is Unix time in
  microseconds.
- The MariaDB Audit Plugin of RDS for MySQL and MariaDB: the same fields, with the
  timestamp written as `20261220 10:50:00`.
- pgAudit on Aurora PostgreSQL and RDS for PostgreSQL: a PostgreSQL log line with the
  default RDS prefix (`time:client(port):user@database:[pid]:`) followed by
  `AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.t,<statement>,<parameters>`.

The logs reach S3 through CloudWatch Logs and Firehose. The fields of the audit line
become the fields of the event; `timestamp` is the time of the audit record.
"""

from __future__ import annotations

import csv
import re
from typing import Any, Dict, List, Optional, Tuple

from . import SourceType, register
from ._cloudwatch import (FORMAT, KEY_REGEX, UNWRAP, cloud_fields, delivery_steps, log_event,
                          message_text)
from ._common import FAILURE, SUCCESS, ecs, integer, ip, make_time, safe, text

FIELDS = ("timestamp", "serverhost", "username", "host", "connectionid", "queryid",
          "operation", "database", "object", "retcode")
PGAUDIT_FIELDS = ("audit_type", "statement_id", "substatement_id", "class", "command",
                  "object_type", "object_name", "statement", "parameter")
_PLUGIN_TIME = re.compile(r"^(\d{4})(\d{2})(\d{2}) (\d{2}):(\d{2}):(\d{2})$")
_PG_LINE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? UTC:([^:(]*)(?:\((\d+)\))?:"
    r"([^@:]*)@([^:]*):\[(\d+)\]:(\w+):\s+AUDIT:\s+(.*)$", re.S)
# /aws/rds/cluster/<cluster>/audit, /aws/rds/instance/<instance>/audit or .../postgresql
_GROUP = re.compile(r"^/aws/rds/(cluster|instance)/([^/]+)/")


def _mysql(line: str) -> Optional[Dict[str, Any]]:
    head = line.rstrip("\r\n").split(",", 8)
    if len(head) != 9 or "," not in head[8]:
        return None
    # The statement may contain commas, so the return code is whatever follows the last one.
    statement, _, code = head[8].rpartition(",")
    out: Dict[str, Any] = {}
    stamp = head[0].strip()
    plugin = _PLUGIN_TIME.match(stamp)
    if plugin:
        out["timestamp"] = make_time(*plugin.groups())  # the server clock; RDS runs on UTC
    elif integer(stamp) is not None:
        out["timestamp"] = integer(stamp)
    else:
        return None
    if out["timestamp"] is None or integer(code) is None or not head[6].strip().isupper():
        return None
    for name, value in zip(FIELDS[1:8], head[1:8]):
        if value != "":
            out[name] = integer(value) if name in ("connectionid", "queryid") else value
    if len(statement) >= 2 and statement[0] == "'" and statement[-1] == "'":
        statement = statement[1:-1].replace("\\'", "'")
    if statement:
        out["object"] = statement
    out["retcode"] = integer(code)
    return out


def _pgaudit(line: str) -> Optional[Dict[str, Any]]:
    match = _PG_LINE.match(line)
    if not match:
        return None
    (year, month, day, hour, minute, second, client, port, user, database, pid, level,
     payload) = match.groups()
    try:
        cells: List[str] = next(csv.reader([payload]))
    except (csv.Error, StopIteration):
        return None
    out: Dict[str, Any] = {"timestamp": make_time(year, month, day, hour, minute, second),
                           "pid": integer(pid), "log_level": level}
    for name, value in (("host", client), ("port", integer(port)), ("username", user),
                        ("database", database)):
        if value not in (None, "", "[unknown]", "[local]"):
            out[name] = value
    for name, value in zip(PGAUDIT_FIELDS, cells):
        if value != "":
            out[name] = integer(value) if name.endswith("_id") else value
    return out


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Turn one audit log line into named fields.

    Returns None for a blank line and `{"message": line}` for a line in none of the three
    formats (PostgreSQL logs carry ordinary server messages beside the audit lines).
    """
    if not isinstance(line, str) or not line.strip():
        return None
    return _pgaudit(line) or _mysql(line) or {"message": line}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit record to the `ecs` object."""
    fields = event
    line = message_text(event)
    if line is not None and "operation" not in event and "audit_type" not in event:
        fields = dict(event)
        fields.update(parse_line(line) or {})
    action = text(fields.get("operation")) or text(fields.get("command"))
    code = integer(fields.get("retcode"))
    outcome = None
    if code is not None:
        outcome = SUCCESS if code == 0 else FAILURE
    elif action == "FAILED_CONNECT":
        outcome = FAILURE
    group = _GROUP.match(text(event.get("logGroup")) or "")
    # The most specific thing named: the object, else the database, else the instance.
    if text(fields.get("object_name")):
        target = text(fields.get("object_name"))
        kind = (text(fields.get("object_type")) or "table").lower()
    elif text(fields.get("database")):
        target, kind = text(fields.get("database")), "database"
    elif group:
        target, kind = group.group(2), group.group(1)
    else:
        target = text(fields.get("serverhost"))
        kind = "instance" if target else None
    out = {
        "event.action": action,
        "event.outcome": outcome,
        "event.provider": "rds.amazonaws.com",
        "user.name": text(fields.get("username")),
        "source.ip": ip(fields.get("host")),
        "source.port": integer(fields.get("port")),
        "resource.name": target,
        "resource.type": kind,
        # MySQL and MariaDB put the server error number in the return code.
        "error.code": text(code) if outcome == FAILURE and code else None,
    }
    out.update(cloud_fields(event))
    return ecs(out)


SETUP = """\
1. Turn auditing on. Aurora MySQL: set `server_audit_logging` to `1` and
   `server_audit_events` (for example `CONNECT,QUERY_DCL,QUERY_DDL`) in the cluster
   parameter group. RDS for MySQL or MariaDB: add the `MARIADB_AUDIT_PLUGIN` option to
   the option group. PostgreSQL: add `pgaudit` to `shared_preload_libraries`, set
   `pgaudit.log`, and run `CREATE EXTENSION pgaudit`.
2. Modify the cluster or instance and, under **Log exports**, publish the **Audit log**
   (the **PostgreSQL log** for pgAudit) to CloudWatch Logs. The log group is named
   `/aws/rds/cluster/<cluster>/audit` or `/aws/rds/instance/<instance>/audit`.
""" + delivery_steps(3, "aws:rdsaudit", "rds-audit/") + """\
7. Logging every query is expensive on a busy database. Start with connections and
   schema or permission changes, then widen the event list if you need more.
"""

_AURORA = "/aws/rds/cluster/orders-cluster/audit"
_STREAM = "orders-instance-1"

# Field order and meanings: "Using Advanced Auditing with an Amazon Aurora MySQL DB cluster",
# https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Auditing.html ;
# the MariaDB Audit Plugin log format, https://mariadb.com/kb/en/mariadb-audit-plugin-log-format/ ;
# and pgAudit, https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Appendix.PostgreSQL.CommonDBATasks.pgaudit.html
SAMPLES: Tuple[Dict[str, Any], ...] = (
    log_event("111122223333", _AURORA, _STREAM,
              "37250000000000000000000000000000000000000000000000000031", 1797763800123,
              "1797763800123456,orders-instance-1,app_rw,198.51.100.24,4821,90122,QUERY,"
              "orders,'GRANT ALL PRIVILEGES ON orders.* TO \\'reporting\\'@\\'%\\'',0"),
    log_event("111122223333", _AURORA, _STREAM,
              "37250000000000000000000000000000000000000000000000000032", 1797763805000,
              "1797763805000311,orders-instance-1,root,203.0.113.80,4822,0,FAILED_CONNECT,,,1045"),
    log_event("111122223333", "/aws/rds/instance/billing-db/audit", "billing-db",
              "37250000000000000000000000000000000000000000000000000033", 1797763810000,
              "20261220 10:50:10,ip-10-0-1-25,admin,198.51.100.24,77,412,QUERY,billing,"
              "'DROP TABLE invoices_2019',0"),
    log_event("111122223333", "/aws/rds/cluster/ledger-cluster/postgresql",
              "ledger-instance-1.0",
              "37250000000000000000000000000000000000000000000000000034", 1797763815000,
              "2026-12-20 10:50:15 UTC:198.51.100.24(51822):ledger_admin@ledger:[20417]:LOG:  "
              "AUDIT: SESSION,3,1,ROLE,GRANT,TABLE,public.accounts,"
              "\"GRANT SELECT, UPDATE ON public.accounts TO analyst\",<not logged>"),
)

SOURCE = register(SourceType(
    id="aws:rdsaudit",
    title="AWS Aurora and RDS audit logs",
    category="cloud",
    connection=("s3",),
    default_format=FORMAT,
    default_compression="auto",
    key_regex=KEY_REGEX,
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    unwrap=UNWRAP,
))
