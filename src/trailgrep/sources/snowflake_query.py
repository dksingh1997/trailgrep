"""Snowflake query history (`snowflake:query`), rows of `ACCOUNT_USAGE.QUERY_HISTORY`.

Documentation:
https://docs.snowflake.com/en/sql-reference/account-usage/query_history
https://docs.snowflake.com/en/sql-reference/account-usage
https://docs.snowflake.com/en/user-guide/programmatic-access-tokens
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, ecs, safe, text
from .snowflake_login import column, setup_notes

_OUTCOMES = {"success": SUCCESS, "fail": FAILURE, "failed": FAILURE, "incident": FAILURE}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one query history row to the `ecs` object."""
    status = (text(column(event, "EXECUTION_STATUS")) or "").lower()
    outcome = _OUTCOMES.get(status, UNKNOWN)
    failed = outcome == FAILURE
    action = text(column(event, "QUERY_TYPE"))
    if action is None and column(event, "QUERY_ID") is None:
        return {}
    database = text(column(event, "DATABASE_NAME"))
    schema = text(column(event, "SCHEMA_NAME"))
    return ecs({
        "event.action": action or "UNKNOWN",
        "event.outcome": outcome,
        "event.provider": "snowflake",
        "user.name": text(column(event, "USER_NAME")),
        "resource.name": "%s.%s" % (database, schema) if database and schema else database,
        "resource.type": ("schema" if schema else "database") if database else None,
        "error.code": text(column(event, "ERROR_CODE")) if failed else None,
        "error.message": text(column(event, "ERROR_MESSAGE")) if failed else None,
    })


SETUP = setup_notes(
    "snowflake:query", "QUERY_HISTORY", "GOVERNANCE_VIEWER",
    "Snowflake fills this view up to 45 minutes late, so Trailgrep only asks for\n"
    "   statements that ended longer ago than that. The rows include the text of every\n"
    "   statement, which can hold literal values from your data.")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "QUERY_ID": "01b9a3f2-0403-8d7e-0000-4a1900e1b0c6",
        "QUERY_TEXT": "select order_id, total from orders where order_date >= '2026-12-01'",
        "DATABASE_NAME": "SALES",
        "SCHEMA_NAME": "PUBLIC",
        "QUERY_TYPE": "SELECT",
        "SESSION_ID": "38291044700214",
        "USER_NAME": "JSMITH",
        "ROLE_NAME": "ANALYST",
        "WAREHOUSE_NAME": "REPORTING_WH",
        "WAREHOUSE_SIZE": "X-Small",
        "QUERY_TAG": "",
        "EXECUTION_STATUS": "SUCCESS",
        "ERROR_CODE": None,
        "ERROR_MESSAGE": None,
        "START_TIME": "2026-12-20 09:02:11.480 +0000",
        "END_TIME": "2026-12-20 09:02:12.951 +0000",
        "TOTAL_ELAPSED_TIME": "1471",
        "BYTES_SCANNED": "1845248",
        "ROWS_PRODUCED": "412",
        "COMPILATION_TIME": "214",
        "EXECUTION_TIME": "1180",
        "RELEASE_VERSION": "9.38.2",
        "ROLE_TYPE": "ROLE",
        "USER_TYPE": "PERSON",
    },
    {
        "QUERY_ID": "01b9a3f5-0403-8e02-0000-4a1900e1c2aa",
        "QUERY_TEXT": "grant role ACCOUNTADMIN to user ETL_LOADER",
        "DATABASE_NAME": None,
        "SCHEMA_NAME": None,
        "QUERY_TYPE": "GRANT",
        "SESSION_ID": "38291044711502",
        "USER_NAME": "ETL_LOADER",
        "ROLE_NAME": "LOADER",
        "WAREHOUSE_NAME": None,
        "WAREHOUSE_SIZE": None,
        "QUERY_TAG": "",
        "EXECUTION_STATUS": "FAIL",
        "ERROR_CODE": "3001",
        "ERROR_MESSAGE": "SQL access control error:\nInsufficient privileges to operate on "
                         "role 'ACCOUNTADMIN'",
        "START_TIME": "2026-12-20 09:05:40.102 +0000",
        "END_TIME": "2026-12-20 09:05:40.167 +0000",
        "TOTAL_ELAPSED_TIME": "65",
        "BYTES_SCANNED": "0",
        "ROWS_PRODUCED": None,
        "COMPILATION_TIME": "61",
        "EXECUTION_TIME": "0",
        "RELEASE_VERSION": "9.38.2",
        "ROLE_TYPE": "ROLE",
        "USER_TYPE": "SERVICE",
    },
)

SOURCE = register(SourceType(
    id="snowflake:query",
    title="Snowflake query history",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("START_TIME", "END_TIME", "start_time", "end_time"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
