"""Snowflake access history (`snowflake:access`), rows of `ACCOUNT_USAGE.ACCESS_HISTORY`.

Documentation:
https://docs.snowflake.com/en/sql-reference/account-usage/access_history
https://docs.snowflake.com/en/sql-reference/account-usage
https://docs.snowflake.com/en/user-guide/programmatic-access-tokens
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, ecs, first, json_object, safe, text
from .snowflake_login import column, setup_notes


def _objects(value: Any) -> List[Dict[str, Any]]:
    """The objects of an array column, which may arrive decoded or as JSON text."""
    if isinstance(value, str):
        wrapped = json_object('{"items": %s}' % value) if value.strip().startswith("[") else None
        value = as_dict(wrapped).get("items")
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one access history row to the `ecs` object."""
    ddl = column(event, "OBJECT_MODIFIED_BY_DDL")
    ddl = as_dict(json_object(ddl)) if isinstance(ddl, str) else as_dict(ddl)
    written = _objects(column(event, "OBJECTS_MODIFIED"))
    read = _objects(column(event, "DIRECT_OBJECTS_ACCESSED")) or _objects(
        column(event, "BASE_OBJECTS_ACCESSED"))
    if ddl:
        action, target = first(ddl.get("operationType")) or "DDL", ddl
    elif written:
        action, target = "WRITE", written[0]
    elif read:
        action, target = "READ", read[0]
    elif column(event, "QUERY_ID") is not None:
        action, target = "QUERY", {}
    else:
        return {}
    name = text(target.get("objectName"))
    return ecs({
        "event.action": action,
        "event.outcome": UNKNOWN,  # the view says what a query touched, not how it ended
        "event.provider": "snowflake",
        "user.name": text(column(event, "USER_NAME")),
        "resource.name": name,
        "resource.type": text(target.get("objectDomain")) if name else None,
    })


SETUP = setup_notes(
    "snowflake:access", "ACCESS_HISTORY", "GOVERNANCE_VIEWER",
    "Access history needs Snowflake Enterprise Edition or higher. Snowflake fills this\n"
    "   view up to 3 hours late, so Trailgrep only asks for queries that started longer ago\n"
    "   than that.")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "QUERY_ID": "a0fda135-d678-4184-942b-c3411ae8d1ce",
        "QUERY_START_TIME": "2026-12-20 06:17:47.388 +0000",
        "USER_NAME": "JSMITH",
        "DIRECT_OBJECTS_ACCESSED": [
            {"columns": [{"columnId": 68610, "columnName": "CONTENT"}],
             "objectDomain": "Table", "objectId": 66564,
             "objectName": "GOVERNANCE.TABLES.T1"},
        ],
        "BASE_OBJECTS_ACCESSED": [
            {"columns": [{"columnId": 68610, "columnName": "CONTENT"}],
             "objectDomain": "Table", "objectId": 66564,
             "objectName": "GOVERNANCE.TABLES.T1"},
        ],
        "OBJECTS_MODIFIED": [],
        "OBJECT_MODIFIED_BY_DDL": None,
        "POLICIES_REFERENCED": [],
        "PARENT_QUERY_ID": None,
        "ROOT_QUERY_ID": None,
    },
    {
        "QUERY_ID": "b1c4e882-0a37-4f6d-9d21-7e5a3f0c64d9",
        "QUERY_START_TIME": "2026-12-20 06:40:03.115 +0000",
        "USER_NAME": "ETL_LOADER",
        "DIRECT_OBJECTS_ACCESSED": [
            {"objectDomain": "Stage", "objectId": 1, "objectName": "SALES.RAW.LANDING_STAGE",
             "stageKind": "External Named"},
        ],
        "BASE_OBJECTS_ACCESSED": [],
        "OBJECTS_MODIFIED": [
            {"columns": [{"columnId": 70101, "columnName": "ORDER_ID",
                          "directSources": [], "baseSources": []}],
             "objectDomain": "Table", "objectId": 66890, "objectName": "SALES.RAW.ORDERS"},
        ],
        "OBJECT_MODIFIED_BY_DDL": None,
        "POLICIES_REFERENCED": [],
        "PARENT_QUERY_ID": None,
        "ROOT_QUERY_ID": None,
    },
    {
        "QUERY_ID": "c7d2f019-5b48-4e1a-8a3c-2f9b6d7e10a4",
        "QUERY_START_TIME": "2026-12-20 07:02:55.640 +0000",
        "USER_NAME": "SECADMIN_ALICE",
        "DIRECT_OBJECTS_ACCESSED": [],
        "BASE_OBJECTS_ACCESSED": [],
        "OBJECTS_MODIFIED": [],
        "OBJECT_MODIFIED_BY_DDL": {
            "objectDomain": "Table", "objectId": 66564,
            "objectName": "GOVERNANCE.TABLES.T1", "operationType": "ALTER",
            "properties": {"columns": {"EMAIL": {"objectId": {"value": 1},
                                                 "subOperationType": "ADD"}}},
        },
        "POLICIES_REFERENCED": [],
        "PARENT_QUERY_ID": None,
        "ROOT_QUERY_ID": None,
    },
)

SOURCE = register(SourceType(
    id="snowflake:access",
    title="Snowflake access history",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("QUERY_START_TIME", "query_start_time"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
