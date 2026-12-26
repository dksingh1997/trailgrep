---
title: "Snowflake access history"
description: "Connect Snowflake access history to Trailgrep as source type snowflake:access, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Snowflake access history

Snowflake access history (`snowflake:access`), rows of `ACCOUNT_USAGE.ACCESS_HISTORY`.

Events of this source type are stored with `_type` set to `snowflake:access`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `QUERY_START_TIME` and `query_start_time` that holds a time.

## Set up

1. As an account administrator, create a role that can read only what this source
   needs, and let it use a warehouse (X-Small with a short auto-suspend is enough):

       CREATE ROLE TRAILGREP_READER;
       GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE TRAILGREP_READER;
       GRANT USAGE ON WAREHOUSE <warehouse> TO ROLE TRAILGREP_READER;

   `SNOWFLAKE.GOVERNANCE_VIEWER` is the database role Snowflake lists for
   `ACCOUNT_USAGE.ACCESS_HISTORY`. It grants SELECT on a set of views and nothing else. Do
   not grant IMPORTED PRIVILEGES on the SNOWFLAKE database; that is far broader.
2. Create a service user for the collector:

       CREATE USER TRAILGREP_COLLECTOR TYPE = SERVICE DEFAULT_ROLE = TRAILGREP_READER
         DEFAULT_WAREHOUSE = <warehouse>;
       GRANT ROLE TRAILGREP_READER TO USER TRAILGREP_COLLECTOR;

3. A service user can use a programmatic access token only when a network policy
   applies to it. Create one that allows the address Trailgrep connects from and set it
   on the user (`ALTER USER TRAILGREP_COLLECTOR SET NETWORK_POLICY = <policy>`).
4. Generate the token, limited to the role, and copy the secret; it is shown once:

       ALTER USER TRAILGREP_COLLECTOR ADD PROGRAMMATIC ACCESS TOKEN TRAILGREP_TOKEN
         ROLE_RESTRICTION = 'TRAILGREP_READER' DAYS_TO_EXPIRY = 90;

   The source stops when the token expires, so plan to rotate it.
5. In Trailgrep add a pull source of type `snowflake:access` with the account identifier (for
   example `myorg-myaccount`), the token and the warehouse. One user and token can
   serve all Snowflake sources if the role holds the database roles of each.
6. Key-pair (JWT) authentication is not supported. An OAuth access token works in
   place of the programmatic access token, but Trailgrep cannot renew it by itself.
7. Access history needs Snowflake Enterprise Edition or higher. Snowflake fills this
   view up to 3 hours late, so Trailgrep only asks for queries that started longer ago
   than that.
8. Every poll runs one query on the warehouse, which Snowflake bills, so there is
   little point in polling more often than every 15 to 30 minutes.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "QUERY_ID": "a0fda135-d678-4184-942b-c3411ae8d1ce",
  "QUERY_START_TIME": "2026-12-20 06:17:47.388 +0000",
  "USER_NAME": "JSMITH",
  "DIRECT_OBJECTS_ACCESSED": [
    {
      "columns": [
        {
          "columnId": 68610,
          "columnName": "CONTENT"
        }
      ],
      "objectDomain": "Table",
      "objectId": 66564,
      "objectName": "GOVERNANCE.TABLES.T1"
    }
  ],
  "BASE_OBJECTS_ACCESSED": [
    {
      "columns": [
        {
          "columnId": 68610,
          "columnName": "CONTENT"
        }
      ],
      "objectDomain": "Table",
      "objectId": 66564,
      "objectName": "GOVERNANCE.TABLES.T1"
    }
  ],
  "OBJECTS_MODIFIED": [],
  "OBJECT_MODIFIED_BY_DDL": null,
  "POLICIES_REFERENCED": [],
  "PARENT_QUERY_ID": null,
  "ROOT_QUERY_ID": null
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `READ`, `WRITE`, `ALTER` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `snowflake` |
| `ecs.resource.name` | `GOVERNANCE.TABLES.T1`, `SALES.RAW.ORDERS` |
| `ecs.resource.type` | `Table` |
| `ecs.user.name` | `JSMITH`, `ETL_LOADER`, `SECADMIN_ALICE` |

## Example queries

Count `ALTER` events by `USER_NAME`.

```query
_type=snowflake:access OBJECT_MODIFIED_BY_DDL.operationType=ALTER | stats count() by USER_NAME
```

See what one user did, counted by action.

```query
_type=snowflake:access ecs.user.name=SECADMIN_ALICE | stats count() by ecs.event.action
```

Count events by action.

```query
_type=snowflake:access | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
