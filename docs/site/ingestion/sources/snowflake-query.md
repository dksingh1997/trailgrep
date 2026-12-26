---
title: "Snowflake query history"
description: "Connect Snowflake query history to Trailgrep as source type snowflake:query, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Snowflake query history

Snowflake query history (`snowflake:query`), rows of `ACCOUNT_USAGE.QUERY_HISTORY`.

Events of this source type are stored with `_type` set to `snowflake:query`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `START_TIME`, `END_TIME`, `start_time` and `end_time` that holds a time.

## Set up

1. As an account administrator, create a role that can read only what this source
   needs, and let it use a warehouse (X-Small with a short auto-suspend is enough):

       CREATE ROLE TRAILGREP_READER;
       GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE TRAILGREP_READER;
       GRANT USAGE ON WAREHOUSE <warehouse> TO ROLE TRAILGREP_READER;

   `SNOWFLAKE.GOVERNANCE_VIEWER` is the database role Snowflake lists for
   `ACCOUNT_USAGE.QUERY_HISTORY`. It grants SELECT on a set of views and nothing else. Do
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
5. In Trailgrep add a pull source of type `snowflake:query` with the account identifier (for
   example `myorg-myaccount`), the token and the warehouse. One user and token can
   serve all Snowflake sources if the role holds the database roles of each.
6. Key-pair (JWT) authentication is not supported. An OAuth access token works in
   place of the programmatic access token, but Trailgrep cannot renew it by itself.
7. Snowflake fills this view up to 45 minutes late, so Trailgrep only asks for
   statements that ended longer ago than that. The rows include the text of every
   statement, which can hold literal values from your data.
8. Every poll runs one query on the warehouse, which Snowflake bills, so there is
   little point in polling more often than every 15 to 30 minutes.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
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
  "ERROR_CODE": null,
  "ERROR_MESSAGE": null,
  "START_TIME": "2026-12-20 09:02:11.480 +0000",
  "END_TIME": "2026-12-20 09:02:12.951 +0000",
  "TOTAL_ELAPSED_TIME": "1471",
  "BYTES_SCANNED": "1845248",
  "ROWS_PRODUCED": "412",
  "COMPILATION_TIME": "214",
  "EXECUTION_TIME": "1180",
  "RELEASE_VERSION": "9.38.2",
  "ROLE_TYPE": "ROLE",
  "USER_TYPE": "PERSON"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `3001` |
| `ecs.error.message` | (see the sample) |
| `ecs.event.action` | `SELECT`, `GRANT` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `snowflake` |
| `ecs.resource.name` | `SALES.PUBLIC` |
| `ecs.resource.type` | `schema` |
| `ecs.user.name` | `JSMITH`, `ETL_LOADER` |

## Example queries

Count `SELECT` events by `USER_NAME`.

```query
_type=snowflake:query QUERY_TYPE=SELECT | stats count() by USER_NAME
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=snowflake:query ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=snowflake:query ecs.user.name=ETL_LOADER | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
