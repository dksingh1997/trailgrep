---
title: "Snowflake login history"
description: "Connect Snowflake login history to Trailgrep as source type snowflake:login, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Snowflake login history

Snowflake login history (`snowflake:login`), rows of `ACCOUNT_USAGE.LOGIN_HISTORY`.

Events of this source type are stored with `_type` set to `snowflake:login`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `EVENT_TIMESTAMP` and `event_timestamp` that holds a time.

## Set up

1. As an account administrator, create a role that can read only what this source
   needs, and let it use a warehouse (X-Small with a short auto-suspend is enough):

       CREATE ROLE TRAILGREP_READER;
       GRANT DATABASE ROLE SNOWFLAKE.SECURITY_VIEWER TO ROLE TRAILGREP_READER;
       GRANT USAGE ON WAREHOUSE <warehouse> TO ROLE TRAILGREP_READER;

   `SNOWFLAKE.SECURITY_VIEWER` is the database role Snowflake lists for
   `ACCOUNT_USAGE.LOGIN_HISTORY`. It grants SELECT on a set of views and nothing else. Do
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
5. In Trailgrep add a pull source of type `snowflake:login` with the account identifier (for
   example `myorg-myaccount`), the token and the warehouse. One user and token can
   serve all Snowflake sources if the role holds the database roles of each.
6. Key-pair (JWT) authentication is not supported. An OAuth access token works in
   place of the programmatic access token, but Trailgrep cannot renew it by itself.
7. Snowflake fills this view up to 2 hours late, so Trailgrep only asks for logins
   older than that. Expect events about 2 hours after they happen.
8. Every poll runs one query on the warehouse, which Snowflake bills, so there is
   little point in polling more often than every 15 to 30 minutes.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "EVENT_ID": "24518190371",
  "EVENT_TIMESTAMP": "2026-12-20 08:14:22.317 +0000",
  "EVENT_TYPE": "LOGIN",
  "USER_NAME": "JSMITH",
  "CLIENT_IP": "198.51.100.17",
  "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI",
  "REPORTED_CLIENT_VERSION": "9.38.2",
  "FIRST_AUTHENTICATION_FACTOR": "PASSWORD",
  "SECOND_AUTHENTICATION_FACTOR": "PASSKEY",
  "IS_SUCCESS": "YES",
  "ERROR_CODE": null,
  "ERROR_MESSAGE": null,
  "RELATED_EVENT_ID": "0",
  "CONNECTION": null,
  "CLIENT_PRIVATE_LINK_ID": null,
  "FIRST_AUTHENTICATION_FACTOR_ID": null,
  "SECOND_AUTHENTICATION_FACTOR_ID": null,
  "LOGIN_DETAILS": null,
  "AUTHORIZING_INTEGRATION_NAME": null
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `390100` |
| `ecs.error.message` | `INCORRECT_USERNAME_PASSWORD` |
| `ecs.event.action` | `LOGIN` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `snowflake` |
| `ecs.source.ip` | `198.51.100.17`, `203.0.113.54` |
| `ecs.user.name` | `JSMITH`, `ETL_LOADER` |
| `ecs.user_agent.original` | `SNOWFLAKE_UI 9.38.2`, `PYTHON_DRIVER 3.12.4` |

## Example queries

Count `LOGIN` events by `CLIENT_IP`.

```query
_type=snowflake:login EVENT_TYPE=LOGIN | stats count() by CLIENT_IP
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=snowflake:login ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=snowflake:login ecs.user.name=ETL_LOADER | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
