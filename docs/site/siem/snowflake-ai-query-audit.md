---
title: "Which Snowflake columns did an AI assistant actually read?"
description: "Match a Snowflake query ID to Access History and distinguish columns used by a view from values returned to an analytics assistant."
order: 400
---

# Which Snowflake columns did an AI assistant actually read?

A sales assistant answers “How many accounts qualify for renewal?” with a single number. Its SQL is short enough to check at a glance.

```sql
SELECT COUNT(*) FROM SALES.REPORTING.ELIGIBLE_ACCOUNTS
```

The word `CREDIT_HOLD` appears nowhere in the statement. Yet the view might exclude every account on a credit hold. To find out which columns Snowflake used, take the statement's query ID to Access History. To find out what the assistant learned, inspect the result passed back to the tool.

## Find every statement behind the answer

Ask the application owner for the Snowflake query IDs captured by the driver during the [agent run](ai-agent-identity.md). A tool might preview ten rows before counting them. That preview deserves a separate review even if the final answer is correct.

If you only have the run time and database user, search [Snowflake query history](../ingestion/sources/snowflake-query.md) in Trailgrep. Substitute the assistant's user and select the full run interval.

```query
_type=snowflake:query USER_NAME=RENEWAL_ASSISTANT
| sort _time
| table _time, QUERY_ID, ROLE_NAME, SESSION_ID, QUERY_TAG, QUERY_TYPE, EXECUTION_STATUS
```

Narrow the list by session and query tag. Two runs on a shared connection can carry the same values, so leave uncertain matches in the case until the app owner can resolve them. Inspect `QUERY_TEXT` in a restricted view. Customer values can appear in SQL literals.

## Follow the view to its inputs

For each successful statement, look up its exact ID in [Snowflake access history](../ingestion/sources/snowflake-access.md). Replace this example with the ID of the count.

```query
_type=snowflake:access QUERY_ID="a0fda135-d678-4184-942b-c3411ae8d1ce"
```

Open the record and inspect each object's `objectName` alongside its own `columns` array. In this example, `DIRECT_OBJECTS_ACCESSED` might name the reporting view while `BASE_OBJECTS_ACCESSED` lists `CREDIT_HOLD` under `SALES.RAW.ACCOUNTS`. Keep the object and column IDs together. Two joined tables can each have a column called `STATUS`.

Check the view definition in effect when the query ran. If it filters out accounts on hold, Snowflake used the flag to compute eligibility. The count returned no individual flag values. For the preview, check the returned column names, masking applied and which fields the tool included in the [model request](llm-data-leakage.md). Avoid copying customer rows into the case.

Access History requires Enterprise Edition or higher. Trailgrep waits three hours from query start before collecting those records, while query history has a 45-minute delay from statement completion. For a query that ran from 09:00 to 09:02 UTC, that puts the earliest collection times at 12:00 and 09:47 respectively. Allow for polling and delivery too. A result in only one feed at 10:00 is expected.

## Test the role with a row preview

If the assistant needs only totals, expose a view that returns approved aggregates and remove its access to row-level views and tables. In a test schema, include one eligible account and one on hold. Ask the assistant for the total and expect one. With the same role, try to preview individual accounts and read the raw credit flag. Both requests should fail. The flag may still appear among the base columns for the approved count, which is why an alert on the column name alone will be noisy.
