---
title: "How to trace a service account action to an AI agent"
description: "Trace a service account request through a shared gateway to an AI agent run and test whether you can revoke one agent's access in isolation."
order: 180
---

# How to trace a service account action to an AI agent

A service account can have several keys, and several agents can use the same key. To trace an action to an AI agent run, log the credential ID and the request ID returned by the tool alongside the run ID. Where the service supports it, give each agent a separate account in each environment and limit the account to the work it needs to do.

For each non-human identity, record the team responsible for maintaining the integration. The person who started a run, the person who approved a sensitive action and the account that executed it can all be different.

## Which agent read the incident logs?

Imagine two agents running at the same time. One summarizes alerts for the on-call engineer. The other prepares a weekly report. Both call a gateway that uses the same API key to search incident logs. An investigator spots a query against a restricted index.

The search server can identify the gateway's key. Looking up who created the key would identify the administrator who set up the integration. Neither fact settles which agent asked for the records.

Work backward from the search request.

1. In the destination audit log, find the request ID, credential ID, outcome and resources the service actually accessed. Distinguish a refused request from a successful search that returned zero rows.
2. Find that request ID in the gateway's outbound call log. The gateway should associate each attempt, including retries, with a tool call and a run ID. Verify which authenticated workload submitted the call. An agent name supplied in prompt text is easy to copy.
3. Open the [agent's run history](ai-agent-audit-logs.md) and match the run to its deployed version and trigger. A scheduled run may have no human initiator. If a user delegated access, check the grant's subject, permitted resources and expiry at the time of the call.

Suppose the gateway kept only the time and the shared key ID. Both runs remain plausible. Record the gap, then split the credentials so the next investigation can at least distinguish the two agents.

For concurrent runs of the same agent, you'll still need a way to match individual calls. If the tool returns no request ID, have the gateway assign one and arrange for the destination to record it alongside the authenticated caller.

## Trace an API key in Trailgrep

An investigator with `audit:read` can look for queries made with API keys in the [audit index](../system-indexes/audit.md). Set the time picker to when the agent ran. That may be weeks after the events it searched.

```query
_index=_audit action=query.run actor.type=api_key
| table _time, request_id, actor.id, actor.user_id, source, query.indexes, query.rows, outcome
```

Here `actor.id` identifies the key and `actor.user_id` identifies its owner when available. For a direct API call, the response's `X-Request-Id` matches `request_id`. Have the client record that header with its run ID.

A row count can't tell you which values appeared in the agent's final answer. For a warehouse query, [check the columns the statement accessed](snowflake-ai-query-audit.md) before drawing conclusions about exposure.

## Test whether you can stop just one agent

Give the alert summarizer a [service account](../admin/service-accounts.md) with access to a test index. Use a separate account for the reporting job. Limit each key's lifetime and [restrict the indexes, events and fields](../admin/data-scope.md) its owner can read. Keep the key value in a secret store and the key ID in the inventory alongside the owning team and a contact for revocation.

Run a revocation drill in a test workspace.

1. Confirm the summarizer can read a known test record and cannot read an index outside its scope. Check that the reporting job works too.
2. Revoke the summarizer's test key. Repeat the allowed request with the old key and confirm the service rejects it. Check the server log so a cached client response can't skew the result.
3. Repeat the reporting job's check. A failure here points to a shared credential or dependency that would complicate containment.

Disabling a Trailgrep service account temporarily stops all its keys. Re-enabling it makes those keys usable again unless they've expired or been revoked. If you suspect a key has leaked, revoke it and check for any separate credentials the gateway issued downstream. If the worker also calls OpenAI, [verify which project key changed](openai-agent-key-audit.md) and which workers picked up the replacement.
