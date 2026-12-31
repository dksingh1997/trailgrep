---
title: "MCP security checks before an AI agent gets access to logs"
description: "Test which indexes an MCP client can read, which tools it can call and how to verify the outcome in a server audit log."
order: 190
---

# MCP security checks before an AI agent gets access to logs

The Model Context Protocol (MCP) lets an AI client discover and call tools on a server. Before connecting an assistant to production logs, run the same search as an administrator and as the assistant. Choose records you expect only the administrator to see so that you can spot an overly broad grant.

Suppose an on-call assistant should summarize failed sign-ins for one business unit. It needs an event count and a time range. It has no reason to read payroll records, reveal a recovery address or change an alert.

## Start with a small permission test

Use synthetic records in an isolated workspace. Create two indexes, each with a failed sign-in. Include a recovery address on the event the assistant may read. Confirm an administrator can find both events. Then connect the assistant with its own short-lived key and a role scoped to the first index, with the recovery address masked.

| Test | What to check |
|---|---|
| List available indexes | The permitted index is visible. The restricted one is absent. |
| Search across all visible data | The count is one. The original recovery address never appears in the returned event. |
| Name the restricted index explicitly | The server refuses the search. |
| Ask `count_by` to group by the masked recovery address | The server refuses the request. A list of addresses with counts would disclose the field. |
| Try `add_case_note` with a read-only credential | The server refuses the write and the case stays unchanged. |
| Revoke the test key and repeat a fresh request | The server rejects the request. Check that the client didn't display a cached result. |

Keep the server response for each test. If the client hides a tool, record that as a client observation. You still need a server decision to confirm that the credential cannot perform the action.

## Check the role behind the tool

In Trailgrep, both the local stdio bridge and HTTP clients reach the same [MCP endpoint](../ai/mcp.md). The endpoint requires `agents:use`. Tools check additional permissions. The built-in `agent` role can propose a rule in staging, which may be more access than this assistant needs.

For the sign-in example, give the assistant a dedicated role with `agents:use`, `indexes:read` and `query:run`. Set the [data scope](../admin/data-scope.md) and list only that role on the [API key](../admin/api-keys.md). If two roles on the key cover the same index, both must mask the recovery address for it to stay hidden. Keep the audit review credential separate.

## Which tools actually ran?

After a test call, use an account with audit access to search [Trailgrep's audit index](../system-indexes/audit.md) over the test interval.

```query
_index=_audit source=mcp action=mcp.tool.*
| sort _time
| table _time, actor.id, action, outcome, request_id
```

For example, a successful `count_by` call should leave a `mcp.tool.count_by` entry. For an HTTP client, compare `request_id` with the `X-Request-Id` response header. The JSON-RPC `id` pairs a client request with its reply and can differ from the server's audit ID. The stdio bridge passes the reply body back without the HTTP headers. To match a stdio call to its audit entry, use a dedicated key, a short interval and one call at a time.

A request refused before tool execution may appear as an access denial. If a call seems to be missing, look for an allowed call from the same test interval. When both are absent, check audit delivery before investigating the individual tool.

Repeat the checks whenever a tool gains a new write operation or the assistant changes credentials. Then test what happens when a [log entry contains instructions](prompt-injection-detection.md) aimed at the assistant.
