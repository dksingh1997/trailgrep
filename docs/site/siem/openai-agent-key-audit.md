---
title: "Who changed the OpenAI API key behind an AI agent?"
description: "Trace an OpenAI project key change to the right actor, check what the agent was allowed to do and verify that a rotation reached its workers."
order: 460
---

# Who changed the OpenAI API key behind an AI agent?

When an agent stops working after a key change, look up the ID of the key the worker was using. In OpenAI audit logs, a key used to make an administrative change can have a different ID from the key it changed. Revoking the wrong one can take your monitoring offline while the suspect key still works.

## Two changes before the billing run

Imagine a billing assistant that starts receiving authorization errors at 10:20 UTC. The on-call engineer finds two nearby records. Someone archived a project named `billing-assistant` at 09:47:26. At 10:19:50, just ten seconds before the first reported failure, a user changed an API key.

The project name looks like an obvious lead. But the billing team recently retired a pilot with the same name. Pull the project ID and key ID for the failed job from the deployment inventory and compare them with the affected objects. Record which [secret version the launcher retrieved](1password-agent-vault.md) if you have that evidence. Keep the key value out of the ticket.

## Read the actor and the target separately

Use the [OpenAI audit log connector](../ingestion/sources/openai-audit.md) in Trailgrep. Search the interval around the last successful job and the first failed one. Start across projects because a key event can lack a project field.

```query
_type=openai:audit type=api_key.*
| sort _time
| table _time, id, type, actor.type, ecs.user.name, ecs.user.access_key.id, ecs.resource.name, project.id
```

In the connector's sample data, the `api_key.updated` event occurs at 10:19:50 UTC. A user session belonging to `bob@example.com` requested a change to the key with ID `key_Yh63MmP4cD`. The actor key column is empty because Bob used a session. The affected key appears under `ecs.resource.name`. Save the audit event's own `id` with the finding so a reviewer can reopen the change without a copy of the credential.

Now replace `type=api_key.*` with `type=project.archived`. The sample actor is an API key. The resource is a project with ID `proj_abc`. If the failed worker belongs to a different project, investigate the key change first.

Open the original key event and inspect `changes_requested` inside `api_key.updated`. Compare it with the previous grant, the approved change and the permissions in effect now. The requested scope alone won't tell you whether the worker lost a permission. Look for the corresponding rejection in the application's request log. An organization audit entry doesn't tell you which invoice the model processed.

## Finish the rotation

For a planned change, deploy the replacement to one worker, run a harmless invoice fixture and verify the recorded key ID. Restart the scheduled job in the test environment and check which credential it uses. Check any jobs that load credentials only when they leave the queue. Then retire the old key and confirm there are no new attempts to use it.

If the key may have leaked, follow your containment policy immediately. Keep the collector's administrative credential separate from the [agent's runtime identity](ai-agent-identity.md). Verify that the revocation itself appears in the collector before declaring the audit trail intact.
