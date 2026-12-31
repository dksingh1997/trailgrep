---
title: "Auditing an AI agent’s access to 1Password vault items"
description: "Compare 1Password item usage with agent and destination logs to tell which credentials a job fetched and which ones a service accepted."
order: 430
---

# Auditing an AI agent’s access to 1Password vault items

A build assistant fetched a publishing token from 1Password. The tests failed ten minutes later. Did a package still go out?

Check the registry's release history first. If it shows a new version, save the publish request ID and the key ID that signed it. The vault log can help you work back to the build, but on its own it only tells you which item a client accessed.

In this example the launcher loads two items, one for downloading dependencies and one for publishing. You need to distinguish the credentials it fetched, the ones it passed to the worker and the ones the registry actually accepted.

## Inventory the items without opening them

Set the search window to include worker startup. A launcher may load secrets several minutes before it hands a task to an agent. The [1Password events connector](../ingestion/sources/1password-events.md) collects sign-in attempts, audit activity and item usage together. Select records that carry an item ID.

```query
_type=1password:events item_uuid:*
| sort timestamp
| table timestamp, user.uuid, client.app_name, action, vault_uuid, item_uuid, used_version
```

Match the vault and item UUIDs to the deployment inventory. Keep `used_version` with each match. An edit can change the item version without rotating the credential, so check which registry key ID that version held. There's no reason to copy a token into the case.

Read the action alongside the client. The sample records a `reveal` action in 1Password for Mac. The number 25 identifies the version of the item the client displayed. That tells you little about the build worker. A `server-fetch` from 1Password Connect can represent a request for item details or a file. Check the calling tool's record to see what it requested and whether it passed a value to the worker.

## Reconcile one failed build

In this example, the launcher for run `build-617` resolved both item references and passed them into the job environment. The registry audit log identifies the key on authenticated requests.

| Item | Registry evidence | Finding |
| --- | --- | --- |
| Download token, version 8 | Key `reader-9` fetched a package under request `r31` | The job recorded `r31` for its dependency download. |
| Publishing token, version 3 | No request under key `publisher-2` in the interval | The worker received a credential it had no reason to hold during tests. |

Check whether the registry logs failed attempts as well as successful writes. A missing publish record leaves room for a refused request. For a [GitLab pipeline](gitlab-agent-pipeline.md), check whether the job also had a built-in token that could publish the package. If other jobs share the key, use [request IDs from the runner](ai-agent-audit-logs.md) to separate their activity. A shared Connect server's address won't do that for you.

## Keep the publishing token out of tests

Move the publishing item to a vault accessible only to the release job's identity. Have the test job resolve a harmless item in that vault and verify the access denial. Confirm it can still fetch a dependency. Finally, run a test release against a disposable registry and verify that only the release job obtains the publishing credential.
