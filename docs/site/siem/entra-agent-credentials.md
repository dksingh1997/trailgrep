---
title: "Verifying an AI agent’s credential rotation in Microsoft Entra"
description: "Trace a secret or certificate change to the right Entra workload identity and distinguish a successful sign-in from use of a specific credential."
order: 420
---

# Verifying an AI agent’s credential rotation in Microsoft Entra

A successful sign-in by an agent's service principal can still belong to the old deployment. To establish that the new credential worked, match its key ID to a successful workload sign-in. To establish what the agent did with that access, follow the request into the receiving service.

Suppose a release assistant has two workers. An operator rotates its secret at noon. At 12:23 one worker reports an invalid secret while the other finishes a release. Before retiring the old secret, find out which version each worker loaded.

## Find the object that changed

Search the [Entra directory audit log](../ingestion/sources/entra-audit.md) around the rotation. A credential can be added to the application registration or directly to the service principal. This search covers both common operations.

```query
_type=entra:audit result=success (activityDisplayName:"Certificates and secrets management" OR activityDisplayName="Add service principal credentials")
| table _time, activityDisplayName, initiatedBy.user.userPrincipalName, initiatedBy.app.displayName, targetResources.id
```

Open each relevant event. Under the matching `targetResources` entry, inspect `type` and compare the old and new values in `modifiedProperties`. If `KeyDescription` lists two keys after the change, identify which key appeared. A successful update can also remove a key. When you [test detection coverage](mitre-attack-coverage.md), include an addition to each object type and a removal that should stay out of the new-credential count.

Keep the tenant and object type with the ID. For an application object, look up its application (client) ID and find the corresponding enterprise application in the tenant being investigated. Use that service principal's object ID for the next search. The registration and service principal have different object IDs.

## Check both workers

Trailgrep's [Graph sign-in connector](../ingestion/sources/entra-signin.md) omits service principal sign-ins. Use the [Azure sign-in export](../ingestion/sources/azure-signin.md) with `ServicePrincipalSignInLogs` enabled. Select the tenant's index and substitute its service principal ID.

```query
_type=azure:signin category=ServicePrincipalSignInLogs properties.servicePrincipalId="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
| sort _time
| table _time, resultType, properties.appId, properties.resourceDisplayName, callerIpAddress, correlationId
```

In the sample export, the request for Azure Key Vault at 12:23 returns `7000215`, an invalid client secret. The row doesn't identify which secret the worker presented. For a success (`resultType` of `0`), inspect the original event for the service principal credential key ID. In the Log Analytics table `AADServicePrincipalSignInLogs` the column is `ServicePrincipalCredentialKeyId`. The storage export can use a different field path. Compare the full ID with the key added at noon. If it's absent, the sign-in identifies the principal and leaves the key uncertain.

## Make the cutover observable

Record the secret manager's version reference and the worker ID at deployment. Have each worker acquire a fresh token in a clean process using only the new version. A release that reused a cached token could otherwise pass this check. Allow for [storage export delay](microsoft-sentinel-and-azure.md) before comparing the attempts.

Use a harmless read of a designated test resource and match the service's request ID to each worker's [run history](ai-agent-identity.md). Once both workers pass, retire the old credential and repeat the read after another fresh sign-in.
