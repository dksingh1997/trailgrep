---
title: "Verifying an AI agent’s credential rotation in Microsoft Entra"
description: "Trace a secret or certificate change to the right Entra workload identity and distinguish a successful sign-in from use of a specific credential."
order: 420
---

# Verifying an AI agent’s credential rotation in Microsoft Entra

A successful sign-in after a credential rotation can still belong to an old deployment. To verify the cutover, match the new key ID to a fresh sign-in for each worker. Then follow one request from each worker into the receiving service.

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

The sample request for Azure Key Vault at 12:23 returns `7000215`, an invalid client secret. That identifies the error but leaves the secret version unknown.

For a success (`resultType` of `0`), inspect the original event for the service principal credential key ID. In the Log Analytics table `AADServicePrincipalSignInLogs`, look for `ServicePrincipalCredentialKeyId`. A storage export can use a different field path. Compare the full ID with the key added at noon. If the ID is absent, keep the worker's credential version unconfirmed.

## Make the cutover observable

Record each worker's ID and the version reference it loaded from the secret manager. Keep the secret value out of the log. Start a clean process for each worker and have it acquire a fresh token using only the new version. Otherwise a cached token could carry a release through the test even if the new secret was wrong. Allow for [storage export delay](microsoft-sentinel-and-azure.md) before comparing the attempts.

Use a harmless read of a designated test resource and match the service's request ID to each worker's [run history](ai-agent-identity.md). Once both workers pass, retire the old credential and repeat the read after another fresh sign-in.
