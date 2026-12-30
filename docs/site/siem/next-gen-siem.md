---
title: "How to test event correlation in a next-gen SIEM"
description: "Test whether a SIEM can connect GitHub and Kubernetes activity, then change the evidence to see if the correlation still holds."
order: 270
---

# How to test event correlation in a next-gen SIEM

To test event correlation in a next-generation SIEM, start with two records that share an IP address. Give the analyst a build record that connects the activities, then repeat the exercise without it. Watch whether the incident summary still attributes both actions to the same workload.

An office gateway can put hundreds of users behind one address. Before anyone disables an account, the analyst needs to know which credential performed each action.

## Follow one address from GitHub to Kubernetes

Use the last 14 days of [Trailgrep demo data](../getting-started/demo-data.md). Start with a burst of repository clones.

```query
_type=github:audit action=git.clone actor_ip=203.0.113.141
| stats dc(repository) as repositories, earliest() as first_clone, latest() as last_clone by actor, token_id
```

The demo includes 28 repositories cloned with one developer's token. Open the [timeline for the IP address](../triage/entities.md) and look for a later Kubernetes request. To see the pod creation directly, run this search.

```query
_type=k8s:audit verb=create objectRef.resource=pods objectRef.name=debug-shell responseStatus.code=201
| table _time, sourceIPs, user.username, objectRef.namespace, objectRef.name
```

The pod request names the deployment service account, `system:serviceaccount:ci:deployer`. It comes from the same address as the clones. Compare the creation time with `last_clone`. In the 14-day demo, the gap is more than nine hours. A [correlation rule](siem-correlation-rules.md) limited to 30 minutes should leave them separate, even if an analyst later connects them in a case.

Inspect the original request for the pod's security settings. The records leave open how the caller obtained the deployment credential. Ask for a pipeline run or a credential issuance record that ties the two activities together.

You can investigate the privileged pod immediately while leaving the question of who controlled both credentials open. For build agents on Tailscale, [check the worker's network permissions](tailscale-agent-network.md) against the policy in effect at the time. That can narrow the list of machines with a route to the cluster API.

## Change one fact at a time

Build three small test cases in an isolated workspace. Give them to an analyst who has not seen the expected answers. Keep automated actions disabled. Put both activities inside the product's configured time window so the test isolates how it matches identities.

1. **A documented deployment.** Include a build record that ties a repository revision to a run ID and a credential issued to that run. Carry the credential identifier into the deployment log. Ask the analyst to trace the deployment back to the build.
2. **Two jobs behind one gateway.** Keep the address and timing. Give the jobs separate run IDs and credentials. If the product merges them, can the analyst see why and separate them?
3. **A missing record.** Remove the credential issuance record from the first case. Ask which part of the explanation still holds and which log would settle the question.

## Decide what the system can do on its own

Score the two kinds of error separately. A false link joins unrelated jobs behind the gateway. A missed link splits a deployment whose credential trail you verified. In the third test, look for a summary that identifies the missing issuance record and leaves attribution open. An analyst should be able to see exactly which record would resolve it.

If shared addresses repeatedly produce false links, keep those matches as investigation leads. Require a verified credential or run ID for any [detection rule](siem-detection-engineering.md) that assigns responsibility to a particular workload.
