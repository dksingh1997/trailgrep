---
title: "How to isolate an AI agent host and test Tailscale access"
description: "Narrow an agent host's Tailscale access, check that the policy change succeeded and test both allowed and blocked connections from the worker."
order: 450
---

# How to isolate an AI agent host and test Tailscale access

Give the agent its own node identity, remove every rule that grants it unnecessary access and test fresh connections from the worker. Keep one permitted destination in the test. If everything times out, a disconnected worker can look perfectly isolated.

Take a build agent that needs HTTPS to a package mirror and DNS to an internal resolver. It inherited SSH access to the mirror from a general build fleet policy. The aim is to keep package downloads working while closing that administrative route.

## Check what the policy actually permits

Assign the worker a dedicated tag and review who can apply it. Inspect all grants and older ACL entries that still match the node, including wildcard rules. Tailscale combines the permissions. Adding a narrow HTTPS grant leaves a broader grant in force.

Add policy tests for the worker's tag. Put the mirror on TCP port 443 and the required resolver ports in the expected allowed set. Put the mirror on TCP port 22 in the expected denied set. A `deny` entry in a test checks the policy. It doesn't block traffic itself.

Look up the save in the [configuration audit log](../ingestion/sources/tailscale-audit.md).

```query
_type=tailscale:audit ecs.event.action=TAILNET.UPDATE.ACL
| sort eventTime
| table eventTime, actor.loginName, target.name, ecs.event.outcome, error
```

The sample update failed because the caller lacked permission. That leaves the old policy in effect. For a successful save, compare the active grants with the reviewed change and look for any later edit that restored wider access.

## Test the same mirror twice

From the worker's execution environment, download a small, uncached test package over HTTPS and verify its contents. Open a fresh TCP connection to the same mirror's SSH port without submitting credentials. Check that both tests used the intended Tailscale route. Confirm from an authorized maintenance host that the SSH listener is up, since a stopped service would look like a successful block.

Use [network flow logs](../ingestion/sources/tailscale-network.md) to check the test interval. Enable logging before the exercise. Replace the example node ID and resolver address with yours.

```query
_type=tailscale:network nodeId="nBLYviWLGB21DEVEL" virtualTraffic.dst="10.64.10.53:53"
| table start, end, logged, virtualTraffic.dst
```

In the sample, the resolver is the second connection in the message. Filtering on `ecs.destination.ip` would find only the first destination, the mirror. Inspect the matching entry in `virtualTraffic` for its protocol and counters. Compare `start` and `end` with the change time. A message logged later can describe earlier traffic.

For the mirror, substitute its own IP and port for the resolver in `virtualTraffic.dst`. Check port 443 and port 22 separately. Missing traffic alone can't establish a denial. Keep the policy test and both connection results with the change record. If the worker also has a direct LAN route, test that path separately. Tailscale policy only governs traffic through Tailscale. To identify the process behind unexpected packets, [match the flow to a host socket](network-siem-investigation.md).
