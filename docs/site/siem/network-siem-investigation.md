---
title: "Investigate suspicious outbound traffic with AWS VPC Flow Logs"
description: "Match an outbound VPC flow to a network interface, a host process and a Kubernetes event without mistaking blocked traffic for a connection."
order: 90
---

# Investigate suspicious outbound traffic with AWS VPC Flow Logs

To trace an outbound connection in a SIEM, find the network interface that recorded the traffic, resolve its owner at the time, then match the addresses and ports to a socket on the host. A flow log gives you a time interval and traffic counters. You'll need the socket record to name the process.

Take an alert for traffic to `203.0.113.141` on port `4444`. The first question for the on-call engineer is whether the network allowed any of it.

## Separate accepted traffic from blocked attempts

Run this search over the last 14 days in [Trailgrep's demo workspace](../getting-started/demo-data.md). Grouping by account and interface keeps two networks that use the same private addresses apart.

```query
_type=aws:vpcflow dstaddr=203.0.113.141 dstport=4444
| stats count() as records, sum(bytes) as bytes by account-id, interface-id, srcaddr, srcport, protocol, action
```

The demo has 12 accepted records from `10.0.1.11`, all using source port `46822` and protocol `6` (TCP). Remove the pipeline and inspect `start` and `end` in the [original flow records](../ingestion/sources/aws-vpcflow.md). Each row covers a minute. A single long connection could span all twelve intervals.

An `ACCEPT` means the interface allowed the traffic. To check for a reply, look for traffic from `203.0.113.141:4444` back to `10.0.1.11:46822` during the same intervals. Even a return flow leaves the application response unknown.

If the destination is a shared DNS resolver, [check the names the client requested](dns-tunneling-detection.md) before treating the resolver as the suspicious host. If you see only `REJECT`, investigate the attempted connection and check coverage before reporting that nothing got through.

## Find the process behind port 46822

Look up the interface attachment and private address assignment for the first interval. If the interface belongs to a NAT gateway, get the translation record or a flow from the workload side. The source port can change in transit. Yesterday's address assignment and today's inventory can also point to different machines.

In the demo, osquery recorded a socket with both endpoints. Allow at least a minute on either side of the first interval when looking for the connect event. AWS flow timestamps can differ from packet times by up to 60 seconds.

```query
_type=osquery:results columns.local_address=10.0.1.11 columns.remote_address=203.0.113.141
| table _time, hostIdentifier, columns.local_port, columns.remote_port, columns.path, columns.uid, columns.pid
```

The ports match. The program is `/usr/bin/bash`, running as UID `0` on a cluster node. Give the cluster owner the hostname, PID and first connection time. Together they can distinguish this shell from another process that reused the same port later.

## What happened on the node just before the connection?

Check the Kubernetes audit events around the socket timestamp. In this example the pod to investigate is `debug-shell` in the `payments` namespace.

```query
_type=k8s:audit objectRef.namespace=payments objectRef.name=debug-shell
| sort _time
```

Inspect the creation request for the node name, privileged container and mount of the host root directory. A later [`exec` request](kubernetes-agent-permissions.md) names the same pod and has response code 101, indicating a protocol upgrade. Compare the node name with `hostIdentifier` and check whether the deployment service account had an approved reason to open that shell. A service account alone won't identify the person using it.

For the incident handoff, include the interface, flow intervals, socket, process ID and audit event IDs.

To estimate bytes sent, use one observation point and one direction. Run a second search on that interface with `log-status=SKIPDATA` and no destination filter. A skipped interval may have no destination to match. Report gaps alongside the total. To determine [which files left the host](data-exfiltration-detection.md), follow the process to its file reads and the receiving service's records.
