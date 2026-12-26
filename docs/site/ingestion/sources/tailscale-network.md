---
title: "Tailscale network flow logs"
description: "Connect Tailscale network flow logs to Trailgrep as source type tailscale:network, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Tailscale network flow logs

Tailscale network flow logs (`tailscale:network`).

Events of this source type are stored with `_type` set to `tailscale:network`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `logged` and `start` that holds a time.

## Set up

1. Network flow logs need the Tailscale Premium or Enterprise plan and are off by
   default. Open the **Network flow logs** page of the admin console and select
   **Start logging**. This takes an Owner, Admin, Network admin or IT admin.
2. Open the **Trust credentials** page, select **Credential**, then **OAuth**. Among
   the operations select only **Read** for the network logs, which is the scope
   `logs:network:read`, and generate the credential. Copy the client ID and the client
   secret; the secret is shown once. Scoped like this, the client can read nothing but
   these logs.
3. In Trailgrep add a pull source of type `tailscale:network` with the client ID and the
   client secret. Leave the tailnet as `-` to use the tailnet the client belongs to.
4. Alternative: an API access token from the **Keys** page. It carries every
   permission of the user who created it and expires after at most 90 days, so
   prefer the OAuth client.
5. Tailscale keeps network flow logs for 30 days. Trailgrep reads them 15 minutes at a
   time, re-reads the last five minutes on every poll and keeps its place between
   polls. The first poll starts 24 hours back and catches up over a few polls.
6. Each event is one message from one node and can list many connections. The
   normalised address fields show the first one; search the raw fields (for example
   `virtualTraffic.dst`) to match any of them. Public addresses of exit-node traffic
   are left out by Tailscale unless destination logging is enabled.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "logged": "2026-12-20T15:27:26.583893Z",
  "nodeId": "nBLYviWLGB21DEVEL",
  "start": "2026-12-20T15:25:26.583893Z",
  "end": "2026-12-20T15:26:26.583893Z",
  "virtualTraffic": [
    {
      "proto": 6,
      "src": "10.64.10.21:52343",
      "dst": "10.64.10.40:443",
      "txPkts": 10,
      "txBytes": 10000,
      "rxPkts": 10,
      "rxBytes": 10000
    },
    {
      "proto": 17,
      "src": "10.64.10.21:41641",
      "dst": "10.64.10.53:53",
      "txPkts": 2,
      "txBytes": 180,
      "rxPkts": 2,
      "rxBytes": 420
    }
  ],
  "physicalTraffic": [
    {
      "src": "10.64.10.40:0",
      "dst": "198.51.100.125:41641",
      "txPkts": 12,
      "txBytes": 11400,
      "rxPkts": 12,
      "rxBytes": 11600
    }
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `10.64.10.40`, `10.20.0.15` |
| `ecs.destination.port` | `443`, `22` |
| `ecs.event.action` | `virtual-traffic`, `subnet-traffic`, `exit-traffic` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `tailscale` |
| `ecs.network.transport` | `tcp` |
| `ecs.resource.name` | `nBLYviWLGB21DEVEL`, `nQ4rS7tU1v21DEVEL`, `nM2kP9wE5x21DEVEL` |
| `ecs.resource.type` | `NODE` |
| `ecs.source.ip` | `10.64.10.21`, `10.64.10.33` |
| `ecs.source.port` | `52343`, `60022` |

## Example queries

List the destinations and ports with the most events.

```query
_type=tailscale:network | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

See what one address did, counted by action.

```query
_type=tailscale:network ecs.source.ip=10.64.10.21 | stats count() by ecs.event.action
```

Count events by action.

```query
_type=tailscale:network | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
