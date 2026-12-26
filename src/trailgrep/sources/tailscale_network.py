"""Tailscale network flow logs (`tailscale:network`).

Documentation:
https://tailscale.com/docs/features/logging/network-flow-logs
https://tailscale.com/api (Logging: "List network flow logs")
https://tailscale.com/docs/features/oauth-clients
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, as_list, ecs, host_port, protocol_name, safe, text

# One log message lists the connections of one node in a short period, in up to four
# groups. The normalised fields describe the first connection of the first group that
# has one; every connection stays searchable in the raw event.
_GROUPS = (("virtualTraffic", "virtual"), ("subnetTraffic", "subnet"),
           ("exitTraffic", "exit"), ("physicalTraffic", "physical"))


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one network flow log message to the `ecs` object."""
    node = text(event.get("nodeId"))
    flow: Dict[str, Any] = {}
    kind = None
    for key, label in _GROUPS:
        connections = [item for item in as_list(event.get(key)) if isinstance(item, dict)]
        if connections:
            flow, kind = as_dict(connections[0]), label
            break
    if node is None and kind is None:
        return {}
    source_ip, source_port = host_port(flow.get("src"))
    destination_ip, destination_port = host_port(flow.get("dst"))
    return ecs({
        "event.action": "%s-traffic" % kind if kind else "no-traffic",
        "event.outcome": UNKNOWN,  # the log counts packets; it does not say what came of them
        "event.provider": "tailscale",
        "source.ip": source_ip,
        "source.port": source_port,
        "destination.ip": destination_ip,
        "destination.port": destination_port,
        "network.transport": protocol_name(flow.get("proto")),
        "resource.name": node,
        "resource.type": "NODE" if node else None,
    })


SETUP = """\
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
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "logged": "2026-12-20T15:27:26.583893Z",
        "nodeId": "nBLYviWLGB21DEVEL",
        "start": "2026-12-20T15:25:26.583893Z",
        "end": "2026-12-20T15:26:26.583893Z",
        "virtualTraffic": [
            {"proto": 6, "src": "10.64.10.21:52343", "dst": "10.64.10.40:443",
             "txPkts": 10, "txBytes": 10000, "rxPkts": 10, "rxBytes": 10000},
            {"proto": 17, "src": "10.64.10.21:41641", "dst": "10.64.10.53:53",
             "txPkts": 2, "txBytes": 180, "rxPkts": 2, "rxBytes": 420},
        ],
        "physicalTraffic": [
            {"src": "10.64.10.40:0", "dst": "198.51.100.125:41641",
             "txPkts": 12, "txBytes": 11400, "rxPkts": 12, "rxBytes": 11600},
        ],
    },
    {
        "logged": "2026-12-20T15:28:01.120044Z",
        "nodeId": "nQ4rS7tU1v21DEVEL",
        "start": "2026-12-20T15:27:00.000000Z",
        "end": "2026-12-20T15:28:00.000000Z",
        "subnetTraffic": [
            {"proto": 6, "src": "10.64.10.33:60022", "dst": "10.20.0.15:22",
             "txPkts": 84, "txBytes": 9120, "rxPkts": 71, "rxBytes": 18344},
        ],
    },
    {
        "logged": "2026-12-20T15:29:10.770310Z",
        "nodeId": "nM2kP9wE5x21DEVEL",
        "start": "2026-12-20T15:28:05.000000Z",
        "end": "2026-12-20T15:29:05.000000Z",
        "exitTraffic": [
            {"src": "10.64.10.21", "txPkts": 310, "txBytes": 48211, "rxPkts": 402,
             "rxBytes": 512004},
        ],
    },
)

SOURCE = register(SourceType(
    id="tailscale:network",
    title="Tailscale network flow logs",
    category="network",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("logged", "start"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
