"""AWS VPC Flow Logs for the demo (`aws:vpcflow`).

Text files in the version 2 default format with a header line, delivered as
`AWSLogs/<account>/vpcflowlogs/<region>/<yyyy>/<mm>/<dd>/<account>_vpcflowlogs_<region>_
<flow log id>_<stamp>_<hash>.log.gz`.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

from . import world as w
from .objects import HOUR, Output, Period, by_hour, folders, gz, machine_weight, spread

SOURCE = "aws:vpcflow"
SHARE = 0.30
PREFIX = "vpcflow/"
HEADER = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets "
          "bytes start end action log-status")

BALANCERS = ("10.0.0.10", "10.0.0.11")
DATABASE = "10.0.4.20"
CACHE = "10.0.4.30"
_SCANNED = (22, 23, 445, 3389, 5900, 8080, 1433, 6379)


def line(account: str, interface: str, source: str, destination: str, source_port: int,
         destination_port: int, protocol: int, packets: int, size: int, start: int,
         action: str = "ACCEPT") -> str:
    """One flow record in the default format; the capture window is one minute."""
    return "2 %s %s %s %s %d %d %d %d %d %d %d %s OK" % (
        account, interface, source, destination, source_port, destination_port, protocol,
        packets, size, start, start + 60, action)


def _outsider(rng: Any) -> str:
    return "%s.%d" % (w.pick(rng, ("203.0.113", "192.0.2")), 1 + int(rng.random() * 254))


def _flow(world: w.World, rng: Any, moment: float) -> Tuple[str, str]:
    account = w.weighted(rng, ((w.ACCOUNT_PROD, 7), (w.ACCOUNT_STAGING, 3)))
    base = 0 if account == w.ACCOUNT_PROD else 8
    count = 8 if account == w.ACCOUNT_PROD else 6
    slot = int(rng.random() * count)
    interface = world.interfaces[base + slot]
    node = world.node_ips[slot % len(world.node_ips)]
    start = int(moment) // 60 * 60
    high = 32768 + int(rng.random() * 28000)
    roll = rng.random()
    if roll < 0.01:
        return account, "2 %s %s - - - - - - - %d %d - NODATA" % (account, interface, start,
                                                                   start + 60)
    if roll < 0.26:       # visitors reaching the load balancers
        balancer = w.pick(rng, BALANCERS)
        packets = 6 + int(rng.random() * 40)
        if rng.random() < 0.5:
            return account, line(account, interface, _outsider(rng), balancer, high, 443, 6,
                                 packets, packets * (90 + int(rng.random() * 400)), start)
        return account, line(account, interface, balancer, _outsider(rng), 443, high, 6,
                             packets, packets * (400 + int(rng.random() * 900)), start)
    if roll < 0.61:       # services talking to each other
        target, port = w.pick(rng, ((DATABASE, 5432), (CACHE, 6379),
                                    (w.pick(rng, world.node_ips), 8080),
                                    (w.pick(rng, world.node_ips), 9090),
                                    (w.pick(rng, world.node_ips), 10250)))
        packets = 4 + int(rng.random() * 120)
        return account, line(account, interface, node, target, high, port, 6, packets,
                             packets * (120 + int(rng.random() * 700)), start)
    if roll < 0.84:       # calls to outside services
        packets = 8 + int(rng.random() * 60)
        return account, line(account, interface, node, "192.0.2.%d" % (10 + int(rng.random() * 80)),
                             high, 443, 6, packets, packets * (150 + int(rng.random() * 600)),
                             start)
    if roll < 0.90:       # name lookups and time
        port = 53 if rng.random() < 0.7 else 123
        return account, line(account, interface, node, "10.0.0.2", high, port, 17, 1 + int(
            rng.random() * 3), 76 + int(rng.random() * 120), start)
    # The background noise of the internet, turned away by the security groups.
    packets = 1 + int(rng.random() * 3)
    return account, line(account, interface, "203.0.113.%d" % (1 + int(rng.random() * 254)),
                         w.pick(rng, BALANCERS), high, w.pick(rng, _SCANNED), 6, packets,
                         packets * 44, start, "REJECT")


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    return [(moment, _flow(world, rng, moment))
            for moment in spread(rng, period, total, machine_weight)]


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    """`records` are `(time, (account, line))`, sorted by time."""
    flow_log = "fl-0" + w.token(w.HEX, 16, world.seed, "flowlog")
    for hour, chunk in by_hour(records):
        groups: Dict[str, List[Any]] = {}
        for moment, (account, text) in chunk:
            groups.setdefault(account, []).append((moment, text))
        for account, items in sorted(groups.items()):
            stamp = time.strftime("%Y%m%dT%H%MZ", time.gmtime(hour + HOUR))
            key = "%sAWSLogs/%s/vpcflowlogs/%s/%s/%s_vpcflowlogs_%s_%s_%s_%s.log.gz" % (
                PREFIX, account, w.REGION, folders(hour + HOUR), account, w.REGION, flow_log,
                stamp, w.token(w.HEX, 8, world.seed, "flow", account, hour))
            body = "\n".join([HEADER] + [text for _, text in items]) + "\n"
            out.put(SOURCE, key, gz(body.encode("utf-8")), len(items), items[0][0], items[-1][0],
                    hour + HOUR + 300)
