"""Zeek DNS logs for the demo (`zeek:dns`).

Tab-separated files with Zeek's `#fields` header, rotated every hour and named the way
Zeek's log archiver names them: `<yyyy-mm-dd>/dns.<from>-<to>.log.gz`.
"""

from __future__ import annotations

import time
from typing import Any, List, Optional, Sequence, Tuple

from . import world as w
from .objects import HOUR, Output, Period, by_hour, gz, machine_weight, people_weight, spread

SOURCE = "zeek:dns"
SHARE = 0.22
PREFIX = "zeek/"

FIELDS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "trans_id",
          "rtt", "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
          "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected")
TYPES = ("time", "string", "addr", "port", "addr", "port", "enum", "count", "interval", "string",
         "count", "string", "count", "string", "count", "string", "bool", "bool", "bool", "bool",
         "count", "vector[string]", "vector[interval]", "bool")
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "NULL": 10, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
          "HTTPS": 65}
RCODES = {"NOERROR": 0, "SERVFAIL": 2, "NXDOMAIN": 3}
SERVERS = ("10.20.0.11", "10.20.0.12", "10.20.0.15")


def query(rng: Any, moment: float, client: str, name: str, kind: str = "A",
          rcode: str = "NOERROR", answers: Optional[Sequence[str]] = None,
          ttl: float = 60.0) -> str:
    """One line of `dns.log`."""
    answered = bool(answers)
    values = (
        "%.6f" % moment, "C" + w.text_from(rng, w.ALNUM, 17), client,
        str(32768 + int(rng.random() * 28000)), w.DNS_RESOLVER, "53", "udp",
        str(int(rng.random() * 65536)), "%.6f" % (0.001 + rng.random() * 0.06), name, "1",
        "C_INTERNET", str(QTYPES[kind]), kind, str(RCODES[rcode]), rcode, "F", "F", "T", "T",
        "0", ",".join(answers) if answered else "-",
        ",".join("%.6f" % ttl for _ in answers) if answered and answers else "-", "F")
    return "\t".join(values)


def _lookup(world: w.World, rng: Any, moment: float, client: str) -> str:
    rank = int(len(w.DNS_NAMES) * rng.random() ** 2.2)
    name = w.DNS_NAMES[rank]
    roll = rng.random()
    if roll < 0.03:       # the resolver trying the search domain first
        return query(rng, moment, client, "%s.corp.%s" % (name, w.DOMAIN), "A", "NXDOMAIN")
    internal = name.endswith(".corp." + w.DOMAIN)
    if roll < 0.25:
        if internal or rng.random() < 0.4:
            return query(rng, moment, client, name, "AAAA")
        return query(rng, moment, client, name, "AAAA",
                     answers=["2001:db8:%x::%x" % (rank + 16, 1 + int(rng.random() * 200))],
                     ttl=300.0)
    if roll < 0.30:
        return query(rng, moment, client, name, "HTTPS")
    if roll < 0.305:
        return query(rng, moment, client, "_dmarc.%s" % w.DOMAIN, "TXT",
                     answers=["TXT 34 v=DMARC1; p=reject; rua=mailto:dmarc@%s" % w.DOMAIN],
                     ttl=3600.0)
    base = "10.20.0.%d" if internal else "192.0.2.%d"
    first = 20 + (rank * 7) % 200
    answers = [base % first] if rng.random() < 0.6 else [base % first, base % (first + 1)]
    return query(rng, moment, client, name, "A", answers=answers,
                 ttl=float(w.pick(rng, (30, 60, 300))))


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    out: List[Tuple[float, Any]] = []
    for moment in spread(rng, period, int(total * 0.8), people_weight):
        person = w.pick(rng, world.people)
        out.append((moment, _lookup(world, rng, moment, person.laptop_ip)))
    for moment in spread(rng, period, int(total * 0.2), machine_weight):
        out.append((moment, _lookup(world, rng, moment, w.pick(rng, SERVERS))))
    return out


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    """`records` are `(time, line)`, sorted by time."""
    for hour, chunk in by_hour(records):
        opened = time.strftime("%Y-%m-%d-%H-%M-%S", time.gmtime(hour))
        closed = time.strftime("%Y-%m-%d-%H-%M-%S", time.gmtime(hour + HOUR))
        head = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)",
                "#unset_field\t-", "#path\tdns", "#open\t%s" % opened,
                "#fields\t%s" % "\t".join(FIELDS), "#types\t%s" % "\t".join(TYPES)]
        body = "\n".join(head + [text for _, text in chunk] + ["#close\t%s" % closed]) + "\n"
        key = "%s%s/%s/dns.%s-%s.log.gz" % (
            PREFIX, w.ZEEK_SENSOR, time.strftime("%Y-%m-%d", time.gmtime(hour)),
            time.strftime("%H:%M:%S", time.gmtime(hour)),
            time.strftime("%H:%M:%S", time.gmtime(hour + HOUR)))
        out.put(SOURCE, key, gz(body.encode("utf-8")), len(chunk), chunk[0][0], chunk[-1][0],
                hour + HOUR + 20)
