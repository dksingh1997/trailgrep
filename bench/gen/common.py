"""Pieces shared by the three event sources: work units, the output sink and network choice."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from .timefmt import DAY_MS
from .world import Employee, Place, World

# One compact encoder for every event. ASCII output, so characters equal bytes.
ENCODE = json.JSONEncoder(separators=(",", ":")).encode


@dataclass
class Partition:
    """A stream of files: one CloudTrail account and region, or a whole Okta or GitHub log."""

    key: str
    share: float  # share of the source's bytes
    rate: Sequence[float]  # relative event rate per hour of the week


@dataclass
class Unit:
    """One output file: a time window of one partition, with a byte budget."""

    source: str
    partition: str
    index: int
    start: int  # ms, inclusive
    end: int  # ms, exclusive
    budget: int  # uncompressed bytes to write
    path: str  # relative to the output folder
    injected: List[Tuple[int, str]] = field(default_factory=list)  # scenario events: (ms, JSON)


class Sink(object):
    """Collects encoded events for one file until the byte budget is used up."""

    def __init__(self, budget: int):
        self.rows = []  # type: List[Tuple[int, str]]
        self.size = 0
        self.budget = budget

    @property
    def full(self) -> bool:
        return self.size >= self.budget

    def add(self, ms: int, event: Dict[str, Any]) -> bool:
        """Add an event. Returns False once the budget is reached."""
        text = ENCODE(event)
        self.rows.append((ms, text))
        self.size += len(text) + 1
        return self.size < self.budget


def mix(a: int, b: int, c: int = 0) -> float:
    """A cheap, stable hash of three integers to a float in [0, 1)."""
    x = (a * 0x9E3779B1 + b * 0x85EBCA77 + c * 0xC2B2AE3D) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0x2C1B3C6D) & 0xFFFFFFFF
    x ^= x >> 12
    x = (x * 0x297A2D39) & 0xFFFFFFFF
    x ^= x >> 15
    return x / 4294967296.0


def employee_network(world: World, person: Employee, ms: int) -> Tuple[str, str]:
    """Where a person connects from at a given time: `(ip, kind)`.

    People stay on one network for a whole day: the office, the VPN, a phone or home.
    """
    day = ms // DAY_MS
    roll = mix(person.idx, day, world.seed & 0xFFFF)
    if roll < person.office_share:
        ips = person.place.office_ips
        return ips[int(roll * 1000) % len(ips)], "office"
    if roll < person.office_share + 0.08:
        return world.vpn_ips[(person.idx + day) % len(world.vpn_ips)], "vpn"
    if roll < person.office_share + 0.12:
        return person.mobile_ip, "mobile"
    return person.home_ip, "home"


def place_of(world: World, person: Employee, kind: str) -> Place:
    """The place an address of this kind geolocates to."""
    if kind == "vpn":
        return world.places[0]
    return person.place
