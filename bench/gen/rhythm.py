"""The daily and weekly rhythm: how busy people and machines are in each hour of the week.

People follow their own working hours in their own time zone, with a lunch dip, a quiet
evening tail and little weekend activity. Machines run around the clock with a mild
daytime bump and a nightly batch window. Each source mixes the two in its own proportion.
"""

from __future__ import annotations

from bisect import bisect
from typing import Any, Dict, List, Sequence, Tuple

from .timefmt import HOUR_MS, hour_of_week
from .world import Employee, World

HOURS = 168


def _day_curve(local_hour: float, start: float, length: float) -> float:
    """Relative activity of one person at a local time of day."""
    for hour in (local_hour, local_hour + 24.0):  # the working day may run past midnight
        offset = hour - start
        if 0.0 <= offset < length:
            if offset < 0.5:
                return 0.6
            if abs(offset - 4.25) < 0.5:
                return 0.5  # lunch
            return 1.0
        if length <= offset < length + 3.0:
            return 0.12  # evening
        if -1.5 <= offset < 0.0:
            return 0.15  # early start
    return 0.012  # night


def employee_hours(person: Employee) -> List[float]:
    """Activity of one person for each UTC hour of the week (Monday 00:00 first)."""
    out = []
    for hour in range(HOURS):
        local = hour + 0.5 + person.place.utc_offset
        local_day = int(local // 24) % 7
        value = _day_curve(local % 24.0, person.work_start, person.work_hours) * person.activity
        if local_day >= 5:
            value *= person.weekend
        out.append(value)
    return out


def _normalise(values: Sequence[float]) -> List[float]:
    mean = sum(values) / float(len(values)) or 1.0
    return [value / mean for value in values]


class Rhythm(object):
    """Hour-of-week activity for groups of employees and for machines."""

    def __init__(self, world: World):
        self.world = world
        self.hours = [employee_hours(person) for person in world.employees]
        self.groups: Dict[str, List[int]] = {}
        self._cumulative: Dict[Tuple[str, int], List[float]] = {}
        everyone = _normalise([sum(row[h] for row in self.hours) for h in range(HOURS)])
        machine = []
        for hour in range(HOURS):
            value = 1.0 + 0.18 * everyone[hour]
            if hour % 24 == 2:
                value += 0.5  # nightly batch jobs
            elif hour % 24 == 3:
                value += 0.25
            if hour >= 120:
                value *= 0.9  # weekend
            machine.append(value)
        self.machine = _normalise(machine)

    def add_group(self, name: str, members: Sequence[int]) -> None:
        """Register a named set of employees (by index) that can be picked from."""
        self.groups[name] = list(members)

    def human_curve(self, name: str) -> List[float]:
        """Total activity of a group per hour of the week, scaled to a mean of 1."""
        members = self.groups[name]
        if not members:
            return [0.0] * HOURS
        return _normalise([sum(self.hours[i][h] for i in members) for h in range(HOURS)])

    def mixed(self, name: str, human_share: float) -> Tuple[List[float], List[float]]:
        """Combine a group with machine traffic.

        Returns `(rate, p_human)`: the relative event rate for each hour of the week, and
        the chance that an event in that hour was caused by a person.
        """
        human = self.human_curve(name)
        if not self.groups[name]:
            human_share = 0.0
        rate, p_human = [], []
        for hour in range(HOURS):
            people = human_share * human[hour]
            total = people + (1.0 - human_share) * self.machine[hour]
            rate.append(total)
            p_human.append(people / total if total else 0.0)
        return rate, p_human

    def pick(self, rng: Any, name: str, hour: int) -> Employee:
        """Pick a member of the group, weighted by how active each is in that hour."""
        key = (name, hour)
        cumulative = self._cumulative.get(key)
        members = self.groups[name]
        if cumulative is None:
            cumulative, total = [], 0.0
            for index in members:
                total += self.hours[index][hour]
                cumulative.append(total)
            self._cumulative[key] = cumulative
        index = bisect(cumulative, rng.random() * cumulative[-1])
        return self.world.employees[members[min(index, len(members) - 1)]]


class TimeSampler(object):
    """Draws event times inside `[start, end)` in proportion to an hour-of-week rate."""

    def __init__(self, start: int, end: int, rate: Sequence[float]):
        self.starts = []  # type: List[int]
        self.lengths = []  # type: List[int]
        self.cumulative = []  # type: List[float]
        total = 0.0
        cursor = start
        while cursor < end:
            stop = min(end, (cursor // HOUR_MS + 1) * HOUR_MS)
            total += rate[hour_of_week(cursor)] * (stop - cursor)
            self.starts.append(cursor)
            self.lengths.append(stop - cursor)
            self.cumulative.append(total)
            cursor = stop
        self.total = total

    def sample(self, rng: Any) -> int:
        index = bisect(self.cumulative, rng.random() * self.total)
        if index >= len(self.starts):
            index = len(self.starts) - 1
        return self.starts[index] + int(rng.random() * self.lengths[index])


def window_weight(start: int, end: int, rate: Sequence[float]) -> float:
    """The integral of `rate` over `[start, end)`, used to share bytes between files."""
    return TimeSampler(start, end, rate).total
