"""Usage counters: what was ingested and scanned, per day.

    store.add_usage(index="main", bytes_ingested=52_000, events_ingested=120)
    store.add_usage(actor="usr_01...", source="api", queries_run=1, bytes_scanned=9_000)
    store.usage("2026-12-01", "2026-12-31", group_by=("day", "index"))

Counters are whole numbers added atomically, so many ingest workers and query threads can
report at once. Days are UTC.
"""

import re
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .errors import ValidationError
from .records import parse_timestamp

USAGE_METRICS = (
    "bytes_collected", "events_collected",   # received by collectors and receivers
    "bytes_ingested", "events_ingested",     # parsed and written to an index
    "bytes_indexed",                         # size of the index data produced
    "queries_run", "bytes_scanned", "events_scanned",
)
_SOURCE = re.compile(r"^[A-Za-z0-9_:.\-]{1,64}\Z")
_GROUPS = {"day": "day", "month": "substr(day, 1, 7)", "index": "idx", "actor": "actor",
           "source": "source"}

When = Union[None, str, int, float, datetime, date]


def day_of(value: When, default: Optional[float] = None) -> Optional[str]:
    """The UTC day (YYYY-MM-DD) of a date, a datetime, epoch seconds or RFC 3339 text."""
    if value is None:
        if default is None:
            return None
        value = default
    if isinstance(value, bool):
        raise ValidationError("not a time: %r" % (value,))
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%d")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%d")
    text = str(value).strip()
    if len(text) == 10:
        try:
            return date.fromisoformat(text).isoformat()
        except ValueError:
            raise ValidationError("not a day (YYYY-MM-DD): %r" % (value,))
    return datetime.fromtimestamp(parse_timestamp(text), timezone.utc).strftime("%Y-%m-%d")


class UsageMixin:
    """Usage methods of `Store`."""

    def add_usage(self, index: Optional[str] = None, actor: Optional[str] = None,
                  source: Optional[str] = None, when: When = None, **counters: int) -> None:
        """Add to the counters for one day.

        counters: any of USAGE_METRICS as keyword arguments, each a non-negative whole
        number. index: the index the data belongs to. actor: the user or key id that
        ran a query. source: where the request came from (`api`, `app`, `mcp`,
        `detections`) or, for ingest, the source type. when: the moment it happened
        (default now).
        """
        if not counters:
            raise ValidationError("add_usage needs at least one counter, for example "
                                  "bytes_ingested=1024")
        for name, amount in counters.items():
            if name not in USAGE_METRICS:
                raise ValidationError("unknown usage metric %r; known metrics: %s"
                                      % (name, ", ".join(USAGE_METRICS)), field=name)
            if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
                raise ValidationError("%s must be a non-negative whole number" % name,
                                      field=name)
        if source is not None and (not isinstance(source, str)
                                   or not _SOURCE.match(source)):
            raise ValidationError("source must be a short name such as api, app, mcp or a "
                                  "source type", field="source")
        for label, text in (("index", index), ("actor", actor)):
            if text is not None and (not isinstance(text, str) or len(text) > 255):
                raise ValidationError("%s must be a string of at most 255 characters" % label,
                                      field=label)
        day = day_of(when, self.now())  # type: ignore[attr-defined]
        with self.transaction() as conn:  # type: ignore[attr-defined]
            for name, amount in counters.items():
                if amount == 0:
                    continue
                conn.execute(
                    "INSERT INTO usage_counters (day, metric, idx, actor, source, value) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (day, metric, idx, actor, source) "
                    "DO UPDATE SET value = value + excluded.value",
                    (day, name, index or "", actor or "", source or "", amount))

    def usage(self, start: When = None, end: When = None,
              group_by: Union[str, Sequence[str]] = ("day",)) -> List[Dict[str, Any]]:
        """Totals per group between two days, both included.

        group_by: any of `day`, `month`, `index`, `actor`, `source`, or an empty tuple
        for one grand total. Each row has the group columns and one column per metric
        (0 when nothing was counted). Rows are sorted by the group columns.
        """
        groups = (group_by,) if isinstance(group_by, str) else tuple(group_by or ())
        for name in groups:
            if name not in _GROUPS:
                raise ValidationError("cannot group usage by %r; use: %s"
                                      % (name, ", ".join(_GROUPS)), field="group_by")
        if len(set(groups)) != len(groups):
            raise ValidationError("group_by repeats a column", field="group_by")
        first, last = day_of(start), day_of(end)
        if first and last and first > last:
            raise ValidationError("start is after end", field="start")
        clauses = []  # type: List[str]
        params = []  # type: List[Any]
        if first:
            clauses.append("day >= ?")
            params.append(first)
        if last:
            clauses.append("day <= ?")
            params.append(last)
        select = ["%s AS g%d" % (_GROUPS[name], number) for number, name in enumerate(groups)]
        sql = "SELECT %s metric, SUM(value) FROM usage_counters" % (
            "".join(part + ", " for part in select))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " GROUP BY %smetric" % "".join("g%d, " % number for number in range(len(groups)))
        with self._reading() as conn:  # type: ignore[attr-defined]
            rows = conn.execute(sql, params).fetchall()
        table = {}  # type: Dict[Tuple[Any, ...], Dict[str, Any]]
        for row in rows:
            key = tuple(row[:len(groups)])
            entry = table.get(key)
            if entry is None:
                entry = dict(zip(groups, key))
                for metric in USAGE_METRICS:
                    entry[metric] = 0
                table[key] = entry
            entry[row[len(groups)]] = int(row[len(groups) + 1])
        if not groups and not table:
            table[()] = {metric: 0 for metric in USAGE_METRICS}
        return [table[key] for key in sorted(table)]
