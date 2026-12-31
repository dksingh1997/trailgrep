"""Aggregations over distinct documents, each with the number of events it stands for.

The reference engine (`fake.py`) computes an aggregation from one document per event.
A search of a chunk index holds the events it aggregates as a few distinct documents
(`search._Thin`): the events that agree in everything the aggregations read are one
document. This module computes from those documents and their counts what the
reference computes from the events, for the aggregations where the two are the same to
the last digit:

    terms, date_histogram, cardinality, min, max
    sum, avg and stats of whole numbers

A sum of fractions depends on the order of its terms in its last digit, and a
percentile reads the values one by one. For those, and for `stats` of a time,
`compile_aggs` or `aggregate` return None and the caller runs the reference over one
document per event, as before.

Every function here follows the one of the same aggregation in `fake.py` step by step;
"one more document" became "`weight` more documents" and nothing else. The documents
must come in the order their first events came into the index: the spelling of a terms
key that is a number (`1` or `1.0`) is that of the first event that has it. The body
was checked by `fake.plan_search` before it gets here.
"""

from __future__ import annotations

from ... import searchlimits
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..fake import (_COLUMN_PRECISION, _DATETIME, _FLOAT_MOST, _INTERVAL, _INTERVAL_MS,
                    _RAW_FAST,
                    _bucket_key, _date_key, _is_number, _kind, _spend)

__all__ = ["compile_aggs", "aggregate"]

#: A document and the number of events it stands for.
Pair = Tuple[Any, int]
Weighted = Callable[[List[Pair], List[int]], Dict[str, Any]]


class _Inexact(Exception):
    """The counts cannot give exactly what the events give."""


def _terms(params: Dict[str, Any], subs: List[Tuple[str, Weighted]]) -> Weighted:
    name = params["field"]
    kind = _kind(name)
    size = params.get("size", 10)
    order = params.get("order", {"_count": "desc"})
    by_count = "_count" in order
    descending = next(iter(order.values())) == "desc"

    def run(pairs: List[Pair], budget: List[int]) -> Dict[str, Any]:
        groups: Dict[Tuple[int, Any], List[Any]] = {}
        for pair in pairs:
            doc = pair[0]
            values = doc.raw_values(name) if kind == _RAW_FAST else doc.column(name)
            seen = set()
            for value in values:
                key = _bucket_key(value)
                if key in seen:
                    continue
                seen.add(key)
                entry = groups.get(key)
                if entry is None:
                    searchlimits.group(key)
                    groups[key] = [value if key[0] != 1 else key[1], [pair], pair[1]]
                else:
                    entry[1].append(pair)
                    entry[2] += pair[1]
        _spend(budget, len(groups))
        keys = sorted(groups)
        if by_count:
            keys.sort(key=lambda key: groups[key][2], reverse=descending)
        elif descending:
            keys.reverse()
        buckets = []
        for key in keys[:size]:
            value, members, count = groups[key]
            if isinstance(value, bool):
                bucket = {"key": 1.0 if value else 0.0,
                          "key_as_string": "true" if value else "false"}
            else:
                bucket = {"key": value}
            bucket["doc_count"] = count
            for sub_name, sub in subs:
                bucket[sub_name] = sub(members, budget)
            buckets.append(bucket)
        other = sum(groups[key][2] for key in keys[size:])
        return {"buckets": buckets, "sum_other_doc_count": other,
                "doc_count_error_upper_bound": 0}

    return run


def _date_histogram(params: Dict[str, Any], subs: List[Tuple[str, Weighted]]) -> Weighted:
    name = params["field"]
    match = _INTERVAL.match(str(params.get("fixed_interval", "")))
    if match is None:
        raise _Inexact()
    width = int(match.group(1)) * _INTERVAL_MS[match.group(2)]

    def run(pairs: List[Pair], budget: List[int]) -> Dict[str, Any]:
        groups: Dict[int, List[Pair]] = {}
        for pair in pairs:
            moment = pair[0].datetime(name)
            if moment is None:
                continue
            millis = moment // 1000000
            key = millis - millis % width
            if key not in groups:
                searchlimits.group(key)
                groups[key] = []
            groups[key].append(pair)
        if not groups:
            return {"buckets": []}
        low, high = min(groups), max(groups)
        _spend(budget, (high - low) // width + 1)
        buckets = []
        for start in range(low, high + 1, width):
            members = groups.get(start, [])
            bucket: Dict[str, Any] = {
                "key": float(start),
                "key_as_string": _date_key(start * 1000000),
                "doc_count": sum([weight for _, weight in members]),
            }
            for sub_name, sub in subs:
                bucket[sub_name] = sub(members, budget)
            buckets.append(bucket)
        return {"buckets": buckets}

    return run


_EMPTY = {"count": 0, "min": None, "max": None, "sum": 0.0, "avg": None}
#: Below this a whole number is a float without rounding.
_EXACT = 1 << 53


def _metric(what: str) -> Callable[[Dict[str, Any], List[Tuple[str, Weighted]]], Weighted]:
    sums = what in ("sum", "avg", "stats")

    def build(params: Dict[str, Any], subs: List[Tuple[str, Weighted]]) -> Weighted:
        name = params["field"]
        if _kind(name) == _DATETIME:
            if sums:
                raise _Inexact()     # a sum of nanoseconds as floats: its order matters
            step = _COLUMN_PRECISION[name]

            def instants(pairs: List[Pair], budget: List[int]) -> Dict[str, Any]:
                values = []
                for pair in pairs:
                    moment = pair[0].datetime(name)
                    if moment is not None:
                        values.append(float(moment - moment % step))
                if not values:
                    return {"value": None}
                return {"value": float(min(values) if what == "min" else max(values))}

            return instants

        def numbers(pairs: List[Pair], budget: List[int]) -> Dict[str, Any]:
            values = []
            count, total = 0, 0
            fractions = large = False
            for doc, weight in pairs:
                for leaf in doc.leaves.get(name, ()):
                    if not _is_number(leaf):
                        continue
                    if type(leaf) is int:
                        if not -_EXACT < leaf < _EXACT:
                            if not -_FLOAT_MOST <= leaf <= _FLOAT_MOST:
                                # Beyond a float: the reference leaves it out.
                                raise _Inexact()
                            large = True
                        total += leaf * weight
                    elif sums or type(leaf) is not float or not -_EXACT < leaf < _EXACT:
                        # A fraction in a sum, or a value no order can place (not a
                        # number, infinite), or one the reference may fail to add.
                        raise _Inexact()
                    else:
                        fractions = True
                    values.append(leaf)
                    count += weight
            if fractions and large:
                raise _Inexact()     # the reference adds them up, and that can fail
            stats = _EMPTY
            if values:
                # Of whole numbers the sum is exact, however they are grouped; it is
                # turned into a float once, as the reference does. A sum beyond a
                # float is the reference's to answer.
                try:
                    whole = float(total)
                except OverflowError:
                    raise _Inexact() from None
                stats = {"count": count, "min": float(min(values)), "max": float(max(values)),
                         "sum": whole, "avg": whole / count}
            return dict(stats) if what == "stats" else {"value": stats[what]}

        return numbers

    return build


def _cardinality(params: Dict[str, Any], subs: List[Tuple[str, Weighted]]) -> Weighted:
    name = params["field"]
    kind = _kind(name)

    def run(pairs: List[Pair], budget: List[int]) -> Dict[str, Any]:
        seen = set()
        for pair in pairs:
            doc = pair[0]
            for value in (doc.raw_values(name) if kind == _RAW_FAST else doc.column(name)):
                seen.add(_bucket_key(value))
        return {"value": float(len(seen))}

    return run


_BUCKETS = {"terms": _terms, "date_histogram": _date_histogram}
_TYPES: Dict[str, Any] = dict(_BUCKETS)
_TYPES.update({"sum": _metric("sum"), "avg": _metric("avg"), "min": _metric("min"),
               "max": _metric("max"), "stats": _metric("stats"), "cardinality": _cardinality})


def _compile(spec: Any) -> List[Tuple[str, Weighted]]:
    out = []
    for name, body in spec.items():
        kinds = [key for key in body if key not in ("aggs", "aggregations")]
        build = _TYPES.get(kinds[0]) if len(kinds) == 1 else None
        if build is None:
            raise _Inexact()
        nested = body.get("aggs", body.get("aggregations"))
        out.append((name, build(body[kinds[0]], _compile(nested or {}))))
    return out


def compile_aggs(spec: Any) -> Optional[List[Tuple[str, Weighted]]]:
    """The aggregations of a body, ready for `aggregate`; None when one of them needs
    the events one by one, or the body is not what `fake.plan_search` lets through."""
    try:
        return _compile(spec)
    except (_Inexact, AttributeError, KeyError, TypeError, ValueError, IndexError):
        return None


def aggregate(runs: List[Tuple[str, Weighted]], pairs: List[Pair]) -> Optional[Dict[str, Any]]:
    """The `aggregations` of the answer, from `(document, number of events)` in the
    order the first event of each document came in; None when a value was met that the
    counts cannot answer for exactly. Raises what the reference raises (the limit on
    buckets)."""
    budget = [0]
    try:
        return dict([(name, run(pairs, budget)) for name, run in runs])
    except _Inexact:
        return None
