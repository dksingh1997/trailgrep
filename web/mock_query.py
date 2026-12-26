"""Query execution for the mock backend: time range, filter, a subset of the pipeline
stages, the histogram, autocomplete, field statistics, context and export.

Returns the result object of docs/spec/query-language.md section 5. Stages it runs:
count, stats, timechart, top, rare, sort, head, limit, tail, fields, table, dedup, where
(simple comparisons) and rename. Anything else is refused with a positioned error; this
is a demo backend, not the engine.
"""

import csv
import io
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)

from mock_matcher import QueryError, compile_filter, flatten, leaf_text, parse_filter, split_stages

UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
SPANS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800]
TRANSFORMING = ("stats", "count", "timechart", "top", "rare")
AGG_RE = re.compile(r"^\s*([a-z0-9_]+)\s*\(\s*([^()]*?)\s*\)\s*(?:as\s+([A-Za-z_][A-Za-z0-9_.]*))?\s*$", re.IGNORECASE)
STAGE_NAMES = ["stats", "count", "timechart", "top", "rare", "sort", "head", "limit", "tail", "fields", "table", "rename",
               "where", "eval", "dedup", "lookup", "join", "rex"]
AGG_NAMES = ["count", "dc", "sum", "avg", "min", "max", "p50", "p90", "p95", "p99", "values", "first", "last", "earliest", "latest"]


def parse_time(text, now):
    # type: (Any, datetime) -> datetime
    """`now`, `-15m`, or RFC 3339. Raises QueryError with code-ready wording."""
    t = str(text if text is not None else "").strip()
    if t == "now":
        return now
    m = re.match(r"^-(\d+)([smhdw])$", t)
    if m:
        return now - timedelta(seconds=int(m.group(1)) * UNIT_SECONDS[m.group(2)])
    try:
        fixed = t[:-1] + "+00:00" if t.endswith("Z") else t
        parsed = datetime.fromisoformat(fixed)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        raise QueryError("'%s' is not a time. Use now, a relative time such as -24h, or RFC 3339 such as 2026-12-24T09:00:00Z." % t)


def iso(t):
    # type: (datetime) -> str
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def event_time(event):
    # type: (Dict[str, Any]) -> datetime
    return parse_time(event["_time"], datetime.now(timezone.utc))


def time_range(body, now):
    # type: (Dict[str, Any], datetime) -> Tuple[datetime, datetime]
    start = parse_time(body.get("start", "-24h"), now)
    end = parse_time(body.get("end", "now"), now)
    if start >= end:
        raise QueryError("The start of the time range must be before its end.")
    return start, end


def select(events, filter_text, start, end):
    # type: (List[Dict[str, Any]], str, datetime, datetime) -> List[Dict[str, Any]]
    """Events in [start, end) that match the filter, newest first."""
    pred = compile_filter(filter_text)
    lo, hi = iso(start), iso(end)
    return [e for e in events if lo <= e["_time"] < hi and pred(e)]


def first_leaf(flat, field):
    # type: (Dict[str, List[Any]], str) -> Any
    leaves = flat.get(field)
    return leaves[0] if leaves else None


def _split_commas(text):
    # type: (str) -> List[str]
    out, depth, cur = [], 0, []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _parse_aggs(text, pos):
    # type: (str, int) -> List[Tuple[str, Optional[str], str]]
    aggs = []
    for part in _split_commas(text):
        m = AGG_RE.match(part)
        if not m or m.group(1).lower() not in AGG_NAMES:
            raise QueryError("'%s' is not an aggregate the demo backend runs. Use one of: %s." % (part, ", ".join(AGG_NAMES)), pos)
        func = m.group(1).lower()
        field = m.group(2) or None
        alias = m.group(3) or ("count" if func == "count" and not field else "%s_%s" % (func, field) if field else func)
        aggs.append((func, field, alias))
    if not aggs:
        raise QueryError("This stage needs at least one aggregate, for example count().", pos)
    return aggs


def _percentile(values, pct):
    # type: (List[float], float) -> Optional[float]
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * pct / 100.0
    lo = int(k)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def _aggregate(func, field, flats):
    # type: (str, Optional[str], List[Dict[str, List[Any]]]) -> Any
    if func == "count":
        return len(flats) if not field else sum(1 for f in flats if f.get(field))
    if func in ("earliest", "latest"):
        times = [first_leaf(f, "_time") for f in flats]
        times = [t for t in times if t]
        return (min(times) if func == "earliest" else max(times)) if times else None
    leaves = [leaf for f in flats for leaf in f.get(field or "", [])]
    if func == "dc":
        return len(set(leaf_text(v) for v in leaves))
    if func == "values":
        return sorted(set(leaf_text(v) for v in leaves))[:100]
    if func == "first":
        return first_leaf(flats[-1], field or "") if flats else None  # earliest event
    if func == "last":
        return first_leaf(flats[0], field or "") if flats else None
    nums = [float(v) for v in leaves if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not nums:
        return None
    if func == "sum":
        total = sum(nums)
        return int(total) if total == int(total) else total
    if func == "avg":
        return round(sum(nums) / len(nums), 4)
    if func == "min":
        return min(nums)
    if func == "max":
        return max(nums)
    return _percentile(nums, float(func[1:]))


def _group(flats, by):
    # type: (List[Dict[str, List[Any]]], List[str]) -> List[Tuple[Tuple[Any, ...], List[Dict[str, List[Any]]]]]
    """Groups in first-seen order. An event with no leaf for a `by` field is left out;
    an event with several leaves counts once in each distinct value."""
    groups = {}  # type: Dict[Tuple[Any, ...], List[Dict[str, List[Any]]]]
    order = []  # type: List[Tuple[Any, ...]]
    for flat in flats:
        keys = [()]  # type: List[Tuple[Any, ...]]
        for field in by:
            values = []
            for leaf in flat.get(field, []):
                if leaf not in values:
                    values.append(leaf)
            keys = [k + (v,) for k in keys for v in values]
        for key in keys:
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(flat)
    return [(key, groups[key]) for key in order]


def _sort_key(value):
    # type: (Any) -> Tuple[int, Any]
    if isinstance(value, bool):
        return (1, str(value))
    if isinstance(value, (int, float)):
        return (0, value)
    return (1, str(value).lower())


def _sort_rows(columns, rows, spec, pos):
    # type: (List[str], List[List[Any]], str, int) -> List[List[Any]]
    out = list(rows)
    for part in reversed(_split_commas(spec)):
        desc = part.startswith("-")
        name = part.lstrip("+-").strip()
        if name not in columns:
            raise QueryError("There is no column '%s' to sort by. Columns: %s." % (name, ", ".join(columns)), pos)
        idx = columns.index(name)
        present = [r for r in out if r[idx] is not None]
        missing = [r for r in out if r[idx] is None]
        present.sort(key=lambda r: _sort_key(r[idx]), reverse=desc)
        out = present + missing  # missing values last, in both directions
    return out


def _where(columns, rows, expr, pos):
    # type: (List[str], List[List[Any]], str, int) -> List[List[Any]]
    m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(==|=|!=|>=|<=|>|<)\s*(\"[^\"]*\"|'[^']*'|-?\d+(?:\.\d+)?)\s*$", expr)
    if not m:
        raise QueryError("The demo backend runs only simple conditions here, such as where count > 5.", pos)
    name, op, raw = m.groups()
    if name not in columns:
        raise QueryError("There is no column '%s'. Columns: %s." % (name, ", ".join(columns)), pos)
    idx = columns.index(name)
    value = raw[1:-1] if raw[0] in "\"'" else float(raw)

    def keep(row):
        cell = row[idx]
        if cell is None:
            return False
        a, b = (float(cell), value) if isinstance(value, float) and isinstance(cell, (int, float)) else (str(cell), str(raw[1:-1] if raw[0] in "\"'" else raw))
        return {"=": a == b, "==": a == b, "!=": a != b, ">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b}[op]
    return [row for row in rows if keep(row)]


def _events_to_table(matched, names):
    # type: (List[Dict[str, Any]], List[str]) -> List[List[Any]]
    rows = []
    for event in matched:
        flat = flatten(event)
        rows.append([first_leaf(flat, name) for name in names])
    return rows


def run_stages(matched, stages, start, end):
    # type: (List[Dict[str, Any]], List[Tuple[str, int]], datetime, datetime) -> Tuple[Optional[List[str]], Optional[List[List[Any]]], Optional[List[Dict[str, Any]]]]
    """Apply stages. Returns (columns, rows, events); events is None once a table exists."""
    events = list(matched)  # type: Optional[List[Dict[str, Any]]]
    columns = None  # type: Optional[List[str]]
    rows = None  # type: Optional[List[List[Any]]]
    for text, offset in stages:
        body = text.strip()
        pos = offset + (len(text) - len(text.lstrip()))
        if not body:
            raise QueryError("A stage is missing after this pipe.", max(0, offset - 1))
        m = re.match(r"^([A-Za-z_]+)\s*(.*)$", body, re.DOTALL)
        name = m.group(1).lower() if m else ""
        args = m.group(2).strip() if m else ""
        if name in TRANSFORMING and events is None:
            raise QueryError("The demo backend runs '%s' only as the first table-making stage." % name, pos)
        if name in TRANSFORMING:
            flats = [flatten(e) for e in events or []]
            if name == "count":
                columns, rows = ["count"], [[len(flats)]]
            elif name in ("top", "rare"):
                nm = re.match(r"^(\d+)\s+(.*)$", args)
                limit = int(nm.group(1)) if nm else 10
                by = _split_commas(nm.group(2) if nm else args)
                if not by:
                    raise QueryError("'%s' needs a field, for example %s 10 eventName." % (name, name), pos)
                groups = [(key, len(group)) for key, group in _group(flats, by)]
                groups.sort(key=lambda kv: (kv[1] if name == "rare" else -kv[1], [str(k) for k in kv[0]]))
                columns, rows = by + ["count"], [list(key) + [n] for key, n in groups[:limit]]
            elif name == "stats":
                parts = re.split(r"\s+by\s+", args, maxsplit=1, flags=re.IGNORECASE)
                aggs = _parse_aggs(parts[0], pos)
                by = _split_commas(parts[1]) if len(parts) > 1 else []
                columns = by + [a[2] for a in aggs]
                if by:
                    rows = [list(key) + [_aggregate(f, fld, group) for f, fld, _ in aggs] for key, group in _group(flats, by)]
                else:
                    rows = [[_aggregate(f, fld, flats) for f, fld, _ in aggs]]
            else:  # timechart
                sm = re.match(r"^span\s*=\s*(\d+)([smhd])\s+(.*)$", args, re.DOTALL)
                if not sm:
                    raise QueryError("timechart needs a span first, for example timechart span=1h count().", pos)
                span = int(sm.group(1)) * UNIT_SECONDS[sm.group(2)]
                parts = re.split(r"\s+by\s+", sm.group(3), maxsplit=1, flags=re.IGNORECASE)
                aggs = _parse_aggs(parts[0], pos)
                by = _split_commas(parts[1])[:1] if len(parts) > 1 else []
                buckets = {}  # type: Dict[int, List[Dict[str, List[Any]]]]
                for flat in flats:
                    ts = int(parse_time(flat["_time"][0], end).timestamp())
                    buckets.setdefault(ts - ts % span, []).append(flat)
                first = int(start.timestamp())
                first -= first % span
                keys = list(range(first, int(end.timestamp()), span))
                if len(keys) > 2000:
                    raise QueryError("This span makes more than 2,000 buckets for the time range. Use a larger span.", pos)

                def stamp(ts):
                    # type: (int) -> str
                    return iso(datetime.fromtimestamp(ts, timezone.utc))

                if by:
                    func, fld, _alias = aggs[0]
                    series = []  # type: List[Any]
                    for flat in flats:
                        for leaf in flat.get(by[0], []):
                            if leaf not in series:
                                series.append(leaf)
                    series = sorted(series, key=lambda v: -sum(1 for f in flats if v in f.get(by[0], [])))[:8]
                    columns = ["_time"] + [leaf_text(v) for v in series]
                    rows = [[stamp(ts)] + [_aggregate(func, fld, [f for f in buckets.get(ts, []) if v in f.get(by[0], [])]) for v in series] for ts in keys]
                else:
                    columns = ["_time"] + [a[2] for a in aggs]
                    rows = [[stamp(ts)] + [_aggregate(f, fld, buckets.get(ts, [])) for f, fld, _ in aggs] for ts in keys]
            events = None
            continue
        if name in ("head", "limit", "tail"):
            if not re.match(r"^\d+$", args):
                raise QueryError("'%s' needs a whole number, for example %s 20." % (name, name), pos)
            n = int(args)
            if events is not None:
                events = events[:n] if name != "tail" else events[-n:] if n else []
            else:
                rows = (rows or [])[:n] if name != "tail" else (rows or [])[-n:] if n else []
        elif name in ("fields", "table"):
            drop = args.startswith("-")
            names = _split_commas(args.lstrip("-").strip())
            if not names:
                raise QueryError("'%s' needs at least one column name." % name, pos)
            if events is not None:
                if drop:
                    raise QueryError("The demo backend drops columns only from a table. Put this after stats, top or table.", pos)
                columns, rows, events = names, _events_to_table(events, names), None
            else:
                keep = [c for c in (columns or []) if c not in names] if drop else names
                missing = [c for c in keep if c not in (columns or [])]
                if missing:
                    raise QueryError("There is no column '%s'. Columns: %s." % (missing[0], ", ".join(columns or [])), pos)
                idx = [(columns or []).index(c) for c in keep]
                columns, rows = keep, [[row[i] for i in idx] for row in rows or []]
        elif name == "sort":
            if events is not None:
                key = args.lstrip("+-").strip()
                desc = args.startswith("-")
                events = sorted(events, key=lambda e: _sort_key(first_leaf(flatten(e), key) if first_leaf(flatten(e), key) is not None else ""), reverse=desc)
            else:
                rows = _sort_rows(columns or [], rows or [], args, pos)
        elif name == "dedup":
            names = _split_commas(args)
            seen = set()  # type: set
            if events is not None:
                kept = []
                for e in events:
                    flat = flatten(e)
                    key = tuple(leaf_text(first_leaf(flat, n)) if first_leaf(flat, n) is not None else None for n in names)
                    if key not in seen:
                        seen.add(key)
                        kept.append(e)
                events = kept
            else:
                idx = [(columns or []).index(n) for n in names if n in (columns or [])]
                kept_rows = []
                for row in rows or []:
                    key = tuple(row[i] for i in idx)
                    if key not in seen:
                        seen.add(key)
                        kept_rows.append(row)
                rows = kept_rows
        elif name == "where":
            if events is not None:
                raise QueryError("The demo backend runs 'where' only on a table. Put the condition in the filter, or after stats.", pos)
            rows = _where(columns or [], rows or [], args, pos)
        elif name == "rename":
            rm = re.match(r"^(\S+)\s+as\s+(\S+)$", args, re.IGNORECASE)
            if not rm or events is not None or rm.group(1) not in (columns or []):
                raise QueryError("rename needs a table and the form: rename old as new.", pos)
            columns = [rm.group(2) if c == rm.group(1) else c for c in columns or []]
        elif name in STAGE_NAMES:
            raise QueryError("The demo backend does not run the '%s' stage. Connect a real API server for it." % name, pos)
        else:
            raise QueryError("'%s' is not a stage. Stages are: %s." % (name or body[:12], ", ".join(STAGE_NAMES)), pos)
    return columns, rows, events


# --- endpoints ---------------------------------------------------------------------

def _first_transforming(stages):
    # type: (List[Tuple[str, int]]) -> Optional[str]
    for text, _ in stages:
        m = re.match(r"^\s*([A-Za-z_]+)", text)
        if m and m.group(1).lower() in TRANSFORMING:
            return m.group(1).lower()
    return None


def _pushdown(stages):
    # type: (List[Tuple[str, int]]) -> bool
    """query-language.md section 5 rule 4, as far as this backend can tell."""
    if not stages:
        return True
    first = re.match(r"^\s*([A-Za-z_]+)\s*(.*)$", stages[0][0], re.DOTALL)
    if not first or first.group(1).lower() not in TRANSFORMING:
        return False
    args = first.group(2)
    by = re.split(r"\s+by\s+", args, maxsplit=1, flags=re.IGNORECASE)
    if len(by) > 1 and len(_split_commas(by[1])) > 2:
        return False
    return not re.search(r"\b(values|first|last|earliest|latest)\s*\(", args)


def run_query(events, body, now):
    # type: (List[Dict[str, Any]], Dict[str, Any], datetime) -> Dict[str, Any]
    """POST /v1/query. Raises QueryError."""
    started = time.time()
    text = str(body.get("query") or "")
    start, end = time_range(body, now)
    try:
        limit = int(body.get("limit", 100))
    except (TypeError, ValueError):
        raise QueryError("limit must be a whole number between 1 and 10000.")
    limit = max(1, min(limit, 10000))
    filter_text, stages = split_stages(text)
    matched = select(events, filter_text, start, end)
    columns, rows, out_events = run_stages(matched, stages, start, end)
    notes = []  # type: List[str]
    pushdown = _pushdown(stages)
    if out_events is not None:
        if len(out_events) > limit:
            notes.append("Showing the newest %d of %d matching events. Narrow the time range or raise the limit." % (limit, len(out_events)))
            out_events = out_events[:limit]
    elif rows is not None and len(rows) > limit:
        notes.append("Showing the first %d of %d rows." % (limit, len(rows)))
        rows = rows[:limit]
    approximate = bool(pushdown and stages and re.search(r"\b(dc|p50|p90|p95|p99)\s*\(", stages[0][0]))
    if approximate:
        notes.append("Distinct counts and percentiles are engine estimates.")
    engine_ms = max(1, int((time.time() - started) * 1000))
    return {
        "columns": columns,
        "rows": rows,
        "events": out_events,
        "meta": {"exact": True, "pushdown": pushdown, "approximate": approximate, "partial": False, "matched": len(matched),
                 "scanned": 0 if pushdown else len(matched), "engine_ms": engine_ms, "total_ms": engine_ms + 1, "notes": notes},
    }


def validate(body):
    # type: (Dict[str, Any]) -> Dict[str, Any]
    """POST /v1/query/validate. Parse only; an invalid query raises QueryError."""
    text = str(body.get("query") or "")
    filter_text, stages = split_stages(text)
    parse_filter(filter_text)
    run_stages([], stages, datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 2, tzinfo=timezone.utc))
    names = []
    for stage_text, _ in stages:
        m = re.match(r"^\s*([A-Za-z_]+)", stage_text)
        names.append(m.group(1).lower() if m else "")
    indexes = sorted(set(re.findall(r"(?:_index|@index)\s*[:=]\s*\"?([A-Za-z0-9_\-*]+)", filter_text))) or ["main"]
    return {"valid": True, "plan": {"exact": True, "pushdown": _pushdown(stages), "notes": []}, "stages": names, "indexes": indexes}


def choose_span(seconds, target=60):
    # type: (float, int) -> int
    for span in SPANS:
        if seconds / span <= target:
            return span
    return SPANS[-1]


def histogram(events, body, now):
    # type: (List[Dict[str, Any]], Dict[str, Any], datetime) -> Dict[str, Any]
    """POST /v1/query/histogram. Counts for the filter part of the query only."""
    start, end = time_range(body, now)
    filter_text, _stages = split_stages(str(body.get("query") or ""))
    matched = select(events, filter_text, start, end)
    span = body.get("span_seconds")
    try:
        span = int(span) if span else choose_span((end - start).total_seconds(), int(body.get("buckets", 60) or 60))
    except (TypeError, ValueError):
        raise QueryError("span_seconds must be a whole number of seconds.")
    span = max(1, span)
    first = int(start.timestamp())
    first -= first % span
    keys = list(range(first, int(end.timestamp()) + (1 if end.microsecond else 0), span))
    if len(keys) > 2000:
        raise QueryError("This span makes more than 2,000 buckets for the time range. Use a larger span.")
    counts = dict((k, 0) for k in keys)
    for event in matched:
        ts = int(parse_time(event["_time"], now).timestamp())
        key = ts - ts % span
        if key in counts:
            counts[key] += 1
    return {"span_seconds": span, "start": iso(start), "end": iso(end), "total": len(matched), "exact": True,
            "buckets": [{"t": iso(datetime.fromtimestamp(k, timezone.utc)), "count": counts[k]} for k in keys]}


def field_stats(events, top=5, limit=200):
    # type: (List[Dict[str, Any]], int, int) -> List[Dict[str, Any]]
    """Field list for the sidebar and autocomplete: name, type, coverage, top values."""
    total = len(events)
    seen = {}  # type: Dict[str, Dict[str, Any]]
    for event in events:
        for path, leaves in flatten(event).items():
            entry = seen.setdefault(path, {"count": 0, "values": {}, "types": set()})
            entry["count"] += 1
            for leaf in leaves:
                kind = "boolean" if isinstance(leaf, bool) else "number" if isinstance(leaf, (int, float)) else "string"
                entry["types"].add(kind)
                text = leaf_text(leaf)
                if len(entry["values"]) < 5000 or text in entry["values"]:
                    entry["values"][text] = entry["values"].get(text, 0) + 1
    out = []
    for path, entry in seen.items():
        values = sorted(entry["values"].items(), key=lambda kv: (-kv[1], kv[0]))
        kind = "timestamp" if path in ("_time", "_ingest_time") else sorted(entry["types"])[0] if len(entry["types"]) == 1 else "string"
        out.append({"name": path, "type": kind, "count": entry["count"], "coverage": round(entry["count"] / float(total), 4) if total else 0.0,
                    "distinct": len(entry["values"]), "top": [{"value": v, "count": n} for v, n in values[:top]]})
    out.sort(key=lambda f: (-f["count"], f["name"]))
    return out[:limit]


def _token_at(text, cursor):
    # type: (str, int) -> Tuple[int, str]
    start = cursor
    while start > 0 and not text[start - 1].isspace() and text[start - 1] not in "()|,":
        start -= 1
    return start, text[start:cursor]


def _rank_fields(stats, prefix):
    # type: (List[Dict[str, Any]], str) -> List[Dict[str, Any]]
    """Fields whose name starts with the prefix first, then fields with a segment that does."""
    head = [f for f in stats if f["name"].lower().startswith(prefix)]
    tail = [f for f in stats if prefix and not f["name"].lower().startswith(prefix) and ("." + prefix) in f["name"].lower()]
    return head + tail


def suggest(events, body, stats=None):
    # type: (List[Dict[str, Any]], Dict[str, Any], Optional[List[Dict[str, Any]]]) -> Dict[str, Any]
    """POST /v1/query/suggest. Body: `query`, `cursor`. Never raises on odd input."""
    text = str(body.get("query") or "")
    try:
        cursor = int(body.get("cursor", len(text)))
    except (TypeError, ValueError):
        cursor = len(text)
    cursor = max(0, min(cursor, len(text)))
    stats = stats if stats is not None else field_stats(events, top=20, limit=1000)
    total = float(len(events) or 1)
    before = text[:cursor]
    start, word = _token_at(text, cursor)
    _filter, stages = split_stages(before)
    items = []  # type: List[Dict[str, Any]]
    if stages:
        stage_text, offset = stages[-1]
        lead = stage_text.lstrip()
        if not lead or re.match(r"^[A-Za-z_]*$", lead):
            context = "stage"
            items = [{"text": n, "kind": "stage", "detail": "stage", "insert": n + " "} for n in STAGE_NAMES if n.startswith(lead.lower())]
        elif re.search(r"\sby\s+[^()]*$", stage_text, re.IGNORECASE) or re.match(r"^\s*(top|rare|sort|fields|table|dedup)\b", stage_text, re.IGNORECASE):
            context = "field"
            prefix = word.lstrip("+-").lower()
            items = [{"text": f["name"], "kind": "field", "detail": "%d%% of events" % round(100 * f["count"] / total), "insert": f["name"]}
                     for f in _rank_fields(stats, prefix)]
        else:
            context = "aggregate"
            items = [{"text": n, "kind": "function", "detail": "aggregate", "insert": n + "("} for n in AGG_NAMES if n.startswith(word.lower())]
    else:
        m = re.match(r"^([@%]?[A-Za-z_][A-Za-z0-9_.\-]*)(!=|>=|<=|=|:|>|<)(.*)$", word, re.DOTALL)
        if m:
            context = "value"
            field, op, prefix = m.group(1), m.group(2), m.group(3).strip("\"'").lower()
            start = start + len(field) + len(op)
            counts = {}  # type: Dict[str, int]
            for event in events:
                for leaf in flatten(event).get(field, []):
                    counts[leaf_text(leaf)] = counts.get(leaf_text(leaf), 0) + 1
            for value, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
                top = {"value": value, "count": n}
                if value.lower().startswith(prefix) or (prefix and prefix in value.lower()):
                    needs_quote = not re.match(r"^[A-Za-z0-9_.@/\-]+$", value) or value.lower() in ("and", "or", "not")
                    quoted = '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"' if needs_quote else value
                    items.append({"text": value, "kind": "value", "detail": "%d events" % top["count"], "insert": quoted})
        else:
            context = "field"
            prefix = word.lstrip("-").lower()
            items = [{"text": f["name"], "kind": "field", "detail": "%d%% of events" % round(100 * f["count"] / total), "insert": f["name"] + ":"}
                     for f in _rank_fields(stats, prefix)]
            items += [{"text": k, "kind": "keyword", "detail": "operator", "insert": k + " "} for k in ("and", "or", "not") if prefix and k.startswith(prefix)]
    return {"context": context, "replace": {"start": start, "end": cursor}, "items": items[:20]}


def context(events, params):
    # type: (List[Dict[str, Any]], Dict[str, str]) -> Optional[Dict[str, Any]]
    """GET /v1/query/context. Returns None when the anchor event is not found."""
    anchor = next((e for e in events if e.get("_id") == params.get("event_id")), None)
    if anchor is None:
        return None
    before_text, after_text = params.get("before", "5m"), params.get("after", "5m")
    at = parse_time(anchor["_time"], datetime.now(timezone.utc))
    lo = parse_time("-" + before_text.lstrip("-"), at)
    hi = at + (at - parse_time("-" + after_text.lstrip("-"), at))
    fields = [f for f in (params.get("fields") or "").split(",") if f]
    flat_anchor = flatten(anchor)
    wanted = dict((f, set(leaf_text(v) for v in flat_anchor.get(f, []))) for f in fields)
    out = []
    for event in events:
        if not iso(lo) <= event["_time"] <= iso(hi):
            continue
        if params.get("index") and event.get("_index") != params["index"]:
            continue
        flat = flatten(event)
        if all(wanted[f] & set(leaf_text(v) for v in flat.get(f, [])) for f in fields):
            out.append(event)
    return {"anchor_id": anchor["_id"], "index": anchor.get("_index", "main"), "fields": fields, "before": before_text, "after": after_text, "events": out}


def _cell(value):
    # type: (Any) -> str
    """CSV cell text. A leading = + - @ gets a quote so a spreadsheet will not run it."""
    if value is None:
        return ""
    text = json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else leaf_text(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") and not isinstance(value, (int, float)) else text


def export(events, body, now):
    # type: (List[Dict[str, Any]], Dict[str, Any], datetime) -> Tuple[str, str, str]
    """POST /v1/query/export. Returns (content type, file name, body text)."""
    fmt = str(body.get("format") or "csv").lower()
    if fmt not in ("csv", "jsonl"):
        raise QueryError("format must be csv or jsonl.")
    request = dict(body)
    request["limit"] = min(int(body.get("limit", 10000) or 10000), 10000)
    result = run_query(events, request, now)
    if result["events"] is not None:
        columns = body.get("columns") or ["_time", "_type", "ecs.event.action", "ecs.user.name", "ecs.source.ip", "ecs.event.outcome"]
        rows = _events_to_table(result["events"], columns)
        records = result["events"]
    else:
        columns, rows = result["columns"], result["rows"]
        records = [dict(zip(columns, row)) for row in rows]
    if fmt == "jsonl":
        return "application/x-ndjson", "trailgrep-export.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_cell(v) for v in row])
    return "text/csv", "trailgrep-export.csv", out.getvalue()


def translate(body):
    # type: (Dict[str, Any]) -> Dict[str, Any]
    """POST /v1/query/translate. A few SPL habits only; the real translator is the API's."""
    source = str(body.get("from") or "spl").lower()
    text = str(body.get("query") or "").strip()
    notes, warnings = [], []  # type: List[str], List[str]
    if source != "spl":
        warnings.append("The demo backend translates SPL only. The text is returned unchanged.")
        return {"from": source, "query": text, "notes": notes, "warnings": warnings}
    out = re.sub(r"^\s*search\s+", "", text)
    for old, new in (("sourcetype", "_type"), ("index", "_index")):
        changed = re.sub(r"\b%s\s*=\s*" % old, new + "=", out)
        if changed != out:
            notes.append("%s= became %s=" % (old, new))
            out = changed
    changed = re.sub(r"\b(stats|timechart[^|]*?)\s+count(\s+by\b|\s*$|\s*\|)", lambda m: "%s count()%s" % (m.group(1), m.group(2)), out)
    if changed != out:
        notes.append("count became count()")
        out = changed
    changed = re.sub(r"\bAND\b", "and", re.sub(r"\bOR\b", "or", re.sub(r"\bNOT\b", "not", out)))
    if changed != out:
        notes.append("AND, OR and NOT became lower case")
        out = changed
    return {"from": source, "query": out, "notes": notes, "warnings": warnings}
