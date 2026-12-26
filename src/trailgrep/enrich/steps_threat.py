"""The `threat_intel` step: mark events that mention a known bad indicator.

    {"type": "threat_intel", "tables": ["feodo_tracker", "tor_exit_nodes"],
     "fields": ["ecs.source.ip", "ecs.destination.ip", "dns.question.name"]}

For each listed field the step looks the value up in each table. On a match it writes

    threat.indicator.value          the indicator as the table has it (may be a network)
    threat.indicator.type           ip, cidr, domain, url, md5, sha1, sha256, sha512, ...
    threat.indicator.source         who published it
    threat.indicator.first_seen     RFC 3339
    threat.indicator.last_seen      RFC 3339
    threat.indicator.confidence     0 to 100
    threat.indicator.tags           list of labels
    threat.indicator.table          the lookup table that matched
    threat.indicator.matched_field  the event field that matched
    threat.indicator.matched_value  the value of that field

When several values match, `threat.indicator` describes the one with the highest
confidence (the first, when equal) and, with `all_matches`, `threat.enrichments` lists
every match. An event without a match is not changed.
"""

from __future__ import annotations

import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event, TransformError, get_path, set_path, to_text
from .indicators import TYPES
from .tables import LookupTableError, MmdbTable, RowTable, Table

Step = Callable[[Event, Dict[str, Any]], Any]
MAX_VALUES_PER_FIELD = 64
MAX_ENRICHMENTS = 32


def _candidates(text: str, url_host: bool, subdomains: bool) -> List[str]:
    """The texts to look up for one value: the value, then the host of a URL, then the
    parent domains of a name."""
    out = [text]
    host = None
    if url_host and "://" in text:
        try:
            host = urllib.parse.urlsplit(text).hostname
        except ValueError:
            host = None
        if host:
            out.append(host)
    if subdomains:
        name = host or text
        if "." in name and "/" not in name and ":" not in name and not name.replace(
                ".", "").isdigit():
            labels = name.strip(".").split(".")
            for index in range(1, len(labels) - 1):
                out.append(".".join(labels[index:]))
    return out


def _values(value: Any, out: List[str]) -> None:
    """Collect the text of every leaf under a field value."""
    if len(out) >= MAX_VALUES_PER_FIELD:
        return
    if type(value) is list:
        for item in value:
            _values(item, out)
    elif type(value) is dict:
        for item in value.values():
            _values(item, out)
    else:
        text = to_text(value)
        if text is not None and type(value) is not bool:
            text = text.strip()
            if text:
                out.append(text)


def build_threat_intel(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("table", "tables", "path", "paths", "fields", "target",
                             "all_matches", "match_subdomains", "url_host", "min_confidence",
                             "types"))
    sources: List[Dict[str, Any]] = []
    for single, plural in (("table", "tables"), ("path", "paths")):
        if spec.get(single) is not None:
            sources.append({single: spec[single]})
        if spec.get(plural) is not None:
            for name in opt.text_list(spec, plural):
                sources.append({single: name})
    if not sources:
        raise TransformError("give 'tables', the lookup tables that hold the indicators "
                             "(for example the ones the threat feeds write)")
    getters: List[Tuple[str, Callable[[], Table]]] = []
    for source in sources:
        getter = context.table(source, None, "cidr")
        table = getter()
        if isinstance(table, MmdbTable):
            raise TransformError("lookup table %s is an MMDB; a threat_intel step needs a "
                                 "table of indicators" % (table.info.name,))
        if isinstance(table, RowTable):
            try:
                table.index(None, None)  # build the index now, not on the first event
            except LookupTableError as err:
                raise TransformError("%s" % (err,))
        getters.append((str(source.get("table") or table.info.name), getter))
    paths = opt.path_list(spec, "fields")
    names = [".".join(parts) for parts in paths]
    target = opt.target_path(spec, "target", "threat")
    all_matches = opt.boolean(spec, "all_matches", False)
    subdomains = opt.boolean(spec, "match_subdomains", False)
    url_host = opt.boolean(spec, "url_host", True)
    minimum = opt.integer(spec, "min_confidence", 0, minimum=0, maximum=100)
    types = None
    if spec.get("types") is not None:
        types = set(opt.text_list(spec, "types"))
        unknown = sorted(types - set(TYPES))
        if unknown:
            raise TransformError("'types': unknown indicator type %r (the types are %s)"
                                 % (unknown[0], ", ".join(TYPES)))
    indicator_path = target + ("indicator",)
    enrichments_path = target + ("enrichments",)

    def describe(row: Dict[str, str], table: Table, name: str) -> Optional[Dict[str, Any]]:
        key_column = table.info.key_column or "indicator"
        out: Dict[str, Any] = {"value": row.get("indicator") or row.get(key_column) or ""}
        for column in ("type", "source", "first_seen", "last_seen"):
            if row.get(column):
                out[column] = row[column]
        confidence = row.get("confidence")
        if confidence:
            try:
                out["confidence"] = int(float(confidence))
            except (ValueError, OverflowError):
                pass
        if minimum and out.get("confidence", 100) < minimum:
            return None
        if types is not None and out.get("type") not in types:
            return None
        if row.get("tags"):
            out["tags"] = [tag for tag in row["tags"].split(",") if tag]
        out["table"] = name
        return out

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        matches: List[Dict[str, Any]] = []
        try:
            tables = [(name, getter()) for name, getter in getters]
            for parts, field in zip(paths, names):
                value = get_path(event, parts)
                if value is None:
                    continue
                texts: List[str] = []
                _values(value, texts)
                for text in texts:
                    for candidate in _candidates(text, url_host, subdomains):
                        for name, table in tables:
                            if isinstance(table, RowTable):
                                row = table.index(None, None).find(candidate)
                            else:
                                row = table.lookup(candidate)
                            if row is None:
                                continue
                            found = describe(row, table, name)
                            if found is not None:
                                found["matched_field"] = field
                                found["matched_value"] = text
                                matches.append(found)
                        if matches and not all_matches:
                            break
                    if len(matches) >= MAX_ENRICHMENTS:
                        break
        except (LookupTableError, OSError):
            return event  # a table was replaced by one this step cannot read
        if not matches:
            return event
        best = matches[0]
        for found in matches[1:]:
            if found.get("confidence", -1) > best.get("confidence", -1):
                best = found
        set_path(event, indicator_path, dict(best))
        if all_matches:
            # Lists are copied: two places in one event must not share a value.
            set_path(event, enrichments_path, [
                {"indicator": {key: (list(value) if type(value) is list else value)
                               for key, value in found.items()
                               if key not in ("matched_field", "matched_value")},
                 "matched": {"atomic": found["matched_value"], "field": found["matched_field"]}}
                for found in matches[:MAX_ENRICHMENTS]])
        return event

    return step


BUILDERS = {"threat_intel": build_threat_intel}
