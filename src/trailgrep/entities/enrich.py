"""What is known about an entity value apart from the events that mention it.

    enrich("ip", "198.51.100.7", lookups)
    # {"ip": {"version": 4, "scope": "documentation", "public": False},
    #  "geo": {...} or None, "threat_intel": [{"table": ..., "indicator": ...}], "notes": []}
    lookups_view(found)
    # {"geoip": {"country_iso_code", "city", "asn", "as_org", ...} or None,
    #  "intel": [{"feed", "match", "first_listed_at", "confidence", ...}]}

Address scope needs nothing. GeoIP and threat intelligence need lookup tables, which come
from the `lookups` service when it runs. That service is read as a mapping from a table
name to the table; a table is a list of row objects, or an object with `rows()` and,
better, `lookup(key)`. A table with an `indicator` column is a threat intelligence feed
(`trailgrep.enrich.threatintel` writes that shape), and so is one with a `first_listed`
column. A GeoIP table is one named `geoip...`, or a MaxMind file. Nothing here raises: a
table that cannot be read is named in `notes` and skipped.
"""

import ipaddress
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = ["ip_scope", "enrich", "lookups_view", "MAX_ROWS_SCANNED"]

#: A table without `lookup(key)` is read row by row, up to this many rows.
MAX_ROWS_SCANNED = 200000
_NETWORK_COLUMNS = ("network", "cidr", "range", "ip", "prefix")
_FEED_COLUMNS = ("indicator", "first_listed", "first_listed_at")
_MATCH_COLUMNS = ("indicator",) + _NETWORK_COLUMNS + ("domain", "hash", "value")
_FIRST_LISTED = ("first_listed_at", "first_listed", "first_seen")

_SCOPES = (
    ("loopback", ("127.0.0.0/8", "::1/128")),
    ("private", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("link_local", ("169.254.0.0/16", "fe80::/10")),
    ("carrier_nat", ("100.64.0.0/10",)),
    ("documentation", ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                       "2001:db8::/32")),
    ("multicast", ("224.0.0.0/4", "ff00::/8")),
    ("reserved", ("0.0.0.0/8", "240.0.0.0/4", "::/128", "198.18.0.0/15")),
)
_NETWORKS = [(name, ipaddress.ip_network(text)) for name, texts in _SCOPES for text in texts]
_SCOPE_WORDS = {
    "loopback": "a loopback address", "private": "a private address (RFC 1918 or unique "
    "local)", "link_local": "a link-local address", "carrier_nat": "a carrier-grade NAT "
    "address", "documentation": "an address reserved for documentation",
    "multicast": "a multicast address", "reserved": "a reserved address",
    "public": "a public address",
}


def ip_scope(value: Any) -> Optional[Dict[str, Any]]:
    """`{"version", "scope", "public", "summary"}` for an address, None for other text."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    scope = "public"
    for name, network in _NETWORKS:
        if address.version == network.version and address in network:
            scope = name
            break
    return {"version": address.version, "scope": scope, "public": scope == "public",
            "summary": _SCOPE_WORDS[scope]}


def _names(lookups: Any) -> List[str]:
    try:
        keys = lookups.keys() if hasattr(lookups, "keys") else iter(lookups)
        return sorted(str(name) for name in keys)
    except Exception:  # noqa: BLE001 - a broken service must not break the page
        return []


def _table(lookups: Any, name: str) -> Any:
    for getter in ("table", "get_table"):
        method = getattr(lookups, getter, None)
        if callable(method):
            try:
                found = method(name)
            except Exception:  # noqa: BLE001
                found = None
            if found is not None:
                return found
    try:
        return lookups[name]
    except Exception:  # noqa: BLE001
        return None


def _info(table: Any, name: str) -> Any:
    info = getattr(table, "info", None)
    return info.get(name) if isinstance(info, dict) else getattr(info, name, None)


def _columns(table: Any) -> List[str]:
    for columns in (getattr(table, "columns", None), _info(table, "columns")):
        if isinstance(columns, (list, tuple)) and columns:
            return [str(column) for column in columns]
    if isinstance(table, (list, tuple)):
        return list(table[0]) if table and isinstance(table[0], dict) else []
    if callable(getattr(table, "rows", None)):
        for row in table.rows():
            return list(row) if isinstance(row, dict) else []
    return []


def _rows(table: Any) -> Iterable[Dict[str, Any]]:
    method = getattr(table, "rows", None)
    return method() if callable(method) else table


def _is_geo(name: str, table: Any, columns: List[str]) -> bool:
    if "mmdb" in (_info(table, "kind"), _info(table, "format")):
        return True
    return "geoip" in name.lower().replace("-", "").replace("_", "")


def _contains(cell: Any, address: Any) -> bool:
    try:
        return address in ipaddress.ip_network(str(cell).strip(), strict=False)
    except ValueError:
        return False


def _find(table: Any, key: str, columns: List[str], candidates: Tuple[str, ...],
          address: Any) -> Tuple[Optional[Dict[str, Any]], bool]:
    """`(row, truncated)`: the row for `key`, by the table's own `lookup` when it has one,
    else by reading rows."""
    method = getattr(table, "lookup", None)
    if callable(method):
        row = method(key)
        return (dict(row) if isinstance(row, dict) else None), False
    wanted = [name for name in candidates if name in columns] or columns[:1]
    folded = key.lower()
    for number, row in enumerate(_rows(table)):
        if number >= MAX_ROWS_SCANNED:
            return None, True
        if not isinstance(row, dict):
            continue
        for name in wanted:
            cell = row.get(name)
            if cell is None:
                continue
            text = str(cell).strip()
            if text.lower() == folded or (address is not None and "/" in text
                                          and _contains(text, address)):
                return dict(row), False
    return None, False


def _geo(row: Dict[str, Any]) -> Dict[str, Any]:
    try:
        from trailgrep.enrich.geoip import ecs_fields
        shaped = ecs_fields(row)
    except Exception:  # noqa: BLE001 - the enrich package is optional here
        shaped = {}
    if shaped:
        return shaped
    return {"geo": {key: value for key, value in row.items()
                    if key not in _NETWORK_COLUMNS}}


def enrich(kind: str, value: str, lookups: Any = None) -> Dict[str, Any]:
    """Everything known about the value without reading events. Never raises."""
    out = {"ip": None, "geo": None, "as": None, "threat_intel": [], "notes": [],
           "tables_checked": []}  # type: Dict[str, Any]
    address = None
    if kind == "ip":
        out["ip"] = ip_scope(value)
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            address = None
    if lookups is None:
        out["notes"].append("Lookup tables are not available, so there is no GeoIP or "
                            "threat intelligence here.")
        return out
    for name in _names(lookups):
        try:
            table = _table(lookups, name)
            if table is None:
                continue
            columns = _columns(table)
            if any(column in columns for column in _FEED_COLUMNS):
                row, cut = _find(table, value, columns, _MATCH_COLUMNS, address)
                out["tables_checked"].append(name)
                if cut:
                    out["notes"].append("Table %s is large; only its first %d rows were "
                                        "checked." % (name, MAX_ROWS_SCANNED))
                if row is not None:
                    out["threat_intel"].append(dict(row, table=name))
            elif address is not None and out["geo"] is None and _is_geo(name, table, columns):
                row, cut = _find(table, value, columns, _NETWORK_COLUMNS, address)
                out["tables_checked"].append(name)
                if row is not None:
                    shaped = _geo(row)
                    out["geo"] = dict(shaped.get("geo") or {}, table=name) or None
                    out["as"] = shaped.get("as")
        except Exception as err:  # noqa: BLE001 - one bad table must not hide the rest
            out["notes"].append("Table %s could not be read: %s" % (name, err))
    return out


def _first(row: Dict[str, Any], names: Iterable[str]) -> Any:
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return value
    return None


def lookups_view(found: Dict[str, Any]) -> Dict[str, Any]:
    """What `enrich` found, in the short form the entity page shows: one GeoIP answer and
    one line per threat intelligence feed that lists the value."""
    geo = found.get("geo") or {}
    system = found.get("as") or {}
    geoip = None
    if geo or system:
        organization = system.get("organization")
        geoip = {
            "country_iso_code": geo.get("country_iso_code"),
            "country_name": geo.get("country_name"),
            "city": geo.get("city_name") or geo.get("city"),
            "asn": system.get("number"),
            "as_org": organization.get("name") if isinstance(organization, dict) else None,
            "table": geo.get("table"),
        }
    intel = []
    for hit in found.get("threat_intel") or []:
        intel.append({
            "feed": hit.get("table"),
            "match": _first(hit, _MATCH_COLUMNS),
            "first_listed_at": _first(hit, _FIRST_LISTED),
            "last_seen_at": _first(hit, ("last_seen",)),
            "confidence": _first(hit, ("confidence",)),
            "source": _first(hit, ("source",)),
            "type": _first(hit, ("type",)),
        })
    return {"geoip": geoip, "intel": intel}
