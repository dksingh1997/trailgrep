"""The `geoip` step: where an IP address is and which network announces it.

    {"type": "geoip", "table": "geo", "field": "ecs.source.ip", "target": "ecs.source"}

writes `ecs.source.geo.*` (country, continent, region, city, location, time zone) and
`ecs.source.as.*` (AS number and organisation) from a MaxMind DB that you supply as a
lookup table. Trailgrep ships no database. The free ones (DB-IP Lite, IPinfo Lite,
MaxMind GeoLite2) and their licences are listed in docs/site/transform/geoip.md.

Private, loopback, link-local, multicast and other reserved addresses are not looked
up. Results are kept in a least-recently-used cache, because a few addresses account
for most events.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .cidr import is_reserved, parse_ip
from .fields import Event, TransformError, clone, get_path, merge_into
from .tables import LookupTableError, MmdbTable, RowTable, Table

Step = Callable[[Event, Dict[str, Any]], Any]
DEFAULT_CACHE_SIZE = 10000
DEFAULT_FIELDS = {"ecs.source.ip": "ecs.source", "ecs.destination.ip": "ecs.destination"}
_MISSING = object()


def _name(value: Any, language: str) -> Optional[str]:
    """A display name from `{"names": {"en": ...}}`, `{"name": ...}` or plain text."""
    if type(value) is str:
        return value or None
    if type(value) is dict:
        names = value.get("names")
        if type(names) is dict:
            found = names.get(language) or names.get("en")
            if type(found) is str and found:
                return found
        found = value.get("name")
        if type(found) is str and found:
            return found
    return None


def _number(value: Any) -> Optional[float]:
    if type(value) in (int, float):
        return value
    if type(value) is str:
        try:
            return float(value)
        except ValueError:
            return None
    return None


def ecs_fields(record: Any, language: str = "en") -> Dict[str, Any]:
    """Map a database record to `{"geo": {...}, "as": {...}}` with ECS field names.

    Understands the MaxMind layout (GeoLite2 and DB-IP: `country.iso_code`,
    `city.names.en`, `location.latitude`, `autonomous_system_number`) and the flat
    layout (IPinfo and CSV tables: `country_code`, `country`, `continent`, `asn`,
    `as_name`). Fields the record does not have are left out.
    """
    if type(record) is not dict:
        return {}
    geo: Dict[str, Any] = {}
    country = record.get("country")
    if country is None:
        country = record.get("registered_country")
    code = record.get("country_code") or record.get("country_iso_code")
    if type(country) is dict:
        code = country.get("iso_code") or code
    elif type(country) is str and len(country) == 2 and country.isalpha() and not code:
        code, country = country, None  # some tables put the code in `country`
    if type(code) is str and code:
        geo["country_iso_code"] = code.upper()
    name = _name(country, language) or _name(record.get("country_name"), language)
    if name:
        geo["country_name"] = name
    continent = record.get("continent")
    continent_code = record.get("continent_code")
    if type(continent) is dict:
        continent_code = continent.get("code") or continent_code
    if type(continent_code) is str and continent_code:
        geo["continent_code"] = continent_code.upper()
    name = _name(continent, language) or _name(record.get("continent_name"), language)
    if name:
        geo["continent_name"] = name
    regions = record.get("subdivisions")
    region = regions[0] if type(regions) is list and regions else record.get("region")
    if type(region) is dict:
        region_code = region.get("iso_code")
        if type(region_code) is str and region_code:
            geo["region_iso_code"] = ("%s-%s" % (geo["country_iso_code"], region_code)
                                      if "country_iso_code" in geo else region_code)
    name = _name(region, language) or _name(record.get("region_name"), language)
    if name:
        geo["region_name"] = name
    name = _name(record.get("city"), language) or _name(record.get("city_name"), language)
    if name:
        geo["city_name"] = name
    location = record.get("location")
    source = location if type(location) is dict else record
    latitude = _number(source.get("latitude"))
    longitude = _number(source.get("longitude"))
    if latitude is not None and longitude is not None \
            and -90 <= latitude <= 90 and -180 <= longitude <= 180:
        geo["location"] = {"lat": latitude, "lon": longitude}
    zone = source.get("time_zone") or record.get("timezone")
    if type(zone) is str and zone:
        geo["timezone"] = zone
    postal = record.get("postal")
    postal = postal.get("code") if type(postal) is dict else record.get("postal_code")
    if type(postal) is str and postal:
        geo["postal_code"] = postal
    system: Dict[str, Any] = {}
    number: Any = record.get("autonomous_system_number")
    if number is None:
        number = record.get("asn") if record.get("asn") is not None else record.get("as_number")
    if type(number) is str:
        digits = number[2:] if number[:2].upper() == "AS" else number
        number = int(digits) if digits.isdigit() and len(digits) <= 10 else None
    if type(number) is int and number > 0:
        system["number"] = number
    organization = (record.get("autonomous_system_organization") or record.get("as_name")
                    or record.get("as_organization") or record.get("org"))
    if type(organization) is str and organization:
        system["organization"] = {"name": organization}
    out: Dict[str, Any] = {}
    if geo:
        out["geo"] = geo
    if system:
        out["as"] = system
    return out


class GeoIP(object):
    """Looks addresses up in one or more tables and remembers the answers.

    getters: functions that return the current table (`TableHandle.table`), so a
        refreshed database is picked up while ingest runs. Records from several
        tables are merged; the first table to give a field wins.
    cache_size: how many addresses to remember; 0 turns the cache off.
    skip_private: do not look up private and reserved addresses.
    """

    def __init__(self, getters: List[Callable[[], Table]], cache_size: int = DEFAULT_CACHE_SIZE,
                 skip_private: bool = True, language: str = "en") -> None:
        self.getters = getters
        self.cache_size = cache_size
        self.skip_private = skip_private
        self.language = language
        self.hits = 0
        self.misses = 0
        self._cache: "OrderedDict[str, Optional[Dict[str, Any]]]" = OrderedDict()
        self._versions: Tuple[Any, ...] = ()
        self._calls = 0

    def _record(self, table: Table, version: int, value: int, text: str) -> Any:
        if isinstance(table, MmdbTable):
            found = table.reader.lookup_int(version, value)
            return None if found is None else found[0]
        if isinstance(table, RowTable):
            return table.index(None, "cidr").find(text)
        return table.lookup(text)

    def lookup(self, address: Any) -> Optional[Dict[str, Any]]:
        """`{"geo": {...}, "as": {...}}` for an address, or None. Never raises.

        The result is shared with the cache: copy it before changing it.
        """
        if type(address) is not str:
            return None
        cache = self._cache
        self._calls += 1
        if self._calls & 1023 == 0 and cache:
            # Now and then, even when every address is cached, ask whether a database
            # was replaced; the handles themselves look at the disk only every so often.
            try:
                if tuple(getter().info.version for getter in self.getters) != self._versions:
                    cache.clear()
            except (LookupTableError, OSError):
                pass
        if self.cache_size:
            found = cache.get(address, _MISSING)
            if found is not _MISSING:
                self.hits += 1
                cache.move_to_end(address)
                return found  # type: ignore[return-value]
        self.misses += 1
        result: Optional[Dict[str, Any]] = None
        parsed = parse_ip(address)
        if parsed is not None and not (
                self.skip_private and is_reserved(parsed[0], parsed[1], documentation=False)):
            try:
                tables = [getter() for getter in self.getters]
                versions = tuple(table.info.version for table in tables)
                if versions != self._versions:
                    cache.clear()  # a database was replaced: old answers may be stale
                    self._versions = versions
                merged: Dict[str, Any] = {}
                for table in tables:
                    fields = ecs_fields(self._record(table, parsed[0], parsed[1], address),
                                        self.language)
                    for group, values in fields.items():
                        target = merged.setdefault(group, {})
                        for key, value in values.items():
                            target.setdefault(key, value)
                result = merged or None
            except (LookupTableError, OSError):
                result = None
        if self.cache_size:
            cache[address] = result
            if len(cache) > self.cache_size:
                cache.popitem(last=False)
        return result

    def cache_info(self) -> Dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "size": len(self._cache),
                "max_size": self.cache_size}


def build_geoip(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, ("table", "tables", "path", "paths", "field", "target", "fields",
                             "cache_size", "skip_private", "overwrite", "language"))
    sources: List[Dict[str, Any]] = []
    for single, plural in (("table", "tables"), ("path", "paths")):
        if spec.get(single) is not None:
            sources.append({single: spec[single]})
        if spec.get(plural) is not None:
            for name in opt.text_list(spec, plural):
                sources.append({single: name})
    if not sources:
        raise TransformError("give 'table' (an MMDB lookup table) or 'path' (an .mmdb file); "
                             "Trailgrep does not ship a GeoIP database")
    getters = []
    for source in sources:
        getter = context.table(source, None, "cidr")
        table = getter()
        if isinstance(table, RowTable) and table.info.key_type != "cidr":
            raise TransformError("lookup table %s is not keyed by network: a geoip step needs "
                                 "an MMDB table or a table with key type cidr"
                                 % (table.info.name,))
        getters.append(getter)
    if "fields" in spec:
        if "field" in spec or "target" in spec:
            raise TransformError("give 'fields', or 'field' with 'target', not both")
        mapping = spec["fields"]
        if not isinstance(mapping, dict) or not mapping:
            raise TransformError("'fields' must map IP fields to the object their geo and as "
                                 "fields go under, for example {\"client.ip\": \"client\"}")
    elif "field" in spec or "target" in spec:
        mapping = {spec.get("field"): spec.get("target")}
    else:
        mapping = DEFAULT_FIELDS
    pairs = [(opt.source_path({"field": field}, "field"),
              opt.target_path({"target": target}, "target")) for field, target in mapping.items()]
    cache_size = opt.integer(spec, "cache_size", DEFAULT_CACHE_SIZE, minimum=0, maximum=10000000)
    overwrite = opt.boolean(spec, "overwrite", False)
    engine = GeoIP(getters, cache_size, opt.boolean(spec, "skip_private", True),
                   opt.text(spec, "language", "en"))
    lookup = engine.lookup

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for field, target in pairs:
            value = get_path(event, field)
            if type(value) is list:
                value = next((item for item in value if type(item) is str), None)
            if type(value) is not str or not value:
                continue
            found = lookup(value)
            if found is not None:
                merge_into(event, target, clone(found), overwrite)
        return event

    step.geoip = engine  # type: ignore[attr-defined]
    return step


BUILDERS = {"geoip": build_geoip}
