"""The table format for cloud provider IP ranges, and loaders for the files the providers
publish.

Trailgrep ships no range data. The shipped table `cloud_ip_ranges` is empty and fixes the
columns:

    cidr        an IPv4 or IPv6 network; the key column, matched by longest prefix
    provider    aws, gcp or azure
    service     the provider's service names for the range, most specific first, joined by ;
    region      the provider's region name, empty when the range is global
    published   when the provider published the file the row came from

Fill a table in that format from a provider's file:

    from trailgrep.lookups import cloud_ranges
    data = cloud_ranges.convert("aws-ip-ranges", downloaded_bytes)      # CSV bytes
    lookups.put("cloud_ip_ranges", data, key_column="cidr", key_type="cidr")

or give a table a refresh URL with `"format": "aws-ip-ranges"` and let the lookups service
fetch and convert it on a schedule. Several providers can share one table: convert each
file to rows with `rows_from`, add the lists and write them with `to_csv`.

Formats, as each provider documents them (none was fetched while writing this):

- `aws-ip-ranges`: `{"createDate", "prefixes": [{"ip_prefix", "region", "service"}],
  "ipv6_prefixes": [{"ipv6_prefix", "region", "service"}]}`
- `gcp-ip-ranges`: `{"creationTime", "prefixes": [{"ipv4Prefix" or "ipv6Prefix", "service",
  "scope"}]}`
- `azure-service-tags`: `{"changeNumber", "values": [{"name", "properties": {"region",
  "systemService", "addressPrefixes": [...]}}]}`
"""

import csv
import io
import json
from typing import Any, Dict, List, Tuple

from trailgrep.enrich.cidr import parse_network

from .errors import LookupsError

SCHEMA = ("cidr", "provider", "service", "region", "published")
KEY_COLUMN = "cidr"
KEY_TYPE = "cidr"
FORMATS = ("aws-ip-ranges", "gcp-ip-ranges", "azure-service-tags")
#: Service names that cover a provider's whole address space; listed after specific ones.
_GENERIC = ("AMAZON", "Google Cloud", "AzureCloud")

Row = Dict[str, str]


def _bad(format: str, why: str) -> LookupsError:
    return LookupsError.invalid("The file is not in the %s format: %s." % (format, why),
                                field="body")


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _entries(document: Any, format: str) -> List[Tuple[str, str, str, str]]:
    """`(cidr, service, region, published)` for every range in a provider's document."""
    if not isinstance(document, dict):
        raise _bad(format, "it is not a JSON object")
    found = []  # type: List[Tuple[str, str, str, str]]
    if format == "aws-ip-ranges":
        published = _text(document.get("createDate"))
        for listing, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
            for item in document.get(listing) or []:
                if isinstance(item, dict):
                    found.append((_text(item.get(field)), _text(item.get("service")),
                                  _text(item.get("region")), published))
        if "prefixes" not in document and "ipv6_prefixes" not in document:
            raise _bad(format, "it has no prefixes list")
    elif format == "gcp-ip-ranges":
        published = _text(document.get("creationTime"))
        if not isinstance(document.get("prefixes"), list):
            raise _bad(format, "it has no prefixes list")
        for item in document["prefixes"]:
            if isinstance(item, dict):
                found.append((_text(item.get("ipv4Prefix")) or _text(item.get("ipv6Prefix")),
                              _text(item.get("service")), _text(item.get("scope")), published))
    else:
        number = document.get("changeNumber")
        published = "" if number is None else "change %s" % (number,)
        if not isinstance(document.get("values"), list):
            raise _bad(format, "it has no values list")
        for item in document["values"]:
            properties = item.get("properties") if isinstance(item, dict) else None
            if not isinstance(properties, dict):
                continue
            service = _text(properties.get("systemService")) or _text(item.get("name"))
            for prefix in properties.get("addressPrefixes") or []:
                found.append((_text(prefix), service, _text(properties.get("region")),
                              published))
    return found


def rows_from(format: str, document: Any) -> List[Row]:
    """Rows in the `SCHEMA` columns from a provider's parsed JSON document.

    One row per network. A network the provider lists for several services gets them all
    in `service`, specific names first. Entries that are not a network are left out.
    """
    if format not in FORMATS:
        raise LookupsError.invalid("Unknown cloud range format %r. Use one of: %s."
                                   % (format, ", ".join(FORMATS)), field="format")
    provider = format.split("-", 1)[0]
    merged = {}  # type: Dict[str, Dict[str, Any]]
    for cidr, service, region, published in _entries(document, format):
        if parse_network(cidr) is None:
            continue
        entry = merged.setdefault(cidr, {"services": [], "region": region,
                                         "published": published})
        if service and service not in entry["services"]:
            entry["services"].append(service)
        if not entry["region"] or entry["region"].upper() == "GLOBAL":
            entry["region"] = region
    rows = []
    for cidr, entry in merged.items():
        services = sorted(entry["services"], key=lambda name: (name in _GENERIC, name))
        rows.append({"cidr": cidr, "provider": provider, "service": ";".join(services),
                     "region": entry["region"], "published": entry["published"]})
    return rows


def to_csv(rows: List[Row]) -> bytes:
    """CSV bytes with the `SCHEMA` header, ready for `LookupService.put`."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(SCHEMA)
    for row in rows:
        writer.writerow([row.get(column, "") for column in SCHEMA])
    return out.getvalue().encode("utf-8")


def convert(format: str, data: bytes) -> bytes:
    """A provider's published file as CSV bytes in the `SCHEMA` columns."""
    if format not in FORMATS:
        raise LookupsError.invalid("Unknown cloud range format %r. Use one of: %s."
                                   % (format, ", ".join(FORMATS)), field="format")
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except ValueError as err:
        raise _bad(format, "the JSON does not parse (%s)" % (err,))
    rows = rows_from(format, document)
    if not rows:
        raise _bad(format, "it lists no networks")
    return to_csv(rows)
