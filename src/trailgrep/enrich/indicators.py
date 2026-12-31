"""Threat indicators and the parsers that read them out of feed files.

An indicator is a dict with the columns of a threat intelligence table:

    indicator    the value: an IP address, a network, a domain, a URL, a hash, a CVE id
    type         ip, cidr, domain, url, md5, sha1, sha256, sha512, email or cve
    source       who published it
    first_seen   RFC 3339 UTC, or "" when the feed does not say
    last_seen    RFC 3339 UTC, or "" when the feed does not say
    confidence   0 to 100 as text, or "" when the feed does not say
    tags         a list of short labels (malware family, port, status)

Every parser takes the bytes of a feed file and yields indicators. A line or record a
parser cannot use is skipped; a parser never raises on the content of a feed.
"""

from __future__ import annotations

import csv
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from trailgrep.core import jsondepth, jsonnumber

from .cidr import format_ip, format_network, parse_ip, parse_network
from .timestamps import parse_timestamp

Indicator = Dict[str, Any]
TYPES = ("ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "sha512", "email", "cve")

_HEX = re.compile(r"^[0-9A-Fa-f]+$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.IGNORECASE)
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+"
                     r"[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]\.?$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HOST_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_IP_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
_V6_PORT = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$")
_DEFANG = (("hxxps://", "https://"), ("hxxp://", "http://"), ("[.]", "."), ("(.)", "."),
           ("[dot]", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@"))
MAX_TAGS = 16
MAX_TAG_CHARS = 64


def refang(text: str) -> str:
    """Undo the usual ways of making an indicator unclickable: `hxxp://`, `[.]`, `[:]`."""
    if "[" not in text and "(" not in text and "hxxp" not in text.lower():
        return text
    lowered = text.lower()
    if lowered.startswith("hxxp"):
        text = "http" + text[4:]
    for written, real in _DEFANG:
        if written in text:
            text = text.replace(written, real)
    return text


def classify(value: Any, defanged: bool = True) -> Optional[Tuple[str, str, List[str]]]:
    """Work out what kind of indicator a value is.

    Returns `(type, normalised value, extra tags)` or None when the value is not an
    indicator. Addresses and networks are put in their canonical form, hashes and
    domains in lower case; `198.51.100.7:443` becomes the address with a `port:443` tag.
    """
    if type(value) is not str:
        return None
    text = value.strip().strip("\"'")
    if not text or len(text) > 4096:
        return None
    if defanged:
        text = refang(text)
    if "://" in text:
        return ("url", text, []) if not any(ch.isspace() for ch in text) else None
    port = _IP_PORT.match(text) or _V6_PORT.match(text)
    if port:
        address = parse_ip(port.group(1))
        if address is not None and int(port.group(2)) <= 65535:
            return "ip", format_ip(*address), ["port:%s" % (port.group(2),)]
        return None
    if "/" in text:
        network = parse_network(text)
        if network is None:
            return None
        bits = 32 if network[0] == 4 else 128
        if network[2] == bits:
            return "ip", format_ip(network[0], network[1]), []
        return "cidr", format_network(*network), []
    address = parse_ip(text)
    if address is not None:
        return "ip", format_ip(*address), []
    if _HEX.match(text) and len(text) in _HASH_LENGTHS:
        return _HASH_LENGTHS[len(text)], text.lower(), []
    if _CVE.match(text):
        return "cve", text.upper(), []
    if "@" in text:
        return ("email", text.lower(), []) if _EMAIL.match(text) else None
    if _DOMAIN.match(text):
        return "domain", text.lower().rstrip("."), []
    return None


def clean_tags(tags: Iterable[Any]) -> List[str]:
    """Tags as short text without commas (a comma separates tags in the table)."""
    out: List[str] = []
    for tag in tags:
        if tag is None:
            continue
        text = re.sub(r"[\s,]+", " ", str(tag)).strip()[:MAX_TAG_CHARS]
        if text and text not in out:
            out.append(text)
            if len(out) >= MAX_TAGS:
                break
    return out


def make(value: Any, kind: Optional[str] = None, first_seen: Any = None, last_seen: Any = None,
         confidence: Any = None, tags: Iterable[Any] = (),
         defanged: bool = True) -> Optional[Indicator]:
    """Build an indicator, or None when the value is not one.

    kind: what the feed says the value is. It is used only when the value's form does
        not say: an address is an `ip` and a hash a hash whatever the feed calls them.
    Times may be anything `parse_timestamp` reads. Confidence is clamped to 0..100.
    """
    found = classify(value, defanged)
    if found is None:
        # What a value is shows in how it is written, so the feed's word for it is
        # believed only where writing does not tell: a host name with a single label
        # (`intranet`) and a URL without a scheme (`example.com/login`).
        text = value.strip() if type(value) is str else ""
        if kind == "domain" and _HOST_LABEL.match(text):
            found = ("domain", text.lower(), [])
        elif kind == "url" and text and len(text) <= 4096 and "/" in text \
                and not any(ch.isspace() for ch in text):
            found = ("url", refang(text) if defanged else text, [])
        else:
            return None
    kind, text, extra = found
    score = ""
    if confidence is not None and confidence != "":
        try:
            score = str(max(0, min(100, int(float(confidence)))))
        except (TypeError, ValueError, OverflowError):
            score = ""
    return {"indicator": text, "type": kind,
            "first_seen": parse_timestamp(_end_of_day(first_seen)) or "",
            "last_seen": parse_timestamp(_end_of_day(last_seen)) or "",
            "confidence": score, "tags": clean_tags(list(tags) + extra)}


def _text(data: Any) -> str:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data).decode("utf-8-sig", "replace")
    return data if isinstance(data, str) else ""


# -- plain lists ---------------------------------------------------------------------


def parse_plain(data: Any, default_type: Optional[str] = None,
                tags: Iterable[str] = ()) -> Iterator[Indicator]:
    """One indicator per line: IP addresses, networks, domains, URLs or hashes.

    Blank lines and comments (`#`, `;`, `//`) are skipped, and so is anything after the
    indicator on its line. A hosts-file line (`0.0.0.0 bad.example.com`) gives the
    name, not the address.
    """
    tags = list(tags)
    for line in _text(data).splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or line.startswith("//"):
            continue
        line = line.split(" #", 1)[0].split("\t#", 1)[0]
        words = line.replace(",", " ").replace(";", " ").split()
        if not words:
            continue
        word = words[0]
        if len(words) > 1 and word in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            word = words[1]
        found = make(word, default_type, tags=tags)
        if found is not None:
            yield found


# -- CSV with a column mapping -------------------------------------------------------


def parse_csv(data: Any, mapping: Dict[str, Any], columns: Optional[List[str]] = None,
              delimiter: str = ",", comment: str = "#", default_type: Optional[str] = None,
              type_map: Optional[Dict[str, str]] = None,
              tags: Iterable[str] = ()) -> Iterator[Indicator]:
    """A CSV file whose columns you name.

    mapping: which column holds what, for example
        {"indicator": "dst_ip", "first_seen": "first_seen_utc", "last_seen": "last_online",
         "type": "ioc_type", "confidence": "confidence_level", "tags": ["malware"]}
        Only `indicator` is required. Each column under `tags` adds a `column:value` tag.
    columns: the column names, for a file without a header row. When omitted, the first
        row that is not a comment is the header.
    comment: lines starting with this are skipped.
    type_map: turns the feed's own type names into ours, for example
        {"ip:port": "ip", "md5_hash": "md5"}.
    """
    fixed_tags = list(tags)
    lines = [line for line in _text(data).splitlines()
             if line.strip() and not (comment and line.lstrip().startswith(comment))]
    reader = csv.reader(lines, delimiter=delimiter, skipinitialspace=True)
    header = columns
    tag_columns = mapping.get("tags") or []
    if isinstance(tag_columns, str):
        tag_columns = [tag_columns]
    type_map = type_map or {}
    try:
        for cells in reader:
            if header is None:
                header = [cell.strip() for cell in cells]
                continue
            row = dict(zip(header, (cell.strip() for cell in cells)))
            value = row.get(mapping.get("indicator") or "")
            if not value:
                continue
            kind = row.get(mapping.get("type") or "") or default_type
            kind = type_map.get(kind, kind) if kind else kind
            row_tags = fixed_tags + ["%s:%s" % (name, row[name]) for name in tag_columns
                                     if row.get(name)]
            found = make(value, kind, row.get(mapping.get("first_seen") or ""),
                         row.get(mapping.get("last_seen") or ""),
                         row.get(mapping.get("confidence") or ""), row_tags)
            if found is not None:
                yield found
    except csv.Error:
        return


# -- abuse.ch Feodo Tracker ----------------------------------------------------------


def parse_feodo(data: Any) -> Iterator[Indicator]:
    """Feodo Tracker botnet C2 blocklist, as CSV (`ipblocklist.csv`) or JSON
    (`ipblocklist.json`).

    CSV: comment lines start with `#`; the header is
    `"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"`.
    JSON: an array of objects with `ip_address`, `port`, `status`, `hostname`,
    `as_number`, `as_name`, `country`, `first_seen`, `last_online`, `malware`.
    """
    text = _text(data)
    if text.lstrip()[:1] == "[":
        try:
            entries = jsondepth.loads(text, None, jsonnumber.loads)
        except (ValueError, RecursionError):
            return
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            tags = ["botnet-c2"]
            if entry.get("malware"):
                tags.append("malware:%s" % (entry["malware"],))
            if entry.get("port") is not None:
                tags.append("port:%s" % (entry["port"],))
            if entry.get("status"):
                tags.append("status:%s" % (entry["status"],))
            found = make(entry.get("ip_address"), "ip", entry.get("first_seen"),
                         _end_of_day(entry.get("last_online")), 100, tags)
            if found is not None:
                yield found
        return
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    try:
        for row in csv.DictReader(lines):
            tags = ["botnet-c2"]
            if row.get("malware"):
                tags.append("malware:%s" % (row["malware"],))
            if row.get("dst_port"):
                tags.append("port:%s" % (row["dst_port"],))
            if row.get("c2_status"):
                tags.append("status:%s" % (row["c2_status"],))
            found = make(row.get("dst_ip"), "ip", row.get("first_seen_utc"),
                         _end_of_day(row.get("last_online")), 100, tags)
            if found is not None:
                yield found
    except csv.Error:
        return


def _end_of_day(value: Any) -> Any:
    """A bare date (`2026-03-12`) as a time, so it is not mistaken for a number."""
    if isinstance(value, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", value.strip()):
        return value.strip() + "T00:00:00Z"
    return value


# -- Tor exit nodes ------------------------------------------------------------------


def parse_tor_exits(data: Any) -> Iterator[Indicator]:
    """The Tor exit list, in the TorDNSEL format or as a plain list of addresses.

    TorDNSEL format (https://metrics.torproject.org/collector.html#type-tordnsel):

        ExitNode 0011BD2485AD45D984EC4159C88FC066E5E3300E
        Published 2026-12-19 08:28:55
        LastStatus 2026-12-19 21:00:00
        ExitAddress 198.51.100.5 2026-12-19 21:11:56

    Each `ExitAddress` line gives an address the relay was seen exiting from and when.
    """
    text = _text(data)
    if "ExitAddress" not in text:
        for found in parse_plain(text, "ip", ["tor-exit"]):
            if found["type"] == "ip":
                yield found
        return
    for line in text.splitlines():
        if not line.startswith("ExitAddress "):
            continue
        words = line.split()
        if len(words) < 2:
            continue
        seen = " ".join(words[2:4]) if len(words) >= 4 else None
        found = make(words[1], "ip", seen, seen, None, ["tor-exit"], defanged=False)
        if found is not None and found["type"] == "ip":
            yield found


# -- CISA Known Exploited Vulnerabilities --------------------------------------------


def parse_cisa_kev(data: Any) -> Iterator[Indicator]:
    """The CISA KEV catalog JSON: `{"vulnerabilities": [{"cveID": "CVE-...",
    "vendorProject", "product", "dateAdded", "knownRansomwareCampaignUse", "cwes", ...}]}`.

    Each vulnerability becomes a `cve` indicator. Match it against the CVE ids your
    vulnerability scanner or endpoint tool writes into its findings.
    """
    try:
        catalog = jsondepth.loads(_text(data), None, jsonnumber.loads)
    except (ValueError, RecursionError):
        return
    entries = catalog.get("vulnerabilities") if isinstance(catalog, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        tags = ["known-exploited"]
        if entry.get("vendorProject"):
            tags.append("vendor:%s" % (entry["vendorProject"],))
        if entry.get("product"):
            tags.append("product:%s" % (entry["product"],))
        if str(entry.get("knownRansomwareCampaignUse") or "").lower() == "known":
            tags.append("ransomware")
        if entry.get("dueDate"):
            tags.append("due:%s" % (entry["dueDate"],))
        cwes = entry.get("cwes")
        if isinstance(cwes, list):
            tags.extend(str(cwe) for cwe in cwes[:4])
        found = make(entry.get("cveID"), "cve", entry.get("dateAdded"), None, 100, tags,
                     defanged=False)
        if found is not None and found["type"] == "cve":
            yield found


# -- MISP ----------------------------------------------------------------------------

#: MISP attribute type -> our type. A `a|b` type holds two values joined by `|`.
MISP_TYPES = {
    "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url",
    "uri": "url", "link": None, "md5": "md5", "sha1": "sha1", "sha256": "sha256",
    "sha512": "sha512", "email": "email", "email-src": "email", "email-dst": "email",
    "vulnerability": "cve",
}
_MISP_CONFIDENCE = {"1": 90, "2": 60, "3": 30}


def _misp_attribute(attribute: Dict[str, Any], event_tags: List[str], confidence: Any,
                    only_ids: bool) -> Iterator[Indicator]:
    kind = attribute.get("type")
    value = attribute.get("value")
    if not isinstance(kind, str) or not isinstance(value, str):
        return
    if only_ids and attribute.get("to_ids") not in (True, 1, "1", "true"):
        return
    tags = list(event_tags)
    for tag in attribute.get("Tag") or []:
        if isinstance(tag, dict) and tag.get("name"):
            tags.append(tag["name"])
    if attribute.get("category"):
        tags.append("category:%s" % (attribute["category"],))
    first = attribute.get("first_seen") or attribute.get("timestamp")
    last = attribute.get("last_seen") or attribute.get("timestamp")
    pieces = list(zip(kind.split("|"), value.split("|"))) if "|" in kind else [(kind, value)]
    for part_kind, part_value in pieces:
        if part_kind == "port":
            continue
        if part_kind == "filename" or part_kind not in MISP_TYPES:
            continue
        mapped = MISP_TYPES[part_kind]
        if mapped is None:
            continue
        extra = []
        if "|port" in kind and part_kind.startswith("ip-"):
            extra.append("port:%s" % (value.split("|")[-1],))
        found = make(part_value, mapped, first, last, confidence, tags + extra)
        if found is not None:
            yield found


def parse_misp_event(data: Any, only_ids: bool = True) -> Iterator[Indicator]:
    """One MISP event in the MISP feed format: `{"Event": {"info", "threat_level_id",
    "Tag": [...], "Attribute": [...], "Object": [{"Attribute": [...]}]}}`.

    only_ids: keep only attributes flagged `to_ids`, the ones the publisher means to
        be used for detection.
    Confidence comes from the event's threat level: high 90, medium 60, low 30.
    """
    try:
        document = jsondepth.loads(_text(data), None, jsonnumber.loads) if not isinstance(data, dict) else data
    except (ValueError, RecursionError):
        return
    event = document.get("Event") if isinstance(document, dict) else None
    if not isinstance(event, dict):
        return
    tags = [tag["name"] for tag in event.get("Tag") or []
            if isinstance(tag, dict) and tag.get("name")]
    confidence = _MISP_CONFIDENCE.get(str(event.get("threat_level_id")))
    attributes = [item for item in event.get("Attribute") or [] if isinstance(item, dict)]
    for entry in event.get("Object") or []:
        if isinstance(entry, dict):
            attributes.extend(item for item in entry.get("Attribute") or []
                              if isinstance(item, dict))
    for attribute in attributes:
        for found in _misp_attribute(attribute, tags, confidence, only_ids):
            yield found


def misp_manifest_events(data: Any, limit: int = 50) -> List[str]:
    """The event ids in a MISP feed's `manifest.json`, newest first, at most `limit`.

    The manifest maps each event's UUID to a summary with a `timestamp`.
    """
    try:
        manifest = jsondepth.loads(_text(data), None, jsonnumber.loads)
    except (ValueError, RecursionError):
        return []
    if not isinstance(manifest, dict):
        return []
    def stamp(item: Tuple[str, Any]) -> float:
        try:
            return float(item[1].get("timestamp") or 0) if isinstance(item[1], dict) else 0.0
        except (TypeError, ValueError):
            return 0.0
    ordered = sorted(manifest.items(), key=stamp, reverse=True)
    return [uuid for uuid, _ in ordered
            if isinstance(uuid, str) and re.match(r"^[0-9A-Fa-f-]{8,64}$", uuid)][:limit]
