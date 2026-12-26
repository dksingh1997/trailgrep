"""Which normalised fields hold which kind of entity. This is the only such table.

    FIELD_MAP["user"]            # the fields that hold a user, with the role each plays
    entities_of_event(event)     # [Entity(kind, value, role), ...] found in one event

Entity values come from the `ecs.*` fields of docs/spec/event-model.md, section 4. That
table names fields for users, addresses and domains. It names none for hosts, access keys
or file hashes, so those kinds read two things: the Elastic Common Schema names a source
may add later (`ecs.host.name`, `ecs.file.hash.sha256`), and `ecs.resource.name` when
`ecs.resource.type` says the resource is a host or an access key, which is where sources
put them today. Every other named resource (a bucket, a role, a Kubernetes object) is a
`resource`.

An address is never a domain. A web request sent to an address carries it in the Host
header, and sources copy the host of that header (without its port and without the
brackets of an IPv6 address) to `ecs.url.domain` and to a `host` resource. Such a value
is reported once, as the `ip` it is, and not as a domain or a host of that name.

`ecs.related.ip` holds every address an event names, for sources that name more than a
source and a destination (the forwarding chain of a Kubernetes audit event).
"""

import ipaddress
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from trailgrep.core.flatten import flatten, leaf_to_str

__all__ = ["KINDS", "KIND_LABELS", "FieldRef", "Entity", "FIELD_MAP", "COPIES", "fields_of",
           "entities_of_event", "entities_of_events", "kind_of_field", "address_of",
           "usable_value", "MAX_VALUE_LENGTH"]

KINDS = ("user", "ip", "host", "access_key", "domain", "hash", "resource")
KIND_LABELS = {"user": "User", "ip": "IP address", "host": "Host",
               "access_key": "Access key", "domain": "Domain", "hash": "File hash",
               "resource": "Resource"}
#: Longer values are not entities: nobody pivots on them and they bloat every response.
MAX_VALUE_LENGTH = 1024

_HOST_TYPES = ("host", "Host", "computer", "Computer", "device", "Device", "instance",
               "Instance", "agent")
_KEY_TYPES = ("AccessKey", "access_key", "accesskey", "access-key")
_DOMAIN_TYPES = ("domain", "Domain")


class FieldRef(NamedTuple):
    """One field that can hold an entity.

    role: how the entity takes part in the event (`actor`, `target`, `source`, ...).
    when_field, when_values: the field counts only in events where `when_field` holds
    one of `when_values` exactly. Empty means it always counts.
    unless_values: the field does not count in events where `when_field` holds one of
    these. An event without `when_field` counts.
    """
    field: str
    role: str
    when_field: Optional[str] = None
    when_values: Tuple[str, ...] = ()
    unless_values: Tuple[str, ...] = ()


class Entity(NamedTuple):
    kind: str
    value: str
    role: str


FIELD_MAP = {
    "user": (
        FieldRef("ecs.user.name", "actor"),
        FieldRef("ecs.user.id", "actor"),
        FieldRef("ecs.user.email", "actor"),
        FieldRef("ecs.user.target.name", "target"),
    ),
    "ip": (
        FieldRef("ecs.source.ip", "source"),
        FieldRef("ecs.destination.ip", "destination"),
        FieldRef("ecs.related.ip", "related"),
    ),
    "host": (
        FieldRef("ecs.host.name", "host"),
        FieldRef("ecs.host.hostname", "host"),
        FieldRef("ecs.resource.name", "resource", "ecs.resource.type", _HOST_TYPES),
    ),
    "access_key": (
        FieldRef("ecs.user.access_key.id", "credential"),
        FieldRef("ecs.resource.name", "resource", "ecs.resource.type", _KEY_TYPES),
    ),
    "domain": (
        FieldRef("ecs.url.domain", "requested"),
        FieldRef("ecs.dns.question.name", "queried"),
        FieldRef("ecs.resource.name", "resource", "ecs.resource.type", _DOMAIN_TYPES),
    ),
    "hash": (
        FieldRef("ecs.file.hash.sha256", "file"),
        FieldRef("ecs.file.hash.sha1", "file"),
        FieldRef("ecs.file.hash.md5", "file"),
        FieldRef("ecs.process.hash.sha256", "process"),
        FieldRef("ecs.process.hash.sha1", "process"),
        FieldRef("ecs.process.hash.md5", "process"),
    ),
    # What a request was about, when it is none of the above: a bucket, a role, a secret,
    # a Kubernetes object (`namespace/name`).
    "resource": (
        FieldRef("ecs.resource.name", "resource", "ecs.resource.type", (),
                 _HOST_TYPES + _KEY_TYPES + _DOMAIN_TYPES),
    ),
}  # type: Dict[str, Tuple[FieldRef, ...]]

#: Fields that repeat what other fields hold. A caller whose role masks one of the
#: fields on the right is not shown the copy either (`quoting.usable_fields`): a role
#: that hides source addresses must not get them back through the list of all addresses.
COPIES = {
    "ecs.related.ip": ("ecs.source.ip", "ecs.destination.ip"),
}  # type: Dict[str, Tuple[str, ...]]

_UNCONDITIONAL = {}  # type: Dict[str, str]
for _kind in KINDS:
    for _ref in FIELD_MAP[_kind]:
        if _ref.when_field is None:
            _UNCONDITIONAL.setdefault(_ref.field, _kind)


def fields_of(kind: str) -> Tuple[FieldRef, ...]:
    """The fields of one kind. Raises KeyError for a kind that does not exist."""
    return FIELD_MAP[kind]


def kind_of_field(field: Any) -> Optional[str]:
    """The entity kind a field always holds (`ecs.source.ip` gives `ip`), or None."""
    return _UNCONDITIONAL.get(field) if isinstance(field, str) else None


def _usable(text: str) -> bool:
    return bool(text) and text == text.strip() and len(text) <= MAX_VALUE_LENGTH


def usable_value(text: Any) -> bool:
    """True for text that can be an entity value: not empty, no surrounding space, and
    not longer than `MAX_VALUE_LENGTH`."""
    return isinstance(text, str) and _usable(text)


def address_of(text: str) -> Optional[str]:
    """The address a name really is, in its usual spelling, or None for a name:
    `198.51.100.25` and `2001:DB8::80` give `198.51.100.25` and `2001:db8::80`."""
    if not text or not (text[0].isdigit() or ":" in text):
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _values(leaves: Dict[str, Any], ref: FieldRef) -> List[str]:
    """The usable values an event holds in one field of the table."""
    values = leaves.get(ref.field)
    if not values:
        return []
    if ref.when_field is not None:
        types = [leaf_to_str(leaf) for leaf in leaves.get(ref.when_field, ())]
        if ref.when_values and not any(item in ref.when_values for item in types):
            return []
        if any(item in ref.unless_values for item in types):
            return []
    return [text for text in (leaf_to_str(leaf) for leaf in values) if _usable(text)]


def entities_of_event(event: Any, kinds: Iterable[str] = KINDS,
                      table: Optional[Dict[str, Sequence[FieldRef]]] = None) -> List[Entity]:
    """Every entity one event mentions, in table order, each (kind, value) once.

    An event that is not an object, or has no `ecs` object, mentions none. An address
    in a domain field is an `ip` (listed after the event's own addresses), and an
    address that is also the name of a `host` resource is not listed a second time.

    table: the fields to read for each kind, when they are fewer than `FIELD_MAP`: the
    ones a caller may name (`quoting.usable_fields`). A kind it leaves out is not read.
    """
    if not isinstance(event, dict) or not isinstance(event.get("ecs"), dict):
        return []
    kinds = tuple(kinds)
    if table is None:
        table = FIELD_MAP
    leaves = flatten({"ecs": event["ecs"]})
    # Addresses first: what the address fields hold, then what the domain fields hold.
    addresses = set()  # type: Set[str]
    named = []  # type: List[Tuple[str, str]]
    for ref in table.get("ip", ()):
        for text in _values(leaves, ref):
            addresses.add(address_of(text) or text)
    for ref in table.get("domain", ()):
        for text in _values(leaves, ref):
            address = address_of(text)
            if address is not None and address not in addresses:
                addresses.add(address)
                named.append((address, ref.role))
    found = []  # type: List[Entity]
    seen = set()
    for kind in kinds:
        for ref in table.get(kind, ()):
            for text in _values(leaves, ref):
                if kind == "domain" and address_of(text) is not None:
                    continue                        # an address, listed under `ip`
                if kind == "host" and address_of(text) in addresses:
                    continue                        # the same address again
                if (kind, text) not in seen:
                    seen.add((kind, text))
                    found.append(Entity(kind, text, ref.role))
        if kind == "ip":
            for address, role in named:
                if (kind, address) not in seen:
                    seen.add((kind, address))
                    found.append(Entity(kind, address, role))
    return found


def entities_of_events(events: Iterable[Any]) -> List[Entity]:
    """The entities of several events, each (kind, value) once, in first-seen order."""
    found = []  # type: List[Entity]
    seen = set()
    for event in events:
        for entity in entities_of_event(event):
            if (entity.kind, entity.value) not in seen:
                seen.add((entity.kind, entity.value))
                found.append(entity)
    return found
