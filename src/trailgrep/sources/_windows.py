"""Shared parts of the Windows event log sources.

Windows events reach object storage as JSON through a forwarder, and each forwarder has
its own layout for the same event. The helpers here read three of them:

- Winlogbeat and Elastic Agent: `winlog.event_id`, `winlog.computer_name`,
  `winlog.event_data.<Name>`, `@timestamp`.
- NXLog (`im_msvistalog` with `to_json()`): `EventID`, `Hostname`, `EventTime` and the
  event data names at the top level.
- The event XML turned into JSON: `System.EventID`, `System.Computer`,
  `System.TimeCreated.SystemTime`, `EventData.<Name>`, with or without an `Event` wrapper,
  and with `EventData.Data` as a list of `Name`/value pairs.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ._common import FAILURE, SUCCESS, dig, first, integer, text

TIMESTAMP_PATHS = (
    "@timestamp", "EventTime", "TimeCreated", "System.TimeCreated.SystemTime",
    "Event.System.TimeCreated.SystemTime", "System.TimeCreated.@SystemTime",
    "Event.System.TimeCreated.@SystemTime", "TimeGenerated",
)

_AUDIT_FAILURE = 0x0010000000000000
_AUDIT_SUCCESS = 0x0020000000000000
_NAME_KEYS = ("Name", "@Name", "name")
_VALUE_KEYS = ("#text", "Value", "value", "text", "_")


def _holders(event: Dict[str, Any]):
    yield event
    wrapper = event.get("Event")
    if isinstance(wrapper, dict):
        yield wrapper


def system(event: Dict[str, Any]) -> Dict[str, Any]:
    """The `System` object of an event in the XML layout, else an empty object."""
    for holder in _holders(event):
        if isinstance(holder.get("System"), dict):
            return holder["System"]
    return {}


def _named(items: Any) -> Dict[str, Any]:
    found: Dict[str, Any] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        name = first(*[item.get(key) for key in _NAME_KEYS])
        if name:
            found[name] = first(*[item.get(key) for key in _VALUE_KEYS])
    return found


def event_data(event: Dict[str, Any]) -> Dict[str, Any]:
    """The named values of the event, whatever the layout."""
    data = dig(event, "winlog", "event_data")
    if isinstance(data, dict):
        return data
    for holder in _holders(event):
        for key in ("EventData", "UserData"):
            data = holder.get(key)
            if isinstance(data, list):
                return _named(data)
            if isinstance(data, dict):
                if isinstance(data.get("Data"), list):
                    return _named(data["Data"])
                return data
    return event  # NXLog: the names are at the top level


def _scalar(value: Any) -> Any:
    """`{"#text": "4625", "@Qualifiers": "0"}` and `{"Name": "x"}` hold one value."""
    if isinstance(value, dict):
        return first(*[value.get(key) for key in _VALUE_KEYS + _NAME_KEYS])
    return value


def event_id(event: Dict[str, Any]) -> Optional[int]:
    return integer(first(
        dig(event, "winlog", "event_id"), _scalar(system(event).get("EventID")),
        _scalar(event.get("EventID")), dig(event, "event", "code")))


def provider(event: Dict[str, Any]) -> Optional[str]:
    return first(dig(event, "winlog", "provider_name"), _scalar(system(event).get("Provider")),
                 event.get("SourceName"), event.get("ProviderName"))


def channel(event: Dict[str, Any]) -> Optional[str]:
    return first(dig(event, "winlog", "channel"), system(event).get("Channel"),
                 event.get("Channel"))


def computer(event: Dict[str, Any]) -> Optional[str]:
    return first(dig(event, "winlog", "computer_name"), system(event).get("Computer"),
                 event.get("Hostname"), event.get("Computer"), dig(event, "host", "name"))


def value(data: Dict[str, Any], *names: str) -> Optional[str]:
    """First of the named event data values that is set; `-` means not set."""
    for name in names:
        found = text(_scalar(data.get(name)))
        if found and found != "-":
            return found
    return None


def short_user(name: Any) -> Optional[str]:
    """`DOMAIN\\alice` -> `alice`."""
    found = text(name)
    if not found or found == "-":
        return None
    return found.rsplit("\\", 1)[-1] or None


def _number(raw: Any) -> Optional[int]:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        try:
            return int(raw)
        except (ValueError, OverflowError):  # nan and inf
            return None
    if isinstance(raw, str):
        try:
            return int(raw.strip(), 0)  # decimal or 0x hexadecimal
        except ValueError:
            return None
    return None


def audit_outcome(event: Dict[str, Any]) -> Optional[str]:
    """`success` or `failure` from the audit keywords of a Security event."""
    words = []
    for raw in (dig(event, "winlog", "keywords"), event.get("EventType"),
                event.get("Keywords"), system(event).get("Keywords")):
        for item in raw if isinstance(raw, list) else [raw]:
            if isinstance(item, str):
                words.append(item.lower().replace("_", " "))
            number = _number(item)
            if number is not None:
                number &= 0xFFFFFFFFFFFFFFFF
                if number & _AUDIT_FAILURE:
                    return FAILURE
                if number & _AUDIT_SUCCESS:
                    return SUCCESS
    if "audit failure" in words:
        return FAILURE
    if "audit success" in words:
        return SUCCESS
    return None


SETUP_FORWARDER = """\
1. Collect the `%(channel)s` channel with the forwarder you already run.
   Winlogbeat or Elastic Agent: add the channel under `winlogbeat.event_logs`. NXLog:
   read it with `im_msvistalog` and call `to_json()`. Both write one JSON object per
   event.
2. Send the output to S3: through Logstash or Amazon Data Firehose for Winlogbeat,
   through the `om_file` output and a sync job or an S3 output for NXLog. Events can
   also be posted to a Trailgrep push receiver.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source (or a push receiver) of type `%(source)s`.
5. Each forwarder names the fields its own way, for example `winlog.event_id`
   (Winlogbeat) and `EventID` (NXLog). The `ecs` fields are the same for all of them,
   so write shared detection rules against `ecs`.
6. NXLog writes `EventTime` in the local time of the host unless it is told
   otherwise. Trailgrep reads a time without a zone as UTC, so run the forwarder in UTC
   or have it add the offset.
"""
