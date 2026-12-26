"""Slack audit log entries for the demo (`slack:audit`).

The Audit Logs API is read by polling; Trailgrep buffers the entries as gzipped NDJSON under
`slack_audit/<yyyy>/<mm>/<dd>/<hh>/<id>.ndjson.gz`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, people_weight, spread
from .okta import write_buffered

SOURCE = "slack:audit"
SHARE = 0.015
PREFIX = "slack/"

_CHANNELS = ("general", "engineering", "incidents", "deploys", "sales", "finance", "random",
             "support", "security", "platform", "design", "announcements")
_FILES = (("roadmap", "pdf"), ("screenshot", "png"), ("export", "csv"), ("notes", "txt"),
          ("invoice", "pdf"), ("diagram", "png"), ("recording", "mp4"), ("report", "xlsx"))


def user(person: w.Person) -> Dict[str, Any]:
    return {"id": person.slack_id, "name": person.name, "email": person.email,
            "team": w.SLACK_WORKSPACE["id"]}


def entry(world: w.World, rng: Any, moment: float, action: str, person: w.Person,
          entity: Dict[str, Any], address: str, agent: str = w.CHROME,
          details: Optional[Dict[str, Any]] = None, enterprise: bool = False) -> Dict[str, Any]:
    """One audit log entry. `entity` is `{"type": kind, kind: {...}}`."""
    out: Dict[str, Any] = {
        "id": w.uuid_from(rng),
        "date_create": int(moment),
        "action": action,
        "actor": {"type": "user", "user": user(person)},
        "entity": entity,
        "context": {"location": dict(w.SLACK_ENTERPRISE if enterprise else w.SLACK_WORKSPACE),
                    "ua": agent, "ip_address": address,
                    "session_id": 100000000000 + int(w.token(w.DIGITS, 9, world.seed,
                                                             "slack-session", person.email,
                                                             int(moment) // 86400))},
    }
    if details is not None:
        out["details"] = details
    return out


def file_entity(rng: Any, name: Optional[str] = None, kind: Optional[str] = None) -> Dict[str, Any]:
    stem, extension = w.pick(rng, _FILES)
    kind = kind or extension
    name = name or "%s-%s.%s" % (stem, w.hex_from(rng, 4), kind)
    return {"type": "file", "file": {"id": "F0" + w.text_from(rng, w.UPPER, 9), "name": name,
                                     "filetype": kind, "title": name.rsplit(".", 1)[0]}}


def _one(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    person = w.pick(rng, world.people)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.people)
    address = person.address(rng.random() < 0.6)
    me = {"type": "user", "user": user(person)}
    action = w.weighted(rng, (("user_login", 30), ("file_downloaded", 24), ("file_uploaded", 15),
                              ("user_channel_join", 12), ("file_shared", 6), ("user_logout", 5),
                              ("emoji_added", 3), ("public_channel_created", 2),
                              ("user_login_failed", 1)))
    if action in ("user_login", "user_logout", "user_login_failed"):
        return entry(world, rng, moment, action, person, me, address, enterprise=True)
    if action in ("file_downloaded", "file_uploaded", "file_shared"):
        return entry(world, rng, moment, action, person, file_entity(rng), address)
    if action == "emoji_added":
        return entry(world, rng, moment, action, person,
                     {"type": "workspace", "workspace": {
                         "id": w.SLACK_WORKSPACE["id"], "name": w.SLACK_WORKSPACE["name"],
                         "domain": w.SLACK_WORKSPACE["domain"]}}, address)
    name = w.pick(rng, _CHANNELS)
    if action == "public_channel_created":
        name = "proj-%s" % w.pick(rng, ("atlas", "harbor", "lantern", "meridian", "quartz"))
    channel = {"type": "channel", "channel": {
        "id": "C0" + w.token(w.UPPER, 9, world.seed, "channel", name), "name": name,
        "privacy": "public", "is_shared": False, "is_org_shared": False}}
    return entry(world, rng, moment, action, person, channel, address)


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    return [(moment, _one(world, rng, moment))
            for moment in spread(rng, period, total, people_weight)]


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    write_buffered(world, out, SOURCE, PREFIX, records)
