"""1Password Events API records for the demo (`1password:events`).

Three feeds share the source type: sign-in attempts, item usages and audit events. Trailgrep
buffers them as gzipped NDJSON under `1password_events/<yyyy>/<mm>/<dd>/<hh>/<id>.ndjson.gz`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, iso_nanos, people_weight, spread
from .okta import write_buffered

SOURCE = "1password:events"
SHARE = 0.015
PREFIX = "onepassword/"

VAULTS = ("Private", "Engineering", "Finance", "Shared", "Infrastructure")


def user(person: w.Person) -> Dict[str, Any]:
    return {"uuid": person.onepassword_id, "name": person.name, "email": person.email}


def vault_id(world: w.World, name: str, person: Optional[w.Person] = None) -> str:
    owner = person.email if person is not None and name == "Private" else ""
    return w.token(w.BASE32.lower(), 26, world.seed, "vault", name, owner)


def client(person: w.Person, address: str,
           app: str = "1Password Browser Extension") -> Dict[str, Any]:
    browser = app.endswith("Extension")
    return {"app_name": app, "app_version": "81066022" if not browser else "20290",
            "platform_name": ("Firefox" if person.linux else "Chrome") if browser else "",
            "platform_version": "131.0.6778.86" if browser else "",
            "os_name": "Linux" if person.linux else "MacOSX",
            "os_version": "6.8" if person.linux else "15.1", "ip_address": address}


def location(place: Any) -> Dict[str, Any]:
    """`place` is a row of `world.OFFICES` or `world.ELSEWHERE`."""
    return {"country": place[3], "region": place[1] or place[0], "city": place[0],
            "latitude": place[4], "longitude": place[5]}


def sign_in(world: w.World, rng: Any, moment: float, person: w.Person, address: str,
            place: Any, category: str = "success", kind: str = "credentials_ok",
            app: str = "1Password Browser Extension") -> Dict[str, Any]:
    return {"uuid": w.text_from(rng, w.BASE32, 26),
            "session_uuid": w.text_from(rng, w.BASE32, 26),
            "timestamp": iso_nanos(moment), "country": place[3], "category": category,
            "type": kind, "details": None, "target_user": user(person),
            "client": client(person, address, app), "location": location(place)}


def item_usage(world: w.World, rng: Any, moment: float, person: w.Person, address: str,
               place: Any, action: str, vault: str, item: str,
               app: str = "1Password Browser Extension") -> Dict[str, Any]:
    return {"uuid": w.text_from(rng, w.BASE32, 26), "timestamp": iso_nanos(moment),
            "used_version": 1 + int(rng.random() * 30), "vault_uuid": vault, "item_uuid": item,
            "action": action, "user": user(person), "client": client(person, address, app),
            "location": location(place)}


def _one(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    person = w.pick(rng, world.people)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.people)
    address = person.address(rng.random() < 0.6)
    place = person.place()
    roll = rng.random()
    if roll < 0.22:
        return sign_in(world, rng, moment, person, address, place)
    if roll < 0.235:
        return sign_in(world, rng, moment, person, address, place, "credentials_failed",
                       "password_secret_bad")
    if roll < 0.97:
        name = w.weighted(rng, (("Private", 6), ("Shared", 2),
                                (person.department.capitalize(), 3)))
        vault = vault_id(world, name, person)
        # Each person keeps coming back to the same dozen items.
        item = w.token(w.BASE32.lower(), 26, world.seed, "item", vault, int(rng.random() * 12))
        action = w.weighted(rng, (("fill", 70), ("secure-copy", 14), ("reveal", 8),
                                  ("select-sso-provider", 4), ("enter-item-edit-mode", 4)))
        return item_usage(world, rng, moment, person, address, place, action, vault, item)
    viewer = w.pick(rng, world.admins)
    return {"uuid": w.text_from(rng, w.BASE32, 26), "timestamp": iso_nanos(moment),
            "actor_uuid": viewer.onepassword_id, "actor_details": user(viewer),
            "action": "view", "object_type": "report",
            "object_uuid": w.token(w.BASE32, 26, world.seed, "report"), "object_details": None,
            "aux_id": 0, "aux_uuid": "", "aux_details": None, "aux_info": "",
            "session": {"uuid": w.text_from(rng, w.BASE32, 26),
                        "login_time": iso_nanos(int(moment) // 3600 * 3600),
                        "device_uuid": w.token(w.BASE32.lower(), 26, world.seed, "device",
                                               viewer.email),
                        "ip": viewer.address(True)},
            "location": location(viewer.place())}


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    return [(moment, _one(world, rng, moment))
            for moment in spread(rng, period, total, people_weight)]


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    write_buffered(world, out, SOURCE, PREFIX, records)
