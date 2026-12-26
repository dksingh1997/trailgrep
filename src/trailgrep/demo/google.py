"""Google Workspace activity records for the demo (`google:workspace`).

The Reports API returns one activity per record; Trailgrep buffers them as gzipped NDJSON
under `google_workspace/<yyyy>/<mm>/<dd>/<hh>/<id>.ndjson.gz`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, iso_millis, people_weight, spread
from .okta import write_buffered

SOURCE = "google:workspace"
SHARE = 0.04
PREFIX = "google/"

_TITLES = ("Q4 planning", "Launch checklist", "Team offsite notes", "Hiring plan",
           "Incident review", "Roadmap draft", "Customer call notes", "Budget forecast",
           "Design review", "Weekly status", "Onboarding guide", "Vendor comparison",
           "Architecture proposal", "Press release draft", "Retrospective")
_KINDS = (("document", "Docs"), ("spreadsheet", "Sheets"), ("presentation", "Slides"),
          ("pdf", "PDF"))


def activity(world: w.World, rng: Any, moment: float, application: str, person: w.Person,
             address: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One activity of the Reports API."""
    qualifier = rng.getrandbits(63) * (1 if rng.random() < 0.5 else -1)
    return {
        "kind": "admin#reports#activity",
        "id": {"time": iso_millis(moment), "uniqueQualifier": str(qualifier),
               "applicationName": application, "customerId": w.GOOGLE_CUSTOMER},
        "etag": "\"%s/%s\"" % (w.text_from(rng, w.ALNUM, 22), w.text_from(rng, w.ALNUM, 27)),
        "actor": {"email": person.email, "profileId": person.google_id},
        "ipAddress": address,
        "events": events,
    }


def login(world: w.World, rng: Any, moment: float, person: w.Person, address: str,
          name: str = "login_success", suspicious: bool = False) -> Dict[str, Any]:
    parameters: List[Dict[str, Any]] = [
        {"name": "login_type", "value": "saml"},
        {"name": "login_challenge_method", "multiValue": ["saml"]}]
    if name == "login_success":
        parameters.append({"name": "is_suspicious", "boolValue": suspicious})
    elif name == "login_failure":
        parameters.append({"name": "login_failure_type",
                           "value": "login_failure_invalid_password"})
    return activity(world, rng, moment, "login", person, address,
                    [{"type": "login", "name": name, "parameters": parameters}])


def document(world: w.World, rng: Any, owner: w.Person,
             title: Optional[str] = None) -> Dict[str, str]:
    kind = w.pick(rng, _KINDS)
    return {"id": "1" + w.text_from(rng, w.ALNUM + "-_", 43),
            "title": title or "%s - %s" % (w.pick(rng, _TITLES), owner.department),
            "type": kind[0], "owner": owner.email}


def drive(world: w.World, rng: Any, moment: float, person: w.Person, address: str, name: str,
          doc: Dict[str, str]) -> Dict[str, Any]:
    """A Drive item viewed, edited, downloaded and so on."""
    return activity(world, rng, moment, "drive", person, address, [{
        "type": "access", "name": name,
        "parameters": [
            {"name": "primary_event", "boolValue": True},
            {"name": "billable", "boolValue": True},
            {"name": "owner_is_shared_drive", "boolValue": False},
            {"name": "owner", "value": doc["owner"]},
            {"name": "doc_id", "value": doc["id"]},
            {"name": "doc_type", "value": doc["type"]},
            {"name": "is_encrypted", "boolValue": False},
            {"name": "doc_title", "value": doc["title"]},
            {"name": "visibility", "value": "shared_internally"},
            {"name": "originating_app_id", "value": "1000000001"},
            {"name": "actor_is_collaborator_account", "boolValue": False},
        ]}])


def _one(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    person = w.pick(rng, world.people)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.people)
    address = person.address(rng.random() < 0.6)
    roll = rng.random()
    if roll < 0.12:
        return login(world, rng, moment, person, address,
                     "login_failure" if rng.random() < 0.03 else "login_success")
    if roll < 0.15:
        return activity(world, rng, moment, "login", person, address, [
            {"type": "login", "name": "logout",
             "parameters": [{"name": "login_type", "value": "saml"}]}])
    if roll < 0.72:
        name = w.weighted(rng, (("view", 50), ("edit", 30), ("create", 6), ("download", 5),
                                ("rename", 3), ("move", 3), ("preview", 3)))
        owner = person if rng.random() < 0.5 else w.pick(rng, world.people)
        return drive(world, rng, moment, person, address, name, document(world, rng, owner))
    if roll < 0.90:
        name = w.weighted(rng, (("create_event", 4), ("change_event", 5),
                                ("change_event_guest_response", 6), ("delete_event", 1)))
        return activity(world, rng, moment, "calendar", person, address, [{
            "type": "event_change", "name": name,
            "parameters": [
                {"name": "event_id", "value": w.text_from(rng, w.ALNUM.lower(), 26)},
                {"name": "calendar_id", "value": person.email},
                {"name": "organizer_calendar_id", "value": person.email},
                {"name": "event_title", "value": w.pick(rng, _TITLES)},
                {"name": "api_kind", "value": "web"},
                {"name": "user_agent", "value": w.CHROME}]}])
    return activity(world, rng, moment, "saml", person, address, [{
        "type": "login", "name": "login_success",
        "parameters": [
            {"name": "orgunit_path", "value": "/%s" % person.department.capitalize()},
            {"name": "initiated_by", "value": "idp"},
            {"name": "application_name", "value": w.pick(rng, ("People Portal", "Expenses",
                                                             "Travel Booking"))},
            {"name": "saml_status_code", "value": "SUCCESS_URI"}]}])


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    return [(moment, _one(world, rng, moment))
            for moment in spread(rng, period, total, people_weight)]


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    write_buffered(world, out, SOURCE, PREFIX, records)
