"""Okta System Log events for the demo (`okta:system`).

Okta is read through its API, so there is no vendor file layout. The objects are written
the way Trailgrep buffers a pull source: gzipped NDJSON under
`okta_system/<yyyy>/<mm>/<dd>/<hh>/<id>.ndjson.gz`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, by_hour, folders, gz, iso_millis, ndjson, people_weight, \
    spread

SOURCE = "okta:system"
SHARE = 0.05
PREFIX = "okta/"

QUIET = ("{New Geo-Location=NEGATIVE, New Device=NEGATIVE, New IP=NEGATIVE, New State=NEGATIVE, "
         "New Country=NEGATIVE, Velocity=NEGATIVE, New City=NEGATIVE}")
VERIFY = {"id": "opf1exampleVERIFY05d7", "type": "AuthenticatorEnrollment",
          "alternateId": "unknown", "displayName": "Okta Verify", "detailEntry": None}


def event(world: w.World, rng: Any, moment: float, person: w.Person, kind: str, message: str,
          result: str = "SUCCESS", reason: Optional[str] = None, address: Optional[str] = None,
          geo: Optional[Dict[str, Any]] = None, agent: str = w.CHROME,
          targets: Optional[List[Dict[str, Any]]] = None,
          debug: Optional[Dict[str, Any]] = None, severity: str = "INFO",
          proxy: bool = False, network: str = "example broadband",
          session: Optional[str] = None, device: str = "Computer") -> Dict[str, Any]:
    """One LogEvent. `address` and `geo` default to where the person works."""
    address = address or person.address(True)
    geo = geo or world.geo(person)
    request = w.text_from(rng, w.ALNUM, 21)
    data = {"requestId": request, "requestUri": "/idp/idx/identify", "url": "/idp/idx/identify?"}
    data.update(debug or {})
    os_name = "Mac OS X" if "Macintosh" in agent else ("Linux" if "Linux" in agent else "Unknown")
    browser = "CHROME" if "Chrome" in agent else ("FIREFOX" if "Firefox" in agent else "UNKNOWN")
    return {
        "uuid": w.uuid_from(rng),
        "published": iso_millis(moment),
        "eventType": kind,
        "version": "0",
        "severity": severity,
        "legacyEventType": None,
        "displayMessage": message,
        "actor": {"id": person.okta_id, "type": "User", "alternateId": person.email,
                  "displayName": person.name, "detailEntry": None},
        "client": {"userAgent": {"rawUserAgent": agent, "os": os_name, "browser": browser},
                   "zone": "null", "device": device, "id": None, "ipAddress": address,
                   "geographicalContext": geo},
        "outcome": {"result": result, "reason": reason},
        "target": targets,
        "transaction": {"type": "WEB", "id": request, "detail": {}},
        "debugContext": {"debugData": data},
        "authenticationContext": {
            "authenticationProvider": None, "credentialProvider": None, "credentialType": None,
            "issuer": None, "externalSessionId": session or "102" + w.token(
                w.ALNUM, 22, world.seed, "session", person.email, int(moment) // 28800),
            "interface": None, "authenticationStep": 0},
        "securityContext": {"asNumber": 64496 + (1 if proxy else 0), "asOrg": network,
                            "isp": network, "domain": "transit.example", "isProxy": proxy},
        "request": {"ipChain": [{"ip": address, "geographicalContext": geo, "version": "V4",
                                 "source": None}]},
    }


def app_targets(person: w.Person, app: Tuple[str, str, str]) -> List[Dict[str, Any]]:
    return [{"id": app[0], "type": "AppInstance", "alternateId": app[1], "displayName": app[1],
             "detailEntry": {"signOnModeType": "SAML_2_0"}},
            {"id": "0ua" + person.okta_id[3:], "type": "AppUser", "alternateId": person.email,
             "displayName": person.name, "detailEntry": None}]


def push_sent(world: w.World, rng: Any, moment: float, person: w.Person,
              **options: Any) -> Dict[str, Any]:
    return event(world, rng, moment, person, "system.push.send_factor_verify_push",
                 "A push was sent to a user for verification", targets=[VERIFY],
                 debug={"requestUri": "/idp/idx/challenge", "url": "/idp/idx/challenge?",
                        "factor": "OKTA_VERIFY_PUSH"}, **options)


def push_denied(world: w.World, rng: Any, moment: float, person: w.Person,
                **options: Any) -> Dict[str, Any]:
    """The person pressed "No, it's not me" on their phone."""
    return event(world, rng, moment, person, "user.mfa.okta_verify.deny_push",
                 "User rejected Okta push verify", "FAILURE", "User rejected Okta push verify",
                 targets=[VERIFY], severity="WARN",
                 debug={"requestUri": "/api/v1/authn/factors/opf1exampleVERIFY05d7/verify",
                        "url": "/api/v1/authn/factors/opf1exampleVERIFY05d7/verify?",
                        "factor": "OKTA_VERIFY_PUSH"}, **options)


def mfa(world: w.World, rng: Any, moment: float, person: w.Person, result: str = "SUCCESS",
        behaviors: str = QUIET, **options: Any) -> Dict[str, Any]:
    return event(world, rng, moment, person, "user.authentication.auth_via_mfa",
                 "Authentication of user via MFA", result,
                 None if result == "SUCCESS" else "INVALID_CREDENTIALS", targets=[VERIFY],
                 debug={"requestUri": "/idp/idx/challenge/poll", "url": "/idp/idx/challenge/poll?",
                        "factor": "OKTA_VERIFY_PUSH", "behaviors": behaviors}, **options)


def session_start(world: w.World, rng: Any, moment: float, person: w.Person,
                  result: str = "SUCCESS", behaviors: str = QUIET,
                  **options: Any) -> Dict[str, Any]:
    return event(world, rng, moment, person, "user.session.start", "User login to Okta", result,
                 None if result == "SUCCESS" else "INVALID_CREDENTIALS",
                 severity="INFO" if result == "SUCCESS" else "WARN",
                 debug={"behaviors": behaviors, "risk": "{level=LOW}"}, **options)


def sso(world: w.World, rng: Any, moment: float, person: w.Person, app: Tuple[str, str, str],
        **options: Any) -> Dict[str, Any]:
    return event(world, rng, moment, person, "user.authentication.sso",
                 "User single sign on to app", targets=app_targets(person, app),
                 debug={"requestUri": "/app/%s/%s/sso/saml" % (app[2], app[0]),
                        "url": "/app/%s/%s/sso/saml?" % (app[2], app[0]),
                        "initiationType": "IDP_INITIATED", "signOnMode": "SAML 2.0"}, **options)


def _apps_for(person: w.Person) -> List[Tuple[str, str, str]]:
    apps = [w.OKTA_APPS[1], w.OKTA_APPS[2], w.OKTA_APPS[4], w.OKTA_APPS[5]]
    if person.department in w.TECHNICAL:
        apps += [w.OKTA_APPS[0], w.OKTA_APPS[3]]
    return apps


def _sign_in(world: w.World, rng: Any, moment: float) -> List[Tuple[float, Any]]:
    """A person starting their session and opening a few applications."""
    person = w.pick(rng, world.people)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.people)
    options = {"address": person.address(rng.random() < 0.6),
               "agent": w.FIREFOX if person.linux else w.CHROME}
    out: List[Tuple[float, Any]] = []
    clock = moment
    out.append((clock, event(world, rng, clock, person, "policy.evaluate_sign_on",
                             "Evaluation of sign-on policy", "ALLOW",
                             targets=[{"id": "00p1examplePOLICY5d7", "type": "PolicyEntity",
                                       "alternateId": "unknown",
                                       "displayName": "Default Policy", "detailEntry": None}],
                             **options)))
    clock += 0.4 + rng.random()
    if rng.random() < 0.04:     # a mistyped password
        out.append((clock, session_start(world, rng, clock, person, "FAILURE", **options)))
        clock += 6 + rng.random() * 20
    out.append((clock, session_start(world, rng, clock, person, **options)))
    clock += 1 + rng.random() * 2
    out.append((clock, push_sent(world, rng, clock, person, **options)))
    clock += 4 + rng.random() * 12
    out.append((clock, mfa(world, rng, clock, person, **options)))
    for _ in range(1 + int(rng.random() * 4)):
        clock += 5 + rng.random() * 900
        out.append((clock, sso(world, rng, clock, person, w.pick(rng, _apps_for(person)),
                               **options)))
    return out


def _directory_change(world: w.World, rng: Any, moment: float) -> Tuple[float, Any]:
    """The IT team keeping groups and application assignments up to date."""
    admin = w.pick(rng, world.admins)
    person = w.pick(rng, world.people)
    user = {"id": person.okta_id, "type": "User", "alternateId": person.email,
            "displayName": person.name, "detailEntry": None}
    if rng.random() < 0.5:
        group = w.pick(rng, ("Everyone at Example Corp", "Engineering", "Sales", "Finance",
                             "Office - Boston", "Office - Dublin"))
        targets = [user, {"id": "00g" + w.token(w.ALNUM, 14, world.seed, "group", group) + "5d7",
                          "type": "UserGroup", "alternateId": "unknown", "displayName": group,
                          "detailEntry": None}]
        return moment, event(world, rng, moment, admin, "group.user_membership.add",
                             "Add user to group membership", targets=targets,
                             debug={"requestUri": "/api/v1/groups", "url": "/api/v1/groups?"})
    app = w.pick(rng, w.OKTA_APPS[1:])
    targets = [{"id": "0ua" + person.okta_id[3:], "type": "AppUser",
                "alternateId": person.email, "displayName": person.name, "detailEntry": None},
               {"id": app[0], "type": "AppInstance", "alternateId": app[1],
                "displayName": app[1], "detailEntry": None}, user]
    return moment, event(world, rng, moment, admin, "application.user_membership.add",
                         "Add user to application membership", targets=targets,
                         debug={"requestUri": "/api/v1/apps", "url": "/api/v1/apps?"})


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    out: List[Tuple[float, Any]] = []
    for moment in spread(rng, period, int(total * 0.985 / 6.5), people_weight):
        out.extend(pair for pair in _sign_in(world, rng, moment) if pair[0] < period.end)
    for moment in spread(rng, period, int(total * 0.015), people_weight):
        out.append(_directory_change(world, rng, moment))
    return out


def buffer_key(prefix: str, source: str, seed: Any, hour: int) -> str:
    """The key of one buffered object, in the layout `trailgrep.ingest.push.object_key` uses."""
    folder = "".join(char if char.isalnum() or char in "._-" else "_" for char in source)
    name = w.token(w.HEX, 32, seed, "buffer", source, hour)
    return "%s%s/%s/%s-%s-%s-%s-%s.ndjson.gz" % (prefix, folder, folders(hour, hour=True),
                                                 name[:8], name[8:12], name[12:16], name[16:20],
                                                 name[20:])


def write_buffered(world: w.World, out: Output, source: str, prefix: str,
                   records: List[Tuple[float, Any]]) -> None:
    """Write a pull source's events as hourly buffer objects."""
    for hour, chunk in by_hour(records):
        out.put(source, buffer_key(prefix, source, world.seed, hour),
                gz(ndjson(record for _, record in chunk)), len(chunk), chunk[0][0],
                chunk[-1][0], hour + 3600 + 60)


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    write_buffered(world, out, SOURCE, PREFIX, records)
