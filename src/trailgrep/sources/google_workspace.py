"""Google Workspace audit activities from the Admin SDK Reports API (`google:workspace`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, as_list, dig, ecs, email, first, ip, safe, text

_VALUE_KEYS = ("value", "intValue", "boolValue", "multiValue", "multiIntValue")
# Parameters that name the user an event is about, and the object it acts on.
_TARGET_USER_KEYS = ("USER_EMAIL", "affected_email_address", "target_user")
_RESOURCE_KEYS = (
    ("doc_title", "document"),
    ("GROUP_EMAIL", "group"),
    ("ROLE_NAME", "role"),
    ("APPLICATION_NAME", "application"),
    ("app_name", "application"),
    ("DOMAIN_NAME", "domain"),
    ("ORG_UNIT_NAME", "org_unit"),
)
_FAILURE_WORDS = ("fail", "denied", "blocked")


def _parameters(event: Dict[str, Any]) -> Dict[str, Any]:
    """Turn the `parameters` list of one inner event into a `name -> value` dict."""
    out: Dict[str, Any] = {}
    for parameter in as_list(event.get("parameters")):
        parameter = as_dict(parameter)
        name = text(parameter.get("name"))
        if name is None:
            continue
        for key in _VALUE_KEYS:
            if key in parameter:
                out[name] = parameter[key]
                break
    return out


def _outcome(name: Optional[str], parameters: Dict[str, Any]) -> Optional[str]:
    if name is None:
        return None
    challenge = text(parameters.get("login_challenge_status"))
    if challenge is not None:
        return SUCCESS if "pass" in challenge.lower() else FAILURE
    lowered = name.lower()
    return FAILURE if any(word in lowered for word in _FAILURE_WORDS) else SUCCESS


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Reports API activity to the `ecs` object.

    An activity can hold several inner events; the first one names the action.
    """
    actor = as_dict(event.get("actor"))
    inner = as_dict(dig(event, "events", 0))
    name = text(inner.get("name"))
    parameters = _parameters(inner)

    resource_name = resource_type = None
    for key, kind in _RESOURCE_KEYS:
        resource_name = text(parameters.get(key))
        if resource_name:
            resource_type = text(parameters.get("doc_type")) if key == "doc_title" else None
            resource_type = resource_type or kind
            break

    return ecs({
        "event.action": name,
        "event.outcome": _outcome(name, parameters),
        "event.provider": text(dig(event, "id", "applicationName")),
        "user.name": first(actor.get("email"), actor.get("key"), actor.get("profileId")),
        "user.id": text(actor.get("profileId")),
        "user.email": email(actor.get("email")),
        "user.target.name": first(*[parameters.get(key) for key in _TARGET_USER_KEYS]),
        "source.ip": ip(event.get("ipAddress")),
        "resource.name": resource_name,
        "resource.type": resource_type,
        "error.code": text(parameters.get("login_failure_type")),
    })


SETUP = """\
1. In the Google Cloud console create a project (or reuse one), enable the **Admin SDK
   API**, and create a service account. Under **Keys** add a key of type JSON and keep
   the downloaded file; it is entered into Trailgrep in step 4.
2. Copy the service account's **Unique ID** (its client ID). In the Workspace Admin
   console open **Security > Access and data control > API controls > Manage
   domain-wide delegation**, add that client ID and authorize exactly one scope:
   `https://www.googleapis.com/auth/admin.reports.audit.readonly`.
3. Pick a Workspace administrator that the service account will act as. A custom admin
   role with only the **Reports** privilege is enough; a super admin is not needed.
4. In Trailgrep add a pull source of type `google:workspace`. Paste the whole JSON key
   file, enter the administrator's email address and choose the applications to read,
   for example `login`, `admin`, `token`, `drive`, `user_accounts`, `groups` and `saml`.
5. Trailgrep signs the service account's requests itself and stores the key encrypted.
   Domain-wide delegation can take a few minutes to apply; until then the test says
   that it is missing.
6. Google publishes some activities with a delay of minutes to hours, so recent events
   can appear late. Trailgrep re-reads a short window on every poll to catch them.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "kind": "admin#reports#activity",
        "id": {
            "time": "2026-12-20T10:05:00.123Z",
            "uniqueQualifier": "-7310198214585092512",
            "applicationName": "login",
            "customerId": "C01exmpl2",
        },
        "etag": "\"ExampleEtag0001/abcdefghijklmnopqrstuvwxyz0\"",
        "actor": {"email": "alice@example.com", "profileId": "100000000000000000001"},
        "ipAddress": "198.51.100.24",
        "events": [
            {
                "type": "login",
                "name": "login_success",
                "parameters": [
                    {"name": "login_type", "value": "google_password"},
                    {"name": "login_challenge_method", "multiValue": ["password"]},
                    {"name": "is_suspicious", "boolValue": False},
                ],
            }
        ],
    },
    {
        "kind": "admin#reports#activity",
        "id": {
            "time": "2026-12-20T10:07:41.560Z",
            "uniqueQualifier": "4410237745120985533",
            "applicationName": "login",
            "customerId": "C01exmpl2",
        },
        "etag": "\"ExampleEtag0002/abcdefghijklmnopqrstuvwxyz1\"",
        "actor": {"email": "bob@example.com", "profileId": "100000000000000000002"},
        "ipAddress": "2001:db8:1f0a::4c2",
        "events": [
            {
                "type": "login",
                "name": "login_failure",
                "parameters": [
                    {"name": "login_type", "value": "google_password"},
                    {"name": "login_challenge_method", "multiValue": ["password"]},
                    {"name": "login_failure_type", "value": "login_failure_invalid_password"},
                ],
            }
        ],
    },
    {
        "kind": "admin#reports#activity",
        "id": {
            "time": "2026-12-20T10:15:22.004Z",
            "uniqueQualifier": "-1123581321345589144",
            "applicationName": "admin",
            "customerId": "C01exmpl2",
        },
        "etag": "\"ExampleEtag0003/abcdefghijklmnopqrstuvwxyz2\"",
        "actor": {"callerType": "USER", "email": "admin@example.com",
                  "profileId": "100000000000000000009"},
        "ipAddress": "198.51.100.77",
        "events": [
            {
                "type": "USER_SETTINGS",
                "name": "GRANT_ADMIN_PRIVILEGE",
                "parameters": [{"name": "USER_EMAIL", "value": "carol@example.com"}],
            },
            {
                "type": "DELEGATED_ADMIN_SETTINGS",
                "name": "ASSIGN_ROLE",
                "parameters": [
                    {"name": "ROLE_NAME", "value": "_SEED_ADMIN_ROLE"},
                    {"name": "USER_EMAIL", "value": "carol@example.com"},
                ],
            },
        ],
    },
    {
        "kind": "admin#reports#activity",
        "id": {
            "time": "2026-12-20T10:18:09.870Z",
            "uniqueQualifier": "8675309112358132134",
            "applicationName": "drive",
            "customerId": "C01exmpl2",
        },
        "actor": {"email": "carol@example.com", "profileId": "100000000000000000003"},
        "ipAddress": "192.0.2.61",
        "events": [
            {
                "type": "access",
                "name": "download",
                "parameters": [
                    {"name": "primary_event", "boolValue": True},
                    {"name": "doc_id", "value": "1ExampleDocumentIdAbCdEfGhIjKlMnOpQrStUv"},
                    {"name": "doc_title", "value": "Customer export Q4.xlsx"},
                    {"name": "doc_type", "value": "spreadsheet"},
                    {"name": "owner", "value": "alice@example.com"},
                    {"name": "visibility", "value": "private"},
                ],
            }
        ],
    },
)

SOURCE = register(SourceType(
    id="google:workspace",
    title="Google Workspace activity",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("id.time",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
