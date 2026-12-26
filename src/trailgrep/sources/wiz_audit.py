"""Wiz audit log entries (`wiz:audit`).

Documentation: https://docs.wiz.io/dev/api-reference (Audit Logs; sign-in required) and
the public description of the Wiz API on https://www.wiz.io/ (GraphQL, service-account
authentication).

BETA: the record shape is the one Wiz's SIEM integrations request from the
`auditLogEntries` query (`id`, `action`, `status`, `timestamp`, `actionParameters`,
`sourceIP`, `userAgent`, `user`, `serviceAccount`). It has not been checked against a
live tenant; the normaliser copes with missing parts.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, ecs, email, first, ip, safe, text

_FAILED = ("FAILED", "FAILURE", "ACCESS_DENIED", "DENIED", "ERROR")


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit log entry to the `ecs` object."""
    user = as_dict(event.get("user"))
    account = as_dict(event.get("serviceAccount"))
    parameters = as_dict(event.get("actionParameters"))
    status = text(event.get("status"))
    outcome = None
    if status is not None:
        upper = status.upper()
        outcome = SUCCESS if upper == "SUCCESS" else FAILURE if upper in _FAILED else UNKNOWN
    name = first(user.get("name"), parameters.get("userEmail"), account.get("name"))
    target = first(parameters.get("name"), parameters.get("id"))
    return ecs({
        "event.action": text(event.get("action")),
        "event.outcome": outcome,
        "event.provider": "wiz",
        "user.name": name,
        "user.id": first(user.get("id"), account.get("id"), parameters.get("userID")),
        "user.email": email(first(parameters.get("userEmail"), user.get("name"))),
        "source.ip": ip(event.get("sourceIP")),
        "user_agent.original": text(event.get("userAgent")),
        "resource.name": target,
        "error.code": status if outcome == FAILURE else None,
    })


SETUP = """\
1. In the Wiz portal open **Settings > Access management > Service accounts** and add a
   service account of type **Custom integration (GraphQL API)**.
2. Give it only the API scope `admin:audit`. Copy the client ID and the client secret;
   the secret is shown once.
3. Open your user menu and choose **Tenant info**. Copy the **API endpoint URL**, for
   example `https://api.us17.app.wiz.io/graphql`.
4. In Trailgrep add a pull source of type `wiz:audit` and enter the API endpoint URL, the
   client ID and the client secret.
5. Trailgrep polls every few minutes and keeps its place between polls. The first poll
   reads the last 24 hours.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "3f2a9c1e-7b64-4d0a-9e51-2c8d5f6a7b90",
        "action": "Login",
        "requestId": "b1946ac9-2d3e-4f5a-8b7c-6d5e4f3a2b1c",
        "status": "SUCCESS",
        "timestamp": "2026-12-20T11:58:02.412356Z",
        "actionParameters": {"clientID": "example-client", "name": "alice@example.com",
                             "products": ["*"], "role": "PROJECT_READER",
                             "userEmail": "alice@example.com",
                             "userID": "a1b2c3d4-0000-4000-8000-000000000001"},
        "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                     "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "sourceIP": "198.51.100.23",
        "serviceAccount": None,
        "user": {"id": "a1b2c3d4-0000-4000-8000-000000000001", "name": "alice@example.com"},
    },
    {
        "id": "8d7c6b5a-4e3f-4a2b-9c1d-0e9f8a7b6c5d",
        "action": "CreateServiceAccount",
        "requestId": "0f1e2d3c-4b5a-4968-8776-655443322110",
        "status": "SUCCESS",
        "timestamp": "2026-12-20T11:41:17.000120Z",
        "actionParameters": {"name": "ci-scanner", "scopes": ["read:issues", "create:reports"],
                             "type": "THIRD_PARTY"},
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, "
                     "like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "sourceIP": "203.0.113.77",
        "serviceAccount": None,
        "user": {"id": "a1b2c3d4-0000-4000-8000-000000000002", "name": "bob@example.com"},
    },
    {
        "id": "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
        "action": "UpdateUserRole",
        "requestId": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
        "status": "ACCESS_DENIED",
        "timestamp": "2026-12-20T11:20:45.903000Z",
        "actionParameters": {"name": "carol@example.com", "role": "GLOBAL_ADMIN"},
        "userAgent": "example-automation/2.4",
        "sourceIP": "198.51.100.140",
        "serviceAccount": {"id": "svc-7f6e5d4c", "name": "terraform-ci"},
        "user": None,
    },
)

SOURCE = register(SourceType(
    id="wiz:audit",
    title="Wiz audit log",
    category="cloud",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
