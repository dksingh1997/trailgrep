"""Lacework FortiCNAPP audit logs (`lacework:audit`).

Documentation: https://api.lacework.net/api/v2/docs/lacework-api-v2.0.yaml
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, ecs, email, first, safe, text


def _outcome(action: str) -> str:
    lowered = action.lower()
    if "fail" in lowered or "denied" in lowered or "invalid" in lowered:
        return FAILURE
    if "succeeded" in lowered or "success" in lowered:
        return SUCCESS
    return UNKNOWN


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit log record to the `ecs` object."""
    action = first(event.get("userAction"), event.get("eventName"))
    outcome = _outcome(action) if action else UNKNOWN
    user = text(event.get("userName"))
    return ecs({
        "event.action": action,
        "event.outcome": outcome,
        "event.provider": "lacework",
        "user.name": user,
        "user.email": email(user),
        "error.message": text(event.get("eventDescription")) if outcome == FAILURE else None,
    })


SETUP = """\
1. Sign in to the Lacework FortiCNAPP Console as an account admin and create a
   **service user** with read-only access, as the FortiCNAPP guide describes under
   Service Users. Give it permission to read audit logs and nothing else. A key of an
   ordinary user carries that user's full API access, so do not use one.
2. Under **Settings > Configuration > API keys** create an API key for the service
   user and download it. The file holds the key ID and the secret. The same key can
   serve the `lacework:alerts` source.
3. In Trailgrep add a pull source of type `lacework:audit` with the account host (for
   example `example.lacework.net`), the key ID and the secret.
4. API keys belong to one account. For an organisation with several accounts, add one
   source per account.
5. Trailgrep polls the audit log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours. Audit records have no id of their own, so two
   records with the same time, user and text count as one after a restart.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "accountName": "EXAMPLE",
        "createdTime": "2026-12-20T08:38:28Z",
        "eventDescription": "User alice@example.com logged in to FortiCNAPP account using "
                            "OAuth credentials",
        "eventName": "User Login",
        "userAction": "Login with OAuth Succeeded",
        "userName": "alice@example.com",
    },
    {
        "accountName": "EXAMPLE",
        "createdTime": "2026-12-20T09:02:10Z",
        "eventDescription": "User bob@example.com failed to log in to FortiCNAPP account "
                            "using a password",
        "eventName": "User Login",
        "userAction": "Login with Password Failed",
        "userName": "bob@example.com",
    },
    {
        "accountName": "EXAMPLE",
        "createdTime": "2026-12-20T10:15:44Z",
        "eventDescription": "User admin@example.com created API key EXAMPLE_0A1B2C3D",
        "eventName": "API Key",
        "userAction": "Create API Key",
        "userName": "admin@example.com",
    },
)

SOURCE = register(SourceType(
    id="lacework:audit",
    title="Lacework audit logs",
    category="cloud",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("createdTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
