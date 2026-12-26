"""Lacework FortiCNAPP alerts (`lacework:alerts`).

Documentation: https://api.lacework.net/api/v2/docs/lacework-api-v2.0.yaml
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, ecs, first, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one alert to the `ecs` object.

    The alert list names the policy and the kind of alert but not the user, host or
    address involved; those are in the alert's details, which the list does not carry.
    """
    derived = as_dict(event.get("derivedFields"))
    policy = text(event.get("policyId"))
    return ecs({
        "event.action": first(event.get("alertType"), event.get("alertName")),
        # An alert reports a finding, not the result of an action.
        "event.outcome": UNKNOWN,
        "event.provider": first(derived.get("source"), "lacework"),
        "resource.name": policy,
        "resource.type": "policy" if policy else None,
    })


SETUP = """\
1. Sign in to the Lacework FortiCNAPP Console as an account admin and create a
   **service user** with read-only access, as the FortiCNAPP guide describes under
   Service Users. Give it permission to read alerts and nothing else. A key of an
   ordinary user carries that user's full API access, so do not use one.
2. Under **Settings > Configuration > API keys** create an API key for the service
   user and download it. The file holds the key ID and the secret.
3. In Trailgrep add a pull source of type `lacework:alerts` with the account host (for
   example `example.lacework.net`), the key ID and the secret.
4. API keys belong to one account. For an organisation with several accounts, add one
   source per account.
5. Lacework raises an alert after the hour it covers has ended. Trailgrep therefore reads
   the last three hours again on every poll and drops the alerts it already has. The
   first poll reads the last 24 hours.
6. Lacework allows 480 requests an hour for each kind of request. Trailgrep waits when the
   limit is reached.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "alertId": 855628,
        "startTime": "2026-12-20T09:00:00.000Z",
        "endTime": "2026-12-20T10:00:00.000Z",
        "alertType": "MaliciousFile",
        "severity": "Critical",
        "internetExposure": "UnknownInternetExposure",
        "reachability": "UnknownReachability",
        "derivedFields": {"category": "Anomaly", "sub_category": "File", "source": "Agent"},
        "lastUserUpdatedTime": "",
        "status": "Open",
        "alertName": "Malicious file detected",
        "alertInfo": {
            "subject": "Malicious file detected: `/tmp/.x/kworker` on `web-01`",
            "description": "A file with a known malicious hash was found on web-01",
        },
        "policyId": "LW_HE_FILES_1",
    },
    {
        "alertId": 855629,
        "startTime": "2026-12-20T10:00:00.000Z",
        "endTime": "2026-12-20T11:00:00.000Z",
        "alertType": "UnauthorizedAPICall",
        "severity": "High",
        "internetExposure": "UnknownInternetExposure",
        "reachability": "UnknownReachability",
        "derivedFields": {"category": "Policy", "sub_category": "Cloud Activity",
                          "source": "AWS"},
        "lastUserUpdatedTime": "2026-12-20T11:26:51.392Z",
        "status": "Open",
        "alertName": "Unauthorized API Call",
        "alertInfo": {
            "subject": "Unauthorized API Call: For account: `111122223333`: Unauthorized "
                       "API call was attempted `4` times",
            "description": "For account: 111122223333: Unauthorized API call was attempted "
                           "4 times by user deploy-bot",
        },
        "policyId": "LW_AWS_CT_3",
    },
)

SOURCE = register(SourceType(
    id="lacework:alerts",
    title="Lacework alerts",
    category="cloud",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("startTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
