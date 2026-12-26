"""GitHub enterprise and organization audit log events (`github:audit`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, country, dig, ecs, email, first, ip, safe, text

# The audit log records things that happened, so an entry is a success unless the
# action name itself says otherwise (`user.failed_login`, `protected_branch.rejected_ref_update`).
_FAILURE_WORDS = ("failed", "rejected", "denied")


def _outcome(action: Optional[str]) -> Optional[str]:
    if action is None:
        return None
    lowered = action.lower()
    return FAILURE if any(word in lowered for word in _FAILURE_WORDS) else SUCCESS


def _resource(event: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    for key, kind in (("repo", "repository"), ("repository", "repository"), ("team", "team"),
                      ("org", "organization"), ("business", "enterprise")):
        name = text(event.get(key))
        if name:
            return name, kind
    return None, None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one GitHub audit log entry to the `ecs` object."""
    action = text(event.get("action"))
    resource_name, resource_type = _resource(event)
    return ecs({
        "event.action": action,
        "event.outcome": _outcome(action),
        "event.provider": "github",
        "user.name": text(event.get("actor")),
        "user.id": text(event.get("actor_id")),
        "user.email": email(event.get("external_identity_nameid")),
        # The token a request was made with: GitHub logs its hash and its number.
        "user.access_key.id": first(event.get("hashed_token"), event.get("token_id")),
        "user.target.name": text(event.get("user")),
        "source.ip": ip(event.get("actor_ip")),
        "source.geo.country_iso_code": country(dig(event, "actor_location", "country_code")),
        "user_agent.original": text(event.get("user_agent")),
        "resource.name": resource_name,
        "resource.type": resource_type,
    })


SETUP = """\
GitHub offers three ways to get the audit log out. Pick one.

**Pull (API).** Works for an enterprise or a single organization on GitHub Enterprise
Cloud.

1. Create a personal access token (classic) for an enterprise owner with the
   `read:audit_log` scope, or for an organization owner with `read:org` plus
   `read:audit_log`.
2. In Trailgrep add a pull source of type `github:audit`. Choose the scope (`enterprise` or
   `organization`), enter the slug and the token.
3. To see source IP addresses, turn on **Settings > Audit log > Source IP disclosure**
   for the enterprise or organization.

**Stream to S3.** Enterprise only.

1. In the enterprise settings open **Audit log > Log streaming** and add an Amazon S3
   stream that writes to your bucket.
2. In Trailgrep add an S3 source of type `github:audit` for that bucket and prefix.

**Stream to an HTTP receiver.** Enterprise only.

1. Create a push receiver of type `github:audit` in Trailgrep and copy its host and token.
2. In **Audit log > Log streaming** add a Splunk stream and enter the receiver's host,
   port 443 and the token. Trailgrep accepts the HTTP Event Collector format that GitHub
   sends.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "@timestamp": 1797760905123,
        "_document_id": "Xb3kq1ExampleDocId0001",
        "action": "org.add_member",
        "actor": "alice-example",
        "actor_id": 1000001,
        "actor_ip": "198.51.100.24",
        "actor_is_bot": False,
        "actor_location": {"country_code": "IE"},
        "business": "example-enterprise",
        "business_id": 4242,
        "created_at": 1797760905123,
        "operation_type": "create",
        "org": "example-org",
        "org_id": 500001,
        "permission": "read",
        "user": "bob-example",
        "user_id": 1000002,
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "external_identity_nameid": "alice@example.com",
        "request_id": "A1B2:3C4D:5E6F70:8192A3:66B4C5D6",
    },
    {
        "@timestamp": 1797761212456,
        "_document_id": "Xb3kq1ExampleDocId0002",
        "action": "protected_branch.rejected_ref_update",
        "actor": "deploy-bot-example",
        "actor_id": 1000003,
        "actor_ip": "203.0.113.80",
        "actor_is_bot": True,
        "actor_location": {"country_code": "NL"},
        "business": "example-enterprise",
        "business_id": 4242,
        "created_at": 1797761212456,
        "operation_type": "modify",
        "org": "example-org",
        "org_id": 500001,
        "repo": "example-org/payments-api",
        "repo_id": 700001,
        "public_repo": False,
        "programmatic_access_type": "Fine-grained personal access token",
        "token_id": 900001,
        "hashed_token": "ZXhhbXBsZS1oYXNoZWQtdG9rZW4tbm90LXJlYWw=",
        "user_agent": "git/2.44.0",
        "reasons": [{"code": "required_status_checks",
                     "message": "2 of 2 required status checks are expected."}],
    },
    {
        "@timestamp": 1797761550789,
        "_document_id": "Xb3kq1ExampleDocId0003",
        "action": "git.clone",
        "actor": "carol-example",
        "actor_id": 1000004,
        "business": "example-enterprise",
        "business_id": 4242,
        "org": "example-org",
        "org_id": 500001,
        "repository": "example-org/infrastructure",
        "repository_public": False,
        "transport_protocol": 1,
        "transport_protocol_name": "http",
        "user_agent": "git/2.39.3 (Apple Git-146)",
    },
)

SOURCE = register(SourceType(
    id="github:audit",
    title="GitHub audit log",
    category="code",
    connection=("pull", "push", "s3"),
    default_format="jsonl",
    default_compression="auto",
    # Audit log streaming to S3 writes <prefix>/YYYY/MM/DD/HH/MM/<id>.json.gz.
    key_regex=r"/\d{4}/\d{2}/\d{2}/\d{2}/\d{2}/[^/]+\.json\.gz$",
    timestamp_paths=("@timestamp", "created_at"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
