"""Sublime Security flagged message groups (`sublime:messages`).

Documentation:
https://docs.sublime.security/reference/getmessagegroupsiemsummary
https://docs.sublime.security/docs/role-based-access-control-rbac
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, dig, ecs, email, first, safe, text
from .sublime_audit import address


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one SIEM summary of a flagged message group to the `ecs` object.

    The sender is the acting party and the first recipient the user acted upon. The
    lists in the record are capped by Sublime; only their first entry is mapped.
    """
    sender = text(dig(event, "senders", "values", 0))
    group = text(event.get("id"))
    reported = text(event.get("first_reported_as_phish_at"))
    return ecs({
        "event.action": "message_group.reported" if reported else "message_group.flagged",
        # A flagged group is a detection; the record does not say what became of it.
        "event.outcome": UNKNOWN,
        "event.provider": "sublime",
        "user.name": sender,
        "user.email": email(sender),
        "user.target.name": text(dig(event, "recipients", "values", 0)),
        "source.ip": address(dig(event, "source_ips", "values", 0)),
        "url.domain": first(dig(event, "sender_domains", "values", 0)),
        "resource.name": group,
        "resource.type": "message_group" if group else None,
    })


SETUP = """\
1. Sign in to Sublime as an Admin and open **Admin > Account**. Create a dedicated
   user for Trailgrep with the built-in **Analyst** role, the narrowest built-in role
   that can see flagged messages. Sublime's reference does not name the single
   permission this endpoint needs, so a custom role may need trial and error; if you
   build one, start from `create_api_keys` plus the flagged-message permissions and
   leave out every create, update and delete permission.
2. Sign in as that user, open **Automate > API**, choose **New Key**, name it, and copy
   the key. Sublime shows it once. The key acts with the role of its creator.
3. In Trailgrep add a pull source of type `sublime:messages` with the API key. Keep the
   default URL `https://platform.sublime.security` for Sublime Cloud, or enter the
   base URL of your own deployment.
4. Trailgrep reads Sublime's SIEM summary of flagged message groups: one record per group
   of similar messages, with its senders, recipients, subjects, detection rules and
   link clicks. A group is collected again each time a new message joins it.
5. This is not the per-message event feed. Sublime delivers that feed only as an export
   to an S3 bucket; to collect it, set up the export in Sublime and add the bucket to
   Trailgrep as an S3 source.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5478dd5f",
        "attack_score_verdict": "malicious",
        "detection_rule_names": ["Credential phishing: fake invoice",
                                 "Brand impersonation: file sharing"],
        "first_seen": "2026-12-20T09:41:10Z",
        "last_seen": "2026-12-20T09:58:44Z",
        "first_reported_as_phish_at": None,
        "message_count": 3,
        "recipient_count": 3,
        "recipients": {"total": 3, "values": ["bob@example.com", "carol@example.com",
                                              "dave@example.com"]},
        "senders": {"total": 1, "values": ["billing@example.net"]},
        "sender_domains": {"total": 1, "values": ["example.net"]},
        "subjects": {"total": 1, "values": ["Overdue invoice 4471"]},
        "source_ips": {"total": 1, "truncated": False, "values": ["203.0.113.80"]},
        "attachment_names": {"total": 1, "values": ["invoice-4471.html"]},
        "attachment_hashes": {"total": 1, "values": [
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]},
        "link_clicks": {"total": 0, "truncated": False, "values": []},
    },
    {
        "id": "7a1d44c0b9e84f6f0a3c2d55e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5",
        "attack_score_verdict": "suspicious",
        "detection_rule_names": ["Link: recently registered domain"],
        "first_seen": "2026-12-20T10:20:00Z",
        "last_seen": "2026-12-20T10:20:00Z",
        "first_reported_as_phish_at": "2026-12-20T10:47:31Z",
        "message_count": 1,
        "recipient_count": 1,
        "recipients": {"total": 1, "values": ["alice@example.com"]},
        "senders": {"total": 1, "values": ["it-helpdesk@example.org"]},
        "sender_domains": {"total": 1, "values": ["example.org"]},
        "subjects": {"total": 1, "values": ["Action required: password expires today"]},
        "source_ips": {"total": 1, "truncated": False, "values": ["198.51.100.200"]},
        "attachment_names": {"total": 0, "values": []},
        "attachment_hashes": {"total": 0, "values": []},
        "link_clicks": {"total": 1, "truncated": False, "values": [
            {
                "type": "click",
                "timestamp": "2026-12-20T10:31:02Z",
                "message_id": "3391c0e4-2d7e-4eaa-841c-000000000002",
                "url": "https://login.example.org/reset",
                "client_ip": "198.51.100.24",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "mailbox": {"id": "5c0f6e00-0000-4000-8000-000000000002",
                            "display_name": "Alice Example",
                            "email_address": "alice@example.com",
                            "external_id": "ext-0002"},
            }
        ]},
    },
)

SOURCE = register(SourceType(
    id="sublime:messages",
    title="Sublime Security flagged message groups",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("last_seen", "first_seen"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
