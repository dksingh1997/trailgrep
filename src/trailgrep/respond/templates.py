"""Playbooks that ship with Trailgrep as starting points.

    for template in templates(): ...        # each with a `playbook` ready for POST /v1/playbooks

A template is not a playbook: nothing runs until someone creates a playbook from it and
fills in their own account. Each `playbook` passes the same checks as a playbook a
person writes (a test saves every one), is disabled, and starts by hand. The settings a
person must change are listed in `fill_in`; a secret is given as a reference to an
environment variable of the server, which holds nothing until it is set.

Both templates have a step that waits for approval, because the action that changes
something outside Trailgrep is high risk.
"""

import copy
from typing import Any, Dict, List

__all__ = ["templates", "get_template"]

_TEMPLATES = [
    {
        "id": "contain-compromised-host",
        "name": "Contain a compromised host",
        "description": "Cuts a host off the network with CrowdStrike Falcon, after someone "
                       "approves, and leaves a note on the alert before and after. Made for "
                       "alerts whose rule groups by host name.",
        "for_alerts": "Rules that group by a host name, so that alert.group_value is the "
                      "host. For other rules, start the run with input.hostname and change "
                      "the hostname setting to {{ input.hostname }}.",
        "fill_in": [
            {"step": "contain", "setting": "cloud",
             "why": "the Falcon cloud your tenant is in"},
            {"step": "contain", "setting": "client_id",
             "why": "the id of a Falcon API client with the Hosts write scope"},
            {"step": "contain", "setting": "client_secret",
             "why": "the secret of that client, or keep the reference "
                    "env:TRAILGREP_SECRET_CROWDSTRIKE and set that variable on the server"},
        ],
        "undo": "Run crowdstrike.host.lift_containment for the same host, or lift the "
                "containment in the Falcon console.",
        "playbook": {
            "name": "Contain a compromised host",
            "description": "Network-contain the host of an alert in CrowdStrike Falcon. "
                           "The containment step waits for approval. To undo it, lift the "
                           "containment of the host.",
            "trigger": "manual",
            "enabled": False,
            "steps": [
                {"id": "note", "name": "Say on the alert that containment was requested",
                 "action": "add_alert_note",
                 "params": {"note": "Containment of the host {{ alert.group_value }} was "
                                    "requested by {{ run.requested_by }}."}},
                {"id": "contain", "name": "Contain the host in CrowdStrike Falcon",
                 "action": "crowdstrike.host.contain",
                 "params": {"cloud": "us-1", "client_id": "your-falcon-client-id",
                            "client_secret": "env:TRAILGREP_SECRET_CROWDSTRIKE",
                            "hostname": "{{ alert.group_value }}"}},
                {"id": "done", "name": "Say on the alert that the host is contained",
                 "action": "add_alert_note",
                 "params": {"note": "The host {{ alert.group_value }} is network-contained "
                                    "in CrowdStrike Falcon (device "
                                    "{{ steps.contain.device_id }}). Lift the containment "
                                    "when the host is clean."}},
            ],
        },
    },
    {
        "id": "block-attacking-address",
        "name": "Block an attacking address",
        "description": "Adds the address of an alert to an AWS WAF IP set, after someone "
                       "approves, and leaves a note on the alert. Made for alerts whose "
                       "rule groups by the source address.",
        "for_alerts": "Rules that group by a source address, so that alert.group_value is "
                      "the address. For other rules, start the run with input.address and "
                      "change the address setting to {{ input.address }}.",
        "fill_in": [
            {"step": "block", "setting": "access_key_id",
             "why": "an access key that may read and update the IP set"},
            {"step": "block", "setting": "secret_access_key",
             "why": "its secret, or keep the reference env:TRAILGREP_SECRET_AWS_WAF and set "
                    "that variable on the server"},
            {"step": "block", "setting": "region",
             "why": "the region of the IP set; us-east-1 with the scope CLOUDFRONT"},
            {"step": "block", "setting": "ip_set_name", "why": "the name of your IP set"},
            {"step": "block", "setting": "ip_set_id", "why": "the id of your IP set"},
        ],
        "undo": "Run aws.waf.unblock_ip for the same address. To block at Cloudflare "
                "instead, replace the step with cloudflare.block_ip, which takes the same "
                "address.",
        "playbook": {
            "name": "Block an attacking address",
            "description": "Add the source address of an alert to an AWS WAF IP set that a "
                           "blocking rule of your web ACL uses. The block step waits for "
                           "approval. To undo it, take the address out of the set.",
            "trigger": "manual",
            "enabled": False,
            "steps": [
                {"id": "note", "name": "Say on the alert that a block was requested",
                 "action": "add_alert_note",
                 "params": {"note": "A block of the address {{ alert.group_value }} was "
                                    "requested by {{ run.requested_by }}."}},
                {"id": "block", "name": "Add the address to the AWS WAF IP set",
                 "action": "aws.waf.block_ip",
                 "params": {"access_key_id": "your-access-key-id",
                            "secret_access_key": "env:TRAILGREP_SECRET_AWS_WAF",
                            "region": "us-east-1", "scope": "REGIONAL",
                            "ip_set_name": "blocked-addresses",
                            "ip_set_id": "00000000-0000-0000-0000-000000000000",
                            "address": "{{ alert.group_value }}"}},
                {"id": "done", "name": "Say on the alert that the address is blocked",
                 "action": "add_alert_note",
                 "params": {"note": "The address {{ steps.block.address }} is in the AWS "
                                    "WAF IP set {{ steps.block.ip_set_name }}. Take it out "
                                    "with aws.waf.unblock_ip when the block is no longer "
                                    "needed."}},
            ],
        },
    },
]


def templates() -> List[Dict[str, Any]]:
    """Every shipped template, as copies a caller may change."""
    return copy.deepcopy(_TEMPLATES)


def get_template(template_id: Any) -> Dict[str, Any]:
    for item in _TEMPLATES:
        if item["id"] == template_id:
            return copy.deepcopy(item)
    raise LookupError("There is no playbook template with the id %s. The templates are: %s."
                      % (template_id, ", ".join(item["id"] for item in _TEMPLATES)))
