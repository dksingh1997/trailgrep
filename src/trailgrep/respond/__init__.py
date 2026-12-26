"""Response playbooks: named sequences of actions taken on an alert or by hand.

    from trailgrep.respond import list_actions, get_action
    from trailgrep.respond.service import create        # the service the server registers

A playbook has a trigger (`manual`, or `alert` with a match on severity, rule or tag)
and steps. Each step names an action. An action declares a risk, `low` or `high`; a
high-risk step waits until someone who holds the approve permission, and who is not the
person who asked for the run, approves it.

Modules:

    actions   the action framework: parameters, masking, the sending environment
    builtin   webhook, notify, add_to_lookup, create_case, add_alert_note, close_alert
    vendors   Okta, Entra ID, Google Workspace, AWS and GitHub actions as plain HTTP
    endpoint  CrowdStrike and SentinelOne host containment, Cloudflare address blocks
    awsnet    AWS WAF IP sets, EC2 instance isolation, revoking a role's sessions
    tickets   Jira and GitHub issues, PagerDuty incidents, with the key given to the run
    templates the playbooks that ship as starting points
    model     what a playbook may contain, alert matching, the kept-secret guard
    engine    planning, running, pausing for approval, retry rules
    service   the service object: playbooks, runs, approval, the off switch, `tick`

Nothing here opens a connection itself. Every outbound request is a
`trailgrep.sinks.model.Request` handed to a transport callable, the same one the sinks
package uses, so a test injects a fake and nothing leaves the machine.

See docs/site/respond/. Standard library only.
"""

from . import builtin, vendors  # noqa: F401 - importing registers the actions
from . import awsnet, endpoint, tickets  # noqa: F401,E402 - these register theirs too
from .actions import (HIGH, LOW, Action, ActionError, Env, Mask, Param, ParamError, get_action,
                      list_actions)

__all__ = ["Action", "ActionError", "Env", "HIGH", "LOW", "Mask", "Param", "ParamError",
           "get_action", "list_actions"]
