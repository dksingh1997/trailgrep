"""The AI analyst does not triage an alert of the audit log for a caller without
`audit:read`, and so sends nothing of it to the model.

The built-in role `agent` reads alerts and every index, and not the audit log. Its
roles read every index, so every stored alert was taken as it is: the analyst put the
alert and its sample events, which are audit events, into the first message to the
model, and its tools listed that alert. `*` reaches no built-in index.

The model is scripted: no test makes a network call.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent_fakes import VERDICT, calls, final, make_alert, setup, tool_results  # noqa: E402
from agent_fakes import tool_use  # noqa: E402

from trailgrep.api import ApiError  # noqa: E402

#: The account the audit event is about; nothing sent to the model may hold it.
WHO = "ledger-XAUDITX"
ADDRESS = "192.0.2.40"
AUDIT_EVENT = {"_time": "2026-12-24T09:10:00.000Z", "_type": "trailgrep:audit", "_id": "a-0",
               "action": "auth.login_failed", "user": WHO, "src": ADDRESS}
#: Three ways a stored alert says that the audit log made it: its sample events, the
#: indexes its events were read from, and the index its rule names.
MADE_FROM = {
    "sample": {"samples": [dict(AUDIT_EVENT, _index="audit")],
               "provenance": {"samples": {"stored": True}}},
    "read": {"samples": [dict(AUDIT_EVENT)],
             "provenance": {"indexes": ["audit"], "indexes_from": "read",
                            "samples": {"stored": True}}},
    "rule": {"samples": [dict(AUDIT_EVENT)],
             "provenance": {"indexes": ["_audit"], "indexes_from": "rule",
                            "samples": {"stored": True}}},
}
AUDITOR = {"name": "audit-analyst", "indexes": ["*"],
           "permissions": ["agents:use", "query:run", "alerts:read", "rules:read",
                           "audit:read"]}


def audit_alert(app, made_from):
    return make_alert(app, title="Refused for %s from %s" % (WHO, ADDRESS),
                      group={"user": WHO}, **MADE_FROM[made_from])


@pytest.mark.parametrize("made_from", sorted(MADE_FROM))
def test_there_is_no_such_alert_for_the_built_in_role(made_from):
    app, service, client, request, _ = setup([final(VERDICT)])
    alert_id = audit_alert(app, made_from)
    with pytest.raises(ApiError) as refused:
        service.triage(request, alert_id)
    assert refused.value.status == 404 and client.requests == []
    assert WHO not in client.sent_text() and ADDRESS not in client.sent_text()


@pytest.mark.parametrize("made_from", sorted(MADE_FROM))
def test_the_tools_of_the_analyst_do_not_hand_it_out_either(made_from):
    """Triage of another alert, during which the model asks for the alerts there are
    and for this one by its id."""
    app, service, client, request, other = setup([final(VERDICT)])
    hidden = audit_alert(app, made_from)
    client.script = [calls(tool_use("list_alerts"), tool_use("get_alert", {"id": hidden})),
                     final(VERDICT)]
    service.triage(request, other)
    listed, missing = tool_results(client.requests[1])
    assert other in listed["content"] and hidden not in listed["content"]
    assert missing["is_error"] is True and "not_found" in missing["content"]
    assert WHO not in client.sent_text() and ADDRESS not in client.sent_text()


@pytest.mark.parametrize("made_from", sorted(MADE_FROM))
def test_a_role_with_the_permission_has_it_triaged(made_from):
    app, service, client, request, _ = setup([final(VERDICT)], role=AUDITOR)
    alert_id = audit_alert(app, made_from)
    service.triage(request, alert_id)
    assert len(client.requests) == 1 and alert_id in client.sent_text()
