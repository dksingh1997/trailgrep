"""Capture what the real detection, alert and rule-pack handlers answer.

    /usr/bin/python3 tests/web/payloads/detections/capture.py

It builds an app with `trailgrep.api.testing.FakeApp`, loads the detection service and the
route modules, creates a little synthetic data, calls each handler the Detections pages
use, and writes the JSON next to this file. The page tests load those files, so the
pages are tested against the server's own shapes. Nothing here opens a socket. All data
is synthetic. (`../alerts/capture.py` does the same for alerts.)
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests", "detect"))

import yaml  # noqa: E402

from detect_fixtures import BULK_READ_RULE, CORRELATION_RULE, SPEC_RULE, T0, Transport, key_event  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections, rulepacks, translate  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402

SIGMA = """
title: Console login without MFA
id: 5c6a2f3e-1111-4222-8333-444455556666
status: test
description: A console sign-in that did not use a second factor.
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
  condition: selection
level: medium
tags:
  - attack.initial_access
  - attack.t1078
"""


class Clock(object):
    def __init__(self):
        self.time = float(T0)

    def __call__(self):
        return self.time


def save(folder, name, body):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def doc(text=SPEC_RULE, **changes):
    found = yaml.safe_load(text)
    found.update(changes)
    return found


def main():
    import tempfile
    clock = Clock()
    app = FakeApp(tempfile.mkdtemp(prefix="trailgrep-capture-"), now=clock)
    service = detect_service.DetectService(app, transport=Transport(), sleep=lambda seconds: None, lag=0)
    app.services["detect"] = service
    router = Router()
    for module in (detections, rulepacks, translate):
        module.register(router)
    users = {}

    def user(role):
        if role not in users:
            record = app.auth.create_user("%s-user" % role, roles=[role])
            users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return users[role]

    def ask(method, url, body=None, role="admin", status=None, **options):
        response = call(app, router, method, url, body, principal=user(role), **options)
        found = response.json_body()
        if status is not None:
            assert response.status == status, (method, url, response.status, found)
        else:
            assert response.status < 300, (method, url, response.status, found)
        return found

    out = HERE
    # --- rules -----------------------------------------------------------------
    save(out, "rules_empty", ask("GET", "/v1/rules"))
    save(out, "rule_created", ask("POST", "/v1/rules", doc(sinks=[]), status=201))
    ask("POST", "/v1/rules", doc(BULK_READ_RULE, status="staging"), status=201)
    ask("POST", "/v1/rules", doc(CORRELATION_RULE, status="paused"), status=201)
    # A caller with rules:write and no rules:promote: the rule is saved as staging, with a note.
    save(out, "rule_created_without_promote", ask(
        "POST", "/v1/rules", doc(id="aws.iam.key-created-copy", name="Copy of the key rule", sinks=[]),
        role="agent", status=201))
    ask("DELETE", "/v1/rules/aws.iam.key-created-copy")
    key_rule = "aws.iam.access-key-created-for-another-user"
    read_rule = "aws.s3.bulk-object-read"

    # Alerts: five people make keys for someone else.
    clock.time = T0 + 700
    for number, actor in enumerate(("alice", "bob", "carol", "dave", "erin")):
        service.observe(key_event(650 + number, actor=actor, _id="k%d" % number,
                                  ip="198.51.100.%d" % (number + 4)))
    service.tick(T0 + 720)
    service.drain()
    # The same person again an hour and a bit later: an "earlier" alert for alice.
    clock.time = T0 + 4400
    service.observe(key_event(4350, actor="alice", _id="k9"))
    service.tick(T0 + 4380)
    service.drain()
    clock.time = T0 + 4500

    save(out, "rules", ask("GET", "/v1/rules"))
    save(out, "rules_staging", ask("GET", "/v1/rules?status=staging"))
    save(out, "rule", ask("GET", "/v1/rules/" + key_rule))
    save(out, "rule_staging", ask("GET", "/v1/rules/" + read_rule))
    save(out, "rule_correlation", ask("GET", "/v1/rules/aws.correlation.new-key-then-data-access"))
    save(out, "rule_not_found", ask("GET", "/v1/rules/no.such-rule", status=404))
    save(out, "rules_forbidden", ask("GET", "/v1/rules", role="ingest", status=403))
    save(out, "rule_update_forbidden", ask("PUT", "/v1/rules/" + key_rule, doc(), role="analyst", status=403))

    # Validation: a good rule, a rule with a broken query, a rule with a bad field.
    save(out, "validate_ok", ask("POST", "/v1/rules/validate", doc()))
    save(out, "validate_bad_query", ask("POST", "/v1/rules/validate", doc(query="eventName= | where")))
    save(out, "validate_bad_severity", ask("POST", "/v1/rules/validate", doc(severity="urgent")))
    save(out, "validate_yaml", ask("POST", "/v1/rules/validate", {"yaml": SPEC_RULE}))
    save(out, "validate_bad_yaml", ask("POST", "/v1/rules/validate", {"yaml": "id: [unclosed"}))
    save(out, "rule_invalid", ask("PUT", "/v1/rules/" + key_rule, doc(severity="urgent"), status=400))

    # Inline tests: a stored rule, and an edit whose test now fails.
    save(out, "test_passed", ask("POST", "/v1/rules/test", {"id": key_rule}))
    broken = doc(query="_type=aws:cloudtrail eventName=DeleteAccessKey")
    save(out, "test_failed", ask("POST", "/v1/rules/test", broken))

    # Backtest over history.
    app.engine.create_index("main")
    app.engine.add("main", [key_event(-86400 + 60, actor="alice", _id="a"),
                            key_event(-3600, actor="bob", _id="b"),
                            key_event(-3590, actor="bob", target="bob", _id="c"),
                            key_event(-5 * 86400, actor="carol", _id="d")])
    save(out, "backtest", ask("POST", "/v1/rules/%s/backtest" % key_rule, {"days": 7}))
    save(out, "backtest_unsaved", ask("POST", "/v1/rules/%s/backtest" % key_rule,
                                      {"rule": doc(group_by=[]), "start": "-2d", "end": "now"}))
    save(out, "backtest_invalid", ask("POST", "/v1/rules/%s/backtest" % key_rule,
                                      {"start": "yesterday-ish"}, status=400))

    # Exceptions.
    base = "/v1/rules/%s/exceptions" % key_rule
    save(out, "exceptions_empty", ask("GET", base))
    made = ask("POST", base, {"filter": "userIdentity.userName=deploy-bot",
                              "reason": "The deploy pipeline rotates keys for service users.",
                              "expires_at": "2027-03-18T12:00:00Z"}, status=201)
    save(out, "exception_created", made)
    ask("POST", base, {"filter": "sourceIPAddress=198.51.100.4", "reason": "The office egress address."},
        status=201)
    save(out, "exceptions", ask("GET", base))
    save(out, "exception_invalid", ask("POST", base, {"filter": "a=b | stats count()", "reason": "x"},
                                       status=400))
    save(out, "exception_deleted", ask("DELETE", base + "/" + made["id"]))

    # Staging then promote; a promotion that is refused because a test fails.
    save(out, "promote", ask("POST", "/v1/rules/%s/promote" % read_rule))
    save(out, "promote_forbidden", ask("POST", "/v1/rules/%s/promote" % read_rule,
                                       role="agent", status=403))
    bad = doc(id="aws.iam.failing-test", name="A rule whose test fails", status="staging", sinks=[])
    bad["tests"][0]["expect"] = {"alerts": 0}
    ask("POST", "/v1/rules", bad, status=201)
    response = call(app, router, "POST", "/v1/rules/aws.iam.failing-test/promote", None,
                    principal=user("admin"))
    save(out, "promote_refused", response.json_body())
    save(out, "rule_deleted", ask("DELETE", "/v1/rules/aws.iam.failing-test"))

    save(out, "coverage", ask("GET", "/v1/rules/coverage"))
    save(out, "noise", ask("GET", "/v1/rules/noise"))

    # --- rule packs --------------------------------------------------------------
    packs = ask("GET", "/v1/rule-packs")
    save(out, "packs", packs)
    first = "aws" if any(item["id"] == "aws" for item in packs["items"]) else packs["items"][0]["id"]
    detail = ask("GET", "/v1/rule-packs/" + first)
    if isinstance(detail.get("rules"), list):
        detail["rules"] = detail["rules"][:12]
        detail["_trimmed"] = "rules cut to 12 for the test payload"
    save(out, "pack", detail)
    installed = ask("POST", "/v1/rule-packs/%s/install" % first, {"status": "staging"})
    for key in ("rules", "installed", "created", "updated", "unchanged", "skipped"):
        if isinstance(installed.get(key), list) and len(installed[key]) > 12:
            installed[key] = installed[key][:12]
    save(out, "pack_installed", installed)
    save(out, "pack_install_forbidden", ask("POST", "/v1/rule-packs/%s/install" % first,
                                            {"status": "active"}, role="agent", status=403))
    after = ask("GET", "/v1/rule-packs")
    save(out, "packs_after_install", after)

    # --- Sigma import and query translation ---------------------------------------
    save(out, "sigma_preview", ask("POST", "/v1/rules/import-sigma", {"yaml": SIGMA}))
    save(out, "sigma_saved", ask("POST", "/v1/rules/import-sigma", {"yaml": SIGMA, "save": True}))
    save(out, "sigma_unreadable", call(app, router, "POST", "/v1/rules/import-sigma",
                                       {"yaml": "title: [unclosed"}, principal=user("admin")).json_body())

    print("captured into %s" % HERE)


if __name__ == "__main__":
    main()
