"""Capture what the real server answers for a first-seen rule, the versions of a rule,
a revert, overrides, maintenance windows and the kept checks of past data.

    /usr/bin/python3 tests/web/payloads/detections/capture_tuning.py

It runs the real server in process over the demo data (web/mockgen/realapp.py), calls
the routes the rule page and the "Check past data" tab use, and writes the JSON next to
this file. Nothing here opens a socket. All data is synthetic.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "web"))
sys.path.insert(0, os.path.join(ROOT, "src"))

from mockgen import realapp  # noqa: E402

RULE = "github.activity-from-new-country"
BAD_RULE = ("id: custom.first-seen-example\nname: Example\nseverity: low\ntype: new_value\n"
            "query: _type=okta:system | stats count()\nfields: [actor.alternateId]\nscope: [actor.alternateId]\nbaseline: 100d\n")
GOOD_RULE = ("id: custom.sign-in-from-new-country\nname: Sign-in from a country that is new for the user\nseverity: low\n"
             "status: staging\ntype: new_value\nquery: _type=okta:system eventType=user.session.start outcome.result=SUCCESS\n"
             "fields: [client.geographicalContext.country]\nscope: [actor.alternateId]\nbaseline: 30d\nlearning: 7d\n"
             "window: 15m\nevery: 5m\ndedup: 1d\n")


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def main():
    demo = realapp.build(now=realapp.TEST_NOW)
    admin = demo.client("admin")
    base = "/v1/rules/" + RULE

    def ask(name, method, target, body=None, status=None):
        got, found = admin.call(method, target, body)
        if status is not None and got != status:
            raise SystemExit("%s %s answered %d, not %d: %s" % (method, target, got, status, json.dumps(found)[:300]))
        if status is None and got >= 300:
            raise SystemExit("%s %s answered %d: %s" % (method, target, got, json.dumps(found)[:300]))
        if name:
            save(name, found)
        return found

    rule = ask("rule_first_seen", "GET", base)
    ask("validate_first_seen", "POST", "/v1/rules/validate", {"yaml": GOOD_RULE})
    ask("validate_first_seen_bad", "POST", "/v1/rules/validate", {"yaml": BAD_RULE})

    # Two versions, then a revert to the first.
    ask(None, "PUT", base, {"yaml": rule["yaml"].replace("learning: 7d", "learning: 3d")})
    ask("versions", "GET", base + "/versions")
    ask("version", "GET", base + "/versions/1")
    ask("reverted", "POST", base + "/revert", {"version": 1})
    ask("revert_not_found", "POST", base + "/revert", {"version": 99}, status=404)
    ask("versions_after_revert", "GET", base + "/versions")

    # An override, a window that is open now and one that is scheduled.
    ask("overrides_none", "GET", base + "/overrides")
    ask("override_invalid", "PUT", base + "/overrides", {"severity": "high", "dedup": "soon"}, status=400)
    ask("overrides_set", "PUT", base + "/overrides", {"severity": "high", "dedup": "2h"})
    ask("windows_none", "GET", base + "/maintenance-windows")
    ask("window_invalid", "POST", base + "/maintenance-windows", {"duration": "4h", "reason": ""}, status=400)
    opened = ask("window_created", "POST", base + "/maintenance-windows", {"duration": "4h", "reason": "The identity provider is being moved."})
    ask("window_scheduled", "POST", base + "/maintenance-windows",
        {"duration": "1d", "start": "2026-12-30T22:00:00Z", "reason": "Planned change of the audit log stream."})
    ask("windows", "GET", base + "/maintenance-windows")
    ask("rule_tuned", "GET", base)
    ask("window_ended", "DELETE", base + "/maintenance-windows/" + opened["id"])
    ask("windows_ended", "GET", base + "/maintenance-windows?ended=true")
    ask("overrides_removed", "PUT", base + "/overrides", {})

    # The checks of past data that are kept: one over a week, one against the threat lists.
    ask(None, "POST", "/v1/rules/backtest", {"start": "-7d", "end": "now", "source_types": ["aws:cloudtrail"], "wait_seconds": 30})
    ask("backtest_threat_intel", "POST", "/v1/rules/backtest", {"selection": "threat_intel", "start": "-30d", "end": "now", "wait_seconds": 30})
    ask("backtests", "GET", "/v1/rules/backtest")
    demo.close()
    print("Wrote the first-seen, versions, tuning and backtest payloads to %s" % HERE)


if __name__ == "__main__":
    main()
