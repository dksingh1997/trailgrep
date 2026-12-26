"""Capture what the real rule-pack handlers answer when a pack is updated.

    /usr/bin/python3 tests/web/payloads/detections/capture_packs.py

It builds an app with `trailgrep.api.testing.FakeApp`, points it at a small pack written
into a temporary folder, installs the pack, edits rules, changes the pack on disk and
installs it again: once as a caller who may not promote and once as an administrator.
The JSON goes next to this file (`pack_update_*`); the Rule packs tab is tested against
it. It also writes again the four payloads of the shipped packs (`packs`, `pack`,
`pack_installed`, `packs_after_install`), the way `capture.py` does. Nothing here opens
a socket. All data is synthetic.
"""

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests", "detect"))

from detect_fixtures import T0, Transport  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections, rulepacks  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402

PACK = """id: example
name: "Example pack"
description: >
  Detections over the sign-in log of an example identity provider.
version: %s
source_types:
  - "okta:system"
maintainer: Trailgrep
"""

RULE = """id: example.%(id)s
name: %(name)s
description: %(name)s.
severity: %(severity)s
status: active
query: |
  _type=okta:system eventType=%(event)s
  | stats count() as events by actor.alternateId
  | where events > %(over)d
window: 15m
every: 5m
group_by: [actor.alternateId]
dedup: 1h
tags: [attack.credential-access, attack.t1110]
author: Trailgrep
license: Apache-2.0
"""

FIRST = [
    {"id": "sign-in-failed", "name": "Many failed sign-ins for one user", "severity": "medium", "event": "user.session.start", "over": 10},
    {"id": "key-created", "name": "Many API tokens created by one user", "severity": "medium", "event": "system.api_token.create", "over": 3},
    {"id": "steady", "name": "Many password resets for one user", "severity": "low", "event": "user.account.reset_password", "over": 5},
    {"id": "old-untouched", "name": "Many sign-outs for one user", "severity": "low", "event": "user.session.end", "over": 50},
    {"id": "old-edited", "name": "Many factor resets for one user", "severity": "medium", "event": "user.mfa.factor.reset_all", "over": 2},
    {"id": "old-active", "name": "Many lockouts for one user", "severity": "high", "event": "user.account.lock", "over": 2},
]
# The next release: one rule is stricter, one is new and three are gone.
SECOND = [
    dict(FIRST[0], over=5),
    FIRST[1],
    FIRST[2],
    {"id": "new-rule", "name": "Many denied sign-ins by policy for one user", "severity": "medium", "event": "policy.evaluate_sign_on", "over": 20},
]


class Clock(object):
    def __init__(self):
        self.time = float(T0)

    def __call__(self):
        return self.time


def save(name, body):
    with open(os.path.join(HERE, name + ".json"), "w") as handle:
        json.dump(body, handle, indent=1, sort_keys=True)
        handle.write("\n")


def write_pack(folder, version, rules):
    """The pack as it is on disk for one release: `pack.yaml` and a file for each rule."""
    home = os.path.join(folder, "example")
    os.makedirs(home, exist_ok=True)
    for name in os.listdir(home):
        os.remove(os.path.join(home, name))
    with open(os.path.join(home, "pack.yaml"), "w") as handle:
        handle.write(PACK % version)
    for rule in rules:
        with open(os.path.join(home, rule["id"] + ".yaml"), "w") as handle:
            handle.write(RULE % rule)


def build(config=None):
    clock = Clock()
    app = FakeApp(tempfile.mkdtemp(prefix="trailgrep-capture-"), now=clock, config=config)
    app.services["detect"] = detect_service.DetectService(app, transport=Transport(), sleep=lambda seconds: None, lag=0)
    router = Router()
    for module in (detections, rulepacks):
        module.register(router)
    users = {}

    def user(role):
        if role not in users:
            record = app.auth.create_user("%s-user" % role, roles=[role])
            users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return users[role]

    def ask(method, url, body=None, role="admin", status=None):
        response = call(app, router, method, url, body, principal=user(role))
        found = response.json_body()
        wanted = (status,) if status is not None else (200, 201)
        assert response.status in wanted, (method, url, response.status, found)
        return found

    return ask, clock


def shipped():
    """The packs of the checkout: the list, one pack, an install and the list after it."""
    ask, _clock = build()
    packs = ask("GET", "/v1/rule-packs")
    save("packs", packs)
    first = "aws" if any(item["id"] == "aws" for item in packs["items"]) else packs["items"][0]["id"]
    detail = ask("GET", "/v1/rule-packs/" + first)
    if isinstance(detail.get("rules"), list):
        detail["rules"] = detail["rules"][:12]
        detail["_trimmed"] = "rules cut to 12 for the test payload"
    save("pack", detail)
    installed = ask("POST", "/v1/rule-packs/%s/install" % first, {"status": "staging"})
    for key in ("created", "updated", "unchanged"):
        if isinstance(installed.get(key), list) and len(installed[key]) > 12:
            installed[key] = installed[key][:12]
    save("pack_installed", installed)
    save("pack_install_forbidden", ask("POST", "/v1/rule-packs/%s/install" % first, {"status": "active"}, role="agent", status=403))
    save("packs_after_install", ask("GET", "/v1/rule-packs"))


def update():
    """A pack is installed, edited here, changed by its maker and installed again."""
    folder = tempfile.mkdtemp(prefix="trailgrep-packs-")
    write_pack(folder, 1, FIRST)
    ask, clock = build({"rules_dir": folder})
    ask("POST", "/v1/rule-packs/example/install", {"status": "staging"})
    # Edited here: one rule the pack keeps and one it will drop. Two rules are turned on.
    for name in ("key-created", "old-edited"):
        rule = ask("GET", "/v1/rules/example." + name)
        ask("PUT", "/v1/rules/example." + name, {"yaml": rule["yaml"].replace("dedup: 1h", "dedup: 4h")})
    for name in ("sign-in-failed", "old-active"):
        ask("POST", "/v1/rules/example.%s/promote" % name, {})
    clock.time += 86400
    write_pack(folder, 2, SECOND)
    save("pack_update_list", ask("GET", "/v1/rule-packs"))
    # Someone who may write rules and not promote them pauses the pack, then updates it.
    save("pack_update_pause_forbidden", ask("POST", "/v1/rule-packs/example/status", {"status": "paused"}, role="agent", status=403))
    save("pack_update_without_promote", ask("POST", "/v1/rule-packs/example/install", {"status": "staging"}, role="agent"))
    save("pack_update_list_left", ask("GET", "/v1/rule-packs"))
    # An administrator finishes it, then sends the whole pack back to staging.
    save("pack_update_done", ask("POST", "/v1/rule-packs/example/install", {"status": "staging"}))
    save("pack_update_list_done", ask("GET", "/v1/rule-packs"))
    save("pack_update_status", ask("POST", "/v1/rule-packs/example/status", {"status": "staging"}))


def main():
    shipped()
    update()
    print("wrote the rule pack payloads to %s" % HERE)


if __name__ == "__main__":
    main()
