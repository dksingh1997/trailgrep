"""What a connection shows about rule packs: which packs have rules for its source type,
how many, in which state, and the one call that installs them and turns them on."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_rulepacks_packs import body_of, rule, user, write_pack  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import rulepacks  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.detect.offers import pack_offers  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHIPPED = os.path.join(REPO, "rules")


def make(tmp_path):
    root = write_pack(tmp_path / "rules", [
        rule("deleted"), rule("stopped"),
        rule("okta", query="_type=okta:system eventType=user.session.start")])
    write_pack(root, [rule("pods", query="_type=k8s:audit verb=create")], pack_id="other")
    app = FakeApp(tmp_path / "data", config={"rules_dir": root})
    router = Router()
    rulepacks.register(router)
    return app, router, root


def offer(app, root, kind):
    return pack_offers(app.store, [kind], root, refresh=True)


def test_a_source_is_offered_the_packs_with_rules_for_it(tmp_path):
    app, router, root = make(tmp_path)
    found = offer(app, root, "aws:cloudtrail")
    assert [entry["pack_id"] for entry in found] == ["demo"]
    entry = found[0]
    assert (entry["rules_available"], entry["rules_total"]) == (2, 3)
    assert entry["state"] == "not_installed" and entry["rules_installed"] == 0
    assert entry["source_types"] == ["aws:cloudtrail"] and entry["version"] == "1"
    assert entry["href"] == "/detections?pack=demo" and entry["api"] == "/v1/rule-packs/demo"
    assert entry["turn_on"] == {"method": "POST", "path": "/v1/rule-packs/demo/install",
                                "body": {"status": "active", "activate": True},
                                "needs": ["rules:write", "rules:promote"]}
    assert entry["try_first"]["body"] == {"status": "staging"}
    assert [e["pack_id"] for e in offer(app, root, "k8s:audit")] == ["other"]
    assert offer(app, root, "nginx:access") == [] and pack_offers(app.store, [], root) == []
    # The type is matched whatever its case, and a second type adds its packs.
    both = pack_offers(app.store, ["AWS:CloudTrail", "k8s:audit"], root)
    assert [(e["pack_id"], e["rules_available"]) for e in both] == [("demo", 2), ("other", 1)]


def test_the_turn_on_call_installs_and_activates_whatever_the_state(tmp_path):
    app, router, root = make(tmp_path)
    engineer = user(app, "detection_engineer")
    # Installed in staging first: the offer says so, and counts only this source's rules.
    staged = call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "staging"},
                  principal=engineer)
    assert staged.status == 200
    entry = offer(app, root, "aws:cloudtrail")[0]
    assert (entry["state"], entry["rules_installed"], entry["rules_staging"]) == ("staging", 2, 2)
    # One rule turned on by hand.
    app.store.patch("rules", "demo.trail.deleted", {"status": "active"})
    entry = offer(app, root, "aws:cloudtrail")[0]
    assert (entry["state"], entry["rules_active"], entry["rules_staging"]) == (
        "partly_active", 1, 1)
    # A plain install as active keeps the status of rules that are there already ...
    call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "active"},
         principal=engineer)
    assert app.store.get("rules", "demo.trail.stopped").body["status"] == "staging"
    # ... the offered call turns the pack on.
    turn_on = entry["turn_on"]
    done = call(app, router, turn_on["method"], turn_on["path"], turn_on["body"],
                principal=engineer)
    assert done.status == 200
    assert sorted(body_of(done)["activated"]["changed"]) == ["demo.trail.okta",
                                                             "demo.trail.stopped"]
    entry = offer(app, root, "aws:cloudtrail")[0]
    assert (entry["state"], entry["rules_active"], entry["rules_staging"]) == ("active", 2, 0)
    assert app.store.get("rules", "demo.trail.stopped").body["promoted_by"]
    # From nothing, the same call does both steps.
    fresh = offer(app, root, "k8s:audit")[0]["turn_on"]
    assert call(app, router, fresh["method"], fresh["path"], fresh["body"],
                principal=engineer).status == 200
    assert app.store.get("rules", "demo.trail.pods").body["status"] == "active"
    assert offer(app, root, "k8s:audit")[0]["state"] == "active"


def test_turning_on_needs_promote_and_the_flag_is_checked(tmp_path):
    app, router, root = make(tmp_path)
    agent = user(app, "agent")                      # rules:write, not rules:promote
    refused = call(app, router, "POST", "/v1/rule-packs/demo/install",
                   {"status": "active", "activate": True}, principal=agent)
    assert refused.status == 403 and not app.store.exists("rule_packs", "demo")
    for bad in ({"activate": "yes"}, {"activate": True}, {"status": "staging", "activate": True}):
        response = call(app, router, "POST", "/v1/rule-packs/demo/install", bad,
                        principal=user(app, "detection_engineer")
                        if bad == {"activate": "yes"} else None)
        assert response.status == 400, bad
    assert not app.store.exists("rule_packs", "demo")


def test_a_rule_edited_out_of_the_pack_is_not_counted_as_installed(tmp_path):
    app, router, root = make(tmp_path)
    call(app, router, "POST", "/v1/rule-packs/other/install", {"status": "staging"})
    assert offer(app, root, "k8s:audit")[0]["rules_installed"] == 1
    app.store.patch("rules", "demo.trail.pods", {"pack": None})
    assert offer(app, root, "k8s:audit")[0]["state"] == "not_installed"


def test_an_offer_says_that_an_update_waits_without_a_new_version_number(tmp_path):
    from trailgrep.rulepacks import packs
    app, router, root = make(tmp_path)
    assert offer(app, root, "aws:cloudtrail")[0]["update_available"] is False
    call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "staging"})
    assert offer(app, root, "aws:cloudtrail")[0]["update_available"] is False
    # The pack gains a rule and keeps its version: the offer and the pack say the same.
    write_pack(root, [rule("deleted"), rule("stopped"), rule("created"),
                      rule("okta", query="_type=okta:system eventType=user.session.start")])
    packs._CACHE.clear()
    entry = offer(app, root, "aws:cloudtrail")[0]
    assert entry["version"] == "1" and entry["update_available"] is True
    listed = {item["id"]: item for item in packs.pack_status(app.store, root)}["demo"]
    assert listed["update_available"] is True and listed["update"]["new"] == 1
    call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "staging"})
    assert offer(app, root, "aws:cloudtrail")[0]["update_available"] is False


def test_shipped_packs_are_offered_for_their_sources():
    class Empty(object):
        def list_all(self, kind):
            return []

    found = pack_offers(Empty(), ["k8s:audit"], SHIPPED)
    assert found[0]["pack_id"] == "kubernetes" and found[0]["rules_available"] >= 57
    assert found[0]["rules_available"] == found[0]["rules_total"]
    network = [e for e in pack_offers(Empty(), ["zeek:dns"], SHIPPED) if e["pack_id"] == "network"]
    assert network and network[0]["lookup_tables"] == [{"name": "known_domains",
                                                        "provided_by": "pack"}]
    for entry in pack_offers(Empty(), ["aws:cloudtrail"], SHIPPED):
        assert 0 < entry["rules_available"] <= entry["rules_total"]


def test_the_helper_imports_nothing_from_connections():
    import trailgrep.detect.offers as offers
    with open(offers.__file__) as handle:
        text = handle.read()
    assert "trailgrep.connections" not in text and "from ..connections" not in text
    # Its own imports happen when it is called, so importing it costs nothing.
    top = [line for line in text.splitlines() if line.startswith(("import ", "from "))]
    assert all("trailgrep" not in line and not line.startswith("from .") for line in top), top
