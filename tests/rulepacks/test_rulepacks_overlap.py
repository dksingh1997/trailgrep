"""Two shipped rules must not raise an alert for the same events for the same reason.

How an overlap is found: every rule ships a test with events on which it fires. Rule B
**also fires** for rule A when B raises an alert on the events of such a test of A,
evaluated at the test's `now`. A and B **overlap** when each also fires for the other: the
events that best show what A is for make B alert, and the other way round.

One direction alone is not an overlap. A broad rule ("any high-severity alert of the
product") fires on the example of a narrow one ("the product could not clean up a
threat"), and the narrow one says more.

A new overlap fails this test. Either keep one of the two rules, or make them distinct
(another condition, another threshold, another entity), or, when the two really are
there for different reasons and their examples merely happen to satisfy both, give the
pair a line in `DIFFERENT_REASONS` that says what each is for.

A **duplicate** cannot be excused that way: two overlapping rules that sit in different
packs and read exactly the same source types are the same detection shipped twice, and
someone who installs both packs gets two alerts for one thing. That fails here whatever
`DIFFERENT_REASONS` says. Keep the copy in the pack that is about the source and delete
the other. There is no list of known duplicates: the ones that existed are gone.
"""

import os

import pytest

from trailgrep.detect.alerting import epoch
from trailgrep.detect.rules import collect_rules
from trailgrep.detect.testing import fire, needs_engine
from trailgrep.query import compile_predicate

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHIPPED = os.path.join(REPO, "rules")

#: Pairs whose examples satisfy both rules although the rules look for different things.
DIFFERENT_REASONS = {
    ("aws.iam.access-key-created-for-another-user", "cross.cloud.long-lived-credential-created"):
        "The cross-source rule is a low-severity signal keyed by account for the correlation "
        "pack (any long-lived credential, any provider); the AWS rule is the high-severity "
        "case of a key made for somebody else.",
    ("cross.cloud.long-lived-credential-created", "gcp.iam.service-account-key-created"):
        "As above: a low-severity correlation signal keyed by account, and the GCP rule "
        "keyed by the service account that got the key.",
    ("cross.auth.brute-force-then-success", "endpoint.linux.ssh-login-after-failure-burst"):
        "The cross-source rule follows one account from one address over every sign-in "
        "source; the Linux rule counts SSH failures of any user from one address.",
    ("cross.endpoint.detection-by-host-address", "endpoint.crowdstrike.detection-high"):
        "The cross-source rule exists to give the correlation pack a detection keyed by the "
        "host's address; the product rule is keyed by the product's own host name.",
    ("cross.endpoint.detection-by-host-address", "endpoint.sophos.high-severity-alert"):
        "The same for Sophos: a detection keyed by the host's address for the correlation "
        "pack, and the product's own rule.",
    ("cross.endpoint.detection-by-host-address", "endpoint.sophos.threat-cleanup-failed"):
        "The example of the clean-up rule is also a high-severity alert with an address. "
        "The clean-up rule is about malware that is still on the machine.",
    ("endpoint.sophos.high-severity-alert", "endpoint.sophos.threat-cleanup-failed"):
        "Severity against outcome: a failed clean-up may have any severity, and most "
        "high-severity alerts are cleaned up.",
    ("cloudsec.lacework.compromise-indicator-alert", "cloudsec.lacework.critical-alert"):
        "Alert type against severity: a compromise indicator may be of any severity, and a "
        "critical alert may be about configuration.",
    ("network.ids.suricata-exploit-attempt-allowed", "network.ids.suricata-severity-one-alert"):
        "Category and direction (an exploit attempt that was let through to an internal "
        "host) against the signature's severity; grouped by target and by source.",
}

#: `DIFFERENT_REASONS` is for pairs that existed when this test was written. A new line
#: needs this number raised in the same change, so it is never added in passing.
ACCEPTED_PAIRS = 9


def pack_folder(rule):
    """The pack a shipped rule file belongs to: its first folder below `rules/`."""
    return os.path.relpath(rule.path, SHIPPED).split(os.sep)[0]


def duplicates(rules, found):
    """The overlapping pairs that are one detection shipped in two packs."""
    by_id = {rule.id: rule for rule in rules}
    out = []
    for one, other in found:
        first, second = by_id[one], by_id[other]
        if pack_folder(first) != pack_folder(second) \
                and set(first.source_types) == set(second.source_types):
            out.append((one, other))
    return out


def _positive(rule):
    for test in rule.tests or ():
        if ((test.get("expect") or {}).get("alerts") or 0) >= 1 and test.get("events"):
            yield test


def also_fires(rules):
    """rule id -> ids of the other rules that raise an alert on one of its examples."""
    filters = {}
    for rule in rules:
        # A rule with `let`, a subquery or a lookup table is always evaluated in full.
        filters[rule.id] = None if needs_engine(rule.parsed) else compile_predicate(
            rule.parsed.filter)
    found = {}
    for rule in rules:
        for test in _positive(rule):
            events, now = test["events"], epoch(test["now"])
            for other in rules:
                if other.id == rule.id:
                    continue
                matches = filters[other.id]
                if matches is not None and not any(matches(event) for event in events):
                    continue
                try:
                    raised = fire(other, events, now, test.get("lookups"))
                except Exception:  # noqa: BLE001 - not a rule for these events
                    raised = []
                if raised:
                    found.setdefault(rule.id, set()).add(other.id)
    return found


def overlaps(rules):
    found = also_fires(rules)
    return sorted({tuple(sorted((one, other))) for one, others in found.items()
                   for other in others if one in found.get(other, ())})


@pytest.fixture(scope="module")
def shipped():
    rules, errors = collect_rules(SHIPPED)
    assert errors == []
    return [rule for rule in rules if not rule.is_correlation and rule.parsed is not None]


@pytest.fixture(scope="module")
def shipped_overlaps(shipped):
    return overlaps(shipped)


def _key(pair):
    return tuple(sorted(pair))


def test_no_two_shipped_rules_alert_on_the_same_events_for_the_same_reason(shipped_overlaps):
    accepted = {_key(pair) for pair in DIFFERENT_REASONS}
    new = [pair for pair in shipped_overlaps if pair not in accepted]
    assert new == [], (
        "these rules fire on each other's examples; keep one, make them distinct, or say in "
        "DIFFERENT_REASONS what each is for: %s" % new)


def test_no_detection_is_shipped_in_two_packs(shipped, shipped_overlaps):
    """No allow-list here: a pair named in `DIFFERENT_REASONS` fails too."""
    twice = duplicates(shipped, shipped_overlaps)
    assert twice == [], (
        "the same detection is shipped in two packs (same source types, each fires on the "
        "other's example); delete the copy outside the pack that is about the source: %s"
        % twice)


def test_the_accepted_pairs_are_still_overlaps(shipped, shipped_overlaps):
    """A line that no longer describes an overlap is removed, so the list stays short, and
    so is a line that names a rule that is no longer shipped."""
    present = {rule.id for rule in shipped}
    listed = [_key(pair) for pair in DIFFERENT_REASONS]
    gone = [pair for pair in listed if pair[0] not in present or pair[1] not in present]
    assert gone == []
    stale = [pair for pair in listed if pair not in shipped_overlaps]
    assert stale == []
    assert all(len(reason) > 40 for reason in DIFFERENT_REASONS.values())


def test_the_list_of_accepted_pairs_does_not_grow_in_passing():
    assert len(DIFFERENT_REASONS) <= ACCEPTED_PAIRS
    assert len({_key(pair) for pair in DIFFERENT_REASONS}) == len(DIFFERENT_REASONS)


def test_the_removed_duplicates_stay_removed(shipped):
    """The copies that were deleted when the duplicates were resolved, by rule id."""
    present = {rule.id for rule in shipped}
    removed = {
        "email.m365.inbox-rule-forwards-or-hides-mail", "email.m365.mail-protection-policy-removed",
        "email.m365.mailbox-auditing-disabled", "email.m365.mailbox-forwarding-configured",
        "email.m365.mailbox-full-access-or-send-as-granted",
        "email.m365.transport-rule-copies-or-redirects-mail",
        "saas.tailscale-policy-file-changed", "saas.tailscale-api-key-created",
    }
    assert not removed & present
    # What each of them detected is still detected by the pack that owns the source.
    kept = {"m365.inbox-rule-forwards-mail", "m365.inbox-rule-hides-mail",
            "m365.email-protection-policy-disabled", "m365.mailbox-audit-bypass-or-disabled",
            "m365.mailbox-forwarding-configured", "m365.mailbox-full-access-granted",
            "m365.send-as-permission-granted", "m365.transport-rule-copies-or-redirects-mail",
            "network.tailscale.access-policy-changed", "network.tailscale.api-or-auth-key-created"}
    assert kept <= present


def test_a_copy_of_a_rule_is_reported_and_a_broader_rule_is_not(tmp_path):
    """The check itself, on three small rules."""
    import yaml

    def rule(slug, query, events):
        return {"id": "demo.%s" % slug, "name": slug, "severity": "low", "description": "x",
                "query": query, "window": "5m", "every": "1m", "group_by": ["user"],
                "tests": [{"name": "fires", "now": "2026-12-20T12:00:00Z", "events": events,
                           "expect": {"alerts": 1}}]}

    def event(action, **more):
        return dict({"_time": "2026-12-20T11:58:00Z", "_type": "app", "action": action,
                     "user": "alice"}, **more)

    docs = [rule("key-made", "_type=app action=key.create", [event("key.create")]),
            rule("key-made-again", "_type=app action=(key.create key.rotate)",
                 [event("key.create")]),
            rule("anything-by-admin", "_type=app admin=true",
                 [event("login", admin=True)]),
            rule("key-made-by-admin", "_type=app action=key.create admin=true",
                 [event("key.create", admin=True)])]
    for doc in docs:
        (tmp_path / ("%s.yaml" % doc["name"])).write_text(yaml.safe_dump(doc))
    rules, errors = collect_rules(str(tmp_path))
    assert errors == []
    assert overlaps(rules) == [("demo.key-made", "demo.key-made-again")]
    found = also_fires(rules)
    # The broad rule fires on the narrow one's example; the narrow one not on the broad one's.
    assert "demo.anything-by-admin" in found["demo.key-made-by-admin"]
    assert "demo.key-made-by-admin" not in found.get("demo.anything-by-admin", set())
    assert ("demo.anything-by-admin", "demo.key-made-by-admin") not in overlaps(rules)


def test_a_copy_in_another_pack_is_a_duplicate_whatever_the_reasons_say(tmp_path, monkeypatch):
    import sys

    import yaml

    def rule(pack, slug, query):
        doc = {"id": "%s.%s" % (pack, slug), "name": slug, "severity": "low",
               "description": "x", "query": query, "window": "5m", "every": "1m",
               "group_by": ["user"], "data_sources": ["app"],
               "tests": [{"name": "fires", "now": "2026-12-20T12:00:00Z", "expect": {"alerts": 1},
                          "events": [{"_time": "2026-12-20T11:58:00Z", "_type": "app",
                                      "action": "key.create", "user": "alice"}]}]}
        folder = tmp_path / pack
        folder.mkdir(exist_ok=True)
        (folder / ("%s.yaml" % slug)).write_text(yaml.safe_dump(doc))

    rule("one", "key-made", "_type=app action=key.create")
    rule("one", "key-made-or-rotated", "_type=app action=(key.create key.rotate)")
    rule("two", "new-key", "_type=app action=key.create")
    rules, errors = collect_rules(str(tmp_path))
    assert errors == []
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "SHIPPED", str(tmp_path))
    found = overlaps(rules)
    # Three overlaps; the two that cross packs are duplicates, the one inside a pack is not.
    assert len(found) == 3
    assert duplicates(rules, found) == [("one.key-made", "two.new-key"),
                                        ("one.key-made-or-rotated", "two.new-key")]
