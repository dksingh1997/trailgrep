"""Which keys of a rule say what it detects, for every kind of rule.

docs/site/detections/staging-and-promotion.md, "The rules of promotion": a caller with
`rules:write` only who changes what an active rule detects or where it alerts sees the
rule go back to `staging`, with a note. That must hold for every key that changes which
events raise an alert, how they are grouped or where the alert goes, in a threshold
rule, a first-seen rule (`fields`, `scope`, `baseline`, `learning`) and a correlation
rule alike.

`rulebook.LOGIC_KEYS` is every key of the rule language that is not on the explicit
list `rulebook.PRESENTATION_KEYS`. The tests here walk the rule language
(`rules.KNOWN_KEYS`): every key is on exactly one of the two lists and has a case below
that shows what an author's change of it does to an active rule. A key that is added to
the language fails these tests until someone says which of the two it is.
"""

import pytest

from trailgrep.detect import rulebook as rulebook_module
from trailgrep.api.http import ApiError
from trailgrep.detect.rulebook import DEMOTED_NOTE, LOGIC_KEYS, ROUTING_KEYS, RuleBook
from trailgrep.detect.rules import _CORRELATION_ONLY, _NEW_VALUE_ONLY, KNOWN_KEYS
from trailgrep.detect.state import DetectState
from trailgrep.store import Store

AUTHOR = "usr_author_without_promote"       # rules:write only
REVIEWER = "usr_reviewer_with_promote"      # rules:write and rules:promote
KEY = "test-key-not-real-0123456789abcdef"
BURST, NEW_COUNTRY = "test.console-login-burst", "test.okta.sign-in-from-new-country"
PAIR = "test.correlation.burst-then-new-country"

DOCUMENTS = {
    "threshold": {
        "id": BURST, "name": "Console login burst", "severity": "high",
        "query": "_type=aws:cloudtrail eventName=ConsoleLogin "
                 "| stats count() as logins by userIdentity.arn, awsRegion "
                 "| where logins > 20",
        "group_by": ["userIdentity.arn"], "window": "10m", "every": "5m", "dedup": "1h",
        "sinks": ["pager"], "alert": {"title": "Many logins"}},
    "first_seen": {
        "id": NEW_COUNTRY, "name": "Sign-in from a country that is new for the user",
        "severity": "high", "type": "new_value",
        "query": "_type=okta:system eventType=user.session.start outcome.result=SUCCESS",
        "fields": ["client.geographicalContext.country"],
        "scope": ["actor.alternateId"], "baseline": "30d", "learning": "7d"},
    "correlation": {
        "id": PAIR, "type": "correlation", "name": "A login burst, then a new country",
        "severity": "critical", "entity": "userIdentity.arn", "within": "30m",
        "sequence": [BURST, NEW_COUNTRY]},
}
#: (kind of rule, the key, what the author sends differently). None takes a key out.
LOGIC_CASES = [
    ("threshold", "query", {"query": "_type=aws:cloudtrail eventName=ConsoleLogin "
                                     "| stats count() as logins by userIdentity.arn, "
                                     "awsRegion | where logins > 500"}),
    ("threshold", "window", {"window": "30m"}),
    ("threshold", "every", {"every": "10m"}),
    ("threshold", "dedup", {"dedup": "2h"}),
    ("threshold", "group_by", {"group_by": ["awsRegion"]}),
    ("threshold", "severity", {"severity": "low"}),
    ("threshold", "sinks", {"sinks": ["chat"]}),
    ("threshold", "alert", {"alert": {"title": "Nothing to see"}}),
    ("first_seen", "fields", {"fields": ["client.userAgent.browser"]}),
    ("first_seen", "scope", {"scope": None}),
    ("first_seen", "baseline", {"baseline": "90d"}),
    ("first_seen", "learning", {"learning": "30d"}),
    ("correlation", "entity", {"entity": "sourceIPAddress"}),
    ("correlation", "within", {"within": "1h"}),
    ("correlation", "sequence", {"sequence": [NEW_COUNTRY, BURST]}),
    ("correlation", "all_of", {"sequence": None, "all_of": [BURST, NEW_COUNTRY]}),
    ("correlation", "any_of", {"sequence": None, "any_of": [BURST, NEW_COUNTRY]}),
]
PRESENTATION_CASES = [
    ("threshold", "name", {"name": "Console logins, many"}),
    ("threshold", "description", {"description": "Reworded."}),
    ("threshold", "references", {"references": ["https://example.com/logins"]}),
    ("threshold", "author", {"author": "Somebody else"}),
    ("threshold", "license", {"license": "Apache-2.0"}),
    ("threshold", "origin", {"origin": "written here"}),
    ("threshold", "false_positives", {"false_positives": ["A load test."]}),
    ("threshold", "data_sources", {"data_sources": ["aws:cloudtrail"]}),
    ("threshold", "investigation", {"investigation": ["Look at the source addresses."]}),
    ("threshold", "response", {"response": ["Reset the password."]}),
    ("threshold", "version", {"version": "2"}),
    ("first_seen", "description", {"description": "Reworded."}),
    ("correlation", "description", {"description": "Reworded."}),
]
#: Keys that say nothing about what a rule detects and still decide what happens to its
#: alerts: a maintenance window on a pack mutes its rules, a sink routes by tag.
ROUTING_CASES = [
    ("threshold", "tags", {"tags": ["attack.credential-access"]}),
    ("threshold", "pack", {"pack": "demo"}),
]
#: `type` never changes on its own: the keys of the other kind come and go with it.
#: `id` cannot be changed, and `status` and `tests` have rules of their own.
NO_CASE = {"type", "id", "status", "tests"}


@pytest.fixture()
def book(tmp_path):
    store = Store(str(tmp_path / "meta.db"), secret_key=KEY)
    rulebook = RuleBook(store, state=DetectState())
    for kind in ("threshold", "first_seen", "correlation"):
        rule, _, _ = rulebook.create(dict(DOCUMENTS[kind], status="active"), REVIEWER,
                                     can_promote=True)
        assert rule.status == "active"
    yield rulebook
    store.close()


def change_as_author(book, kind, changes):
    """The author's PUT: the whole rule as it is, with `changes`, and no status (a
    change that says nothing about the status keeps it)."""
    doc = dict(DOCUMENTS[kind], **changes)
    doc = {key: value for key, value in doc.items() if value is not None}
    rule_id = doc["id"]
    before = book.store.find("rules", rule_id).body
    _, _, notes = book.update(rule_id, doc, AUTHOR, can_promote=False)
    return before, book.store.find("rules", rule_id).body, notes


def test_every_key_of_the_rule_language_is_logic_or_presentation():
    presentation = getattr(rulebook_module, "PRESENTATION_KEYS", None)
    assert presentation is not None, (
        "the rulebook does not say which keys of a rule are presentation, so nothing "
        "holds a new key of the rule language to one of the two")
    logic = set(LOGIC_KEYS) | set(ROUTING_KEYS)
    assert not logic & presentation, sorted(logic & presentation)
    assert not set(LOGIC_KEYS) & set(ROUTING_KEYS)
    assert logic | presentation == KNOWN_KEYS, (
        "keys of the rule language that are neither logic nor presentation: %s; listed "
        "and not in the language: %s" % (sorted(KNOWN_KEYS - logic - presentation),
                                         sorted((logic | presentation) - KNOWN_KEYS)))


def test_the_keys_that_only_one_kind_of_rule_has_are_logic():
    missing = sorted(set(_CORRELATION_ONLY + _NEW_VALUE_ONLY) - set(LOGIC_KEYS))
    assert not missing, (
        "these keys say what a correlation rule or a first-seen rule detects and are "
        "not logic: an author changes them on an active rule and it stays active: %s"
        % missing)


def test_every_key_has_a_case_that_shows_what_a_change_of_it_does():
    covered = {key for _, key, _ in LOGIC_CASES + PRESENTATION_CASES + ROUTING_CASES}
    assert {key for _, key, _ in ROUTING_CASES} == set(ROUTING_KEYS)
    assert covered | NO_CASE == KNOWN_KEYS, (
        "keys of the rule language without a case in this file: %s"
        % sorted(KNOWN_KEYS - covered - NO_CASE))
    assert {key for _, key, _ in LOGIC_CASES} == set(LOGIC_KEYS) - NO_CASE
    presentation = getattr(rulebook_module, "PRESENTATION_KEYS", frozenset())
    assert {key for _, key, _ in PRESENTATION_CASES} == presentation - NO_CASE


@pytest.mark.parametrize("kind,key,changes", LOGIC_CASES,
                         ids=["%s rule: %s" % case[:2] for case in LOGIC_CASES])
def test_an_author_who_changes_what_an_active_rule_detects_sends_it_to_staging(
        book, kind, key, changes):
    before, stored, notes = change_as_author(book, kind, changes)
    assert stored.get(key) != before.get(key), "the change was not saved at all"
    assert stored["status"] == "staging" and DEMOTED_NOTE in notes, (
        "a caller without rules:promote changed `%s` of an active %s rule and the rule "
        "is still %r (notes=%r)" % (key, kind.replace("_", "-"), stored["status"], notes))


@pytest.mark.parametrize("kind,key,changes", PRESENTATION_CASES,
                         ids=["%s rule: %s" % case[:2] for case in PRESENTATION_CASES])
def test_an_author_who_changes_how_an_active_rule_is_described_keeps_it_active(
        book, kind, key, changes):
    _, stored, notes = change_as_author(book, kind, changes)
    assert stored["status"] == "active" and notes == []


@pytest.mark.parametrize("kind,key,changes", ROUTING_CASES,
                         ids=["%s rule: %s" % case[:2] for case in ROUTING_CASES])
def test_an_author_cannot_change_the_pack_or_the_tags_of_an_active_rule(
        book, kind, key, changes):
    before = book.store.find("rules", DOCUMENTS[kind]["id"])
    with pytest.raises(ApiError) as refused:
        change_as_author(book, kind, changes)
    assert refused.value.status == 403 and key in refused.value.message
    after = book.store.find("rules", DOCUMENTS[kind]["id"])
    assert after.version == before.version and after.body == before.body
    # Someone who may promote changes it and the rule stays active.
    doc = dict(DOCUMENTS[kind], status="active", **changes)
    book.update(doc["id"], doc, REVIEWER, can_promote=True)
    stored = book.store.find("rules", doc["id"]).body
    assert stored["status"] == "active" and stored[key] == changes[key]


def test_reverting_what_an_active_first_seen_rule_detects_sends_it_to_staging(book):
    """The same through a revert: the reviewer narrowed `fields` and kept the rule
    active; the author reverts to the version before."""
    doc = dict(DOCUMENTS["first_seen"], status="active",
               fields=["client.geographicalContext.country",
                       "client.geographicalContext.city"])
    book.update(NEW_COUNTRY, doc, REVIEWER, can_promote=True)
    assert book.store.find("rules", NEW_COUNTRY).body["status"] == "active"
    _, _, notes = book.revert(NEW_COUNTRY, 1, AUTHOR, can_promote=False)
    stored = book.store.find("rules", NEW_COUNTRY).body
    assert stored["fields"] == ["client.geographicalContext.country"]
    assert stored["status"] == "staging", (
        "a caller without rules:promote reverted `fields` of an active first-seen rule "
        "and the rule is still %r; notes=%r" % (stored["status"], notes))
