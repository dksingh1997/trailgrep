"""The packs added after the first five: NIST SP 800-53, NIST CSF 2.0 and CIS Kubernetes.

Checked here with the real loader and the real rule files:

- the packs load, their control ids are unique and of the framework's kind, every control
  has evidence, every query parses, and no description is long enough to be pasted text;
- every `rule_tags` and `rule_ids` glob matches an enabled shipped rule. The shipped rule
  packs are installed with the rule pack installer, and the question is put to
  `platform.collect`, the code that answers it in a report, one glob at a time;
- evidence is built once per pack over synthetic events that went through the source
  mappings, and no item fails.

The evidence is built on the server app over the in-memory engine, as
`test_compliance_routes` does for the audit trail items. Those items read `_index=_audit`,
which `FakeApp` does not have, so on it they can only end in `error`. No socket is opened.

A fourth pack, for the CIS GitHub Benchmark, was counted and not written. The counts behind
that, and behind shipping the Kubernetes one, are pinned at the end of this file, so that
the decision is looked at again when rules are added.
"""

import copy
import io
import os
import re
import warnings

import pytest
import yaml

from trailgrep.auth import Principal
from trailgrep.compliance import packs, platform
from trailgrep.compliance.evidence import build
from trailgrep.query import parse
from trailgrep.rulepacks import packs as rulepacks
from trailgrep.rulepacks.check import rule_files
from trailgrep.sources import get_source, source_records
from test_compliance_evidence import END, NOW, START, item, request
from test_compliance_packs import FOLDER, ROOT, SHIPPED, VERDICTS

RULES = os.path.join(ROOT, "rules")
NEW = ("nist-800-53", "nist-csf", "cis-kubernetes")
#: What the loader counts in each: controls, evidence items, query items, platform items.
FIGURES = {"nist-800-53": (31, 100, 53, 47), "nist-csf": (23, 81, 46, 35),
           "cis-kubernetes": (21, 43, 23, 20)}
FAMILIES = {"AC", "AU", "CM", "IA", "IR", "SI", "SC"}
_CONTROL = re.compile(r"^([A-Z]{2})-[1-9][0-9]?(\([1-9][0-9]?\))?$")           # AC-6(9)
_SUBCATEGORY = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-[0-9]{2}$")        # PR.AA-01
#: Words that say a control is met, on top of the ones no file in the folder may hold.
_MET = re.compile(r"\b(compliance|compl(y|ies|ied)|meets?|met|satisf\w*|conforms?|"
                  r"conformance)\b", re.I)
_IDENTIFIER = re.compile(r"\b[0-9]{12}\b|\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b|@")
#: The globs that take in a whole rule pack, or more than a third of all rules, and the
#: one control each belongs to. Anything else that wide would be padding.
WIDE = {("nist-800-53", "SI-4", "attack.*"),        # monitoring: every rule is the evidence
        ("nist-csf", "DE.AE-02", "attack.*"),       # analysis of events: the same
        ("nist-csf", "DE.AE-03", "correlation.*"),  # the rules that combine several alerts
        ("nist-csf", "DE.AE-03", "cross.*")}        # the rules that read several sources
WHEN = "2026-12-20T10:00:00.000Z"
AUDIT_TRAIL = [
    {"_time": "2026-12-20T09:00:00.000Z", "_type": "trailgrep:audit", "action": "rule_pack.install",
     "actor": {"id": "usr_1", "name": "ana"}, "outcome": "success",
     "target": {"kind": "rule_packs", "id": "kubernetes", "name": "Kubernetes"}},
    {"_time": "2026-12-20T09:10:00.000Z", "_type": "trailgrep:audit", "action": "role.update",
     "actor": {"id": "usr_1", "name": "ana"}, "outcome": "success",
     "target": {"kind": "roles", "name": "auditor"}, "changed": ["permissions"]}]


def new_packs():
    found = packs.load_packs(FOLDER)
    return [(name, found[name]) for name in NEW]


def controls():
    return [(name, control) for name, pack in new_packs() for control in pack["controls"]]


def globs():
    """Every glob of the three packs: (pack id, control id, `rule_tags` or `rule_ids`, glob)."""
    return [(name, control["id"], key, glob) for name, control in controls()
            for key in ("rule_tags", "rule_ids") for glob in control[key]]


def text_of(name):
    with io.open(os.path.join(FOLDER, "pack.%s.yaml" % name), encoding="utf-8") as handle:
        return handle.read()


# -- synthetic events, shaped by the source mappings --------------------------------------

def stored(kind, records):
    """Raw records of one source type the way ingest stores them: the source's own fields,
    with `ecs` filled by its mapping."""
    source = get_source(kind)
    rows = []
    for record in source_records(source, copy.deepcopy(list(records))):
        row = dict(record)
        ecs = source.normalize(row)
        if ecs:
            row["ecs"] = ecs
        row["_type"] = kind
        row["_time"] = WHEN
        rows.append(row)
    return rows


def sample(kind, index, **changes):
    """A sample event of the source catalog (synthetic already) with some fields changed."""
    raw = copy.deepcopy(get_source(kind).samples[index])
    raw.update(changes)
    return raw


def audit(verb, resource, name=None, namespace=None, subresource=None,
          user="alice@example.com", groups=("system:authenticated",), body=None,
          acting_as=None):
    """One Kubernetes audit event. With a `body` it is at the level that records it."""
    ref = {"resource": resource}
    for key, value in (("name", name), ("namespace", namespace), ("subresource", subresource)):
        if value:
            ref[key] = value
    raw = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "stage": "ResponseComplete",
           "level": "Metadata" if body is None else "Request", "verb": verb,
           "user": {"username": user, "groups": list(groups)},
           "sourceIPs": ["198.51.100.24"], "userAgent": "kubectl/v1.31.2", "objectRef": ref,
           "responseStatus": {"code": 200}}
    if body is not None:
        raw["requestObject"] = body
    if acting_as:
        raw["impersonatedUser"] = {"username": acting_as}
    return raw


def events():
    rows = stored("aws:cloudtrail", [
        sample("aws:cloudtrail", 0, eventName=name, eventSource=provider)
        for name, provider in (("UpdateAccountPasswordPolicy", "iam.amazonaws.com"),
                               ("DeleteSAMLProvider", "iam.amazonaws.com"),
                               ("StartSession", "ssm.amazonaws.com"),
                               ("UpdateFunctionCode20150331v2", "lambda.amazonaws.com"),
                               ("DisableEbsEncryptionByDefault", "ec2.amazonaws.com"),
                               ("CreateSnapshot", "ec2.amazonaws.com"),
                               ("StartRestoreJob", "backup.amazonaws.com"))])
    rows += stored("okta:system", [sample("okta:system", 2, eventType=name) for name in (
        "user.account.lock", "user.account.report_suspicious_activity_by_enduser",
        "user.session.impersonation.grant")])
    rows += stored("github:audit", [sample("github:audit", 0, action=name) for name in (
        "protected_branch.destroy", "repository_secret_scanning.disable")])
    for kind, index in (("sentinelone:threats", 0), ("crowdstrike:events", 2),
                        ("windows:defender", 0), ("wazuh:alerts", 2)):
        rows += stored(kind, [get_source(kind).samples[index]])
    rows += stored("aws:vpcflow", get_source("aws:vpcflow").samples)
    pod = {"spec": {"hostNetwork": True, "hostPID": True, "hostIPC": True,
                    "containers": [{"name": "debug", "securityContext": {
                        "privileged": True, "capabilities": {"add": ["SYS_ADMIN"]}}}],
                    "volumes": [{"name": "host", "hostPath": {"path": "/etc"}}]}}
    rows += stored("k8s:audit", [
        audit("create", "pods", "debug", "payments", body=pod),
        audit("create", "pods", "api", "payments", subresource="exec",
              user="system:serviceaccount:ci:default"),
        audit("get", "secrets", "db", "payments", user="kubernetes-admin",
              groups=("system:masters", "system:authenticated")),
        audit("patch", "namespaces", "payments", body={"metadata": {"labels": {
            "pod-security.kubernetes.io/enforce": "privileged"}}}),
        audit("create", "clusterrolebindings", "ops-admin", body={
            "roleRef": {"name": "cluster-admin"},
            "subjects": [{"kind": "User", "name": "mallory@example.com"}]}),
        audit("create", "clusterroles", "everything", body={"rules": [{
            "verbs": ["*", "escalate"], "resources": ["*"], "apiGroups": ["*"]}]}),
        audit("get", "pods", "api", "payments", acting_as="bob@example.com"),
        audit("get", "nodes", "node-1", subresource="proxy"),
        audit("update", "certificatesigningrequests", "csr-1", subresource="approval"),
        audit("create", "serviceaccounts", "builder", "ci", subresource="token"),
        audit("create", "persistentvolumes", "host-disk"),
        audit("delete", "validatingwebhookconfigurations", "policy-check"),
        audit("delete", "networkpolicies", "deny-all", "payments")])
    return rows


class Shipped(object):
    """The shipped rules as the store returned them, standing where the app does when
    `platform` asks which enabled rules match a control. They are read from the store
    once, so asking about one glob does not read every rule again."""

    def __init__(self, records):
        self.store = self
        self.records = list(records)

    def list_all(self, kind):
        assert kind == "rules"
        return self.records

    def matching(self, key, glob):
        """The ids of the enabled rules a control with only this glob is linked to."""
        table = platform.collect(self, None, "rule_coverage", {key: [glob]}, START, END)
        return [row[0] for row in table["rows"]]

    def of_pack(self, name):
        return {record.id for record in self.records if record.body.get("pack") == name}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    """`(rules, evidence)`: every shipped rule, enabled, and the evidence of each new pack
    for the period, built by the system account."""
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path_factory.mktemp("nist-packs"))}, engine=FakeEngine(),
              clock=lambda: NOW, env={}, service_modules=[], route_modules=[],
              log=lambda message: None)
    try:
        app.engine.add("main", events())
        app.engine.add("audit", AUDIT_TRAIL)
        for meta in rulepacks.list_packs(RULES):
            done = rulepacks.install_pack(app.store, meta["id"], status="active", root=RULES,
                                          now=NOW)
            assert done["errors"] == [], (meta["id"], done["errors"][:1])
        system = request(app, access=app.access.context(Principal.system()))
        evidence = {name: build(app, system, pack, START, END) for name, pack in new_packs()}
        yield Shipped(app.store.list_all("rules")), evidence
    finally:
        app.close()


# -- the packs as the loader reads them ---------------------------------------------------

def test_the_new_packs_load_and_nothing_in_the_folder_is_refused():
    assert packs.invalid_packs(FOLDER) == []
    for name, pack in new_packs():
        assert name in SHIPPED and pack["id"] == name
        brief = packs.brief(pack)
        assert brief["status"] == "ok" and brief["reason"] is None
        assert tuple(brief[key] for key in ("controls", "evidence_items", "query_items",
                                            "platform_items")) == FIGURES[name], name
    found = dict(new_packs())
    assert found["nist-800-53"]["framework"] == "NIST SP 800-53 Rev. 5"
    assert found["nist-csf"]["framework"] == "NIST Cybersecurity Framework (CSF) 2.0"
    assert (found["cis-kubernetes"]["framework"], found["cis-kubernetes"]["version"]) == (
        "CIS Kubernetes Benchmark", "1.9.0")


def test_control_ids_are_unique_and_of_the_frameworks_kind():
    for name, pack in new_packs():
        # the file itself, before the loader looked at it
        ids = [str(control["id"]) for control in yaml.safe_load(text_of(name))["controls"]]
        assert len(ids) == len(set(ids)), (name, sorted(i for i in ids if ids.count(i) > 1))
        assert ids == [control["id"] for control in pack["controls"]]
    found = dict(new_packs())
    ids = [control["id"] for control in found["nist-800-53"]["controls"]]
    assert [name for name in ids if not _CONTROL.match(name)] == []
    assert {name[:2] for name in ids} == FAMILIES              # these seven and no other
    ids = [control["id"] for control in found["nist-csf"]["controls"]]
    assert [name for name in ids if not _SUBCATEGORY.match(name)] == []
    assert {name[:2] for name in ids} == {"PR", "DE", "RS", "RC"}
    ids = [control["id"] for control in found["cis-kubernetes"]["controls"]]
    assert set(ids) <= set(AUDIT_LOG_CONTROLS)


def test_every_control_has_evidence_and_every_query_parses():
    for name, control in controls():
        where = (name, control["id"])
        assert control["evidence"], where
        for entry in control["evidence"]:
            if entry["type"] != "query":
                assert entry["source"] in packs.PLATFORM_SOURCES, where
                continue
            assert parse(entry["query"]).stages, where + (entry["id"],)
            assert "ecs." in entry["query"] and "_index" not in entry["query"], where
            assert all(get_source(kind) is not None for kind in entry["sources"]), where
        # a control that names rules also shows which of them are enabled, and only then
        names_rules = bool(control["rule_tags"] or control["rule_ids"])
        shows_rules = any(entry["source"] == "rule_coverage" for entry in control["evidence"])
        assert names_rules == shows_rules, where


def test_no_description_is_long_enough_to_be_pasted_standard_text():
    for name, control in controls():
        assert 40 <= len(control["description"]) <= 600, (name, control["id"])
        assert len(control["title"]) <= 80, (name, control["id"])


def test_the_new_packs_collect_evidence_and_never_give_a_verdict():
    for name in NEW:
        text = text_of(name)
        for words in (VERDICTS, _MET):
            assert not words.search(text), (name, words.search(text).group(0))
        # a pack names event types and fields, never an account, an address or a mailbox
        assert not _IDENTIFIER.search(text), (name, _IDENTIFIER.search(text).group(0))
    # the shared items a pack uses are not in its file: their words are read as loaded
    for name, control in controls():
        for entry in control["evidence"]:
            said = "%s %s" % (entry["title"], entry["why"])
            for words in (VERDICTS, _MET, _IDENTIFIER):
                assert not words.search(said), (name, control["id"], entry["id"])


def test_each_summary_says_what_the_pack_leaves_out():
    found = dict(new_packs())
    nist = found["nist-800-53"]["summary"]
    assert "Left out: every other family" in nist and "(the -1 controls)" in nist
    csf = found["nist-csf"]
    for left_out in ("all of Govern (GV:", "all of Identify (ID:", "(PR.AT)", "(RS.CO)",
                     "(RS.MI)", "(RC.CO)"):
        assert left_out in csf["summary"], left_out
    assert [control["id"] for control in csf["controls"]
            if control["id"][:5] in ("PR.AT", "RS.CO", "RS.MI", "RC.CO")] == []
    cis = found["cis-kubernetes"]
    assert "%d of about 130 controls. NOT covered:" % len(cis["controls"]) in cis["summary"]
    for left_out in ("section 1", "section 2", "section 4", "(3.1)", "(5.4)", "(5.5)", "(5.7)",
                     "5.1.4, 5.1.6, 5.2.6 to 5.2.8, 5.2.10, 5.2.11, 5.2.13 and 5.3.1"):
        assert left_out in cis["summary"], left_out


# -- the rules the controls name ----------------------------------------------------------

def test_every_rule_glob_matches_an_enabled_shipped_rule(site):
    rules, _ = site
    assert len(rules.records) == len(rule_files([RULES]))       # every rule file is in
    checked = globs()
    assert len(checked) > 100
    for name, control_id, key, glob in checked:
        assert rules.matching(key, glob), (name, control_id, glob)


def test_only_the_named_globs_are_wide(site):
    rules, _ = site
    whole = [rules.of_pack(meta["id"]) for meta in rulepacks.list_packs(RULES)]
    wide = set()
    for name, control_id, key, glob in globs():
        matched = set(rules.matching(key, glob))
        if len(matched) * 3 > len(rules.records) or (
                key == "rule_ids" and any(pack <= matched for pack in whole)):
            wide.add((name, control_id, glob))
    assert wide == WIDE


# -- evidence, built once per pack --------------------------------------------------------

def test_evidence_is_built_for_each_new_pack_and_no_item_fails(site):
    _, evidence = site
    earlier = {entry["id"] for name, pack in packs.load_packs(FOLDER).items() if name not in NEW
               for control in pack["controls"] for entry in control["evidence"]}
    fresh = set()
    for name in NEW:
        built = evidence[name]
        summary = built["summary"]
        assert built["pack"]["id"] == name and built["collected_by"] == "system"
        assert (summary["controls"], summary["items"]) == FIGURES[name][:2], name
        assert summary["error"] == 0 and summary["not_collected"] == 0, name
        assert "not a statement that your organization meets any control" in built["statement"]
        for control in built["controls"]:
            for entry in control["items"]:
                where = (name, control["id"], entry["id"], entry["note"])
                if entry["source"] == "rule_changes":
                    # Installing the rules wrote audit events that nothing indexes in
                    # this site, so the table of rule changes says that it lacks them.
                    assert entry["status"] == "partial", where
                    assert "still wait to be indexed" in entry["note"], where
                    continue
                assert entry["status"] in ("collected", "empty"), where
                if entry["source"] == "rule_coverage" or entry["id"] not in earlier:
                    # Every rule is enabled, and the events hold what each item that came
                    # with these packs looks for, in the fields the source mappings fill.
                    assert entry["status"] == "collected", where
                    fresh.add(entry["id"])
    assert len(fresh) == 40 and fresh >= {"rule-coverage", "record-content", "restores",
                                          "k8s-rbac-changes", "network-policy-changes"}


def test_the_new_items_show_what_their_titles_say(site):
    _, evidence = site
    nist, csf, cis = (evidence[name] for name in NEW)
    content = item(nist, "AU-3", "record-content")
    assert content["columns"] == ["_type", "events", "with_identity", "with_source_address",
                                  "with_outcome", "with_object"]
    assert content["coverage"] == "unspecified"                  # it reads every source
    by_type = {row[0]: row[1:] for row in content["rows"]}
    assert by_type["k8s:audit"] == [13, 13, 13, 13, 13]
    assert by_type["wazuh:alerts"] == [1, 0, 0, 0, 1]            # a changed file names nobody
    assert sorted(row[:4] for row in item(nist, "AC-17", "remote-sessions")["rows"]) == [
        ["aws:cloudtrail", "StartSession", "alice", "success"],
        ["k8s:audit", "create", "system:serviceaccount:ci:default", "success"]]
    assert sorted(row[0] for row in item(nist, "SI-3", "malware-detections")["rows"]) == [
        "crowdstrike:events", "sentinelone:threats", "windows:defender"]
    assert item(nist, "AU-6", "rule-changes")["rows"][0][1:4] == [
        "ana", "rule_pack.install", "kubernetes"]
    assert [row[0] for row in item(nist, "IR-6", "rule-coverage")["rows"]] == [
        "email.sublime.user-reported-phish",
        "google-workspace.alert-phishing-reported-by-several-users",
        "okta.user-reported-suspicious-activity"]
    assert item(csf, "DE.CM-06", "third-party-access")["rows"][0][:4] == [
        "okta:system", "user.session.impersonation.grant", "admin@example.com", 1]
    assert item(cis, "5.1.1", "cluster-admin-bindings")["rows"] == [[
        "2026-12-20T10:00:00Z", "alice@example.com", "create", "ops-admin",
        "mallory@example.com", "success"]]
    assert item(cis, "5.2.1", "pod-security-changes")["rows"][0][2:6] == [
        "patch", "namespaces", "payments", "privileged"]
    for control_id, name in (("5.2.2", "privileged-workloads"), ("5.2.3", "host-pid-workloads"),
                             ("5.2.4", "host-ipc-workloads"), ("5.2.5", "host-network-workloads"),
                             ("5.2.9", "added-capabilities"), ("5.2.12", "host-path-workloads")):
        assert item(cis, control_id, name)["rows"] == [[
            "alice@example.com", "pods", "payments", 1, 1, "2026-12-20T10:00:00Z"]], name
    assert item(cis, "5.1.7", "system-masters-use")["rows"][0][:2] == ["kubernetes-admin", 1]
    assert item(cis, "5.1.5", "default-service-account-use")["rows"][0][0] == \
        "system:serviceaccount:ci:default"
    assert item(cis, "5.1.8", "impersonated-requests")["rows"][0][:2] == [
        "alice@example.com", "bob@example.com"]


# -- the counts behind shipping one CIS pack and not the other ----------------------------

#: The controls of CIS Kubernetes 1.9.0 that the API server audit log could speak to: audit
#: logging (3.2), access rules and service accounts (5.1), pod security (5.2), network
#: policies (5.3) and secrets (5.4). The rest of the benchmark, about a hundred controls,
#: is settings on control plane and worker nodes, which no audit log shows.
AUDIT_LOG_CONTROLS = (["3.2.1", "3.2.2"] + ["5.1.%d" % number for number in range(1, 14)]
                      + ["5.2.%d" % number for number in range(1, 14)]
                      + ["5.3.1", "5.3.2", "5.4.1", "5.4.2"])

#: The shipped GitHub rules (without the `github.` of their ids) by the part of the CIS
#: GitHub Benchmark 1.0.0 they relate to. The benchmark has five sections; as we recall
#: it, about 55 controls on source code and about 70 on the other four. Those sizes are
#: from memory, so they are not pinned; the rules are.
GITHUB_RULES = {
    "1.1 code changes": (
        "branch-protection-overridden", "branch-protection-removed",
        "branch-protection-removed-then-restored", "branch-protection-weakened",
        "repository-ruleset-removed"),
    "1.2 repository management": (
        "mass-repository-deletion", "pages-site-made-public", "repository-made-public",
        "repository-transferred"),
    "1.3 contribution access": (
        "enterprise-owner-added", "ip-allow-list-disabled", "ip-allow-list-entry-added",
        "mass-member-removal", "organization-owner-granted", "outside-collaborator-added",
        "removed-member-still-active", "repository-admin-granted",
        "ssh-certificate-authority-added", "sso-disabled", "sso-recovery-code-used",
        "sso-recovery-codes-accessed", "sso-settings-changed",
        "two-factor-requirement-disabled"),
    "1.4 third-party access": (
        "github-app-installed", "oauth-app-access-approved", "oauth-app-restrictions-disabled",
        "webhook-created"),
    "1.5 code risks": (
        "code-security-features-disabled", "push-protection-bypassed",
        "push-protection-disabled", "secret-scanning-disabled"),
    "2 build pipelines": (
        "fork-pull-request-workflow-policy-changed", "self-hosted-runner-registered",
        "workflow-run-then-log-deletion", "workflow-token-permissions-changed"),
    "3 dependencies": (),
    "4 artifacts": (),
    "5 deployment": ("environment-protection-removed",),
    "not in the benchmark": (
        "activity-from-new-country", "audit-log-exported", "audit-log-streaming-stopped",
        "bulk-archive-download", "bulk-repository-clone", "copilot-content-exclusion-changed",
        "copilot-policy-changed", "deploy-key-added",
        "interactive-activity-from-three-countries", "mcp-registry-allowlist-changed",
        "programmatic-access-first-used", "source-ip-disclosure-disabled",
        "token-policy-relaxed", "token-used-from-two-countries"),
}


def test_cis_kubernetes_covers_more_than_half_of_what_an_audit_log_can_show(site):
    rules, _ = site
    pack = dict(new_packs())["cis-kubernetes"]
    shipped = {control["id"] for control in pack["controls"]}
    assert len(AUDIT_LOG_CONTROLS) == 32
    assert set(AUDIT_LOG_CONTROLS) - shipped == {
        "5.1.4", "5.1.6", "5.2.6", "5.2.7", "5.2.8", "5.2.10", "5.2.11", "5.2.13", "5.3.1",
        "5.4.1", "5.4.2"}
    kubernetes = rules.of_pack("kubernetes")
    sections, related = {}, set()
    for control in pack["controls"]:
        matched = {rule for key in ("rule_tags", "rule_ids") for glob in control[key]
                   for rule in rules.matching(key, glob)}
        asks = any(entry["type"] == "query" for entry in control["evidence"])
        section = sections.setdefault(control["id"].rsplit(".", 1)[0], [0, 0, set()])
        section[0] += 1
        section[1] += 1 if matched and asks else 0
        section[2] |= matched & kubernetes
        related |= matched
    # Per section: the controls in the pack, and how many had a rule and a query when
    # the pack was written. Rules belong to other folders and more are added over time,
    # which can only raise the second figure, so it is checked as "at least".
    assert {name: found[0] for name, found in sections.items()} == {
        "3.2": 2, "5.1": 11, "5.2": 7, "5.3": 1}
    for name, least in (("3.2", 2), ("5.1", 9), ("5.2", 7), ("5.3", 1)):
        assert least <= sections[name][1] <= sections[name][0], name
    covered = sum(found[1] for found in sections.values())
    assert covered >= 19 and covered * 2 > len(AUDIT_LOG_CONTROLS)          # 19 of 32
    # The Kubernetes rules behind them, per section: 26 of the 57 rules at that time.
    assert all(len(found[2]) >= least for found, least in (
        (sections["3.2"], 1), (sections["5.1"], 16), (sections["5.2"], 8),
        (sections["5.3"], 1)))
    assert len(related & kubernetes) >= 26
    assert related - kubernetes >= {
        "aws.eks.cluster-admin-access-granted", "aws.eks.control-plane-logging-disabled",
        "correlation.kubernetes.pod-security-weakened-then-privileged-workload"}


def test_cis_github_is_not_shipped_and_these_are_the_counts_behind_that():
    assert not os.path.exists(os.path.join(FOLDER, "pack.cis-github.yaml"))
    assert "cis-github" not in packs.pack_ids(FOLDER)
    shipped = set(doc["id"] for doc in rulepacks.load_pack("github", RULES)["rules"])
    placed = ["github.%s" % name for names in GITHUB_RULES.values() for name in names]
    assert len(placed) == len(set(placed)) == 50                # each rule in one place
    # The count as it was when the pack was left out: 31 rules for source code, and 5
    # for build pipelines, dependencies, artifacts and deployment together, which are
    # more than half of the benchmark; two of those sections have no rule at all.
    by_section = {}
    for area, names in GITHUB_RULES.items():
        if area[0].isdigit():
            by_section[area[0]] = by_section.get(area[0], 0) + len(names)
    assert by_section == {"1": 31, "2": 4, "3": 0, "4": 0, "5": 1}
    # The GitHub rules are not ours and change. That must not fail this test, so a rule
    # added or removed since the count is said as a warning: place it in GITHUB_RULES and
    # look again at whether a CIS GitHub pack has enough behind it.
    changed = sorted(shipped ^ set(placed))
    if changed:
        warnings.warn("GitHub rules changed since the CIS GitHub count was made; count "
                      "again: %s" % ", ".join(changed))
