"""Rule sync (safe archive reading, all or nothing), coverage and the noisy-rule report."""

import io
import os
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (BULK_READ_RULE, CORRELATION_RULE, SPEC_RULE, T0, bulk_rule,  # noqa: E402
                             correlation_rule, key_event, read_event, spec_rule)

from trailgrep.detect import (DetectionStore, Evaluator, SyncError, coverage, noise_report,  # noqa: E402
                           read_archive, sync_rules)
from trailgrep.detect.rules import validate_rule  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"
CORR_RULE = "aws.correlation.new-key-then-data-access"

BAD_RULE = """
id: aws.bad-rule
name: Broken
severity: urgent
query: "_type=aws:cloudtrail | nosuchstage"
"""

REPO = {
    "rules/aws/iam-key.yaml": SPEC_RULE,
    "rules/aws/bulk-read.yml": BULK_READ_RULE,
    "rules/aws/correlation.yaml": CORRELATION_RULE,
    "rules/README.md": "# rules\n",
    "rules/aws/pack.yaml": "id: aws\nversion: 1\n",
    "rules/_drafts/later.yaml": "not: a rule\n",
    ".github/workflows/ci.yml": "on: push\n",
    "mkdocs.yml": "site_name: x\n",
}


def make_zip(files, prefix=""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in files.items():
            archive.writestr(prefix + name, text)
    return buffer.getvalue()


def make_tar(files, prefix="", mode="w:gz", extra=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, text in files.items():
            data = text.encode("utf-8") if isinstance(text, str) else text
            info = tarfile.TarInfo(prefix + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for info in extra:
            archive.addfile(info)
    return buffer.getvalue()


@pytest.fixture
def store():
    from trailgrep.store import Store
    return Store(":memory:", secret_key="test-secret-key-for-detect-0001")


# --------------------------------------------------------------------------- reading


@pytest.mark.parametrize("build", [
    lambda: make_zip(REPO),
    lambda: make_zip(REPO, prefix="detections-main/"),
    lambda: make_tar(REPO),
    lambda: make_tar(REPO, prefix="detections-main/", mode="w"),
    lambda: make_tar(REPO, mode="w:bz2"),
], ids=["zip", "zip with a top folder", "tar.gz", "plain tar with a top folder", "tar.bz2"])
def test_read_archive_finds_the_rule_files(build):
    files = read_archive(build())
    assert sorted(path.split("rules/", 1)[1] for path in files) == [
        "aws/bulk-read.yml", "aws/correlation.yaml", "aws/iam-key.yaml"]
    assert all(isinstance(data, bytes) for data in files.values())


def test_without_a_rules_folder_every_rule_file_is_read():
    files = read_archive(make_zip({"aws/key.yaml": SPEC_RULE, "notes.txt": "x",
                                   ".hidden/x.yaml": "a: 1"}))
    assert list(files) == ["aws/key.yaml"]


@pytest.mark.parametrize("name", [
    "/etc/cron.d/rule.yaml", "../outside.yaml", "rules/../../outside.yaml",
    "rules/a/../../../x.yaml", "C:/rules/x.yaml", "rules\\x.yaml", "rules/x\n.yaml"])
def test_unsafe_member_names_refuse_the_whole_archive(name):
    for data in (make_zip({"rules/ok.yaml": SPEC_RULE, name: SPEC_RULE}),
                 make_tar({"rules/ok.yaml": SPEC_RULE, name: SPEC_RULE})):
        with pytest.raises(SyncError) as caught:
            read_archive(data)
        assert caught.value.code == "unsafe_archive"


def test_links_and_special_files_are_refused():
    link = tarfile.TarInfo("rules/link.yaml")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/hosts"
    hard = tarfile.TarInfo("rules/hard.yaml")
    hard.type = tarfile.LNKTYPE
    hard.linkname = "rules/ok.yaml"
    fifo = tarfile.TarInfo("rules/pipe.yaml")
    fifo.type = tarfile.FIFOTYPE
    for info in (link, hard, fifo):
        with pytest.raises(SyncError) as caught:
            read_archive(make_tar({"rules/ok.yaml": SPEC_RULE}, extra=[info]))
        assert caught.value.code == "unsafe_archive"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("rules/link.yaml")
        info.external_attr = (0o120777 << 16)
        archive.writestr(info, "/etc/hosts")
    with pytest.raises(SyncError) as caught:
        read_archive(buffer.getvalue())
    assert caught.value.code == "unsafe_archive"


def test_size_limits():
    big = "# " + "x" * 5000 + "\n" + SPEC_RULE
    with pytest.raises(SyncError) as caught:
        read_archive(make_zip({"rules/big.yaml": big}), max_file_bytes=1000)
    assert caught.value.code == "too_large" and "rules/big.yaml" in str(caught.value)
    many = {"rules/r%02d.yaml" % n: SPEC_RULE for n in range(10)}
    with pytest.raises(SyncError) as caught:
        read_archive(make_tar(many), max_total_bytes=3000)
    assert caught.value.code == "too_large"
    with pytest.raises(SyncError) as caught:
        read_archive(make_zip(many), max_members=5)
    assert caught.value.code == "too_large"
    with pytest.raises(SyncError) as caught:
        read_archive(make_zip(many), max_archive_bytes=100)
    assert caught.value.code == "too_large"
    # A highly compressed member is measured as it is read, not by its header.
    bomb = make_zip({"rules/bomb.yaml": "#" + " " * 3000000})
    assert len(bomb) < 20000
    with pytest.raises(SyncError) as caught:
        read_archive(bomb)
    assert caught.value.code == "too_large"
    # A large file that is not a rule file is never read.
    assert list(read_archive(make_zip({"rules/ok.yaml": SPEC_RULE,
                                       "rules/data.bin": "0" * 3000000}))) == ["rules/ok.yaml"]


@pytest.mark.parametrize("data", [b"", b"this is not an archive", b"PK\x03\x04 broken", None])
def test_things_that_are_not_archives(data):
    with pytest.raises(SyncError) as caught:
        read_archive(data)
    assert caught.value.code == "bad_archive"


# --------------------------------------------------------------------------- applying


def test_sync_creates_updates_and_prunes(store):
    report = sync_rules(store, make_zip(REPO), actor="alice")
    assert report["applied"] and report["files"] == 3 and report["rules"] == 3
    assert sorted(report["created"]) == sorted([KEY_RULE, READ_RULE, CORR_RULE])
    assert report["updated"] == [] and report["deleted"] == [] and report["tests"]["failed"] == 0
    assert report["tests"]["passed"] == 7
    stored = store.get("rules", KEY_RULE)
    assert stored.body["managed_by"] == "sync" and stored.body["sync_path"].endswith("iam-key.yaml")
    assert stored.body["status"] == "active" and stored.body["window"] == "5m"
    assert validate_rule(stored.body).to_dict() == spec_rule().to_dict()

    # A rule made by hand, and a second sync that changes one rule and drops another.
    store.create("rules", validate_rule({"id": "local.by-hand", "name": "Mine", "severity": "low",
                                         "query": "_type=a:b"}).to_dict(), id="local.by-hand")
    changed = dict(REPO)
    changed["rules/aws/iam-key.yaml"] = SPEC_RULE.replace("severity: high", "severity: critical")
    del changed["rules/aws/correlation.yaml"]
    report = sync_rules(store, make_tar(changed), actor="alice")
    assert report["updated"] == [KEY_RULE] and report["unchanged"] == [READ_RULE]
    assert report["deleted"] == [CORR_RULE] and report["created"] == []
    assert store.get("rules", KEY_RULE).body["severity"] == "critical"
    assert not store.exists("rules", CORR_RULE)
    assert store.exists("rules", "local.by-hand")           # never pruned
    # The same archive again changes nothing.
    report = sync_rules(store, make_tar(changed))
    assert report["created"] == report["updated"] == report["deleted"] == []
    # prune=False keeps what an earlier sync made.
    only_one = {"rules/aws/iam-key.yaml": SPEC_RULE}
    report = sync_rules(store, make_zip(only_one), prune=False)
    assert report["deleted"] == [] and store.exists("rules", READ_RULE)


def test_one_bad_rule_refuses_the_whole_sync(store):
    sync_rules(store, make_zip({"rules/aws/iam-key.yaml": SPEC_RULE}))
    before = sorted((record.id, record.version) for record in store.list_all("rules"))
    files = dict(REPO)
    files["rules/aws/iam-key.yaml"] = SPEC_RULE.replace("severity: high", "severity: critical")
    files["rules/aws/broken.yaml"] = BAD_RULE
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip(files))
    error = caught.value
    assert error.code == "invalid_rules"
    assert {(p["file"], p["field"]) for p in error.problems} == {
        ("rules/aws/broken.yaml", "severity"), ("rules/aws/broken.yaml", "query")}
    assert error.to_dict()["problem_count"] == 2
    # Nothing changed: not the good new rules, not the changed one.
    assert sorted((record.id, record.version) for record in store.list_all("rules")) == before
    assert store.get("rules", KEY_RULE).body["severity"] == "high"


def test_other_reasons_to_refuse(store):
    twice = {"rules/a.yaml": SPEC_RULE, "rules/b.yaml": SPEC_RULE}
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip(twice))
    assert caught.value.problems[0]["field"] == "id"
    with pytest.raises(SyncError) as caught:                 # the member rules are not there
        sync_rules(store, make_zip({"rules/c.yaml": CORRELATION_RULE}))
    assert "which is not in the archive" in caught.value.problems[0]["message"]
    failing = SPEC_RULE.replace("expect: {alerts: 1}", "expect: {alerts: 4}")
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip({"rules/a.yaml": failing}))
    assert caught.value.code == "tests_failed" and caught.value.problems[0]["field"] == "tests[0]"
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip({"README.md": "nothing here"}))
    assert caught.value.code == "no_rules"
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip({"rules/a.yaml": b"\xff\xfe\x00"}))
    assert caught.value.problems[0]["message"] == "is not UTF-8 text"
    with pytest.raises(SyncError) as caught:
        sync_rules(store, make_zip({"rules/a.yaml": "- a\n- list\n"}))
    assert caught.value.code == "invalid_rules"
    assert store.list_all("rules") == []
    # Failing tests can be let through on purpose.
    report = sync_rules(store, make_zip({"rules/a.yaml": failing}), run_tests=False)
    assert report["applied"] and report["created"] == [KEY_RULE]


def test_a_dry_run_changes_nothing(store):
    report = sync_rules(store, make_zip(REPO), dry_run=True)
    assert not report["applied"] and report["dry_run"] and len(report["created"]) == 3
    assert store.list_all("rules") == []


def test_a_store_failure_undoes_everything(store):
    class Failing(object):
        """The store, failing on the last write."""

        def __init__(self, real):
            self.real = real
            self.writes = 0

        def __getattr__(self, name):
            return getattr(self.real, name)

        def create(self, *args, **kwargs):
            self.writes += 1
            if self.writes == 3:
                raise RuntimeError("disk full")
            return self.real.create(*args, **kwargs)

    with pytest.raises(SyncError) as caught:
        sync_rules(Failing(store), make_zip(REPO))
    assert caught.value.code == "store_error" and "disk full" in str(caught.value)
    assert store.list_all("rules") == []


def test_pruning_a_rule_removes_its_exceptions(store):
    sync_rules(store, make_zip(REPO))
    store.create("rule_exceptions", {"rule_id": READ_RULE, "filter": "userIdentity.userName=bot",
                                     "reason": "backup job", "author": "alice"})
    files = {"rules/aws/iam-key.yaml": SPEC_RULE}
    report = sync_rules(store, make_zip(files))
    assert sorted(report["deleted"]) == sorted([READ_RULE, CORR_RULE])
    assert store.list_all("rule_exceptions") == []


# --------------------------------------------------------------------------- coverage


def test_coverage_lays_techniques_out_by_tactic():
    rules = [
        spec_rule(),                                              # persistence, T1098.001
        bulk_rule(),                                              # collection, T1530
        spec_rule(id="aws.iam.second", tags=["attack.persistence", "attack.privilege-escalation",
                                             "attack.t1098.001", "attack.t1078"]),
        spec_rule(id="aws.iam.staged", status="staging",
                  tags=["attack.exfiltration", "attack.t1567"]),
        spec_rule(id="aws.iam.paused", status="paused", tags=["attack.t1098.001"]),
        spec_rule(id="aws.iam.untagged", tags=["team.cloud"]),
        correlation_rule(),
    ]
    report = coverage(rules, source_types=["aws:cloudtrail", "okta:system"])
    summary = report["summary"]
    assert summary["rules"] == 7 and summary["active"] == 5 and summary["staging"] == 1
    assert summary["paused"] == 1 and summary["tagged_rules"] == 5
    assert summary["techniques_covered"] == 3 and summary["parent_techniques_covered"] == 3
    assert summary["techniques_listed"] == 4
    assert summary["tactics_covered"] == 3 and summary["tactics_total"] == 14
    assert [column["id"] for column in report["tactics"]][:3] == ["TA0043", "TA0042", "TA0001"]
    by_id = {column["slug"]: column for column in report["tactics"]}
    assert list(by_id)[:5] == ["reconnaissance", "resource-development", "initial-access",
                               "execution", "persistence"]
    persistence = by_id["persistence"]
    assert persistence["name"] == "Persistence" and persistence["covered"]
    assert [cell["id"] for cell in persistence["techniques"]] == ["T1078", "T1098.001"]
    cell = persistence["techniques"][1]
    assert cell["active"] == 2 and cell["covered"] and cell["parent"] == "T1098"
    assert cell["rules_active"] == 2 and cell["rules_staging"] == 0 and cell["sources_needed"] == []
    staged = by_id["exfiltration"]["techniques"][0]
    assert staged["rules_staging"] == 1 and not staged["covered"]
    assert report["connected_source_types"] == ["aws:cloudtrail", "okta:system"]
    assert coverage(rules, source_types=["okta:system"])["techniques"][0]["sources_needed"] == [
        "aws:cloudtrail"]
    assert [rule["id"] for rule in cell["rules"]] == [KEY_RULE, "aws.iam.second"]
    assert by_id["command-and-control"]["name"] == "Command and Control"
    assert by_id["exfiltration"]["covered"] is False and by_id["exfiltration"]["staging"] == 1
    assert by_id["unassigned"]["techniques"][0]["id"] == "T1098.001"         # the paused rule
    technique = {entry["id"]: entry for entry in report["techniques"]}["T1098.001"]
    assert technique["tactics"] == ["persistence", "privilege-escalation", "unassigned"]
    assert technique["active"] == 2 and technique["paused"] == 1
    gaps = report["gaps"]
    assert {gap["slug"] for gap in gaps["tactics"]} == {
        "reconnaissance", "resource-development", "initial-access", "execution",
        "defense-evasion", "credential-access", "discovery", "lateral-movement",
        "command-and-control", "exfiltration", "impact"}
    assert [gap["id"] for gap in gaps["techniques_without_active_rule"]] == ["T1567"]
    assert sorted(rule["id"] for rule in gaps["untagged_rules"]) == [CORR_RULE, "aws.iam.untagged"]
    assert gaps["source_types"] == ["okta:system"]
    assert gaps["unassigned_techniques"] == ["T1098.001"]
    assert {entry["type"]: entry["active"] for entry in report["source_types"]} == {
        "aws:cloudtrail": 4}


def test_coverage_of_no_rules():
    report = coverage([])
    assert report["summary"]["rules"] == 0 and len(report["gaps"]["tactics"]) == 14
    assert len(report["tactics"]) == 14 and "source_types" not in report["gaps"]


# --------------------------------------------------------------------------- noise


def test_noise_report_counts_alerts_and_verdicts_per_rule():
    store = DetectionStore()
    rules = [spec_rule(dedup="1m"), bulk_rule(dedup="1m")]
    evaluator = Evaluator(rules, store, None)
    for number in range(8):
        evaluator.observe(key_event(60 + number, actor="user%d" % number, _id="k%d" % number))
    for number in range(3):
        evaluator.observe(read_event(70 + number, key="k%d" % number, _id="r%d" % number))
    for offset in (120, 180):
        evaluator.tick(T0 + offset)
    key_alerts = store.all_alerts(rule_id=KEY_RULE)
    assert len(key_alerts) == 16
    for alert in key_alerts[:5]:
        store.update_alert(alert["id"], {"status": "closed", "verdict": "false_positive"}, "bob",
                           T0 + 600)
    store.update_alert(key_alerts[5]["id"], {"status": "closed", "verdict": "true_positive"},
                       "bob", T0 + 600)
    store.update_alert(key_alerts[6]["id"], {"status": "acknowledged"}, "bob", T0 + 600)

    report = noise_report(store, rules, start=T0, end=T0 + 86400)
    assert [row["rule_id"] for row in report["rules"]] == [KEY_RULE, READ_RULE]
    noisy = report["rules"][0]
    assert noisy["alerts"] == 16 and noisy["closed"] == 6 and noisy["acknowledged"] == 1
    assert noisy["open"] == 9 and noisy["false_positive"] == 5 and noisy["true_positive"] == 1
    assert noisy["judged"] == 6 and noisy["false_positive_rate"] == round(5 / 6.0, 4)
    assert noisy["alerts_per_day"] == 16.0 and noisy["groups"] == 8 and noisy["noisy"] is True
    assert noisy["rule_name"] == "IAM access key created for another user"
    quiet = report["rules"][1]
    assert quiet["alerts"] == 2 and quiet["false_positive_rate"] is None and not quiet["noisy"]
    assert report["totals"] == {"rules": 2, "alerts": 18, "suppressed": 0, "judged": 6,
                                "false_positive": 5, "false_positive_rate": round(5 / 6.0, 4),
                                "noisy_rules": 1}
    # Outside the range there is nothing; a rule that no longer exists is still listed.
    assert noise_report(store, rules, start=T0 + 86400, end=T0 + 2 * 86400)["rules"] == []
    gone = noise_report(store, [rules[1]], start=T0, end=T0 + 86400)
    assert gone["rules"][0]["status"] == "deleted" and gone["rules"][0]["alerts"] == 16
    assert len(noise_report(store, rules, limit=1)["rules"]) == 1


def test_noise_report_counts_suppressed_repeats():
    store = DetectionStore()
    evaluator = Evaluator([spec_rule()], store, None)             # dedup: 1h
    evaluator.observe(key_event(60))
    for offset in range(120, 420, 60):
        evaluator.tick(T0 + offset)
    report = noise_report(store, [spec_rule()], start=T0, end=T0 + 3600)
    assert report["rules"][0]["alerts"] == 1 and report["rules"][0]["suppressed"] == 4
