"""The recall and noise checks under `bench/recall`.

The first tests build a tiny technique folder and a tiny rule folder in `tmp_path`, so they
need no downloaded data. The ones on the real Stratus Red Team logs are skipped when
`bench/data/stratus` is not there. The web and first-seen cases are made by the harness.
"""

from __future__ import annotations

import gzip
import json
import os
import re

import pytest

from bench.recall import firstseen, noise, stratus, web
from bench.recall.replay import load_pack_rules, read_events, replay

ACCOUNT = "111122223333"

STOP_RULE = """id: test.cloudtrail.logging-stopped
name: Trail logging stopped
description: Logging of a trail was stopped.
severity: high
query: |
  _type=aws:cloudtrail eventSource=cloudtrail.amazonaws.com eventName=StopLogging not errorCode:*
window: 5m
every: 1m
group_by: [requestParameters.name]
dedup: 1h
"""

PASSWORD_RULE = """id: test.ec2.passwords-requested
name: Windows passwords requested for several instances
description: One principal asked for the password data of three or more instances.
severity: medium
query: |
  _type=aws:cloudtrail eventSource=ec2.amazonaws.com eventName=GetPasswordData
  | stats dc(requestParameters.instanceId) as instances by userIdentity.arn
  | where instances >= 3
window: 15m
every: 5m
group_by: [userIdentity.arn]
dedup: 6h
"""


def record(time, source, name, params, error=None):
    out = {"eventVersion": "1.09", "eventTime": time, "eventSource": source, "eventName": name,
           "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.80",
           "userAgent": "aws-cli/2.15.30",
           "userIdentity": {"type": "IAMUser", "principalId": "AIDAT6OVDPDQ54EXAMPLE",
                            "arn": "arn:aws:iam::%s:user/bob" % ACCOUNT, "accountId": ACCOUNT,
                            "userName": "bob"},
           "requestParameters": params, "responseElements": None,
           "eventID": "%s-%s" % (name, time), "eventType": "AwsApiCall",
           "recipientAccountId": ACCOUNT}
    if error:
        out["errorCode"] = error
    return out


def stop_logging(time="2026-12-20T11:58:00Z", trail="management-events"):
    return record(time, "cloudtrail.amazonaws.com", "StopLogging", {"name": trail})


def password(time, instance):
    return record(time, "ec2.amazonaws.com", "GetPasswordData", {"instanceId": instance})


@pytest.fixture()
def folders(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "logging-stopped.yaml").write_text(STOP_RULE)
    (rules / "passwords-requested.yaml").write_text(PASSWORD_RULE)
    data = tmp_path / "logs"
    data.mkdir()
    (data / "aws.test.stop-logging.json").write_text(json.dumps([stop_logging()]))
    (data / "aws.test.two-password-reads.json").write_text(json.dumps([
        password("2026-12-20T11:50:00Z", "i-0a1b2c3d4e5f60710"),
        password("2026-12-20T11:51:00Z", "i-0a1b2c3d4e5f60711"),
        password("2026-12-20T11:52:00Z", "i-0a1b2c3d4e5f60711")]))
    return str(data), str(rules)


def test_one_technique_is_caught_and_one_is_not(folders):
    data, rules = folders
    report = stratus.measure(data, rules)
    assert report["rule_problems"] == []
    assert (report["techniques"], report["detected"], report["recall"]) == (2, 1, 0.5)
    assert report["missed"] == ["aws.test.two-password-reads"]
    assert report["rules_fired"] == ["test.cloudtrail.logging-stopped"]

    hit = report["by_technique"]["aws.test.stop-logging"]
    assert hit["detected"] is True and hit["events"] == 1
    assert [rule["id"] for rule in hit["rules"]] == ["test.cloudtrail.logging-stopped"]
    assert hit["rules"][0]["detections"] == 1 and hit["rules"][0]["severity"] == "high"
    assert hit["nearest"] == []

    miss = report["by_technique"]["aws.test.two-password-reads"]
    assert miss["detected"] is False and miss["rules"] == []
    assert miss["event_names"] == {"GetPasswordData": 3}
    assert [near["rule"] for near in miss["nearest"]] == ["test.ec2.passwords-requested"]
    why = miss["nearest"][0]["why"]
    # the reason is mechanical: the filter passes, the threshold stage leaves nothing
    assert "3 event(s) pass the filter" in why and "instances >= 3" in why


def test_the_same_input_gives_the_same_report(folders):
    data, rules = folders
    assert stratus.measure(data, rules) == stratus.measure(data, rules)


def test_events_are_normalised_as_ingest_does(folders):
    data, _ = folders
    events = list(read_events(os.path.join(data, "aws.test.stop-logging.json")))
    assert len(events) == 1
    event = events[0]
    assert event["_type"] == "aws:cloudtrail"
    assert event["_time"] == "2026-12-20T11:58:00.000Z"
    assert event["ecs"]["event"]["action"] == "StopLogging"
    assert event["ecs"]["source"]["ip"] == "203.0.113.80"


def test_command_writes_json_and_markdown(folders, tmp_path, capsys):
    data, rules = folders
    out, page = str(tmp_path / "out" / "recall.json"), str(tmp_path / "out" / "recall.md")
    assert stratus.main(["--data", data, "--rules", rules, "--json", out,
                         "--markdown", page]) == 0
    printed = capsys.readouterr().out
    assert "1 of 2 techniques detected" in printed
    assert "aws.test.two-password-reads" in printed and "MISS" in printed
    with open(out) as handle:
        report = json.load(handle)
    for key in ("techniques", "detected", "recall", "by_technique", "rules_fired"):
        assert key in report
    assert report["detected"] == 1 and report["techniques"] == 2
    with open(page) as handle:
        text = handle.read()
    assert "| `aws.test.stop-logging` | 1 | yes | `test.cloudtrail.logging-stopped` |" in text
    assert "| `aws.test.two-password-reads` | 3 | no |" in text


def test_command_fails_when_there_is_nothing_to_measure(folders, tmp_path):
    _, rules = folders
    empty = tmp_path / "empty"
    empty.mkdir()
    assert stratus.main(["--data", str(empty), "--rules", rules,
                         "--json", str(tmp_path / "x.json"),
                         "--markdown", str(tmp_path / "x.md")]) == 2
    assert not (tmp_path / "x.json").exists()


def test_a_file_that_is_not_json_is_reported_and_the_rest_still_runs(folders):
    data, rules = folders
    with open(os.path.join(data, "aws.test.broken.json"), "w") as handle:
        handle.write("[{\"eventName\": ")
    report = stratus.measure(data, rules)
    assert report["techniques"] == 3 and report["detected"] == 1
    assert report["by_technique"]["aws.test.broken"]["detected"] is False


def ordinary_logs(tmp_path):
    folder = tmp_path / "ordinary"
    folder.mkdir()
    records = [stop_logging("2026-12-20T09:00:00Z"),
               stop_logging("2026-12-20T09:02:00Z"),           # same trail: inside the dedup
               stop_logging("2026-12-20T15:00:00Z"),           # same trail, after the dedup
               stop_logging("2026-12-20T15:00:30Z", "audit"),  # another trail
               record("2026-12-20T15:01:00Z", "ec2.amazonaws.com", "DescribeInstances", None)]
    with gzip.open(str(folder / "part-0.json.gz"), "wt") as handle:
        json.dump({"Records": records}, handle)
    return {"name": "tiny", "title": "tiny synthetic logs", "folder": str(folder),
            "pattern": "*.json.gz", "files": None, "licence": "synthetic", "source": "this test",
            "note": ""}


def test_noise_counts_alerts_per_rule(folders, tmp_path):
    _, rules = folders
    report = noise.measure(rules, 1000, [ordinary_logs(tmp_path)])
    assert report["events"] == 5 and report["missing"] == []
    found = report["datasets"][0]
    assert found["files"] == 1 and found["cut_short"] is False
    assert found["first_event"] == "2026-12-20T09:00:00.000Z"
    entry = found["by_rule"]["test.cloudtrail.logging-stopped"]
    assert entry["events_matched"] == 4
    assert entry["alerts"] == 3            # two for one trail, six hours apart, one for the other
    assert entry["suppressed"] > 0         # the repeats inside the dedup
    assert entry["groups"] == 2 and entry["top_group_alerts"] == 2
    assert "test.ec2.passwords-requested" not in found["by_rule"]
    assert report["by_rule"]["test.cloudtrail.logging-stopped"]["alerts"] == 3
    # counts only: no value from the logs is written to the result
    assert "management-events" not in json.dumps(report)


def test_noise_stops_at_the_event_limit(folders, tmp_path):
    _, rules = folders
    report = noise.measure(rules, 2, [ordinary_logs(tmp_path)])
    assert report["events"] == 2 and report["datasets"][0]["cut_short"] is True
    assert report["datasets"][0]["by_rule"]["test.cloudtrail.logging-stopped"]["alerts"] == 1


def test_noise_names_a_dataset_that_is_absent(folders, tmp_path):
    _, rules = folders
    absent = dict(ordinary_logs(tmp_path), name="absent", folder=str(tmp_path / "nowhere"))
    report = noise.measure(rules, 1000, [absent])
    assert report["datasets"] == [] and report["missing"] == ["absent"]


def test_backtest_and_replay_name_the_same_rules(folders):
    data, rules_path = folders
    rules, _ = load_pack_rules(rules_path)
    for name in sorted(os.listdir(data)):
        events = list(read_events(os.path.join(data, name)))
        assert set(noise.fired_by_backtest(rules, events)) == set(replay(rules, events).fired())


# --------------------------------------------------------------------------- the real logs

#: Techniques the shipped AWS pack detected when this test was written. Recall may rise,
#: it must not fall.
DETECTED = 36

needs_stratus = pytest.mark.skipif(
    not stratus.technique_files(stratus.DEFAULT_DATA),
    reason="the Stratus Red Team logs are not under bench/data/stratus")


@pytest.fixture(scope="module")
def real():
    return stratus.measure()


@needs_stratus
def test_recall_on_the_stratus_logs_does_not_fall(real):
    assert real["rule_problems"] == []
    assert real["techniques"] >= DETECTED
    assert real["detected"] >= DETECTED, "not detected any more: %s" % ", ".join(real["missed"])
    for name in real["missed"]:
        assert real["by_technique"][name]["nearest"], name     # a miss always says why


@needs_stratus
def test_backtest_names_the_same_rules_as_the_live_path_on_the_stratus_logs(real):
    rules, _ = load_pack_rules(stratus.DEFAULT_RULES)
    for path in stratus.technique_files(stratus.DEFAULT_DATA):
        name = os.path.basename(path)[:-len(".json")]
        live = set(rule["id"] for rule in real["by_technique"][name]["rules"])
        assert set(noise.fired_by_backtest(rules, read_events(path))) == live, name


# --------------------------------------------------------------------------- web rules on Zeek


@pytest.fixture(scope="module")
def web_report():
    """The labelled Zeek HTTP cases against the web rules of the network pack."""
    return web.measure(os.path.join(web.ROOT, "rules", "network", "web"))


def test_every_web_attack_case_is_detected_on_zeek_http(web_report):
    assert web_report["rule_problems"] == []
    assert web_report["attack_cases"] >= 12
    missed = {case["id"]: case["missed"] for case in web_report["cases"] if case["missed"]}
    assert missed == {} and web_report["detected"] == web_report["attack_cases"]
    assert all(case["errors"] == {} for case in web_report["cases"])
    # Every rule named by a case is written for the source type the cases are in.
    named = {rule_id for case in web.CASES for rule_id in case["expect"]}
    rules, _ = load_pack_rules(os.path.join(web.ROOT, "rules", "network", "web"))
    by_id = {rule.id: rule for rule in rules}
    assert all(web.SOURCE_TYPE in by_id[rule_id].source_types for rule_id in named)
    assert {"zeek:http", "suricata:eve"} <= set(by_id[web.UA_RULE].source_types)


def test_a_scan_of_thousands_of_requests_is_one_alert_per_rule(web_report):
    """3,000 requests in twenty minutes from one address: each rule that covers them
    raises one alert for the address, not one per request or per evaluation."""
    scan = [case for case in web_report["cases"] if case["id"] == "dirbuster-wordlist"][0]
    assert scan["events"] == 3000
    assert scan["fired"][web.BRUTE_RULE] == 1 and scan["fired"][web.UA_RULE] == 1
    assert all(count == 1 for count in scan["fired"].values())


def test_ordinary_web_traffic_raises_nothing(web_report):
    quiet = [case for case in web_report["cases"] if not case["attack"]]
    assert len(quiet) >= 2 and all(case["clean"] for case in quiet), quiet
    assert web_report["alerts_on_quiet"] == 0


def test_web_cases_use_documentation_addresses_only():
    for case in web.CASES:
        for item in web.records_of(case)[:50]:
            assert item["id.orig_h"].startswith(("203.0.113.", "198.51.100.")), case["id"]
            assert item["id.resp_h"].startswith("10.") and item["host"].endswith("example.com")


def test_web_report_renders_a_table(web_report):
    text = web.render(web_report)
    assert "12 of 12 attack cases detected" in text and "| Case | Events | Result |" in text
    assert "MISSED" not in text and "NOISE" not in text


# --------------------------------------------------------------------------- first-seen rules

FIRST_ROLE_RULE = """id: test.sts.user-assumed-new-role
name: User assumed a role it had not assumed before
description: An IAM user assumed a role it had not assumed in the last thirty days.
severity: medium
query: |
  _type=aws:cloudtrail eventSource=sts.amazonaws.com eventName=AssumeRole not errorCode:*
fields: [requestParameters.roleArn]
scope: [userIdentity.arn]
baseline: 30d
learning: 7d
window: 15m
every: 5m
dedup: 1d
"""


def assume(time, role, user="bob"):
    out = record(time, "sts.amazonaws.com", "AssumeRole",
                 {"roleArn": "arn:aws:iam::%s:role/%s" % (ACCOUNT, role),
                  "roleSessionName": "work"})
    out["userIdentity"] = dict(out["userIdentity"], userName=user,
                               arn="arn:aws:iam::%s:user/%s" % (ACCOUNT, user))
    return out


def role_logs(tmp_path):
    """Ten days of one user assuming one role, a second role on the ninth day and again
    on the tenth, and a user with two days of history who assumes a role of their own."""
    folder = tmp_path / "roles"
    folder.mkdir()
    records = [assume("2026-12-%02dT09:00:00Z" % day, "Deployer") for day in range(1, 11)]
    records.append(assume("2026-12-09T14:00:00Z", "OrganizationAdmin"))     # new for bob
    records.append(assume("2026-12-10T14:00:00Z", "OrganizationAdmin"))     # known by now
    records.append(assume("2026-12-09T10:00:00Z", "Deployer", "carol"))     # carol's first day
    records.append(assume("2026-12-10T10:00:00Z", "Auditor", "carol"))      # still learning
    records.sort(key=lambda item: item["eventTime"])
    with gzip.open(str(folder / "part-0.json.gz"), "wt") as handle:
        json.dump({"Records": records}, handle)
    return {"name": "roles", "title": "tiny synthetic role logs", "folder": str(folder),
            "pattern": "*.json.gz", "files": None, "licence": "synthetic", "source": "this test",
            "note": ""}


def test_noise_judges_a_first_seen_rule_as_the_live_rule_does(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "user-assumed-new-role.yaml").write_text(FIRST_ROLE_RULE)
    report = noise.measure(str(rules), 1000, [role_logs(tmp_path)])
    assert report["events"] == 14 and report["missing"] == []
    entry = report["datasets"][0]["by_rule"]["test.sts.user-assumed-new-role"]
    assert entry["first_seen"] is True and entry["events_matched"] == 14
    # One alert: the second role of the user with nine days of history. The first role of
    # each user and both roles of the user with one day of history raise nothing.
    assert entry["alerts"] == 1
    assert entry["groups"] == 1 and entry["top_group_alerts"] == 1
    assert entry["still_learning"] == 3
    assert entry["warnings"] == []
    # counts only: no value from the logs is written to the result
    text = json.dumps(report)
    assert "OrganizationAdmin" not in text and "carol" not in text


def test_noise_reads_first_seen_rules_of_the_shipped_pack():
    """The AWS pack's first-seen rules are among the rules the noise run measures."""
    rules, problems = load_pack_rules(os.path.join(firstseen.ROOT, "rules", "aws"))
    assert problems == []
    mine = sorted(rule.id for rule in rules if rule.is_new_value)
    assert len(mine) == 7 and "aws.iam.access-key-used-from-new-address" in mine
    quiet = noise.run_first_seen([rule for rule in rules if rule.id == mine[0]][0], [])
    assert quiet["first_seen"] is True and quiet["alerts"] == 0


@pytest.fixture(scope="module")
def first_seen_report():
    """The labelled histories against the first-seen rules of the packs."""
    return firstseen.measure()


def test_every_first_seen_rule_has_a_case_and_every_case_is_detected(first_seen_report):
    report = first_seen_report
    assert report["rule_count"] == 15 and report["attack_cases"] == 15
    missed = {case["id"]: case["missed"] for case in report["cases"] if case["missed"]}
    assert missed == {} and report["detected"] == report["attack_cases"]
    assert all(case["errors"] == {} for case in report["cases"])
    # One case for each shipped rule, and nothing but the expected rule fires on it.
    named = sorted(rule_id for case in firstseen.CASES for rule_id in case["expect"])
    assert named == report["rules"]
    assert all(case["only_expected"] for case in report["cases"] if case["attack"])
    assert report["extra_alerts_on_attacks"] == 0
    # The new thing is one alert, not one per evaluation.
    assert all(count == 1 for case in report["cases"] for count in case["fired"].values())


def test_usual_activity_and_new_accounts_raise_no_first_seen_alert(first_seen_report):
    quiet = [case for case in first_seen_report["cases"] if not case["attack"]]
    assert len(quiet) >= 8 and all(case["clean"] for case in quiet), quiet
    assert first_seen_report["alerts_on_quiet"] == 0
    # Every source with a first-seen rule has a quiet history.
    assert {case["source"] for case in quiet} == {case["source"] for case in firstseen.CASES}


def test_first_seen_cases_use_documentation_identifiers_only():
    for case in firstseen.CASES:
        text = json.dumps(firstseen.records_of(case))
        for address in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            assert address.startswith(("203.0.113.", "198.51.100.", "10.")), (case["id"], address)
        for mail in set(re.findall(r"[\w.+-]+@[\w.-]+", text)):
            assert mail.endswith("@example.com"), (case["id"], mail)
        assert set(re.findall(r"\b\d{12}\b", text)) <= {ACCOUNT}, case["id"]


def test_first_seen_report_renders_and_the_command_writes_it(first_seen_report, tmp_path, capsys):
    text = firstseen.render(first_seen_report)
    assert "15 of 15 cases with something new detected" in text
    assert "8 of 8 quiet cases without an alert" in text
    assert "| Case | Events | Result |" in text
    assert "MISSED" not in text and "NOISE" not in text
    out, page = str(tmp_path / "out" / "first-seen.json"), str(tmp_path / "out" / "first-seen.md")
    assert firstseen.main(["--json", out, "--markdown", page]) == 0
    assert json.load(open(out))["detected"] == 15 and open(page).read() == text
    assert "15 of 15" in capsys.readouterr().out
    assert firstseen.main(["--rules", str(tmp_path / "nowhere")]) == 2
