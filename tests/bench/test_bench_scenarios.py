"""Attack scenarios are injected where the answer key says, and the key's facts hold in the data."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

import pytest

from bench.gen import SCENARIOS, Options, answer_key, build_scenarios, build_world
from bench.gen.timefmt import parse_time

ATTACKER_NETWORKS = [ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("192.0.2.0/24")]
SCENARIO_ONLY_NAMES = {
    "aws:cloudtrail": {
        "StopLogging",
        "DeleteTrail",
        "CreateUser",
        "AttachUserPolicy",
        "PutBucketAcl",
    },
    "okta:system": {"user.account.privilege.grant", "system.api_token.create"},
    "github:audit": {
        "protected_branch.destroy",
        "repository_secret_scanning.disable",
        "repository_secret_scanning_push_protection.disable",
    },
}
NAME_FIELD = {"aws:cloudtrail": "eventName", "okta:system": "eventType", "github:audit": "action"}
ID_FIELD = {"aws:cloudtrail": "eventID", "okta:system": "uuid", "github:audit": "_document_id"}
ADDRESS = re.compile(r"\b(?:198\.51\.100|192\.0\.2)\.\d{1,3}\b")


def event_ms(source, event):
    """The time of a raw event in epoch milliseconds."""
    if source == "github:audit":
        return event["@timestamp"]
    text = event["eventTime"] if source == "aws:cloudtrail" else event["published"]
    pattern = "%Y-%m-%dT%H:%M:%SZ" if source == "aws:cloudtrail" else "%Y-%m-%dT%H:%M:%S.%fZ"
    return int(
        round(datetime.strptime(text, pattern).replace(tzinfo=timezone.utc).timestamp() * 1000)
    )


@pytest.fixture(scope="module")
def scenarios(dataset):
    return dict((record["scenario"], record) for record in dataset["answer_key"]["scenarios"])


@pytest.fixture(scope="module")
def by_id(events):
    """Every raw event by `(source type, id)`, with the file it is in."""
    out = {}
    for source, items in events.items():
        for path, event in items:
            out[(source, event[ID_FIELD[source]])] = (path, event)
    return out


@pytest.fixture(scope="module")
def scenario_ids(dataset):
    return set(
        (item["type"], item["id"])
        for record in dataset["answer_key"]["scenarios"]
        for item in record["events"]
    )


def test_every_scenario_is_in_the_answer_key(dataset, scenarios):
    assert set(scenarios) == set(builder.__name__ for builder in SCENARIOS)
    assert len(SCENARIOS) >= 10
    time_range = dataset["answer_key"]["time_range"]
    for record in dataset["answer_key"]["scenarios"]:
        assert record["id"] == record["scenario"] + "-1"
        assert record["techniques"] and all(
            re.match(r"^T\d{4}(\.\d{3})?$", t) for t in record["techniques"]
        )
        assert record["tactics"] and record["title"] and record["description"]
        assert time_range["start"] <= record["start"] <= record["end"] < time_range["end"]
        assert record["window_start"] <= record["start"] and record["end"] < record["window_end"]
        assert record["date"] == record["start"][:10]
        assert record["event_count"] == len(record["events"]) >= 4
        assert record["entities"] and record["facts"]
        times = [item["time"] for item in record["events"]]
        assert times == sorted(times)
        assert record["steps"] and all(
            step["technique"] in record["techniques"] or step["technique"]
            for step in record["steps"]
        )
        assert set(item["name"] for item in record["events"]) == set(record["event_names"])
        assert set(item["type"] for item in record["events"]) == set(record["sources"])


def test_answer_key_events_are_in_the_listed_files(dataset, by_id):
    for record in dataset["answer_key"]["scenarios"]:
        for item in record["events"]:
            assert (item["type"], item["id"]) in by_id, (record["id"], item)
            path, event = by_id[(item["type"], item["id"])]
            assert path == item["file"]
            assert event[NAME_FIELD[item["type"]]] == item["name"]
            assert item["id_field"] == ID_FIELD[item["type"]]
            assert abs(event_ms(item["type"], event) - parse_time(item["time"])) < 1000


def test_attacker_addresses_appear_only_in_scenario_events(events, scenario_ids):
    hits = 0
    for source, items in events.items():
        for _path, event in items:
            if ADDRESS.search(json.dumps(event)):
                hits += 1
                assert (source, event[ID_FIELD[source]]) in scenario_ids, event
    assert hits > 100


def test_every_scenario_uses_its_own_attacker_address(dataset):
    addresses = [
        record["entities"][key]
        for record in dataset["answer_key"]["scenarios"]
        for key in ("attacker_ip", "anonymous_ip", "second_ip")
        if key in record["entities"]
    ]
    assert len(addresses) == len(set(addresses)) >= 10
    for address in addresses:
        assert any(ipaddress.ip_address(address) in network for network in ATTACKER_NETWORKS)


def test_scenario_only_event_names_do_not_occur_in_ordinary_traffic(events, scenario_ids):
    for source, names in SCENARIO_ONLY_NAMES.items():
        found = set()
        for _path, event in events[source]:
            name = event[NAME_FIELD[source]]
            if name in names:
                found.add(name)
                assert (source, event[ID_FIELD[source]]) in scenario_ids, name
        assert found >= names - {"PutBucketAcl"}
    roots = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["userIdentity"]["type"] == "Root"
    ]
    assert roots and all(("aws:cloudtrail", event["eventID"]) in scenario_ids for event in roots)


def test_stolen_key_facts_hold(events, scenarios):
    record = scenarios["stolen_key_exfil"]
    entities, facts = record["entities"], record["facts"]
    mine = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["userIdentity"].get("accessKeyId") == entities["access_key_id"]
    ]
    attack = [event for event in mine if event["sourceIPAddress"] == entities["attacker_ip"]]
    usual = [event for event in mine if event["sourceIPAddress"] != entities["attacker_ip"]]
    assert usual and all(event["sourceIPAddress"] in facts["usual_ips"] for event in usual)
    reads = [event for event in attack if event["eventName"] == "GetObject"]
    assert len(reads) == facts["objects_read"]
    assert all(event["requestParameters"]["bucketName"] == entities["bucket"] for event in reads)
    assert (
        sum(event["additionalEventData"]["bytesTransferredOut"] for event in reads)
        == facts["bytes_read"]
    )
    denied = sorted(event["eventName"] for event in attack if event.get("errorCode"))
    assert denied == facts["denied_calls"]
    assert attack[0]["eventName"] == "GetCallerIdentity"
    assert ipaddress.ip_address(entities["attacker_ip"]) in ipaddress.ip_network(
        facts["attacker_cidr"]
    )


def test_iam_persistence_facts_hold(by_id, events, scenarios):
    record = scenarios["iam_persistence"]
    entities, facts = record["entities"], record["facts"]
    _path, created = by_id[("aws:cloudtrail", facts["create_access_key_event_id"])]
    assert created["eventName"] == "CreateAccessKey"
    assert created["userIdentity"]["arn"] == entities["actor_arn"]
    assert created["requestParameters"]["userName"] == entities["new_user_name"]
    assert created["responseElements"]["accessKey"]["accessKeyId"] == entities["new_access_key_id"]
    assert created["sourceIPAddress"] == entities["attacker_ip"]
    assert created["sourceIPAddress"] not in facts["actor_usual_ips"]
    names = [item["name"] for item in record["events"]]
    assert (
        names.index("CreateUser") < names.index("CreateAccessKey") < names.index("AttachUserPolicy")
    )
    used = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["userIdentity"].get("accessKeyId") == entities["new_access_key_id"]
    ]
    assert [event["eventName"] for event in used] == facts["new_key_calls"]
    assert set(event["sourceIPAddress"] for event in used) == {entities["second_ip"]}
    attached = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["eventName"] == "AttachUserPolicy"
    ]
    assert attached[0]["requestParameters"] == {
        "userName": entities["new_user_name"],
        "policyArn": entities["policy_arn"],
    }


def test_cloudtrail_tampering_and_root_login_facts_hold(by_id, events, scenarios):
    record = scenarios["cloudtrail_tampering"]
    _path, stopped = by_id[("aws:cloudtrail", record["facts"]["stop_logging_event_id"])]
    _path, deleted = by_id[("aws:cloudtrail", record["facts"]["delete_trail_event_id"])]
    assert stopped["eventName"] == "StopLogging" and deleted["eventName"] == "DeleteTrail"
    assert stopped["eventTime"] == record["facts"]["stop_logging_time"] < deleted["eventTime"]
    assert stopped["requestParameters"]["name"] == record["entities"]["trail_arn"]
    assert stopped["userIdentity"]["arn"] == record["entities"]["actor_arn"]
    assert stopped["sourceIPAddress"] not in record["facts"]["usual_ips"]

    record = scenarios["root_console_login"]
    logins = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["eventName"] == "ConsoleLogin" and event["userIdentity"]["type"] == "Root"
    ]
    outcomes = [event["responseElements"]["ConsoleLogin"] for event in logins]
    assert outcomes == ["Failure"] * record["facts"]["failed_attempts"] + ["Success"]
    assert logins[-1]["eventID"] == record["facts"]["login_event_id"]
    assert logins[-1]["additionalEventData"]["MFAUsed"] == record["facts"]["mfa_used"] == "No"
    assert logins[-1]["recipientAccountId"] == record["entities"]["account_id"]
    assert "errorCode" not in logins[0] and logins[0]["errorMessage"] == "Failed authentication"


def test_public_bucket_facts_hold(by_id, events, scenarios):
    record = scenarios["s3_public_bucket"]
    entities, facts = record["entities"], record["facts"]
    _path, changed = by_id[("aws:cloudtrail", facts["put_bucket_policy_event_id"])]
    statement = changed["requestParameters"]["bucketPolicy"]["Statement"][0]
    assert (statement["Effect"], statement["Principal"]) == ("Allow", facts["policy_principal"])
    assert changed["requestParameters"]["bucketName"] == entities["bucket"]
    anonymous = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["userIdentity"].get("accountId") == "ANONYMOUS_PRINCIPAL"
    ]
    assert set(event["sourceIPAddress"] for event in anonymous) == {entities["anonymous_ip"]}
    assert (
        sum(1 for event in anonymous if event["eventName"] == "GetObject")
        == facts["anonymous_reads"]
    )
    assert all(event["eventTime"] > changed["eventTime"] for event in anonymous)
    # The ordinary traffic has look-alikes that must not be mistaken for this.
    harmless = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["eventName"] == "PutBucketPolicy" and event["eventID"] != changed["eventID"]
    ]
    for event in harmless:
        policy = event["requestParameters"].get("bucketPolicy") or {}
        assert all(
            item["Effect"] == "Deny"
            for item in policy.get("Statement", [])
            if item.get("Principal") == "*"
        )


def test_okta_scenario_facts_hold(by_id, events, scenarios):
    record = scenarios["okta_mfa_fatigue_sso"]
    entities, facts = record["entities"], record["facts"]
    window = [
        event
        for _path, event in events["okta:system"]
        if event["actor"]["alternateId"] == entities["user_email"]
        and record["start"] <= event["published"] <= record["end"]
    ]
    denied = [event for event in window if event["eventType"] == "user.mfa.okta_verify.deny_push"]
    sent = [
        event for event in window if event["eventType"] == "system.push.send_factor_verify_push"
    ]
    assert (len(denied), len(sent)) == (facts["push_denied"], facts["push_sent"])
    _path, started = by_id[("okta:system", facts["session_start_event_uuid"])]
    assert started["eventType"] == "user.session.start"
    assert started["client"]["ipAddress"] == entities["attacker_ip"]
    assert started["client"]["geographicalContext"]["country"] == entities["attacker_country_name"]
    assert started["client"]["ipAddress"] not in facts["usual_ips"]
    secrets = sorted(
        event["requestParameters"]["secretId"]
        for _path, event in events["aws:cloudtrail"]
        if event["eventName"] == "GetSecretValue"
        and event["sourceIPAddress"] == entities["attacker_ip"]
    )
    assert secrets == facts["secrets_read"] and len(secrets) == facts["secrets_read_count"]
    assert set(record["sources"]) == {"okta:system", "aws:cloudtrail"}
    federated = [
        event
        for _path, event in events["aws:cloudtrail"]
        if event["eventName"] == "AssumeRoleWithSAML"
        and event["sourceIPAddress"] == entities["attacker_ip"]
    ]
    assert federated and federated[0]["recipientAccountId"] == entities["aws_account_id"]

    record = scenarios["okta_admin_grant"]
    _path, granted = by_id[("okta:system", record["facts"]["grant_event_uuid"])]
    assert granted["actor"]["alternateId"] == record["entities"]["actor_email"]
    assert granted["target"][0]["alternateId"] == record["entities"]["target_email"]
    assert (
        granted["debugContext"]["debugData"]["privilegeGranted"] == record["entities"]["privilege"]
    )
    tokens = [
        event
        for _path, event in events["okta:system"]
        if event["eventType"] == "system.api_token.create"
    ]
    assert [event["actor"]["alternateId"] for event in tokens] == [
        record["facts"]["api_token_created_by"]
    ]
    assert tokens[0]["target"][0]["displayName"] == record["entities"]["api_token_name"]

    record = scenarios["impossible_travel"]
    entities, facts = record["entities"], record["facts"]
    sign_ins = [
        event
        for _path, event in events["okta:system"]
        if event["eventType"] == "user.session.start"
        and event["actor"]["alternateId"] == entities["user_email"]
        and record["start"] <= event["published"] <= record["end"]
    ]
    assert [event["client"]["ipAddress"] for event in sign_ins] == [
        entities["first_ip"],
        entities["attacker_ip"],
    ]
    countries = [event["client"]["geographicalContext"]["country"] for event in sign_ins]
    assert countries == [entities["first_country_name"], entities["attacker_country_name"]]
    minutes = (
        event_ms("okta:system", sign_ins[1]) - event_ms("okta:system", sign_ins[0])
    ) / 60000.0
    assert abs(minutes - facts["minutes_apart"]) < 0.1
    assert facts["distance_km"] > 2000 and facts["speed_kmh"] > 1000


def test_github_scenario_facts_hold(by_id, events, scenarios):
    record = scenarios["github_token_mass_clone"]
    entities, facts = record["entities"], record["facts"]
    clones = [
        event
        for _path, event in events["github:audit"]
        if event["action"] == "git.clone" and event["actor_ip"] == entities["attacker_ip"]
    ]
    assert len(clones) == len(set(event["repo"] for event in clones)) == facts["repos_cloned"]
    assert sorted(event["repo"] for event in clones) == facts["repositories"]
    assert set(event["actor"] for event in clones) == {entities["actor"]}
    assert set(event["hashed_token"] for event in clones) == {entities["hashed_token"]}
    assert set(event["actor_location"]["country_code"] for event in clones) == {
        entities["attacker_country"]
    }
    assert entities["attacker_country"] != facts["usual_country"]
    private = sum(1 for event in clones if not event["repository_public"])
    assert private == facts["private_repos_cloned"]

    record = scenarios["github_protection_disabled"]
    _path, removed = by_id[
        ("github:audit", record["facts"]["protected_branch_destroy_document_id"])
    ]
    assert (
        removed["action"] == "protected_branch.destroy"
        and removed["repo"] == record["entities"]["repository"]
    )
    assert removed["actor"] == record["entities"]["actor"]
    names = [item["name"] for item in record["events"]]
    assert sorted(names[:-1]) == record["facts"]["disabled"] and names[-1] == "git.push"


def test_scenarios_are_placed_deterministically_and_spread_out():
    world = build_world(3)
    start, end = parse_time("2026-12-14T00:00:00Z"), parse_time("2026-12-21T00:00:00Z")
    first = build_scenarios(world, start, end)
    again = build_scenarios(build_world(3), start, end)
    assert [(item.id, item.events[0].ms, len(item.events)) for item in first] == [
        (item.id, item.events[0].ms, len(item.events)) for item in again
    ]
    starts = [item.events[0].ms for item in first]
    assert starts == sorted(starts) and len(set(ms // 3600000 for ms in starts)) == len(starts)
    assert all(start <= item.events[0].ms and item.events[-1].ms < end for item in first)
    other = build_scenarios(build_world(4), start, end)
    assert [item.events[0].ms for item in other] != starts


def test_scenario_instances_option():
    world = build_world(3)
    start, end = parse_time("2026-12-14T00:00:00Z"), parse_time("2026-12-21T00:00:00Z")
    assert build_scenarios(world, start, end, 0) == []
    doubled = build_scenarios(world, start, end, 2)
    assert len(doubled) == 2 * len(SCENARIOS) == len(set(item.id for item in doubled))
    with pytest.raises(ValueError):
        build_scenarios(world, end - 3600 * 1000, end)
    key = answer_key(Options(out="unused", seed=3), world, [])
    assert key["scenarios"] == [] and key["world"]["sample"]["employee_email"].endswith(
        "@example.com"
    )
