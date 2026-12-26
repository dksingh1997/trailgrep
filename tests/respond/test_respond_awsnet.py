"""AWS network containment: the exact signed requests, through a transport that sends
nothing. AWS was not called; the answers here are written from its API references."""

import json
from urllib.parse import parse_qs

import pytest

from trailgrep.respond import get_action
from trailgrep.respond import model
from trailgrep.respond.awsnet import groups_of
from trailgrep.respond.actions import ActionError
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import ValidationError

from respond_helpers import AWS_SECRET, make
from test_respond_actions import ALERT, AWS, fails, run, shown, signature_is_valid

SET = {"region": "eu-west-1", "ip_set_name": "blocked-addresses",
       "ip_set_id": "a1b2c3d4-5678-90ab-cdef-111122223333",
       "address": "{{ alert.group_value }}"}
WAF = dict(AWS, **SET)
WAF_URL = "https://wafv2.eu-west-1.amazonaws.com/"
EC2_URL = "https://ec2.eu-west-1.amazonaws.com/"
IP_ALERT = dict(ALERT, group={"source_ip": "203.0.113.9"}, group_value="203.0.113.9")
INSTANCE = "i-0123456789abcdef0"
QUARANTINE = "sg-0aaaaaaaaaaaaaaa0"
EC2 = dict(AWS, region="eu-west-1", instance_id="{{ input.instance }}",
           quarantine_group=QUARANTINE)
DESCRIBE = """<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <requestId>8f7724cf-496f-496e-8fe3-example</requestId>
  <reservationSet><item>
    <reservationId>r-0123456789abcdef0</reservationId>
    <groupSet/>
    <instancesSet>
      <item>
        <instanceId>i-0fedcba9876543210</instanceId>
        <groupSet><item><groupId>sg-0ccccccccccccccc0</groupId></item></groupSet>
      </item>
      <item>
        <instanceId>%s</instanceId>
        <groupSet>
          <item><groupId>%s</groupId><groupName>web</groupName></item>
          <item><groupId>sg-0bbbbbbbbbbbbbbb2</groupId><groupName>ssh</groupName></item>
        </groupSet>
        <networkInterfaceSet><item>
          <groupSet><item><groupId>sg-0ddddddddddddddd9</groupId></item></groupSet>
        </item></networkInterfaceSet>
      </item>
    </instancesSet>
  </item></reservationSet>
</DescribeInstancesResponse>"""


def answer(body, status=200):
    return Sent(status, {}, json.dumps(body).encode("utf-8"))


def held(*addresses, **more):
    found = {"Name": "blocked-addresses", "Id": SET["ip_set_id"], "IPAddressVersion": "IPV4",
             "Description": "Addresses blocked by playbooks", "Addresses": list(addresses)}
    found.update(more)
    return answer({"IPSet": found, "LockToken": "lock-0001"})


def scripted(*pairs):
    app, _service, _clock, wire = make()
    for needle, reply in pairs:
        wire.on(needle, reply)
    return {"app": app, "wire": wire}


def target(request):
    return request.headers["X-Amz-Target"]


# ----------------------------------------------------------------------- WAF v2

def test_waf_block_reads_the_set_then_writes_it_back_with_the_lock_token():
    env, detail, wire, _app = run(
        "aws.waf.block_ip", WAF, found=IP_ALERT,
        **scripted((WAF_URL, [held("198.51.100.4/32"), answer({"NextLockToken": "lock-0002"})])))
    read, write = wire.requests
    assert (read.method, read.url, target(read)) == ("POST", WAF_URL,
                                                     "AWSWAF_20190729.GetIPSet")
    assert read.headers["Content-Type"] == "application/x-amz-json-1.1"
    assert json.loads(read.body) == {"Name": "blocked-addresses", "Id": SET["ip_set_id"],
                                     "Scope": "REGIONAL"}
    assert target(write) == "AWSWAF_20190729.UpdateIPSet"
    assert json.loads(write.body) == {
        "Name": "blocked-addresses", "Id": SET["ip_set_id"], "Scope": "REGIONAL",
        "Addresses": ["198.51.100.4/32", "203.0.113.9/32"], "LockToken": "lock-0001",
        "Description": "Addresses blocked by playbooks"}
    for request in (read, write):
        assert request.headers["Authorization"].startswith(
            "AWS4-HMAC-SHA256 Credential=AKIAI44QH8DHBEXAMPLE/20261221/eu-west-1/wafv2/"
            "aws4_request")
        assert signature_is_valid(request, AWS_SECRET)
    assert detail == {"address": "203.0.113.9/32", "ip_set_name": "blocked-addresses",
                      "addresses_after": 2}
    assert env.summary == "Add 203.0.113.9/32 to the AWS WAF IP set blocked-addresses"
    assert AWS_SECRET not in shown(env)


def test_waf_leaves_an_address_the_set_already_holds_however_it_is_written():
    _env, detail, wire, _app = run("aws.waf.block_ip", WAF, found=IP_ALERT,
                                   **scripted((WAF_URL, held("203.0.113.9/32"))))
    assert len(wire.requests) == 1 and detail["already_blocked"] is True
    wide = dict(ALERT, group_value="198.51.100.77/24")
    _env, detail, wire, _app = run("aws.waf.block_ip", WAF, found=wide,
                                   **scripted((WAF_URL, held("198.51.100.0/24"))))
    assert len(wire.requests) == 1 and detail == {
        "address": "198.51.100.0/24", "ip_set_name": "blocked-addresses",
        "already_blocked": True}


def test_waf_unblock_takes_the_address_out_and_keeps_the_rest():
    _env, detail, wire, _app = run(
        "aws.waf.unblock_ip", WAF, found=IP_ALERT,
        **scripted((WAF_URL, [held("198.51.100.4/32", "203.0.113.9/32"), answer({})])))
    assert json.loads(wire.requests[1].body)["Addresses"] == ["198.51.100.4/32"]
    assert detail["addresses_after"] == 1
    _env, detail, wire, _app = run("aws.waf.unblock_ip", WAF, found=IP_ALERT,
                                   **scripted((WAF_URL, held("198.51.100.4/32"))))
    assert len(wire.requests) == 1 and detail["already_unblocked"] is True
    assert get_action("aws.waf.block_ip").undo == "aws.waf.unblock_ip"


def test_waf_reads_again_once_when_someone_else_changed_the_set_in_between():
    stale = Sent(400, {}, b'{"__type":"WAFOptimisticLockException","message":"stale"}')
    again = answer({"IPSet": {"Addresses": ["198.51.100.4/32", "198.51.100.5/32"],
                              "IPAddressVersion": "IPV4"}, "LockToken": "lock-0007"})
    _env, detail, wire, _app = run(
        "aws.waf.block_ip", WAF, found=IP_ALERT,
        **scripted((WAF_URL, [held("198.51.100.4/32"), stale, again, answer({})])))
    assert [target(request).split(".")[1] for request in wire.requests] == [
        "GetIPSet", "UpdateIPSet", "GetIPSet", "UpdateIPSet"]
    final = json.loads(wire.requests[3].body)
    # written from what the set holds now, with the new token; nothing of the old copy
    assert final["Addresses"] == ["198.51.100.4/32", "198.51.100.5/32", "203.0.113.9/32"]
    assert final["LockToken"] == "lock-0007" and "Description" not in final
    assert detail["addresses_after"] == 3
    error, _env, wire = fails("aws.waf.block_ip", WAF, found=IP_ALERT, script=[
        (WAF_URL, [held("198.51.100.4/32"), stale, held("198.51.100.4/32"), stale])])
    assert "WAFOptimisticLockException" in error.message and len(wire.requests) == 4


def test_waf_refuses_the_wrong_family_a_wide_range_and_a_bad_answer():
    error, _env, wire = fails("aws.waf.block_ip", WAF,
                              found=dict(ALERT, group_value="2001:db8::7"),
                              script=[(WAF_URL, held("198.51.100.4/32"))])
    assert "holds IPV4 addresses" in error.message and len(wire.requests) == 1
    error, _env, wire = fails("aws.waf.block_ip", WAF, found=dict(ALERT, group_value="0.0.0.0/1"))
    assert "wider than /16" in error.message and wire.requests == []
    error, _env, wire = fails("aws.waf.block_ip", WAF, found=IP_ALERT,
                              script=[(WAF_URL, answer({"IPSet": {}}))])
    assert "did not return the IP set" in error.message and len(wire.requests) == 1
    error, _env, wire = fails("aws.waf.block_ip", WAF, found=IP_ALERT, script=[
        (WAF_URL, Sent(400, {}, b'{"__type":"WAFNonexistentItemException"}'))])
    assert "AWS WAF answered 400" in error.message and error.retryable is False


@pytest.mark.parametrize("change, words", [
    ({"region": "Europe"}, "region must be an AWS region"),
    ({"scope": "CLOUDFRONT"}, "scope CLOUDFRONT is in us-east-1"),
    ({"ip_set_id": "blocked"}, "ip_set_id is the id of the IP set"),
    ({"ip_set_name": "blocked addresses"}, "ip_set_name is the name of the IP set"),
    ({"address": None}, "needs address"),
])
def test_a_waf_step_is_checked_when_the_playbook_is_saved(change, words):
    params = dict(WAF, **change)
    with pytest.raises(ValidationError) as caught:
        model.clean({"name": "x", "steps": [{"action": "aws.waf.block_ip", "params": params}]})
    assert words in str(caught.value)


def test_waf_for_cloudfront_goes_to_us_east_1():
    params = dict(WAF, region="us-east-1", scope="CLOUDFRONT")
    env, _detail, wire, _app = run("aws.waf.block_ip", params, found=IP_ALERT, dry=True)
    assert wire.requests == []
    read, write = env.requests
    assert read["url"] == write["url"] == "https://wafv2.us-east-1.amazonaws.com/"
    assert json.loads(read["body"])["Scope"] == "CLOUDFRONT"
    # nothing was read, so the write shows a stand-in for what the set holds
    assert json.loads(write["body"])["Addresses"] == ["every-address-the-set-holds-now",
                                                      "203.0.113.9/32"]
    # the shown copy hides anything named like a token, the lock token included
    assert json.loads(write["body"])["LockToken"] == "[redacted]"


# -------------------------------------------------------------------------- EC2

def test_ec2_isolate_remembers_the_groups_and_sets_the_quarantine_group():
    env, detail, wire, _app = run(
        "aws.ec2.isolate_instance", EC2, inputs={"instance": INSTANCE},
        **scripted((EC2_URL, [Sent(200, {}, (DESCRIBE % (INSTANCE, "sg-0bbbbbbbbbbbbbbb1"))
                                   .encode("utf-8")), Sent(200, {}, b"<ok/>")])))
    read, write = wire.requests
    assert parse_qs(read.body.decode("ascii")) == {
        "Action": ["DescribeInstances"], "InstanceId.1": [INSTANCE], "Version": ["2016-11-15"]}
    assert parse_qs(write.body.decode("ascii")) == {
        "Action": ["ModifyInstanceAttribute"], "InstanceId": [INSTANCE],
        "GroupId.1": [QUARANTINE], "Version": ["2016-11-15"]}
    for request in (read, write):
        assert request.url == EC2_URL and signature_is_valid(request, AWS_SECRET)
        assert "/eu-west-1/ec2/aws4_request" in request.headers["Authorization"]
    # the groups of this instance only: not the other instance's, not an interface's
    assert detail == {"instance_id": INSTANCE, "region": "eu-west-1",
                      "quarantine_group": QUARANTINE,
                      "previous_security_groups": "sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2"}
    assert AWS_SECRET not in shown(env)
    assert get_action("aws.ec2.isolate_instance").idempotent is False


def test_ec2_isolate_does_not_forget_the_groups_when_it_runs_twice_or_fails_halfway():
    twice = Sent(200, {}, (DESCRIBE % (INSTANCE, QUARANTINE)).replace(
        '<item><groupId>sg-0bbbbbbbbbbbbbbb2</groupId><groupName>ssh</groupName></item>', "")
        .encode("utf-8"))
    _env, detail, wire, _app = run("aws.ec2.isolate_instance", EC2,
                                   inputs={"instance": INSTANCE},
                                   **scripted((EC2_URL, twice)))
    assert len(wire.requests) == 1 and detail["already_isolated"] is True
    assert "previous_security_groups" not in detail
    error, _env, wire = fails(
        "aws.ec2.isolate_instance", EC2, inputs={"instance": INSTANCE}, script=[
            (EC2_URL, [Sent(200, {}, (DESCRIBE % (INSTANCE, "sg-0bbbbbbbbbbbbbbb1"))
                            .encode("utf-8")), Sent(503, {}, b"<busy/>")])])
    assert "AWS EC2 answered 503" in error.message
    assert "before this step were: sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2" in error.message


def test_ec2_answers_that_cannot_be_trusted_stop_the_step():
    for body, words in ((b"<DescribeInstancesResponse/>", "knows no instance"),
                        (b"not xml", "not XML"),
                        (b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', "is not read")):
        error, _env, wire = fails("aws.ec2.isolate_instance", EC2,
                                  inputs={"instance": INSTANCE},
                                  script=[(EC2_URL, Sent(200, {}, body))])
        assert words in error.message and len(wire.requests) == 1
    with pytest.raises(ActionError):
        groups_of("<x>" + "y" * (2 * 1024 * 1024) + "</x>", INSTANCE)
    error, _env, wire = fails("aws.ec2.isolate_instance", EC2, inputs={"instance": "web-07"})
    assert "not an EC2 instance id" in error.message and wire.requests == []


def test_ec2_restore_puts_back_the_groups_it_is_given():
    params = dict(AWS, region="eu-west-1", instance_id=INSTANCE,
                  security_groups="{{ input.groups }}")
    _env, detail, wire, _app = run(
        "aws.ec2.restore_instance", params,
        inputs={"groups": "sg-0bbbbbbbbbbbbbbb1, sg-0bbbbbbbbbbbbbbb2"})
    assert parse_qs(wire.requests[0].body.decode("ascii")) == {
        "Action": ["ModifyInstanceAttribute"], "InstanceId": [INSTANCE],
        "GroupId.1": ["sg-0bbbbbbbbbbbbbbb1"], "GroupId.2": ["sg-0bbbbbbbbbbbbbbb2"],
        "Version": ["2016-11-15"]}
    assert detail["security_groups"] == "sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2"
    error, _env, wire = fails("aws.ec2.restore_instance", params,
                              inputs={"groups": "sg-0bbbbbbbbbbbbbbb1&GroupId.2=sg-x"})
    assert "not a list of 1 to 16 group ids" in error.message and wire.requests == []
    for change in ({}, {"isolation_run": "run_1"}):
        both = dict(params, **change)
        if not change:
            both.pop("security_groups")
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "aws.ec2.restore_instance",
                                                  "params": both}]})
        assert "exactly one of security_groups and isolation_run" in str(caught.value)


def test_ec2_restore_reads_the_groups_the_isolating_run_kept():
    app, _service, _clock, wire = make()
    playbook = app.store.create("playbooks", {"name": "Isolate", "steps": [
        {"id": "isolate", "action": "add_alert_note", "params": {"note": "x"}}]})
    kept = app.store.create("playbook_runs", {
        "playbook_id": playbook.id, "status": "succeeded", "results": [
            {"step": "isolate", "action": "aws.ec2.isolate_instance", "status": "succeeded",
             "detail": {"instance_id": INSTANCE,
                        "previous_security_groups": "sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2"}}]})
    params = dict(AWS, region="eu-west-1", instance_id=INSTANCE,
                  isolation_run="{{ input.run }}")
    _env, detail, wire, _app = run("aws.ec2.restore_instance", params, app=app, wire=wire,
                                   inputs={"run": kept.id})
    form = parse_qs(wire.requests[0].body.decode("ascii"))
    assert (form["GroupId.1"], form["GroupId.2"]) == (["sg-0bbbbbbbbbbbbbbb1"],
                                                      ["sg-0bbbbbbbbbbbbbbb2"])
    assert detail["security_groups"] == "sg-0bbbbbbbbbbbbbbb1,sg-0bbbbbbbbbbbbbbb2"
    # another instance, or a run that kept nothing, restores nothing
    other = dict(params, instance_id="i-0fedcba9876543210")
    for wrong, inputs in ((other, {"run": kept.id}), (params, {"run": "run_missing"})):
        app2, _s, _c, wire2 = make()
        if inputs["run"] == kept.id:
            app2, wire2 = app, wire
            del wire.requests[:]
        env_error = None
        try:
            run("aws.ec2.restore_instance", wrong, app=app2, wire=wire2, inputs=inputs)
        except ActionError as err:
            env_error = err
        assert env_error is not None and "holds no finished" in env_error.message
        assert wire2.requests == []


# -------------------------------------------------------------------------- IAM

def test_revoke_role_sessions_puts_the_documented_inline_policy_on_the_role():
    env, detail, wire, _app = run("aws.iam.revoke_role_sessions",
                                  dict(AWS, role_name="{{ input.role }}"),
                                  inputs={"role": "deploy-role"})
    request = wire.requests[0]
    form = parse_qs(request.body.decode("ascii"))
    assert request.url == "https://iam.amazonaws.com/" and signature_is_valid(request, AWS_SECRET)
    assert form["Action"] == ["PutRolePolicy"] and form["RoleName"] == ["deploy-role"]
    assert form["PolicyName"] == ["AWSRevokeOlderSessions"]
    assert json.loads(form["PolicyDocument"][0]) == {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Deny", "Action": ["*"], "Resource": ["*"],
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": "2026-12-21T12:00:00.000Z"}}}]}
    assert detail == {"role": "deploy-role", "policy": "AWSRevokeOlderSessions",
                      "issued_before": "2026-12-21T12:00:00.000Z"}
    assert env.summary == ("Revoke the sessions of the AWS role deploy-role issued before "
                           "2026-12-21T12:00:00.000Z")
    error, _env, wire = fails("aws.iam.revoke_role_sessions",
                              dict(AWS, role_name="{{ input.role }}"),
                              inputs={"role": "deploy role&Action=DeleteRole"})
    assert "not the name of an IAM role" in error.message and wire.requests == []


@pytest.mark.parametrize("name, params, inputs, count", [
    ("aws.waf.unblock_ip", WAF, None, 2),
    ("aws.ec2.isolate_instance", EC2, {"instance": INSTANCE}, 2),
    ("aws.iam.revoke_role_sessions", dict(AWS, role_name="deploy-role"), None, 1),
])
def test_a_dry_run_shows_every_request_signed_and_sends_none(name, params, inputs, count):
    env, _detail, wire, _app = run(name, params, found=IP_ALERT, inputs=inputs, dry=True)
    assert wire.requests == [] and len(env.requests) == count
    for item in env.requests:
        assert item["sent"] is False and item["headers"]["Authorization"] == "[redacted]"
    assert AWS_SECRET not in shown(env)
