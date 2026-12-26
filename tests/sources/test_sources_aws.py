"""AWS sources: CloudTrail, VPC flow logs, GuardDuty, WAF and Route 53 Resolver."""

import copy
import json

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source
from trailgrep.sources.aws_vpcflow import FIELDS, parse_line

cloudtrail = get_source("aws:cloudtrail")
vpcflow = get_source("aws:vpcflow")
guardduty = get_source("aws:guardduty")
waf = get_source("aws:waf")
resolver = get_source("aws:route53resolver")


def flat(source, event):
    return {path: leaves[0] for path, leaves in flatten(source.normalize(event)).items()}


# -- CloudTrail ----------------------------------------------------------------------------


def test_cloudtrail_iam_user_success():
    assert cloudtrail.normalize(cloudtrail.samples[0]) == {
        "event": {"action": "CreateAccessKey", "outcome": "success",
                  "provider": "iam.amazonaws.com"},
        "user": {"name": "alice", "id": "arn:aws:iam::111122223333:user/alice",
                 "access_key": {"id": "AKIAIOSFODNN7EXAMPLE"},
                 "target": {"name": "deploy-bot"}},
        "source": {"ip": "198.51.100.24"},
        "user_agent": {"original": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64"},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "us-east-1"},
        "resource": {"name": "deploy-bot", "type": "AWS::IAM::User"},
    }


def test_cloudtrail_keeps_the_signing_key_apart_from_a_key_the_call_acts_on():
    # The key the call was signed with is the acting credential, for every identity
    # that has one: an IAM user's long-term key and the temporary key of a role.
    assert flat(cloudtrail, cloudtrail.samples[0])["user.access_key.id"] == "AKIAIOSFODNN7EXAMPLE"
    assert flat(cloudtrail, cloudtrail.samples[1])["user.access_key.id"] == "ASIAIOSFODNN7EXAMPLE"
    assert "user.access_key.id" not in flat(cloudtrail, cloudtrail.samples[2])     # root console
    # A key made for another user: the user stays the resource, as the rules read it.
    made = flat(cloudtrail, cloudtrail.samples[0])
    assert (made["resource.name"], made["resource.type"]) == ("deploy-bot", "AWS::IAM::User")
    # A user who makes a key for themselves, or deactivates one: the key is the resource.
    own = json.loads(json.dumps(cloudtrail.samples[0]))
    own["requestParameters"] = None
    got = flat(cloudtrail, own)
    assert (got["resource.name"], got["resource.type"]) == ("AKIAI44QH8DHBEXAMPLE", "AccessKey")
    assert got["user.access_key.id"] == "AKIAIOSFODNN7EXAMPLE"
    off = json.loads(json.dumps(cloudtrail.samples[0]))
    off.update(eventName="UpdateAccessKey", responseElements=None,
               requestParameters={"accessKeyId": "AKIAI44QH8DHBEXAMPLE", "status": "Inactive"})
    got = flat(cloudtrail, off)
    assert (got["resource.name"], got["resource.type"]) == ("AKIAI44QH8DHBEXAMPLE", "AccessKey")


def test_cloudtrail_assumed_role_failure_uses_session_name_and_error_code():
    got = flat(cloudtrail, cloudtrail.samples[1])
    assert got["user.name"] == "bob@example.com"
    assert got["user.email"] == "bob@example.com"
    assert got["user.id"] == "arn:aws:sts::111122223333:assumed-role/Developer/bob@example.com"
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "AccessDenied"
    assert "not authorized" in got["error.message"]
    assert got["resource.name"] == "arn:aws:s3:::example-audit-archive"
    assert got["resource.type"] == "AWS::S3::Bucket"
    assert "user.target.name" not in got


def test_cloudtrail_root_console_login_failure_without_error_code():
    got = flat(cloudtrail, cloudtrail.samples[2])
    assert got["user.name"] == "root"
    assert got["user.id"] == "arn:aws:iam::111122223333:root"
    assert got["event.action"] == "ConsoleLogin"
    assert got["event.outcome"] == "failure"
    assert got["error.message"] == "Failed authentication"
    assert "error.code" not in got
    assert got["source.ip"] == "2001:db8:85a3::8a2e:370:7334"


def test_cloudtrail_aws_service_has_no_client_ip():
    got = flat(cloudtrail, cloudtrail.samples[3])
    assert got["user.name"] == "cloudtrail.amazonaws.com"
    assert "user.id" not in got
    assert "source.ip" not in got  # the field held a service host name
    assert got["event.outcome"] == "success"
    assert got["resource.type"] == "AWS::KMS::Key"


def test_cloudtrail_federated_user():
    got = flat(cloudtrail, cloudtrail.samples[4])
    assert got["user.name"] == "carol"
    assert got["user.id"] == "arn:aws:sts::111122223333:federated-user/carol"


@pytest.mark.parametrize("identity,name,principal", [
    ({"type": "SAMLUser", "principalId": "ExampleSamlHash0=:dana@example.com",
      "userName": "dana@example.com", "identityProvider": "ExampleSamlHash0="},
     "dana@example.com", "ExampleSamlHash0=:dana@example.com"),
    ({"type": "WebIdentityUser", "principalId": "accounts.google.com:example-aud:1000000001",
      "userName": "1000000001", "identityProvider": "accounts.google.com"},
     "1000000001", "accounts.google.com:example-aud:1000000001"),
    ({"type": "IdentityCenterUser", "accountId": "111122223333",
      "onBehalfOf": {"userId": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                     "identityStoreArn":
                         "arn:aws:identitystore::111122223333:identitystore/d-1234567890"},
      "credentialId": "ExampleCredentialId"},
     "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"),
    ({"type": "AWSAccount", "principalId": "AIDAI44QH8DHBEXAMPLE", "accountId": "444455556666"},
     "AIDAI44QH8DHBEXAMPLE", "AIDAI44QH8DHBEXAMPLE"),
    ({"type": "AssumedRole", "principalId": "AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718"},
     "i-0a1b2c3d4e5f60718", "AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718"),
    ({"type": "AssumedRole",
      "sessionContext": {"sessionIssuer": {"userName": "Developer"}}}, "Developer", None),
    ({"type": "Unknown"}, None, None),
    ({}, None, None),
])
def test_cloudtrail_other_identity_types(identity, name, principal):
    got = flat(cloudtrail, {"eventName": "GetCallerIdentity", "userIdentity": identity})
    assert got.get("user.name") == name
    assert got.get("user.id") == principal


def test_cloudtrail_account_falls_back_to_identity_account():
    event = {"eventName": "ListBuckets",
             "userIdentity": {"type": "IAMUser", "userName": "alice", "accountId": "111122223333"}}
    assert flat(cloudtrail, event)["cloud.account.id"] == "111122223333"


@pytest.mark.parametrize("params,name,kind", [
    ({"bucketName": "example-bucket"}, "example-bucket", "AWS::S3::Bucket"),
    ({"roleArn": "arn:aws:iam::111122223333:role/Admin", "roleSessionName": "s"},
     "arn:aws:iam::111122223333:role/Admin", "AWS::IAM::Role"),
    ({"functionName": "example-fn"}, "example-fn", "AWS::Lambda::Function"),
    ({"unrelated": "x"}, None, None),
    ("not an object", None, None),
])
def test_cloudtrail_resource_from_request_parameters(params, name, kind):
    got = flat(cloudtrail, {"eventName": "X", "requestParameters": params})
    assert got.get("resource.name") == name
    assert got.get("resource.type") == kind


# -- VPC flow logs -------------------------------------------------------------------------


def test_vpcflow_parse_line_default_format():
    line = vpcflow.samples[1]["message"]
    assert parse_line(line) == {
        "version": 2, "account-id": "111122223333", "interface-id": "eni-0a1b2c3d4e5f60718",
        "srcaddr": "203.0.113.80", "dstaddr": "10.0.1.25", "srcport": 44321, "dstport": 22,
        "protocol": 6, "packets": 3, "bytes": 180, "start": 1797760805, "end": 1797760865,
        "action": "REJECT", "log-status": "OK",
    }


@pytest.mark.parametrize("line", [
    " ".join(FIELDS),                 # the header line of every file
    "",
    "   ",
    "2 111122223333 eni-0a1b 10.0.0.1",   # too few fields
    "5 111122223333 eni-0a1b 10.0.0.1 10.0.0.2 1 2 6 1 40 1 2 ACCEPT OK extra extra",
    None,
    42,
])
def test_vpcflow_parse_line_rejects_other_lines(line):
    assert parse_line(line) == {}
    assert vpcflow.normalize({"message": line}) == {}


def test_vpcflow_reject_is_a_failure():
    assert vpcflow.normalize(vpcflow.samples[1]) == {
        "event": {"action": "REJECT", "outcome": "failure",
                  "provider": "vpc-flow-logs.amazonaws.com"},
        "source": {"ip": "203.0.113.80", "port": 44321},
        "destination": {"ip": "10.0.1.25", "port": 22},
        "network": {"transport": "tcp"},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}},
        "resource": {"name": "eni-0a1b2c3d4e5f60718", "type": "AWS::EC2::NetworkInterface"},
    }


def test_vpcflow_nodata_record_has_unknown_outcome():
    got = flat(vpcflow, vpcflow.samples[2])
    assert got["event.outcome"] == "unknown"
    assert got["error.code"] == "NODATA"
    assert "source.ip" not in got and "event.action" not in got


def test_vpcflow_accepts_split_records_with_either_field_naming():
    parquet = flat(vpcflow, vpcflow.samples[3])
    assert parquet["source.ip"] == "2001:db8:0:1::25"
    assert parquet["network.transport"] == "udp"
    assert parquet["cloud.account.id"] == "111122223333"
    hyphens = dict(parse_line(vpcflow.samples[0]["message"]), region="eu-west-1")
    got = flat(vpcflow, hyphens)
    assert got["event.outcome"] == "success"
    assert got["destination.port"] == 51822
    assert got["cloud.region"] == "eu-west-1"


def test_vpcflow_unknown_protocol_number_is_kept():
    record = dict(parse_line(vpcflow.samples[0]["message"]), protocol=132)
    assert flat(vpcflow, record)["network.transport"] == "132"


# -- GuardDuty -----------------------------------------------------------------------------


def test_guardduty_api_call_finding():
    assert guardduty.normalize(guardduty.samples[0]) == {
        "event": {"action": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
                  "outcome": "failure", "provider": "guardduty.amazonaws.com"},
        "user": {"name": "web-server-role", "id": "AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718",
                 "access_key": {"id": "ASIAIOSFODNN7EXAMPLE"}},
        "source": {"ip": "203.0.113.80", "geo": {"country_iso_code": "NL"}},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "us-east-1"},
        "resource": {"name": "ASIAIOSFODNN7EXAMPLE", "type": "AccessKey"},
        "error": {"code": "AccessDenied"},
    }


def test_guardduty_port_probe_reads_the_nested_remote_address():
    got = flat(guardduty, guardduty.samples[1])
    assert got["source.ip"] == "198.51.100.200"
    assert got["event.outcome"] == "success"  # the probe was not blocked
    assert got["resource.name"] == "i-0a1b2c3d4e5f60718"
    assert "source.geo.country_iso_code" not in got  # only a country name was given
    assert "user.name" not in got


def test_guardduty_blocked_connection_and_finding_without_action():
    event = copy.deepcopy(guardduty.samples[1])
    event["service"]["action"] = {
        "actionType": "NETWORK_CONNECTION",
        "networkConnectionAction": {"blocked": True, "connectionDirection": "INBOUND",
                                    "remoteIpDetails": {"ipAddressV4": "203.0.113.9"}},
    }
    got = flat(guardduty, event)
    assert got["event.outcome"] == "failure" and got["source.ip"] == "203.0.113.9"
    del event["service"]["action"]
    got = flat(guardduty, event)
    assert "event.outcome" not in got and "source.ip" not in got


# -- WAF -----------------------------------------------------------------------------------


def test_waf_block_names_the_rule_and_reads_headers_case_insensitively():
    assert waf.normalize(waf.samples[1]) == {
        "event": {"action": "BLOCK", "outcome": "failure", "provider": "wafv2.amazonaws.com"},
        "source": {"ip": "203.0.113.80", "geo": {"country_iso_code": "NL"}},
        "user_agent": {"original": "sqlmap/1.8.4#stable (https://sqlmap.org)"},
        "url": {"domain": "app.example.com", "path": "/api/v1/orders"},
        "http": {"request": {"method": "GET"}, "response": {"status_code": 403}},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "eu-west-1"},
        "resource": {
            "name": "arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/example-web-acl/"
                    "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111",
            "type": "AWS::WAFv2::WebACL",
        },
        "error": {"code": "AWS-AWSManagedRulesSQLiRuleSet"},
    }


def test_waf_allow_and_challenge_outcomes():
    got = flat(waf, waf.samples[0])
    assert got["event.outcome"] == "success" and "error.code" not in got
    assert got["url.domain"] == "app.example.com"
    challenge = dict(waf.samples[0], action="CAPTCHA")
    assert flat(waf, challenge)["event.outcome"] == "unknown"
    assert "event.outcome" not in flat(waf, {"httpRequest": {"clientIp": "198.51.100.24"}})


# -- Route 53 Resolver ---------------------------------------------------------------------


def test_resolver_success_strips_the_root_dot():
    assert resolver.normalize(resolver.samples[0]) == {
        "event": {"action": "dns.query", "outcome": "success",
                  "provider": "route53resolver.amazonaws.com"},
        "source": {"ip": "10.0.1.25", "port": 52345},
        "network": {"transport": "udp"},
        "dns": {"question": {"name": "app.example.com", "type": "A"}, "response_code": "NOERROR"},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "eu-west-1"},
        "resource": {"name": "app.example.com", "type": "domain"},
    }


def test_resolver_nxdomain_and_firewall_block_are_failures():
    nxdomain = flat(resolver, resolver.samples[1])
    assert nxdomain["event.outcome"] == "failure" and nxdomain["error.code"] == "NXDOMAIN"
    blocked = flat(resolver, resolver.samples[2])
    assert blocked["event.outcome"] == "failure" and blocked["error.code"] == "BLOCK"
    assert blocked["source.ip"] == "2001:db8:0:1::25"
