"""AWS network containment, built as signed HTTP requests.

    aws.waf.block_ip              wafv2  GetIPSet, then UpdateIPSet with the lock token
    aws.waf.unblock_ip            the same, taking the address out
    aws.ec2.isolate_instance      ec2    DescribeInstances, then ModifyInstanceAttribute
    aws.ec2.restore_instance      ec2    ModifyInstanceAttribute with the earlier groups
    aws.iam.revoke_role_sessions  iam    PutRolePolicy AWSRevokeOlderSessions

Requests are signed with SigV4 by `trailgrep.aws.sigv4`, the signer the other AWS actions
use. All are high risk, so each waits for approval.

A step that reads before it writes (the WAF and EC2 actions) cannot read in a dry run,
because a dry run sends nothing. The dry run shows both requests, and the second one
holds a stand-in where the answer to the first would go.

Not tested against AWS: every test uses a transport that records the request and answers
from a script. What is less certain than the rest:

- `ModifyInstanceAttribute` with `GroupId.N` replaces the security groups of the
  instance's primary network interface. An instance with more network interfaces keeps
  the groups on the others, so it is not fully isolated by this step.
- Whether `UpdateIPSet` without `Description` clears the description. The step sends
  the description it read, so the question does not arise.
- The partitions other than `aws` (China, GovCloud endpoints) were not looked at; the
  host is always `<service>.<region>.amazonaws.com`.
"""

import ipaddress
import json
import re
import xml.etree.ElementTree as ElementTree
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.aws.sigv4 import Credentials, sha256_hex, sign_headers

from .actions import USER_AGENT, ActionError, Env, Param, ParamError, register
from .endpoint import json_body, network_of
from .vendors import _Aws

EC2_VERSION = "2016-11-15"
WAF_TARGET = "AWSWAF_20190729."
REVOKE_POLICY = "AWSRevokeOlderSessions"
HELD = "every-address-the-set-holds-now"
LOCK_PLACEHOLDER = "lock-token-from-the-request-above"
GROUPS_PLACEHOLDER = "groups-from-the-request-above"
MAX_XML_BYTES = 2 * 1024 * 1024
_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-[0-9]\Z")
_INSTANCE = re.compile(r"^i-[0-9a-f]{8,17}\Z")
_GROUP = re.compile(r"^sg-[0-9a-f]{8,17}\Z")
_SET_ID = re.compile(r"^[0-9a-f-]{36}\Z")
_SET_NAME = re.compile(r"^[\w-]{1,128}\Z")
_DOCTYPE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_REGION_PARAM = Param("region", "text", True, "the AWS region, such as us-east-1")


def _region(params: Dict[str, Any], field: str) -> None:
    if not _REGION.match(params["region"]):
        raise ParamError("region must be an AWS region such as us-east-1 or eu-west-1",
                         "%s.region" % field)


class _Regional(_Aws):
    """An AWS action against a regional service. `binding` keeps a stored secret from
    being sent to another account's key or another region without being typed again."""

    binding = ("access_key_id", "region")

    def signed(self, env: Env, service: str, headers: Dict[str, str], body: bytes,
               what: str) -> Any:
        url = "https://%s.%s.amazonaws.com/" % (service, env.params["region"])
        signed = sign_headers(
            "POST", url, dict(headers, **{"User-Agent": USER_AGENT}),
            Credentials(env.params["access_key_id"], env.params["secret_access_key"],
                        env.params.get("session_token")),
            env.params["region"], service, payload_hash=sha256_hex(body),
            now=datetime.fromtimestamp(env.now, timezone.utc))
        return env.send("POST", url, signed, body, what=what)


# ------------------------------------------------------------------------ WAF v2

class _Waf(_Regional):
    params = _Aws.credentials + (
        _REGION_PARAM,
        Param("scope", "choice", choices=("REGIONAL", "CLOUDFRONT"), default="REGIONAL",
              help="CLOUDFRONT for a set used by a CloudFront distribution; its region is "
                   "us-east-1"),
        Param("ip_set_name", "text", True, "the name of the IP set"),
        Param("ip_set_id", "text", True, "the id of the IP set"),
        Param("address", "template", True, "the address or range, for example "
                                           "{{ alert.group_value }} or {{ input.address }}"),
    )
    binding = _Regional.binding + ("scope", "ip_set_name", "ip_set_id")
    outputs = ("address", "ip_set_name")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _region(params, field)
        if (params.get("scope") or "REGIONAL") == "CLOUDFRONT" \
                and params["region"] != "us-east-1":
            raise ParamError("an IP set with the scope CLOUDFRONT is in us-east-1",
                             "%s.region" % field)
        if not _SET_NAME.match(params["ip_set_name"]):
            raise ParamError("ip_set_name is the name of the IP set: letters, digits, _ "
                             "and -", "%s.ip_set_name" % field)
        if not _SET_ID.match(params["ip_set_id"]):
            raise ParamError("ip_set_id is the id of the IP set, such as "
                             "a1b2c3d4-5678-90ab-cdef-111122223333", "%s.ip_set_id" % field)

    def ask(self, env: Env, target: str, payload: Dict[str, Any]) -> Any:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        return self.signed(env, "wafv2", {"Content-Type": "application/x-amz-json-1.1",
                                          "X-Amz-Target": WAF_TARGET + target}, body,
                           "AWS WAF")

    def named(self, env: Env) -> Dict[str, Any]:
        return {"Name": env.params["ip_set_name"], "Id": env.params["ip_set_id"],
                "Scope": env.params.get("scope") or "REGIONAL"}

    def held(self, env: Env) -> Optional[Tuple[List[str], str, Dict[str, Any]]]:
        """(the addresses of the set, the lock token, the set); None in a dry run."""
        response = self.ask(env, "GetIPSet", self.named(env))
        if response is None:
            return None
        found = json_body(response, "AWS WAF")
        held, token = found.get("IPSet"), found.get("LockToken")
        if not isinstance(held, dict) or not isinstance(token, str) or not token \
                or not isinstance(held.get("Addresses"), list):
            raise ActionError("AWS WAF did not return the IP set and its lock token.")
        return [str(item) for item in held["Addresses"]], token, held

    def write(self, env: Env, addresses: List[str], token: str,
              held: Optional[Dict[str, Any]]) -> None:
        payload = dict(self.named(env), Addresses=addresses, LockToken=token)
        if held and isinstance(held.get("Description"), str) and held["Description"]:
            payload["Description"] = held["Description"]
        self.ask(env, "UpdateIPSet", payload)

    def change(self, env: Env, add: bool) -> Dict[str, Any]:
        network = network_of(env, "address")
        cidr = str(network)
        name = env.params["ip_set_name"]
        env.summary = ("Add %s to the AWS WAF IP set %s" if add else
                       "Take %s out of the AWS WAF IP set %s") % (cidr, name)
        out = {"address": cidr, "ip_set_name": name}  # type: Dict[str, Any]
        for attempt in (1, 2):
            found = self.held(env)
            if found is None:  # a dry run: show the write with a stand-in for what is held
                self.write(env, [HELD, cidr] if add else [HELD + "-except-" + cidr],
                           LOCK_PLACEHOLDER, None)
                return out
            addresses, token, held = found
            version = "IPV4" if network.version == 4 else "IPV6"
            if held.get("IPAddressVersion") not in (None, version):
                raise ActionError("The IP set %s holds %s addresses and %s is not one."
                                  % (name, held.get("IPAddressVersion"), cidr))
            present = [item for item in addresses if _same(item, network)]
            if add and present:
                return dict(out, already_blocked=True)
            if not add and not present:
                return dict(out, already_unblocked=True)
            wanted = addresses + [cidr] if add else [item for item in addresses
                                                     if item not in present]
            try:
                self.write(env, wanted, token, held)
            except ActionError as err:
                # Someone else changed the set between the read and the write: the lock
                # token is stale. Read again once; the set is then changed from what it
                # holds now, never from an old copy.
                if attempt == 1 and "WAFOptimisticLockException" in err.message:
                    continue
                raise
            return dict(out, addresses_after=len(wanted))
        return out


def _same(item: str, network: Any) -> bool:
    try:
        return ipaddress.ip_network(item, strict=False) == network
    except ValueError:
        return False


class WafBlock(_Waf):
    name = "aws.waf.block_ip"
    label = "AWS WAF: add an address to an IP set"
    undo = "aws.waf.unblock_ip"
    about = ("Adds one address or range to a WAF v2 IP set. Whether that blocks it depends "
             "on the rule of your web ACL that uses the set. An address the set already "
             "holds is left as it is.")

    def run(self, env: Env) -> Dict[str, Any]:
        return self.change(env, True)


class WafUnblock(_Waf):
    name = "aws.waf.unblock_ip"
    label = "AWS WAF: take an address out of an IP set"
    undo = "aws.waf.block_ip"
    about = "Takes one address or range out of a WAF v2 IP set."

    def run(self, env: Env) -> Dict[str, Any]:
        return self.change(env, False)


# --------------------------------------------------------------------------- EC2

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(node: Any, name: str) -> Any:
    return next((item for item in node if _local(item.tag) == name), None)


def groups_of(xml_text: str, instance_id: str) -> List[str]:
    """The security group ids of one instance in a DescribeInstances answer."""
    if len(xml_text) > MAX_XML_BYTES or _DOCTYPE.search(xml_text):
        raise ActionError("AWS EC2 answered with a document that is not read.")
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        raise ActionError("AWS EC2 answered with something that is not XML.")
    for node in root.iter():
        if _local(node.tag) != "instancesSet":
            continue
        for item in node:
            found = _child(item, "instanceId")
            if found is None or (found.text or "").strip() != instance_id:
                continue
            held = _child(item, "groupSet")
            ids = [(_child(group, "groupId").text or "").strip()
                   for group in (held if held is not None else [])
                   if _child(group, "groupId") is not None]
            return [group for group in ids if _GROUP.match(group)]
    raise ActionError("AWS EC2 knows no instance %s in this region with these credentials."
                      % instance_id)


class _Ec2(_Regional):
    outputs = ("instance_id", "previous_security_groups", "quarantine_group")

    def query(self, env: Env, form: Dict[str, str]) -> Any:
        body = urlencode(sorted(dict(form, Version=EC2_VERSION).items())).encode("ascii")
        return self.signed(env, "ec2", {
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, body,
            "AWS EC2")

    def instance(self, env: Env) -> str:
        found = env.need("instance_id")
        if not _INSTANCE.match(found):
            raise ActionError("`instance_id` is %r for this run, which is not an EC2 "
                              "instance id." % found)
        return found

    def set_groups(self, env: Env, instance: str, groups: List[str]) -> None:
        form = {"Action": "ModifyInstanceAttribute", "InstanceId": instance}
        for number, group in enumerate(groups):
            form["GroupId.%d" % (number + 1)] = group
        self.query(env, form)


class Ec2Isolate(_Ec2):
    name = "aws.ec2.isolate_instance"
    label = "AWS EC2: isolate an instance"
    idempotent = False
    undo = "aws.ec2.restore_instance"
    about = ("Replaces the security groups of an instance with one quarantine group you "
             "name, and keeps the groups it had on the run so that they can be put back. "
             "It is not repeated after a failure: a second try would read the quarantine "
             "group as the groups to remember.")
    params = _Aws.credentials + (
        _REGION_PARAM,
        Param("instance_id", "template", True,
              "the instance, for example {{ alert.group_value }} or {{ input.instance_id }}"),
        Param("quarantine_group", "text", True, "the id of a security group with no rules "
                                                "that let traffic in or out"),
    )

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _region(params, field)
        if not _GROUP.match(params["quarantine_group"]):
            raise ParamError("quarantine_group must be a security group id such as "
                             "sg-0123456789abcdef0", "%s.quarantine_group" % field)

    def run(self, env: Env) -> Dict[str, Any]:
        instance, quarantine = self.instance(env), env.params["quarantine_group"]
        env.summary = "Isolate the EC2 instance %s in %s: replace its security groups " \
                      "with %s" % (instance, env.params["region"], quarantine)
        out = {"instance_id": instance, "region": env.params["region"],
               "quarantine_group": quarantine}  # type: Dict[str, Any]
        response = self.query(env, {"Action": "DescribeInstances", "InstanceId.1": instance})
        if response is None:
            self.set_groups(env, instance, [quarantine])
            return out
        before = groups_of(bytes(response.body).decode("utf-8", "replace"), instance)
        if before == [quarantine]:
            return dict(out, already_isolated=True)
        if not before:
            raise ActionError("The instance %s has no security groups to remember, so it "
                              "was left alone." % instance)
        try:
            self.set_groups(env, instance, [quarantine])
        except ActionError as err:
            raise ActionError("%s The groups of %s before this step were: %s." % (
                err.message, instance, ",".join(before)), err.retryable, err.status)
        return dict(out, previous_security_groups=",".join(before))


class Ec2Restore(_Ec2):
    name = "aws.ec2.restore_instance"
    label = "AWS EC2: give an instance its security groups back"
    idempotent = True
    undo = "aws.ec2.isolate_instance"
    outputs = ("instance_id", "security_groups")
    about = ("Sets the security groups of an instance: the ones you list, or the ones an "
             "earlier run of aws.ec2.isolate_instance kept for that instance.")
    params = _Aws.credentials + (
        _REGION_PARAM,
        Param("instance_id", "template", True, "the instance, for example "
                                               "{{ input.instance_id }}"),
        Param("security_groups", "template", help="the group ids, separated by commas, for "
                                                  "example {{ input.security_groups }}"),
        Param("isolation_run", "template", help="or the id of the run that isolated the "
                                                "instance, for example {{ input.run }}"),
    )

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _region(params, field)
        if ("security_groups" in params) == ("isolation_run" in params):
            raise ParamError("set exactly one of security_groups and isolation_run",
                             "%s.security_groups" % field)

    @staticmethod
    def remembered(env: Env, run_id: str, instance: str) -> List[str]:
        """The groups a run of the isolate action kept for this instance."""
        record = env.app.store.find("playbook_runs", run_id)
        for step in (record.body.get("results") or []) if record is not None else []:
            detail = step.get("detail") or {}
            if step.get("action") == Ec2Isolate.name and step.get("status") == "succeeded" \
                    and detail.get("instance_id") == instance \
                    and detail.get("previous_security_groups"):
                return str(detail["previous_security_groups"]).split(",")
        raise ActionError("The run %s holds no finished %s step that kept the security "
                          "groups of %s. List the groups in security_groups instead."
                          % (run_id, Ec2Isolate.name, instance))

    def run(self, env: Env) -> Dict[str, Any]:
        instance = self.instance(env)
        if "isolation_run" in env.params:
            groups = self.remembered(env, env.need("isolation_run"), instance)
        else:
            groups = [part for part in re.split(r"[\s,]+", env.need("security_groups",
                                                                    limit=1000)) if part]
        if not groups or len(groups) > 16 or not all(_GROUP.match(group) for group in groups):
            raise ActionError("The security groups to put back are %r for this run, which "
                              "is not a list of 1 to 16 group ids." % ",".join(groups))
        env.summary = "Set the security groups of the EC2 instance %s in %s to %s" % (
            instance, env.params["region"], ",".join(groups))
        self.set_groups(env, instance, groups)
        return {"instance_id": instance, "region": env.params["region"],
                "security_groups": ",".join(groups)}


# --------------------------------------------------------------------------- IAM

class RevokeRoleSessions(_Aws):
    name = "aws.iam.revoke_role_sessions"
    label = "AWS: revoke the active sessions of a role"
    outputs = ("role", "issued_before")
    about = ("Puts the inline policy AWSRevokeOlderSessions on a role: it denies every "
             "action to credentials issued before the moment the step runs, which is how "
             "AWS documents revoking a role's sessions. Sessions started afterwards work. "
             "A step that is tried again, or repeated after the server was restarted, "
             "keeps the moment of its first start. "
             "To take it back, delete that inline policy from the role.")
    params = _Aws.credentials + (
        Param("role_name", "template", True, "the IAM role, for example "
                                             "{{ alert.group_value }} or {{ input.role }}"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        role = env.need("role_name", limit=64)
        if not re.match(r"^[\w+=,.@-]{1,64}\Z", role):
            raise ActionError("`role_name` is %r for this run, which is not the name of an "
                              "IAM role." % role)
        # The moment the step was first started, not the clock of this attempt: the
        # action is repeated after a failure that can pass and after a restart, and a
        # repeat with a later moment would revoke the sessions started in between,
        # which the first request left working. (The signature below has its own time.)
        moment = datetime.fromtimestamp(env.started, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z")
        policy = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Deny", "Action": ["*"], "Resource": ["*"],
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": moment}}}]}
        env.summary = "Revoke the sessions of the AWS role %s issued before %s" % (role, moment)
        self.call(env, {"Action": "PutRolePolicy", "RoleName": role,
                        "PolicyName": REVOKE_POLICY,
                        "PolicyDocument": json.dumps(policy, sort_keys=True,
                                                     separators=(",", ":"))})
        return {"role": role, "policy": REVOKE_POLICY, "issued_before": moment}


for _action in (WafBlock(), WafUnblock(), Ec2Isolate(), Ec2Restore(), RevokeRoleSessions()):
    register(_action)
