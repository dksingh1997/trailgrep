"""AWS CloudTrail records for the demo (`aws:cloudtrail`).

Files are written the way an organization trail delivers them:
`AWSLogs/<org>/<account>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/<account>_CloudTrail_<region>_
<stamp>_<random>.json.gz`, each a gzipped `{"Records": [...]}` document.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import world as w
from .objects import HOUR, Output, Period, by_hour, dumps, folders, gz, iso, machine_weight, \
    people_weight, spread

SOURCE = "aws:cloudtrail"
SHARE = 0.18
PREFIX = "cloudtrail/"

CLI = "aws-cli/2.22.7 md/awscrt#0.22.0 ua/2.0 os/macos#24.1.0 md/arch#arm64 lang/python#3.12.6"
SDK = "Boto3/1.35.71 md/Botocore#1.35.71 ua/2.0 os/linux#6.1.115 md/arch#x86_64 lang/python#3.12.7"
GO_SDK = "aws-sdk-go-v2/1.32.5 os/linux lang/go#1.23.3 md/GOOS#linux md/GOARCH#amd64"
NAT = {w.ACCOUNT_PROD: "198.51.100.200", w.ACCOUNT_STAGING: "198.51.100.201"}
RUNNERS = ("192.0.2.31", "192.0.2.32", "192.0.2.47", "192.0.2.58")
SERVICES = ("payments-api", "web-app", "ledger", "data-pipeline", "customer-portal")


def sso_identity(world: w.World, person: w.Person, account: str, role: str,
                 moment: float) -> Dict[str, Any]:
    """A person signed in through IAM Identity Center: the session is named by their email."""
    name = world.sso_role(role)
    role_id = world.role_id(account, name)
    started = int(moment) // (8 * HOUR) * (8 * HOUR)
    return {
        "type": "AssumedRole",
        "principalId": "%s:%s" % (role_id, person.email),
        "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (account, name, person.email),
        "accountId": account,
        "accessKeyId": "ASIA" + w.token(w.UPPER, 16, world.seed, "key", person.email, account,
                                        started),
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role", "principalId": role_id,
                "arn": "arn:aws:iam::%s:role/aws-reserved/sso.amazonaws.com/%s" % (account, name),
                "accountId": account, "userName": name},
            "attributes": {"creationDate": iso(started), "mfaAuthenticated": "false"}},
    }


def role_identity(world: w.World, account: str, role: str, session: str,
                  moment: float) -> Dict[str, Any]:
    """A workload running under an IAM role."""
    role_id = world.role_id(account, role)
    started = int(moment) // HOUR * HOUR
    return {
        "type": "AssumedRole",
        "principalId": "%s:%s" % (role_id, session),
        "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (account, role, session),
        "accountId": account,
        "accessKeyId": "ASIA" + w.token(w.UPPER, 16, world.seed, "key", role, session, account,
                                        started),
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "principalId": role_id,
                              "arn": "arn:aws:iam::%s:role/%s" % (account, role),
                              "accountId": account, "userName": role},
            "attributes": {"creationDate": iso(started), "mfaAuthenticated": "false"}},
    }


def record(world: w.World, rng: Any, moment: float, identity: Dict[str, Any], source: str,
           name: str, account: str, address: str, agent: str, region: str = w.REGION,
           params: Any = None, response: Any = None, read_only: bool = True,
           error: Optional[Tuple[str, str]] = None, kind: str = "AwsApiCall",
           extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One management event. `extra` adds or replaces top-level fields."""
    out: Dict[str, Any] = {
        "eventVersion": "1.09", "userIdentity": identity, "eventTime": iso(moment),
        "eventSource": source, "eventName": name, "awsRegion": region,
        "sourceIPAddress": address, "userAgent": agent}
    if error is not None:
        out["errorCode"], out["errorMessage"] = error
    out["requestParameters"] = params
    out["responseElements"] = response
    if kind == "AwsApiCall":
        out["requestID"] = w.uuid_from(rng)
    out["eventID"] = w.uuid_from(rng)
    out["readOnly"] = read_only
    out["eventType"] = kind
    out["managementEvent"] = True
    out["recipientAccountId"] = account
    out["eventCategory"] = "Management"
    if kind == "AwsApiCall" and not address.endswith(".amazonaws.com"):
        out["tlsDetails"] = {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
                             "clientProvidedHostHeader": "%s.%s.amazonaws.com"
                             % (source.split(".")[0], region)}
    if extra:
        out.update(extra)
    return out


def object_read(world: w.World, rng: Any, moment: float, identity: Dict[str, Any], account: str,
                address: str, agent: str, bucket: str, key: str, size: int,
                name: str = "GetObject", region: str = w.REGION) -> Dict[str, Any]:
    """An S3 data event. `size` is the number of bytes sent (GetObject) or received."""
    sent = size if name == "GetObject" else 0
    out = record(world, rng, moment, identity, "s3.amazonaws.com", name, account, address,
                 agent, region,
                 params={"bucketName": bucket, "Host": "%s.s3.%s.amazonaws.com" % (bucket, region),
                         "key": key}, read_only=name == "GetObject")
    out["additionalEventData"] = {
        "SignatureVersion": "SigV4", "CipherSuite": "TLS_AES_128_GCM_SHA256",
        "bytesTransferredIn": size - sent, "AuthenticationMethod": "AuthHeader",
        "x-amz-id-2": w.text_from(rng, w.ALNUM, 56) + "=", "bytesTransferredOut": sent}
    out["resources"] = [
        {"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::%s/%s" % (bucket, key)},
        {"accountId": account, "type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::%s" % bucket}]
    out["managementEvent"] = False
    out["eventCategory"] = "Data"
    return out


def console_login(world: w.World, rng: Any, moment: float, person: w.Person, account: str,
                  role: str, address: str, agent: str = w.CHROME) -> Dict[str, Any]:
    """A console sign-in through Identity Center; the second factor was checked by Okta."""
    return record(
        world, rng, moment, sso_identity(world, person, account, role, moment),
        "signin.amazonaws.com", "ConsoleLogin", account, address, agent,
        response={"ConsoleLogin": "Success"}, read_only=False, kind="AwsConsoleSignIn",
        extra={"additionalEventData": {
            "LoginTo": "https://console.aws.amazon.com/console/home?region=us-east-1",
            "MobileVersion": "No", "MFAUsed": "No"}})


def _service(rng: Any) -> str:
    return w.pick(rng, SERVICES)


# (weight, event source, event name, request parameters) for people looking around.
_READS: Tuple[Tuple[float, str, str, Callable[[Any], Any]], ...] = (
    (10, "ec2.amazonaws.com", "DescribeInstances", lambda rng: {"instancesSet": {},
                                                               "filterSet": {}}),
    (4, "ec2.amazonaws.com", "DescribeSecurityGroups", lambda rng: {"securityGroupSet": {},
                                                                   "filterSet": {}}),
    (5, "s3.amazonaws.com", "ListBuckets", lambda rng: {"Host": "s3.amazonaws.com"}),
    (6, "logs.amazonaws.com", "DescribeLogGroups", lambda rng: {"limit": 50}),
    (8, "logs.amazonaws.com", "FilterLogEvents",
     lambda rng: {"logGroupName": "/example/apps/%s" % _service(rng), "limit": 1000}),
    (6, "monitoring.amazonaws.com", "DescribeAlarms", lambda rng: {"maxRecords": 100}),
    (5, "eks.amazonaws.com", "DescribeCluster", lambda rng: {"name": w.CLUSTER}),
    (3, "eks.amazonaws.com", "ListClusters", lambda rng: None),
    (4, "rds.amazonaws.com", "DescribeDBInstances", lambda rng: None),
    (4, "lambda.amazonaws.com", "ListFunctions20150331", lambda rng: None),
    (6, "ecs.amazonaws.com", "DescribeServices",
     lambda rng: {"cluster": "apps", "services": [_service(rng)]}),
    (4, "cloudformation.amazonaws.com", "DescribeStacks", lambda rng: None),
    (6, "sts.amazonaws.com", "GetCallerIdentity", lambda rng: None),
    (4, "ssm.amazonaws.com", "GetParameter",
     lambda rng: {"name": "/apps/%s/config" % _service(rng), "withDecryption": False}),
)

_WRITES: Tuple[Tuple[float, str, str, Callable[[Any], Any]], ...] = (
    (1, "lambda.amazonaws.com", "UpdateFunctionCode20150331v2",
     lambda rng: {"functionName": "%s-worker" % _service(rng), "publish": False}),
    (4, "ecs.amazonaws.com", "UpdateService",
     lambda rng: {"cluster": "apps", "service": _service(rng), "forceNewDeployment": True}),
    (2, "ssm.amazonaws.com", "PutParameter",
     lambda rng: {"name": "/apps/%s/flags" % _service(rng), "type": "String",
                  "overwrite": True}),
    (2, "cloudformation.amazonaws.com", "UpdateStack",
     lambda rng: {"stackName": "apps-%s" % _service(rng)}),
)


def _choose(rng: Any, table: Any) -> Tuple[str, str, Any]:
    mark = rng.random() * sum(row[0] for row in table)
    for weight, source, name, params in table:
        mark -= weight
        if mark < 0:
            return source, name, params(rng)
    return table[-1][1], table[-1][2], table[-1][3](rng)


def _person_event(world: w.World, rng: Any, moment: float) -> Tuple[str, str, Dict[str, Any]]:
    person = w.pick(rng, world.technical)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.technical)
    role = person.aws_role or "DeveloperAccess"
    if role == "AdministratorAccess":
        account = w.weighted(rng, ((w.ACCOUNT_PROD, 5), (w.ACCOUNT_STAGING, 4)))
    elif role == "SecurityAudit":
        account = w.weighted(rng, ((w.ACCOUNT_PROD, 5), (w.ACCOUNT_STAGING, 3)))
    elif role == "DataEngineer":
        account = w.ACCOUNT_PROD
    else:
        account = w.ACCOUNT_STAGING
    address = person.address(rng.random() < 0.6)
    region = w.REGION_EU if account == w.ACCOUNT_PROD and rng.random() < 0.12 else w.REGION
    identity = sso_identity(world, person, account, role, moment)
    roll = rng.random()
    if roll < 0.012:
        return account, w.REGION, console_login(world, rng, moment, person, account, role,
                                                address)
    may_write = role == "AdministratorAccess" or account == w.ACCOUNT_STAGING
    if roll < 0.03 and may_write and role != "SecurityAudit":
        source, name, params = _choose(rng, _WRITES)
        return account, region, record(world, rng, moment, identity, source, name, account,
                                       address, CLI, region, params=params, read_only=False)
    source, name, params = _choose(rng, _READS)
    agent = CLI if rng.random() < 0.55 else w.CHROME
    if source in ("sts.amazonaws.com",):
        region = w.REGION
    return account, region, record(world, rng, moment, identity, source, name, account, address,
                                   agent, region, params=params)


def _workload_event(world: w.World, rng: Any, moment: float) -> Tuple[str, str, Dict[str, Any]]:
    account = w.weighted(rng, ((w.ACCOUNT_PROD, 7), (w.ACCOUNT_STAGING, 3)))
    region = w.REGION_EU if account == w.ACCOUNT_PROD and rng.random() < 0.15 else w.REGION
    address = NAT[account]
    roll = rng.random()
    if roll < 0.12:       # a service taking up its role
        service = w.pick(rng, ("ec2.amazonaws.com", "eks.amazonaws.com", "lambda.amazonaws.com",
                               "ecs-tasks.amazonaws.com"))
        role = w.pick(rng, ("eks-node-group", "app-payments", "app-web", "data-pipeline"))
        session = w.pick(rng, world.instance_ids)
        expires = time.strftime("%b %d, %Y, %I:%M:%S %p", time.gmtime(moment + 6 * HOUR))
        return account, region, record(
            world, rng, moment, {"type": "AWSService", "invokedBy": service},
            "sts.amazonaws.com", "AssumeRole", account, service, service, region,
            params={"roleArn": "arn:aws:iam::%s:role/%s" % (account, role),
                    "roleSessionName": session},
            response={"credentials": {
                "accessKeyId": "ASIA" + w.text_from(rng, w.UPPER, 16),
                "sessionToken": "IQoJb3JpZ2luX2VjEXAMPLE" + w.text_from(rng, w.ALNUM, 40),
                "expiration": expires}},
            extra={"sharedEventID": w.uuid_from(rng)})
    if roll < 0.52:       # applications reading and writing their buckets
        role = w.pick(rng, ("app-payments", "app-web", "data-pipeline"))
        identity = role_identity(world, account, role, "botocore-session-%d"
                                 % (int(moment) // HOUR * HOUR), moment)
        bucket = w.pick(rng, w.BUCKETS)
        key = "%s/%s/%s.json" % (w.pick(rng, ("events", "exports", "uploads", "static")),
                                 folders(moment), w.hex_from(rng, 16))
        name = "GetObject" if rng.random() < 0.6 else "PutObject"
        return account, region, object_read(world, rng, moment, identity, account, address, SDK,
                                            bucket, key, 2000 + int(rng.random() * 4000000),
                                            name, region)
    if roll < 0.72:       # envelope encryption
        role = w.pick(rng, ("app-payments", "app-web", "data-pipeline"))
        identity = role_identity(world, account, role, "botocore-session-%d"
                                 % (int(moment) // HOUR * HOUR), moment)
        name = "Decrypt" if rng.random() < 0.6 else "GenerateDataKey"
        key_arn = "arn:aws:kms:%s:%s:key/%s" % (region, account, w.token(
            w.HEX, 8, world.seed, "kms", account) + "-1a2b-4c3d-8e4f-0123456789ab")
        params = {"encryptionAlgorithm": "SYMMETRIC_DEFAULT",
                  "encryptionContext": {"service": role}}
        if name == "GenerateDataKey":
            params = {"keyId": key_arn, "keySpec": "AES_256",
                      "encryptionContext": {"service": role}}
        out = record(world, rng, moment, identity, "kms.amazonaws.com", name, account, address,
                     SDK, region, params=params)
        out["resources"] = [{"accountId": account, "type": "AWS::KMS::Key", "ARN": key_arn}]
        return account, region, out
    if roll < 0.86:       # the cluster's nodes pulling images
        identity = role_identity(world, account, "eks-node-group",
                                 w.pick(rng, world.instance_ids), moment)
        if rng.random() < 0.4:
            return account, region, record(world, rng, moment, identity, "ecr.amazonaws.com",
                                           "GetAuthorizationToken", account, address, GO_SDK,
                                           region)
        return account, region, record(
            world, rng, moment, identity, "ecr.amazonaws.com", "BatchGetImage", account, address,
            GO_SDK, region,
            params={"repositoryName": _service(rng), "registryId": account,
                    "imageIds": [{"imageTag": "v1.%d.%d" % (int(rng.random() * 40),
                                                             int(rng.random() * 9))}]})
    if roll < 0.95:       # autoscaling and monitoring
        role = w.pick(rng, ("cluster-autoscaler", "monitoring-exporter"))
        identity = role_identity(world, account, role, w.pick(rng, world.instance_ids), moment)
        source, name = w.pick(rng, (
            ("autoscaling.amazonaws.com", "DescribeAutoScalingGroups"),
            ("ec2.amazonaws.com", "DescribeInstances"),
            ("ec2.amazonaws.com", "DescribeLaunchTemplateVersions"),
            ("tagging.amazonaws.com", "GetResources")))
        return account, region, record(world, rng, moment, identity, source, name, account,
                                       address, GO_SDK, region)
    role = w.pick(rng, ("app-payments", "app-web"))
    identity = role_identity(world, account, role, "botocore-session-%d"
                             % (int(moment) // HOUR * HOUR), moment)
    return account, region, record(
        world, rng, moment, identity, "ssm.amazonaws.com", "GetParametersByPath", account,
        address, SDK, region,
        params={"path": "/apps/%s/" % _service(rng), "recursive": True, "withDecryption": True})


def _pipeline_event(world: w.World, rng: Any, moment: float) -> Tuple[str, str, Dict[str, Any]]:
    """The deployment pipeline, signed in from GitHub Actions with a web identity."""
    account = w.weighted(rng, ((w.ACCOUNT_STAGING, 6), (w.ACCOUNT_PROD, 4)))
    address = w.pick(rng, RUNNERS)
    identity = role_identity(world, account, "github-actions-deploy", "GitHubActions", moment)
    service = _service(rng)
    source, name, params = w.pick(rng, (
        ("ecr.amazonaws.com", "PutImage", {"repositoryName": service, "registryId": account,
                                           "imageTag": "sha-" + w.hex_from(rng, 7)}),
        ("ecr.amazonaws.com", "InitiateLayerUpload", {"repositoryName": service,
                                                      "registryId": account}),
        ("ecs.amazonaws.com", "RegisterTaskDefinition", {"family": service}),
        ("ecs.amazonaws.com", "UpdateService", {"cluster": "apps", "service": service,
                                                "taskDefinition": service}),
        ("cloudfront.amazonaws.com", "CreateInvalidation",
         {"distributionId": "E" + w.token(w.UPPER, 13, world.seed, "cdn"),
          "invalidationBatch": {"paths": {"quantity": 1, "items": ["/*"]}}}),
    ))
    return account, w.REGION, record(world, rng, moment, identity, source, name, account,
                                     address, GO_SDK, w.REGION, params=params, read_only=False)


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    out: List[Tuple[float, Any]] = []
    for share, weight, make in ((0.22, people_weight, _person_event),
                                (0.70, machine_weight, _workload_event),
                                (0.08, people_weight, _pipeline_event)):
        for moment in spread(rng, period, int(total * share), weight):
            out.append((moment, make(world, rng, moment)))
    return out


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    """`records` are `(time, (account, region, event))`, sorted by time."""
    for hour, chunk in by_hour(records):
        groups: Dict[Tuple[str, str], List[Any]] = {}
        for moment, (account, region, event) in chunk:
            groups.setdefault((account, region), []).append((moment, event))
        for (account, region), items in sorted(groups.items()):
            stamp = time.strftime("%Y%m%dT%H%MZ", time.gmtime(hour + HOUR))
            key = "%sAWSLogs/%s/%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s_%s.json.gz" % (
                PREFIX, w.AWS_ORG, account, region, folders(hour + HOUR), account, region, stamp,
                w.token(w.ALNUM, 16, world.seed, "trail", account, region, hour))
            body = dumps({"Records": [event for _, event in items]}).encode("utf-8")
            out.put(SOURCE, key, gz(body), len(items), items[0][0], items[-1][0],
                    hour + HOUR + 300)
