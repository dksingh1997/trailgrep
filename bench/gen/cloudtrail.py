"""Synthetic AWS CloudTrail records.

`record` builds one record in the field order CloudTrail uses. `CloudTrailSource` fills a
file with ordinary activity: role sessions of services, tools with long-lived keys, and
people in the console, the CLI and Terraform. The attack scenarios reuse `record` and the
identity helpers, so injected events look like the rest of the trail.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from .cloudtrail_catalog import (
    DATA_EVENTS,
    GLOBAL_SERVICES,
    MIXES,
    SERVICE_EVENTS,
    catalog,
    is_read_only,
)
from .common import Partition, Sink, Unit, employee_network, mix
from .rhythm import Rhythm, TimeSampler
from .rng import (
    Weighted,
    between,
    pick,
    rand_b32,
    rand_b64,
    rand_hex,
    rand_uuid,
    stable_b32,
    stable_b62,
    stable_hex,
    stable_seed,
)
from .timefmt import Clock, HOUR_MS, hour_of_week
from .world import HOME_REGION, Account, Employee, IamUser, Role, World

TYPE_ID = "aws:cloudtrail"
SESSION_MS = 6 * HOUR_MS
_TLS = (
    ("TLSv1.3", "TLS_AES_128_GCM_SHA256"),
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
    ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256"),
)
_MANAGED_POLICIES = (
    "AmazonS3ReadOnlyAccess",
    "CloudWatchLogsFullAccess",
    "AmazonSSMManagedInstanceCore",
    "AmazonEC2ContainerRegistryReadOnly",
    "AWSLambdaBasicExecutionRole",
    "AmazonSQSFullAccess",
    "AmazonDynamoDBReadOnlyAccess",
    "SecretsManagerReadWrite",
    "AmazonKinesisReadOnlyAccess",
    "CloudWatchAgentServerPolicy",
    "AWSXRayDaemonWriteAccess",
    "AmazonEKSWorkerNodePolicy",
)
_INSTANCE_TYPES = (
    "m5.large",
    "m5.xlarge",
    "m6i.large",
    "m6i.2xlarge",
    "c6i.xlarge",
    "c7g.large",
    "r6i.xlarge",
    "t3.medium",
    "t3.large",
    "m7g.xlarge",
)
_EC2_FILTERS = (
    "vpc-id",
    "instance-state-name",
    "tag:Name",
    "group-id",
    "subnet-id",
    "attachment.instance-id",
    "private-dns-name",
    "tag:kubernetes.io/cluster/main",
    "network-interface-id",
    "tag:aws:autoscaling:groupName",
    "availability-zone",
)
_COMMANDS = {
    "s3": ("s3.ls", "s3.cp", "s3.sync", "s3api.get-object", "s3api.list-objects-v2"),
    "sts": ("sts.get-caller-identity",),
    "ec2": ("ec2.describe-instances", "ec2.describe-security-groups"),
    "logs": ("logs.tail", "logs.filter-log-events"),
    "ssm": ("ssm.get-parameter", "ssm.start-session"),
    "eks": ("eks.update-kubeconfig", "eks.get-token"),
    "ecr": ("ecr.get-login-password",),
    "secretsmanager": ("secretsmanager.get-secret-value",),
    "lambda": ("lambda.invoke",),
}

# Errors that happen in every healthy account: (probability, error code, message).
NATURAL_ERRORS = {
    "GetObject": (0.012, "NoSuchKey", "The specified key does not exist."),
    "HeadObject": (0.05, "NoSuchKey", "The specified key does not exist."),
    "CreateLogStream": (
        0.07,
        "ResourceAlreadyExistsException",
        "The specified log stream already exists",
    ),
    "CreateLogGroup": (
        0.6,
        "ResourceAlreadyExistsException",
        "The specified log group already exists",
    ),
    "GetParameter": (
        0.015,
        "ParameterNotFound",
        "An error occurred (ParameterNotFound) when calling the GetParameter operation",
    ),
    "GetSecretValue": (
        0.004,
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret.",
    ),
    "GetBucketPolicy": (0.2, "NoSuchBucketPolicy", "The bucket policy does not exist"),
    "GetBucketLifecycle": (
        0.25,
        "NoSuchLifecycleConfiguration",
        "The lifecycle configuration does not exist",
    ),
    "GetBucketCors": (0.6, "NoSuchCORSConfiguration", "The CORS configuration does not exist"),
    "GetBucketWebsite": (
        0.85,
        "NoSuchWebsiteConfiguration",
        "The specified bucket does not have a website configuration",
    ),
    "GetBucketReplication": (
        0.8,
        "ReplicationConfigurationNotFoundError",
        "The replication configuration was not found",
    ),
    "GetBucketTagging": (0.3, "NoSuchTagSet", "The TagSet does not exist"),
    "GetBucketObjectLockConfiguration": (
        0.85,
        "ObjectLockConfigurationNotFoundError",
        "Object Lock configuration does not exist for this bucket",
    ),
    "GetBucketPublicAccessBlock": (
        0.1,
        "NoSuchPublicAccessBlockConfiguration",
        "The public access block configuration was not found",
    ),
    "PutItem": (0.03, "ConditionalCheckFailedException", "The conditional request failed"),
    "UpdateItem": (0.03, "ConditionalCheckFailedException", "The conditional request failed"),
    "GetTable": (0.06, "EntityNotFoundException", "Entity Not Found"),
    "GetPartition": (0.08, "EntityNotFoundException", "Entity Not Found"),
    "CreatePartition": (0.08, "AlreadyExistsException", "Partition already exists."),
    "BatchCreatePartition": (0.03, "AlreadyExistsException", "Partition already exists."),
    "GetRole": (0.04, "NoSuchEntityException", "The role with name cannot be found."),
    "GetRolePolicy": (0.05, "NoSuchEntityException", "The role policy with name cannot be found."),
    "GetLoginProfile": (0.5, "NoSuchEntityException", "Login Profile for User cannot be found."),
    "GetInstanceProfile": (0.04, "NoSuchEntityException", "Instance Profile cannot be found."),
    "DescribeInstances": (0.003, "Client.RequestLimitExceeded", "Request limit exceeded."),
    "DescribeNetworkInterfaces": (0.004, "Client.RequestLimitExceeded", "Request limit exceeded."),
    "RunInstances": (
        0.04,
        "Server.InsufficientInstanceCapacity",
        "We currently do not have sufficient capacity in the Availability Zone you requested.",
    ),
    "DescribeStacks": (0.03, "ValidationException", "Stack with id does not exist"),
    "UpdateStack": (0.2, "ValidationException", "No updates are to be performed."),
    "GetQueryExecution": (0.004, "InvalidRequestException", "QueryExecution was not found"),
    "BatchGetImage": (0.006, "ImageNotFoundException", "Requested image not found"),
    "DescribeRepositories": (
        0.01,
        "RepositoryNotFoundException",
        "The repository does not exist in the registry",
    ),
    "Invoke": (0.004, "TooManyRequestsException", "Rate Exceeded."),
    "GetMetricData": (0.004, "ThrottlingException", "Rate exceeded"),
    "GetResources": (0.01, "ThrottledException", "Rate exceeded"),
    "DescribeTasks": (0.01, "ClusterNotFoundException", "Cluster not found."),
    "AssumeRole": (0.008, "AccessDenied", ""),
}
_DENIED_CODE = {
    "ec2": "Client.UnauthorizedOperation",
    "s3": "AccessDenied",
    "kms": "AccessDenied",
    "sts": "AccessDenied",
    "iam": "AccessDenied",
}


def record(
    rng: Any,
    identity: Dict[str, Any],
    account_id: str,
    region: str,
    ip: str,
    user_agent: str,
    when: str,
    source: str,
    name: str,
    params: Any = None,
    response: Any = None,
    error: Optional[Tuple[str, str]] = None,
    resources: Any = None,
    additional: Any = None,
    read_only: Optional[bool] = None,
    event_type: str = "AwsApiCall",
    vpce: Optional[str] = None,
    console: bool = False,
    tls: int = 0,
    service_details: Any = None,
) -> Dict[str, Any]:
    """One CloudTrail record. `when` is `2026-12-20T10:00:01Z`; `error` is `(code, message)`.

    Pass `response=None` together with an error, as AWS does for a failed call.
    """
    data = name in DATA_EVENTS
    event = {
        "eventVersion": "1.09" if data else "1.08",
        "userIdentity": identity,
        "eventTime": when,
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userAgent": user_agent,
    }  # type: Dict[str, Any]
    if error:
        if error[0]:
            event["errorCode"] = error[0]
        if error[1]:
            event["errorMessage"] = error[1]
    event["requestParameters"] = params
    event["responseElements"] = response
    if additional:
        event["additionalEventData"] = additional
    event["requestID"] = rand_uuid(rng)
    event["eventID"] = rand_uuid(rng)
    event["readOnly"] = is_read_only(name) if read_only is None else read_only
    if resources:
        event["resources"] = resources
    event["eventType"] = event_type
    event["managementEvent"] = not data
    event["recipientAccountId"] = account_id
    if service_details:
        event["serviceEventDetails"] = service_details
    if vpce:
        event["vpcEndpointId"] = vpce
    event["eventCategory"] = "Data" if data else "Management"
    if tls >= 0 and event_type == "AwsApiCall" and not ip.endswith(".amazonaws.com"):
        version, cipher = _TLS[tls % len(_TLS)]
        event["tlsDetails"] = {
            "tlsVersion": version,
            "cipherSuite": cipher,
            "clientProvidedHostHeader": "%s.%s.amazonaws.com" % (source.split(".")[0], region),
        }
    if console:
        event["sessionCredentialFromConsole"] = "true"
    return event


def role_identity(
    account: Account,
    role_name: str,
    role_id: str,
    session: str,
    access_key: str,
    created: str,
    path: str = "",
    mfa: str = "false",
) -> Dict[str, Any]:
    """`userIdentity` of an assumed-role session."""
    return {
        "type": "AssumedRole",
        "principalId": "%s:%s" % (role_id, session),
        "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (account.id, role_name, session),
        "accountId": account.id,
        "accessKeyId": access_key,
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": role_id,
                "arn": "arn:aws:iam::%s:role/%s%s" % (account.id, path, role_name),
                "accountId": account.id,
                "userName": role_name,
            },
            "attributes": {"creationDate": created, "mfaAuthenticated": mfa},
        },
    }


def sso_identity(
    account: Account, permission_set: str, email: str, access_key: str, created: str
) -> Dict[str, Any]:
    """`userIdentity` of a person signed in through IAM Identity Center."""
    role_name, role_id = account.sso_roles[permission_set]
    return role_identity(
        account,
        role_name,
        role_id,
        email,
        access_key,
        created,
        path="aws-reserved/sso.amazonaws.com/",
    )


def user_identity(user: IamUser, account: Account, access_key: str) -> Dict[str, Any]:
    """`userIdentity` of an IAM user with a long-lived key."""
    return {
        "type": "IAMUser",
        "principalId": user.user_id,
        "arn": user.arn,
        "accountId": account.id,
        "accessKeyId": access_key,
        "userName": user.name,
    }


def root_identity(account: Account) -> Dict[str, Any]:
    return {
        "type": "Root",
        "principalId": account.id,
        "arn": "arn:aws:iam::%s:root" % account.id,
        "accountId": account.id,
        "accessKeyId": "",
    }


def portal_identity(account: Account, email: str) -> Dict[str, Any]:
    """`userIdentity` on IAM Identity Center portal events, recorded in the management account."""
    return {
        "type": "Unknown",
        "principalId": account.id,
        "arn": "",
        "accountId": account.id,
        "accessKeyId": "",
        "userName": email,
    }


def session_key(seed: int, *parts: Any) -> str:
    """A temporary access key id (ASIA...) that stays the same for one session."""
    return "ASIA" + stable_b32(16, seed, "asia", *parts)


def denied(arn: str, service: str, name: str, resource: str, rng: Any = None) -> Tuple[str, str]:
    """The error pair AWS returns when an identity policy does not allow a call."""
    code = _DENIED_CODE.get(service, "AccessDeniedException")
    action = "%s:%s" % (service, name.split("2")[0] if service == "lambda" else name)
    message = (
        "User: %s is not authorized to perform: %s on resource: %s because no identity-based policy "
        "allows the %s action" % (arn, action, resource, action)
    )
    if service == "ec2":
        message = "You are not authorized to perform this operation. " + message
        if rng is not None:
            message += ". Encoded authorization failure message: " + rand_b64(
                rng, between(rng, 380, 620)
            ).replace("+", "-").replace("/", "_")
    return code, message


class Caller(object):
    """Who makes a burst of calls, and from where."""

    __slots__ = (
        "account",
        "region",
        "identity",
        "arn",
        "ip",
        "user_agent",
        "kind",
        "permission_set",
        "role",
        "console",
        "vpce",
        "tls",
        "affinity",
        "mix",
        "base_agent",
    )

    def __init__(
        self,
        account: Account,
        region: str,
        identity: Dict[str, Any],
        arn: str,
        ip: str,
        user_agent: str,
        kind: str,
        mix_name: str,
        affinity: int,
    ):
        self.account = account
        self.region = region
        self.identity = identity
        self.arn = arn
        self.ip = ip
        self.user_agent = user_agent
        self.base_agent = user_agent
        self.kind = kind  # role, user or human
        self.mix = mix_name
        self.affinity = affinity  # which resources this caller tends to touch
        self.permission_set = ""
        self.role = None  # type: Optional[Role]
        self.console = False
        self.vpce = None  # type: Optional[str]
        self.tls = affinity % 3


class CloudTrailSource(object):
    """Generates ordinary CloudTrail activity for every account and region."""

    name = "cloudtrail"
    type_id = TYPE_ID

    def __init__(self, world: World, rhythm: Rhythm):
        self.world = world
        self.rhythm = rhythm
        self.seed = world.seed
        self.clock = Clock()
        self.sources = {}  # type: Dict[str, str]
        self.names = {}  # type: Dict[str, Weighted]
        for key, (source, names) in catalog().items():
            self.sources[key] = source
            self.names[key] = Weighted(names)
        self.mix_home = dict(
            (name, Weighted(sorted(weights.items()))) for name, weights in MIXES.items()
        )
        self.mix_away = dict(
            (name, Weighted(sorted((k, w) for k, w in weights.items() if k not in GLOBAL_SERVICES)))
            for name, weights in MIXES.items()
        )
        self.role_pickers = [
            Weighted([(role, role.weight) for role in account.roles]) for account in world.accounts
        ]
        self.user_pickers = [
            Weighted([(user, user.weight) for user in account.iam_users])
            for account in world.accounts
        ]
        self.bucket_style = {}  # type: Dict[str, int]
        for account in world.accounts:
            for bucket in account.buckets:
                self.bucket_style[bucket] = _bucket_style(bucket)
            rhythm.add_group(
                "aws:%d" % account.idx,
                [p.idx for p in world.employees if any(a == account.idx for a, _ in p.aws)],
            )
        rhythm.add_group("aws:any", [p.idx for p in world.employees if p.aws])
        self._parts = {}  # type: Dict[str, Tuple[Account, str, List[float], List[float]]]
        self._partitions = []  # type: List[Partition]
        for account, region, share in world.partitions():
            group = "aws:any" if account.env == "mgmt" else "aws:%d" % account.idx
            rate, p_human = rhythm.mixed(group, account.human_share)
            key = "%s/%s" % (account.id, region)
            self._parts[key] = (account, region, rate, p_human)
            self._partitions.append(Partition(key, share, rate))
        self._sessions = {}  # type: Dict[Tuple[Any, ...], Tuple[Dict[str, Any], str, str, Optional[str]]]

    # -- planning ------------------------------------------------------------------

    def partitions(self) -> List[Partition]:
        return self._partitions

    def path(self, partition: str, end: int, tag: str) -> str:
        """The object key CloudTrail would use for a file delivered at `end`."""
        account_id, region = partition.split("/")
        stamp = self.clock.seconds(end)
        compact = stamp[:4] + stamp[5:7] + stamp[8:10] + "T" + stamp[11:13] + stamp[14:16] + "Z"
        return "AWSLogs/%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s_%s.json.gz" % (
            account_id,
            region,
            self.clock.day_path(end),
            account_id,
            region,
            compact,
            tag,
        )

    @staticmethod
    def file_tag(seed: int, partition: str, index: int) -> str:
        return stable_b62(16, seed, "ct-file", partition, index)

    @staticmethod
    def wrap(texts: List[str]) -> bytes:
        """The file body: `{"Records":[...]}` on one line, as CloudTrail writes it."""
        return ('{"Records":[' + ",".join(texts) + "]}").encode("ascii")

    # -- generation ----------------------------------------------------------------

    def generate(self, unit: Unit, rng: Any) -> Sink:
        account, region, rate, p_human = self._parts[unit.partition]
        sampler = TimeSampler(unit.start, unit.end, rate)
        sink = Sink(unit.budget)
        last = unit.end - 1
        has_users = len(self.user_pickers[account.idx]) > 0
        if len(self._sessions) > 20000:
            self._sessions.clear()
        while not sink.full:
            ms = sampler.sample(rng)
            if rng.random() < p_human[hour_of_week(ms)]:
                self._human_burst(sink, rng, account, region, ms, last)
            elif has_users and rng.random() < 0.07:
                self._user_burst(sink, rng, account, region, ms, last)
            else:
                self._role_burst(sink, rng, account, region, ms, last)
        return sink

    # Role sessions of services ------------------------------------------------------

    def _role_session(
        self, account: Account, region: str, role: Role, slot: int, ms: int
    ) -> Tuple[Dict[str, Any], str, str, Optional[str]]:
        """Identity, session name, source address and VPC endpoint of one role session."""
        period = ms // SESSION_MS
        key = (account.idx, region, role.name, slot, period)
        found = self._sessions.get(key)
        if found is not None:
            return found
        if role.kind == "ecs":
            session = stable_hex(
                32, self.seed, "task", account.id, role.name, slot, ms // (4 * SESSION_MS)
            )
        elif role.kind == "lambda":
            session = role.name.replace("-lambda-role", "-handler")
        elif role.kind == "node" and role.mix == "node":
            session = "i-0" + stable_hex(
                16, self.seed, "instance", account.id, region, role.name, slot
            )
        elif role.name == "github-actions-deploy":
            session = "GitHubActions"
        elif role.name == "terraform-apply":
            session = "terraform-run-" + stable_hex(8, self.seed, "tf", account.id, period, slot)
        elif role.name == "DatadogIntegrationRole":
            session = "DatadogAWSIntegration"
        elif role.kind == "data":
            session = "%s-%d" % (role.name.split("-")[0], slot)
        else:
            session = "%d" % (
                1700000000000000000 + stable_seed(self.seed, role.name, slot, period) % 10**17
            )
        created = self.clock.seconds(
            period * SESSION_MS + int(mix(slot, period, account.idx) * 3000) * 1000
        )
        access_key = session_key(self.seed, account.id, region, role.name, slot, period)
        identity = role_identity(account, role.name, role.role_id, session, access_key, created)
        if role.kind == "node" and role.mix == "node":
            identity["sessionContext"]["ec2RoleDelivery"] = "2.0"
        vpce = None
        if role.network == "aws":
            ip = role.service
            identity["invokedBy"] = role.service
        elif role.network == "external":
            ip = role.ips[slot % len(role.ips)]
        elif role.network == "vpce":
            ip = "10.%d.%d.%d" % (
                16 + account.idx * 8 + stable_seed(region) % 8,
                int(mix(slot, account.idx, 7) * 255),
                4 + int(mix(slot, account.idx, 11) * 250),
            )
            endpoints = account.vpc_endpoints[region]
            vpce = endpoints[slot % len(endpoints)]
        else:
            nat = account.nat_ips[region]
            ip = nat[slot % len(nat)]
        found = (identity, session, ip, vpce)
        self._sessions[key] = found
        return found

    def _role_burst(
        self, sink: Sink, rng: Any, account: Account, region: str, ms: int, last: int
    ) -> None:
        role = self.role_pickers[account.idx].pick(rng)
        slot = int(
            rng.random() * rng.random() * role.sessions
        )  # some sessions are busier than others
        identity, session, ip, vpce = self._role_session(account, region, role, slot, ms)
        caller = Caller(
            account,
            region,
            identity,
            identity["arn"],
            ip,
            role.service if role.network == "aws" else role.user_agent,
            "role",
            role.mix,
            stable_seed(role.name) % 9973 + slot,
        )
        caller.role = role
        caller.vpce = vpce
        if rng.random() < 0.06 and role.network != "aws":
            if not sink.add(ms, self._assumed_by_service(rng, caller, role, session, ms)):
                return
        count = 1 + int(rng.expovariate(1.0 / (22.0 if role.kind in ("node", "data") else 9.0)))
        gap = 40.0 if role.kind in ("ecs", "lambda") else 400.0
        self._calls(sink, rng, caller, ms, last, count, gap)

    def _assumed_by_service(
        self, rng: Any, caller: Caller, role: Role, session: str, ms: int
    ) -> Dict[str, Any]:
        """The AssumeRole record written when an AWS service takes a role on behalf of a workload."""
        account = caller.account
        role_arn = "arn:aws:iam::%s:role/%s" % (account.id, role.name)
        identity = {"type": "AWSService", "invokedBy": role.service}
        response = {
            "credentials": {
                "accessKeyId": caller.identity["accessKeyId"],
                "sessionToken": "IQoJb3JpZ2luX2Vj" + rand_b64(rng, 340),
                "expiration": self.clock.seconds(ms + SESSION_MS),
            },
            "assumedRoleUser": {
                "assumedRoleId": "%s:%s" % (role.role_id, session),
                "arn": caller.arn,
            },
        }
        return record(
            rng,
            identity,
            account.id,
            caller.region,
            role.service,
            role.service,
            self.clock.seconds(ms),
            "sts.amazonaws.com",
            "AssumeRole",
            {"roleArn": role_arn, "roleSessionName": session},
            response,
            resources=[{"accountId": account.id, "type": "AWS::IAM::Role", "ARN": role_arn}],
            additional=None,
            read_only=True,
        )

    # Tools with long-lived keys -----------------------------------------------------

    def _user_burst(
        self, sink: Sink, rng: Any, account: Account, region: str, ms: int, last: int
    ) -> None:
        user = self.user_pickers[account.idx].pick(rng)
        key = (
            user.access_keys[0]
            if len(user.access_keys) == 1 or rng.random() < 0.8
            else user.access_keys[1]
        )
        caller = Caller(
            account,
            region,
            user_identity(user, account, key),
            user.arn,
            user.ips[int(rng.random() * len(user.ips))],
            user.user_agent,
            "user",
            user.mix,
            stable_seed(user.name) % 9973,
        )
        self._calls(sink, rng, caller, ms, last, 1 + int(rng.expovariate(1.0 / 14.0)), 300.0)

    # People -------------------------------------------------------------------------

    def _human_burst(
        self, sink: Sink, rng: Any, account: Account, region: str, ms: int, last: int
    ) -> None:
        hour = hour_of_week(ms)
        if account.env == "mgmt":
            person = self.rhythm.pick(rng, "aws:any", hour)
            grants = [p for a, p in person.aws if a == account.idx]
            if not grants or rng.random() < 0.7:
                self._portal_burst(sink, rng, account, region, person, ms, last)
                return
            permission_set = grants[0]
        else:
            person = self.rhythm.pick(rng, "aws:%d" % account.idx, hour)
            permission_set = [p for a, p in person.aws if a == account.idx][0]
        ip, _kind = employee_network(self.world, person, ms)
        period = ms // (8 * HOUR_MS)
        access_key = session_key(self.seed, account.id, person.email, permission_set, period)
        created = self.clock.seconds(
            period * 8 * HOUR_MS + int(mix(person.idx, period) * 1800) * 1000
        )
        identity = sso_identity(account, permission_set, person.email, access_key, created)
        style = rng.random()
        if style < 0.6:
            caller = Caller(
                account,
                region,
                identity,
                identity["arn"],
                ip,
                person.browser_ua,
                "human",
                "console",
                int(rng.random() * 100000),
            )
            caller.console = True
            count, gap = 3 + int(rng.expovariate(1.0 / 18.0)), 2500.0
            if rng.random() < 0.18:
                if not self._console_sign_in(sink, rng, caller, person, permission_set, ms):
                    return
                ms = min(last, ms + between(rng, 1500, 6000))
        elif style < 0.92 or person.team not in ("infra", "sre", "platform"):
            caller = Caller(
                account,
                region,
                identity,
                identity["arn"],
                ip,
                person.cli_ua,
                "human",
                "cli",
                person.idx * 31 + int(rng.random() * 6),
            )
            count, gap = 1 + int(rng.expovariate(1.0 / 6.0)), 4000.0
        else:
            caller = Caller(
                account,
                region,
                identity,
                identity["arn"],
                ip,
                person.terraform_ua,
                "human",
                "deploy",
                person.idx * 31,
            )
            count, gap = 20 + int(rng.expovariate(1.0 / 60.0)), 150.0
        caller.permission_set = permission_set
        self._calls(sink, rng, caller, ms, last, count, gap)

    def _console_sign_in(
        self, sink: Sink, rng: Any, caller: Caller, person: Employee, permission_set: str, ms: int
    ) -> bool:
        """AssumeRoleWithSAML then ConsoleLogin, as written when someone opens the console from the portal."""
        account = caller.account
        for event in sign_in_events(
            rng,
            self.clock,
            account,
            caller.region,
            person.email,
            permission_set,
            caller.identity,
            caller.ip,
            person.browser_ua,
            ms,
        ):
            if not sink.add(ms, event):
                return False
            ms += 900
        return True

    def _portal_burst(
        self,
        sink: Sink,
        rng: Any,
        account: Account,
        region: str,
        person: Employee,
        ms: int,
        last: int,
    ) -> None:
        """Someone opens the access portal and picks an account and role."""
        ip, _kind = employee_network(self.world, person, ms)
        identity = portal_identity(account, person.email)
        target_idx, permission_set = person.aws[int(rng.random() * len(person.aws))]
        target = self.world.accounts[target_idx]
        steps = [
            ("signin.amazonaws.com", "UserAuthentication", None),
            ("sso.amazonaws.com", "Authenticate", None),
            ("sso.amazonaws.com", "ListApplications", None),
            ("sso.amazonaws.com", "ListAccounts", None),
            ("sso.amazonaws.com", "ListAccountRoles", {"account_id": target.id}),
        ]
        if rng.random() < 0.7:
            steps.append(
                (
                    "sso.amazonaws.com",
                    "Federate",
                    {"role_name": permission_set, "account_id": target.id},
                )
            )
        else:
            steps.append(
                (
                    "sso.amazonaws.com",
                    "GetRoleCredentials",
                    {"role_name": permission_set, "account_id": target.id},
                )
            )
        for source, name, details in steps[between(rng, 0, 3) :]:
            additional = None
            if name == "UserAuthentication":
                additional = {
                    "AuthWorkflowID": rand_uuid(rng),
                    "UserName": person.email,
                    "CredentialType": "EXTERNAL_IDP",
                    "LoginTo": "https://example-corp.awsapps.example.com/start",
                }
            event = record(
                rng,
                identity,
                account.id,
                region,
                ip,
                person.browser_ua if name != "GetRoleCredentials" else person.cli_ua,
                self.clock.seconds(ms),
                source,
                name,
                None,
                {name: "Success"} if name == "UserAuthentication" else None,
                additional=additional,
                read_only=name != "Federate",
                event_type="AwsConsoleSignIn"
                if name == "UserAuthentication"
                else "AwsServiceEvent",
                service_details=details,
            )
            if not sink.add(ms, event):
                return
            ms = min(last, ms + between(rng, 300, 4000))

    # Calls --------------------------------------------------------------------------

    def _calls(
        self, sink: Sink, rng: Any, caller: Caller, ms: int, last: int, count: int, gap: float
    ) -> None:
        """Add `count` API calls by one caller, `gap` milliseconds apart on average."""
        home = caller.region == HOME_REGION
        services = (self.mix_home if home else self.mix_away)[caller.mix]
        seconds = self.clock.seconds
        key = services.pick(rng)
        for _ in range(count):
            if rng.random() < 0.45:  # callers tend to stay with a service for a few calls
                key = services.pick(rng)
            name = self.names[key].pick(rng)
            if key == "iam" and name.endswith("AccessKey") and caller.kind != "user":
                name = "ListAccessKeys"  # only tools rotate their own keys; see the catalogue note
            params, response, resources, additional, target = self._params(
                rng, caller, key, name, ms
            )
            error = self._error(rng, caller, key, name, target)
            if error:
                response = None
            source = self.sources[key]
            if caller.mix == "cli" and key in _COMMANDS:
                caller.user_agent = "%s command/%s" % (caller.base_agent, pick(rng, _COMMANDS[key]))
            event_type = "AwsServiceEvent" if name in SERVICE_EVENTS else "AwsApiCall"
            event = record(
                rng,
                caller.identity,
                caller.account.id,
                caller.region,
                caller.ip,
                caller.user_agent,
                seconds(ms),
                source,
                name,
                params,
                response,
                error,
                resources,
                additional,
                event_type=event_type,
                vpce=caller.vpce if key in ("s3", "dynamodb", "kms", "sqs") else None,
                console=caller.console,
                tls=caller.tls,
            )
            if not sink.add(ms, event):
                return
            ms += 1 + int(rng.expovariate(1.0 / gap))
            if ms > last:
                ms = last

    def _error(
        self, rng: Any, caller: Caller, key: str, name: str, target: str
    ) -> Optional[Tuple[str, str]]:
        natural = NATURAL_ERRORS.get(name)
        if natural is not None and rng.random() < natural[0]:
            if name == "AssumeRole":
                return denied(caller.arn, "sts", name, target)
            return natural[1], natural[2]
        role = caller.role
        if role is not None:
            if (
                role.noisy is not None
                and role.noisy[0] == self.sources[key]
                and rng.random() < 0.55
            ):
                return denied(caller.arn, key, name, target)
            roll = rng.random()
            if roll < 0.004:
                return denied(caller.arn, key, name, target, rng)
            if roll < 0.007:
                return "ThrottlingException", "Rate exceeded"
            return None
        if caller.kind == "human":
            read = is_read_only(name)
            limited = caller.permission_set in (
                "ReadOnlyAccess",
                "SecurityAudit",
                "BillingAccess",
                "DataScientist",
            )
            chance = 0.9 if (limited and not read) else (0.04 if limited else 0.012)
            if key in ("secretsmanager", "kms") and caller.permission_set != "AdministratorAccess":
                chance = max(chance, 0.35)
            if rng.random() < chance:
                return denied(caller.arn, key, name, target, rng)
            return None
        return denied(caller.arn, key, name, target) if rng.random() < 0.012 else None

    # Request parameters -------------------------------------------------------------

    def _params(
        self, rng: Any, caller: Caller, key: str, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        """`(requestParameters, responseElements, resources, additionalEventData, target ARN)`."""
        builder = getattr(self, "_p_" + key.replace("-", "_"), None)
        if builder is not None:
            return builder(rng, caller, name, ms)
        return self._p_generic(rng, caller, key, name)

    def _own(self, rng: Any, caller: Caller, items: List[str]) -> str:
        """One of the caller's usual resources: mostly the same few, sometimes another."""
        return items[(caller.affinity + int(rng.random() * rng.random() * 5)) % len(items)]

    def _p_s3(self, rng: Any, caller: Caller, name: str, ms: int) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        bucket = self._own(rng, caller, account.buckets)
        arn = "arn:aws:s3:::" + bucket
        host = "%s.s3.%s.amazonaws.com" % (bucket, caller.region)
        additional = {
            "SignatureVersion": "SigV4",
            "CipherSuite": _TLS[caller.tls][1],
            "bytesTransferredIn": 0,
            "AuthenticationMethod": "AuthHeader",
            "x-amz-id-2": rand_b64(rng, 76),
            "bytesTransferredOut": 0,
        }
        if name in DATA_EVENTS:
            key = self._s3_key(rng, caller, bucket, ms)
            params = {"bucketName": bucket, "Host": host, "key": key}  # type: Dict[str, Any]
            response = None
            size = int(rng.lognormvariate(9.5, 2.2))
            if name == "ListObjects":
                params = {
                    "list-type": "2",
                    "bucketName": bucket,
                    "encoding-type": "url",
                    "prefix": key.rsplit("/", 1)[0] + "/",
                    "delimiter": "/",
                    "Host": host,
                }
                additional["bytesTransferredOut"] = between(rng, 300, 40000)
            elif name in ("GetObject", "GetObjectTagging", "GetObjectAcl"):
                additional["bytesTransferredOut"] = size
            elif name in ("PutObject", "UploadPart", "CopyObject"):
                additional["bytesTransferredIn"] = size
                params["x-amz-server-side-encryption"] = "aws:kms"
                response = {
                    "x-amz-server-side-encryption": "aws:kms",
                    "x-amz-server-side-encryption-aws-kms-key-id": "arn:aws:kms:%s:%s:key/%s"
                    % (caller.region, account.id, self._own(rng, caller, account.kms_keys)),
                }
                if name == "UploadPart":
                    params["partNumber"] = str(between(rng, 1, 400))
                    params["uploadId"] = rand_b64(rng, 64).replace("+", ".").replace("/", "_")
            resources = [
                {"type": "AWS::S3::Object", "ARN": "%s/%s" % (arn, key)},
                {"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn},
            ]
            return params, response, resources, additional, "%s/%s" % (arn, key)
        if name in ("ListBuckets", "GetAccountPublicAccessBlock"):
            additional["bytesTransferredOut"] = between(rng, 2000, 30000)
            return {"Host": "s3.%s.amazonaws.com" % caller.region}, None, None, additional, "*"
        params = {"bucketName": bucket, "Host": host}
        if (
            name.startswith(("GetBucket", "PutBucket", "DeleteBucket"))
            and len(name) > 9
            and name != "DeleteBucket"
        ):
            params[name[9].lower() + name[10:]] = ""
        if name == "PutBucketPolicy":
            params["bucketPolicy"] = benign_bucket_policy(account, bucket)
        elif name == "PutBucketPublicAccessBlock":
            params["PublicAccessBlockConfiguration"] = {
                "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
                "RestrictPublicBuckets": True,
                "BlockPublicPolicy": True,
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
            }
        elif name == "PutBucketTagging":
            params["Tagging"] = {
                "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
                "TagSet": {
                    "Tag": [
                        {"Key": "team", "Value": pick(rng, account.services)},
                        {"Key": "env", "Value": account.env},
                    ]
                },
            }
        additional["bytesTransferredOut"] = between(rng, 100, 3000)
        resources = [{"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn}]
        return params, None, resources, additional, arn

    def _s3_key(self, rng: Any, caller: Caller, bucket: str, ms: int) -> str:
        services = caller.account.services
        svc = services[caller.affinity % len(services)]
        day = self.clock.day_path(ms)
        style = self.bucket_style[bucket]
        if style == 0:
            return "%s/%s/%02d/%s.log.gz" % (svc, day, ms // HOUR_MS % 24, rand_hex(rng, 16))
        if style == 1:
            database = self._own(rng, caller, caller.account.databases)
            return "warehouse/%s/%s_%s/dt=%s/part-%05d-%s.c000.snappy.parquet" % (
                database,
                svc.replace("-", "_"),
                pick(rng, ("events", "facts", "daily", "snapshots", "dim")),
                day.replace("/", "-"),
                between(rng, 0, 400),
                rand_uuid(rng),
            )
        if style == 2:
            return "uploads/%08d/%s.%s" % (
                between(rng, 1, 4000000),
                rand_uuid(rng),
                pick(rng, ("jpg", "png", "pdf", "mp4", "webp", "heic")),
            )
        if style == 3:
            return "%s/%d.%d.%d/%s-%s.%s" % (
                svc,
                between(rng, 1, 9),
                between(rng, 0, 40),
                between(rng, 0, 99),
                svc,
                rand_hex(rng, 7),
                pick(rng, ("zip", "tar.gz", "jar")),
            )
        if style == 4:
            return "env/%s/%s/terraform.tfstate" % (caller.account.env, svc)
        if style == 5:
            return "%s/%s/%s-%02d%02d.sql.gz" % (
                svc,
                day,
                svc,
                ms // HOUR_MS % 24,
                between(rng, 0, 59),
            )
        return "%s/%s/%s.json" % (svc, day, rand_hex(rng, 12))

    def _p_kms(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        arn = "arn:aws:kms:%s:%s:key/%s" % (
            caller.region,
            account.id,
            self._own(rng, caller, account.kms_keys),
        )
        resources = [{"accountId": account.id, "type": "AWS::KMS::Key", "ARN": arn}]
        if name in (
            "Decrypt",
            "GenerateDataKey",
            "Encrypt",
            "GenerateDataKeyWithoutPlaintext",
            "ReEncrypt",
        ):
            roll = rng.random()
            if roll < 0.5:
                bucket = self._own(rng, caller, account.buckets)
                context = {
                    "aws:s3:arn": "arn:aws:s3:::%s/%s"
                    % (bucket, self._s3_key(rng, caller, bucket, ms))
                }
            elif roll < 0.7:
                context = {"SecretARN": self._secret_arn(rng, caller)[0]}
            elif roll < 0.85:
                context = {"aws:ebs:id": "vol-0" + rand_hex(rng, 16)}
            else:
                context = {
                    "PARAMETER_ARN": "arn:aws:ssm:%s:%s:parameter%s"
                    % (caller.region, account.id, self._own(rng, caller, account.parameters))
                }
            params = {"encryptionContext": context, "encryptionAlgorithm": "SYMMETRIC_DEFAULT"}  # type: Dict[str, Any]
            if name.startswith("GenerateDataKey"):
                params = {"keyId": arn, "encryptionContext": context, "keySpec": "AES_256"}
            elif name == "Encrypt":
                params["keyId"] = arn
            return params, None, resources, None, arn
        if name.startswith("List") and name not in (
            "ListResourceTags",
            "ListGrants",
            "ListKeyPolicies",
        ):
            return (None if rng.random() < 0.6 else {"limit": 100}), None, None, None, "*"
        return {"keyId": arn.rsplit("/", 1)[1]}, None, resources, None, arn

    def _secret_arn(self, rng: Any, caller: Caller) -> Tuple[str, str]:
        account = caller.account
        secret = self._own(rng, caller, account.secrets)
        suffix = stable_hex(6, account.id, secret)
        return "arn:aws:secretsmanager:%s:%s:secret:%s-%s" % (
            caller.region,
            account.id,
            secret,
            suffix,
        ), secret

    def _p_secretsmanager(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        arn, secret = self._secret_arn(rng, caller)
        if name in ("ListSecrets", "GetRandomPassword", "BatchGetSecretValue"):
            return ({"maxResults": 100} if name == "ListSecrets" else None), None, None, None, "*"
        return {"secretId": secret if rng.random() < 0.6 else arn}, None, None, None, arn

    def _p_sts(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        if name == "GetCallerIdentity":
            return None, None, None, None, "*"
        if name != "AssumeRole":
            return None, None, None, None, "*"
        target = (
            self.world.accounts[
                (account.idx + 1 + int(rng.random() * 3)) % len(self.world.accounts)
            ]
            if rng.random() < 0.3
            else account
        )
        role = target.roles[int(rng.random() * len(target.roles))]
        arn = "arn:aws:iam::%s:role/%s" % (target.id, role.name)
        session = (
            "botocore-session-%d" % (ms // 1000)
            if rng.random() < 0.5
            else "aws-go-sdk-%d" % (ms * 1000000)
        )
        params = {
            "roleArn": arn,
            "roleSessionName": session,
            "durationSeconds": pick(rng, (900, 3600, 3600, 43200)),
        }
        response = {
            "credentials": {
                "accessKeyId": "ASIA" + rand_b32(rng, 16),
                "sessionToken": "IQoJb3JpZ2luX2Vj" + rand_b64(rng, 340),
                "expiration": self.clock.seconds(ms + HOUR_MS),
            },
            "assumedRoleUser": {
                "assumedRoleId": "%s:%s" % (role.role_id, session),
                "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (target.id, role.name, session),
            },
        }
        resources = [{"accountId": target.id, "type": "AWS::IAM::Role", "ARN": arn}]
        return params, response, resources, None, arn

    def _instance(self, rng: Any, caller: Caller) -> str:
        return "i-0" + stable_hex(
            16,
            self.seed,
            "instance",
            caller.account.id,
            caller.region,
            (caller.affinity + int(rng.random() * 40)) % 600,
        )

    def _p_ec2(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        instance = self._instance(rng, caller)
        target = "arn:aws:ec2:%s:%s:instance/%s" % (caller.region, account.id, instance)
        if name.startswith("Describe") or name.startswith("Get"):
            roll = rng.random()
            if roll < 0.3:
                return {}, None, None, None, "*"
            if roll < 0.55 and "Instance" in name:
                return (
                    {"instancesSet": {"items": [{"instanceId": instance}]}, "filterSet": {}},
                    None,
                    None,
                    None,
                    target,
                )
            field = pick(rng, _EC2_FILTERS)
            value = {
                "vpc-id": "vpc-0" + stable_hex(16, account.id, caller.region),
                "instance-state-name": "running",
                "attachment.instance-id": instance,
            }.get(field) or pick(rng, account.services)
            params = {
                "filterSet": {"items": [{"name": field, "valueSet": {"items": [{"value": value}]}}]}
            }
            if rng.random() < 0.4:
                params["maxResults"] = pick(rng, (100, 200, 1000))
            return params, None, None, None, "*"
        if name == "RunInstances":
            image = "ami-0" + stable_hex(16, self.seed, "ami", caller.affinity % 40)
            subnet = "subnet-0" + stable_hex(16, account.id, caller.region, caller.affinity % 6)
            kind = pick(rng, _INSTANCE_TYPES)
            params = {
                "instancesSet": {"items": [{"imageId": image, "minCount": 1, "maxCount": 1}]},
                "instanceType": kind,
                "blockDeviceMapping": {},
                "monitoring": {"enabled": False},
                "subnetId": subnet,
                "disableApiTermination": False,
                "disableApiStop": False,
                "clientToken": rand_uuid(rng),
                "tagSpecificationSet": {
                    "items": [
                        {
                            "resourceType": "instance",
                            "tags": [
                                {"key": "Name", "value": pick(rng, account.services)},
                                {"key": "env", "value": account.env},
                            ],
                        }
                    ]
                },
            }
            new_id = "i-0" + rand_hex(rng, 16)
            response = {
                "requestId": rand_uuid(rng),
                "reservationId": "r-0" + rand_hex(rng, 16),
                "ownerId": account.id,
                "groupSet": {},
                "instancesSet": {
                    "items": [
                        {
                            "instanceId": new_id,
                            "imageId": image,
                            "instanceState": {"code": 0, "name": "pending"},
                            "privateDnsName": "ip-10-%d-%d-%d.ec2.internal"
                            % (between(rng, 0, 250), between(rng, 0, 250), between(rng, 4, 250)),
                            "instanceType": kind,
                            "launchTime": ms,
                            "subnetId": subnet,
                            "placement": {
                                "availabilityZone": caller.region + pick(rng, "abc"),
                                "tenancy": "default",
                            },
                        }
                    ]
                },
            }
            return params, response, None, None, target
        if name in ("CreateTags", "DeleteTags"):
            params = {
                "resourcesSet": {"items": [{"resourceId": instance}]},
                "tagSet": {
                    "items": [
                        {
                            "key": pick(rng, ("Name", "team", "env", "cost-center", "owner")),
                            "value": pick(rng, account.services),
                        }
                    ]
                },
            }
            return params, {"requestId": rand_uuid(rng), "_return": True}, None, None, target
        if "NetworkInterface" in name or "PrivateIp" in name:
            eni = "eni-0" + rand_hex(rng, 16)
            params = (
                {"networkInterfaceId": eni}
                if name != "CreateNetworkInterface"
                else {
                    "subnetId": "subnet-0"
                    + stable_hex(16, account.id, caller.region, caller.affinity % 6),
                    "description": "aws-K8S-" + instance,
                    "groupSet": {
                        "items": [
                            {"groupId": "sg-0" + stable_hex(16, account.id, caller.affinity % 30)}
                        ]
                    },
                    "privateIpAddressesSet": {},
                }
            )
            return params, {"requestId": rand_uuid(rng), "_return": True}, None, None, target
        params = (
            {"instancesSet": {"items": [{"instanceId": instance}]}}
            if "Instance" in name
            else {
                name.replace("Create", "").replace("Delete", "").replace("Modify", "")[:1].lower()
                + name.replace("Create", "").replace("Delete", "").replace("Modify", "")[1:]
                + "Id": "%s-0%s" % (name[-3:].lower(), rand_hex(rng, 16))
            }
        )
        return params, {"requestId": rand_uuid(rng), "_return": True}, None, None, target

    def _p_iam(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        role = account.roles[(caller.affinity + int(rng.random() * 12)) % len(account.roles)]
        role_arn = "arn:aws:iam::%s:role/%s" % (account.id, role.name)
        if name in (
            "CreateAccessKey",
            "DeleteAccessKey",
            "UpdateAccessKey",
            "ListAccessKeys",
            "GetAccessKeyLastUsed",
            "GetUser",
            "ListAttachedUserPolicies",
            "ListUserPolicies",
            "ListGroupsForUser",
            "ListMFADevices",
            "GetLoginProfile",
            "TagUser",
        ):
            # Tools look at, and rotate, their own keys. Nobody creates keys for someone else here.
            own = caller.identity.get("userName") if caller.kind == "user" else None
            user = own or (
                account.iam_users[int(rng.random() * len(account.iam_users))].name
                if account.iam_users
                else "svc-none"
            )
            arn = "arn:aws:iam::%s:user/%s" % (account.id, user)
            if name == "CreateAccessKey":
                new_key = "AKIA" + rand_b32(rng, 16)
                return (
                    {"userName": user},
                    {
                        "accessKey": {
                            "userName": user,
                            "accessKeyId": new_key,
                            "status": "Active",
                            "createDate": self.clock.seconds(ms),
                        }
                    },
                    None,
                    None,
                    arn,
                )
            if name in ("DeleteAccessKey", "UpdateAccessKey", "GetAccessKeyLastUsed"):
                params = {
                    "userName": user,
                    "accessKeyId": "AKIA"
                    + stable_b32(16, self.seed, "old", user, ms // (HOUR_MS * 24)),
                }
                if name == "UpdateAccessKey":
                    params["status"] = "Inactive"
                return params, None, None, None, arn
            return {"userName": user}, None, None, None, arn
        if (
            "Policy" in name
            and "Role" not in name
            or name in ("ListEntitiesForPolicy", "ListPolicyVersions")
        ):
            policy_arn = (
                "arn:aws:iam::%s:policy/%s-policy" % (account.id, role.name)
                if rng.random() < 0.6
                else ("arn:aws:iam::aws:policy/" + pick(rng, _MANAGED_POLICIES))
            )
            if name in ("ListPolicies", "GetAccountPasswordPolicy"):
                return (
                    ({"scope": "Local", "onlyAttached": True} if name == "ListPolicies" else None),
                    None,
                    None,
                    None,
                    "*",
                )
            params = {"policyArn": policy_arn}  # type: Dict[str, Any]
            if "Version" in name:
                params["versionId"] = "v%d" % between(rng, 1, 5)
            if name in ("CreatePolicyVersion",):
                params["policyDocument"] = _policy_document(account, pick(rng, account.buckets))
                params["setAsDefault"] = True
            return params, None, None, None, policy_arn
        if "Role" in name and name not in ("ListRoles",):
            params = {"roleName": role.name}
            if name in ("AttachRolePolicy", "DetachRolePolicy"):
                params["policyArn"] = "arn:aws:iam::aws:policy/" + pick(rng, _MANAGED_POLICIES)
            elif name in ("PutRolePolicy", "GetRolePolicy", "DeleteRolePolicy"):
                params["policyName"] = "%s-inline" % pick(
                    rng, ("s3-access", "kms-decrypt", "sqs-consume", "logs-write")
                )
                if name == "PutRolePolicy":
                    params["policyDocument"] = _policy_document(account, pick(rng, account.buckets))
            elif name == "CreateRole":
                params = {
                    "roleName": "%s-%s" % (pick(rng, account.services), rand_hex(rng, 4)),
                    "assumeRolePolicyDocument": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {
                                        "Service": pick(
                                            rng, ("ecs-tasks.amazonaws.com", "lambda.amazonaws.com")
                                        )
                                    },
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        },
                        separators=(",", ":"),
                    ),
                    "tags": [{"key": "managed-by", "value": "terraform"}],
                }
            return params, None, None, None, role_arn
        if name.startswith(("List", "Get", "Generate")):
            return None, None, None, None, "*"
        return {"roleName": role.name}, None, None, None, role_arn

    def _p_logs(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        services = account.services
        svc = services[(caller.affinity + int(rng.random() * 3)) % len(services)]
        group = (
            pick(
                rng,
                (
                    "/ecs/%s",
                    "/aws/lambda/%s-handler",
                    "/aws/containerinsights/%s/application",
                    "/app/%s",
                ),
            )
            % svc
        )
        arn = "arn:aws:logs:%s:%s:log-group:%s" % (caller.region, account.id, group)
        if name in ("CreateLogStream", "DescribeLogStreams", "GetLogEvents", "DeleteLogStream"):
            params = {"logGroupName": group}  # type: Dict[str, Any]
            if name != "DescribeLogStreams":
                params["logStreamName"] = "%s/%s/%s" % (
                    pick(rng, ("ecs", "app", "fluent-bit")),
                    svc,
                    rand_hex(rng, 32),
                )
            else:
                params.update({"descending": True, "orderBy": "LastEventTime", "limit": 50})
            return params, None, None, None, arn
        if name == "StartQuery":
            params = {
                "logGroupName": group,
                "startTime": ms // 1000 - 3600,
                "endTime": ms // 1000,
                "limit": 1000,
                "queryString": "fields @timestamp, @message | filter @message like /%s/ | sort @timestamp desc"
                % pick(rng, ("ERROR", "timeout", "Exception", "5xx", "panic", "denied")),
            }
            return params, {"queryId": rand_uuid(rng)}, None, None, arn
        if name in ("GetQueryResults", "StopQuery"):
            return {"queryId": rand_uuid(rng)}, None, None, None, arn
        if name.startswith("Describe"):
            return (
                (
                    {"logGroupNamePrefix": group.rsplit("/", 1)[0]}
                    if rng.random() < 0.6
                    else {"limit": 50}
                ),
                None,
                None,
                None,
                "*",
            )
        params = {"logGroupName": group}
        if name == "PutRetentionPolicy":
            params["retentionInDays"] = pick(rng, (7, 14, 30, 90, 365))
        elif name == "FilterLogEvents":
            params.update(
                {
                    "startTime": ms - 900000,
                    "endTime": ms,
                    "filterPattern": pick(rng, ("ERROR", "?WARN ?ERROR", '"status=5"')),
                }
            )
        return params, None, None, None, arn

    def _p_ssm(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        parameter = self._own(rng, caller, account.parameters)
        arn = "arn:aws:ssm:%s:%s:parameter%s" % (caller.region, account.id, parameter)
        if name in (
            "GetParameter",
            "PutParameter",
            "DeleteParameter",
            "GetParameterHistory",
            "LabelParameterVersion",
        ):
            params = {"name": parameter, "withDecryption": True}  # type: Dict[str, Any]
            if name == "PutParameter":
                params = {
                    "name": parameter,
                    "value": "HIDDEN_DUE_TO_SECURITY_REASONS",
                    "type": "SecureString",
                    "overwrite": True,
                }
            return params, None, None, None, arn
        if name == "GetParameters":
            names = [self._own(rng, caller, account.parameters) for _ in range(between(rng, 1, 4))]
            return {"names": names, "withDecryption": True}, None, None, None, arn
        if name == "GetParametersByPath":
            return (
                {
                    "path": parameter.rsplit("/", 1)[0] + "/",
                    "recursive": True,
                    "withDecryption": True,
                },
                None,
                None,
                None,
                arn,
            )
        instance = self._instance(rng, caller)
        target = "arn:aws:ec2:%s:%s:instance/%s" % (caller.region, account.id, instance)
        if name == "UpdateInstanceInformation":
            address = "10.%d.%d.%d" % (
                16 + account.idx * 8,
                int(mix(caller.affinity, 3) * 255),
                4 + int(mix(caller.affinity, 5) * 250),
            )
            params = {
                "instanceId": instance,
                "agentVersion": "3.%d.%d.0" % (between(rng, 1, 3), between(rng, 100, 2500)),
                "agentStatus": "Active",
                "platformType": "Linux",
                "platformName": "Amazon Linux",
                "platformVersion": pick(rng, ("2", "2023")),
                "iPAddress": address,
                "computerName": "ip-%s.ec2.internal" % address.replace(".", "-"),
                "agentName": "amazon-ssm-agent",
                "availabilityZone": caller.region + pick(rng, "abc"),
                "sSMConnectionChannel": "ssmmessages",
            }
            return params, None, None, None, target
        if name.startswith(("Describe", "List")) and "Instance" not in name:
            return ({"maxResults": 50} if rng.random() < 0.5 else None), None, None, None, "*"
        if name in ("StartSession", "SendCommand"):
            params = (
                {"target": instance}
                if name == "StartSession"
                else {
                    "instanceIds": [instance],
                    "documentName": "AWS-RunShellScript",
                    "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
                }
            )
            return (
                params,
                {
                    "sessionId": "%s-0%s"
                    % (caller.identity.get("arn", "x").rsplit("/", 1)[-1], rand_hex(rng, 16))
                },
                None,
                None,
                target,
            )
        return {"instanceId": instance}, None, None, None, target

    def _p_ecr(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        repo = account.services[(caller.affinity + int(rng.random() * 2)) % len(account.services)]
        arn = "arn:aws:ecr:%s:%s:repository/%s" % (caller.region, account.id, repo)
        resources = [{"accountId": account.id, "ARN": arn}]
        if name == "GetAuthorizationToken":
            return None, None, None, None, "*"
        params = {"repositoryName": repo, "registryId": account.id}  # type: Dict[str, Any]
        if name == "GetDownloadUrlForLayer":
            params["layerDigest"] = "sha256:" + rand_hex(rng, 64)
        elif name == "BatchCheckLayerAvailability":
            params["layerDigests"] = [
                "sha256:" + rand_hex(rng, 64) for _ in range(between(rng, 1, 4))
            ]
        elif name in ("BatchGetImage", "PutImage", "DescribeImages", "BatchDeleteImage"):
            tag = (
                "v%d.%d.%d" % (between(rng, 1, 9), between(rng, 0, 60), between(rng, 0, 99))
                if rng.random() < 0.5
                else rand_hex(rng, 40)
            )
            params["imageIds"] = [{"imageTag": tag}]
            if name == "BatchGetImage":
                params["acceptedMediaTypes"] = [
                    "application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                ]
        elif name.startswith(("Describe", "List", "Get")) and name.endswith(
            ("Repositories", "Registry", "Configuration", "Rules")
        ):
            return None, None, None, None, "*"
        return params, None, resources, None, arn

    def _p_dynamodb(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        if not account.tables or name in (
            "ListTables",
            "DescribeLimits",
            "DescribeEndpoints",
            "ListBackups",
            "ListGlobalTables",
            "ListExports",
        ):
            return None, None, None, None, "*"
        table = self._own(rng, caller, account.tables)
        arn = "arn:aws:dynamodb:%s:%s:table/%s" % (caller.region, account.id, table)
        params = {"tableName": table}  # type: Dict[str, Any]
        if name in ("GetItem", "DeleteItem", "UpdateItem"):
            params["key"] = {"pk": "HIDDEN_DUE_TO_SECURITY_REASONS"}
        elif name == "Query":
            params.update(
                {"keyConditionExpression": "pk = :pk", "limit": pick(rng, (1, 10, 25, 100))}
            )
        resources = [{"accountId": account.id, "type": "AWS::DynamoDB::Table", "ARN": arn}]
        return params, None, resources, None, arn

    def _p_lambda(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        if not account.functions or name.startswith(
            ("ListFunctions", "GetAccountSettings", "ListLayers", "ListEventSourceMappings")
        ):
            return None, None, None, None, "*"
        function = self._own(rng, caller, account.functions)
        arn = "arn:aws:lambda:%s:%s:function:%s" % (caller.region, account.id, function)
        resources = [{"accountId": account.id, "type": "AWS::Lambda::Function", "ARN": arn}]
        if name == "Invoke":
            return (
                {"functionName": arn, "invocationType": pick(rng, ("RequestResponse", "Event"))},
                None,
                resources,
                None,
                arn,
            )
        params = {"functionName": function if rng.random() < 0.5 else arn}  # type: Dict[str, Any]
        if name.startswith("UpdateFunctionCode"):
            params.update(
                {
                    "publish": True,
                    "dryRun": False,
                    "s3Bucket": "example-%s-lambda-packages" % account.env,
                    "s3Key": "%s/%s.zip" % (function, rand_hex(rng, 40)),
                }
            )
        return params, None, None, None, arn

    def _p_glue(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        database = self._own(rng, caller, account.databases)
        table = "%s_%s" % (
            pick(rng, account.services).replace("-", "_"),
            pick(rng, ("events", "facts", "daily", "dim")),
        )
        arn = "arn:aws:glue:%s:%s:table/%s/%s" % (caller.region, account.id, database, table)
        if "Job" in name or "Crawler" in name or "Workflow" in name or "Trigger" in name:
            job = "%s-%s" % (
                pick(rng, account.services),
                pick(rng, ("nightly", "hourly", "backfill", "compact")),
            )
            params = {"jobName" if "Job" in name else "name": job}  # type: Dict[str, Any]
            if name in ("GetJobRun", "BatchStopJobRun"):
                params["runId"] = "jr_" + rand_hex(rng, 64)
            return params, None, None, None, arn
        if name in (
            "GetDatabases",
            "GetConnections",
            "GetDataCatalogEncryptionSettings",
            "GetCatalogImportStatus",
            "GetSecurityConfiguration",
            "GetResourcePolicy",
            "GetDevEndpoints",
            "GetMLTransforms",
            "ListSessions",
        ):
            return None, None, None, None, "*"
        if name in ("GetDatabase", "GetTables", "CreateDatabase", "GetUserDefinedFunctions"):
            return (
                {"name" if name == "GetDatabase" else "databaseName": database},
                None,
                None,
                None,
                arn,
            )
        params = {"databaseName": database, "tableName" if "Partition" in name else "name": table}
        if name in ("GetPartition", "CreatePartition", "UpdatePartition", "DeletePartition"):
            params["partitionValues"] = [self.clock.day_path(ms).replace("/", "-")]
        elif name == "GetPartitions":
            params["expression"] = "dt >= '%s'" % self.clock.day_path(
                ms - 7 * 24 * HOUR_MS
            ).replace("/", "-")
        return params, None, None, None, arn

    def _p_athena(
        self, rng: Any, caller: Caller, name: str, ms: int
    ) -> Tuple[Any, Any, Any, Any, str]:
        account = caller.account
        arn = "arn:aws:athena:%s:%s:workgroup/primary" % (caller.region, account.id)
        if name == "StartQueryExecution":
            params = {
                "queryString": "HIDDEN_DUE_TO_SECURITY_REASONS",
                "clientRequestToken": rand_uuid(rng),
                "queryExecutionContext": {
                    "database": self._own(rng, caller, account.databases),
                    "catalog": "AwsDataCatalog",
                },
                "resultConfiguration": {
                    "outputLocation": "s3://example-%s-athena-results/%s/"
                    % (account.env, self.clock.day_path(ms))
                },
                "workGroup": pick(rng, ("primary", "analytics", "etl")),
            }
            return params, {"queryExecutionId": rand_uuid(rng)}, None, None, arn
        if name in (
            "GetQueryExecution",
            "GetQueryResults",
            "StopQueryExecution",
            "GetQueryRuntimeStatistics",
        ):
            return {"queryExecutionId": rand_uuid(rng)}, None, None, None, arn
        if name.startswith("List"):
            return (
                ({"maxResults": 50, "workGroup": "primary"} if rng.random() < 0.5 else None),
                None,
                None,
                None,
                "*",
            )
        return {"workGroup": "primary"}, None, None, None, arn

    def _p_generic(
        self, rng: Any, caller: Caller, key: str, name: str
    ) -> Tuple[Any, Any, Any, Any, str]:
        """Parameters for services without a dedicated builder: plural reads page, others name one resource."""
        account = caller.account
        svc = account.services[(caller.affinity + int(rng.random() * 4)) % len(account.services)]
        arn = "arn:aws:%s:%s:%s:%s/%s" % (
            key,
            caller.region,
            account.id,
            _RESOURCE_WORD.get(key, "resource"),
            svc,
        )
        if name.startswith(("List", "Describe", "Get", "Search")) and (
            name.endswith("s") or rng.random() < 0.25
        ):
            roll = rng.random()
            if roll < 0.45:
                return None, None, None, None, "*"
            params = {"maxResults": pick(rng, (20, 50, 100, 500))}  # type: Dict[str, Any]
            if roll > 0.8:
                params["nextToken"] = rand_b64(rng, between(rng, 40, 160))
            return params, None, None, None, "*"
        param = _RESOURCE_PARAM.get(key, "name")
        value = arn if param.endswith("Arn") else svc  # type: Any
        if key == "sqs":
            value = "https://sqs.%s.amazonaws.com/%s/%s-%s" % (
                caller.region,
                account.id,
                svc,
                pick(rng, ("jobs", "events", "dlq")),
            )
        elif key == "ecs":
            cluster = account.clusters[caller.affinity % len(account.clusters)]
            if "Task" in name and "Definition" not in name:
                return (
                    {
                        "cluster": cluster,
                        "tasks": [
                            stable_hex(
                                32, self.seed, "task", account.id, svc, int(rng.random() * 30)
                            )
                        ],
                    },
                    None,
                    None,
                    None,
                    arn,
                )
            if "Definition" in name:
                return (
                    {"taskDefinition": "%s:%d" % (svc, between(rng, 1, 400))},
                    None,
                    None,
                    None,
                    arn,
                )
            return {"cluster": cluster, "services": [svc]}, None, None, None, arn
        elif key == "eks":
            value = account.clusters[caller.affinity % len(account.clusters)]
        elif key == "monitoring":
            return (
                {
                    "namespace": pick(
                        rng,
                        (
                            "AWS/ECS",
                            "AWS/ApplicationELB",
                            "AWS/RDS",
                            "AWS/Lambda",
                            "AWS/SQS",
                            "Custom/%s" % svc,
                        ),
                    ),
                    "metricName": pick(
                        rng,
                        (
                            "CPUUtilization",
                            "MemoryUtilization",
                            "RequestCount",
                            "TargetResponseTime",
                            "Errors",
                            "Duration",
                            "ApproximateAgeOfOldestMessage",
                        ),
                    ),
                },
                None,
                None,
                None,
                arn,
            )
        elif key == "tagging":
            return (
                {
                    "resourcesPerPage": 100,
                    "resourceTypeFilters": [
                        pick(
                            rng,
                            (
                                "ec2:instance",
                                "s3",
                                "rds:db",
                                "lambda:function",
                                "elasticloadbalancing:loadbalancer",
                                "dynamodb:table",
                            ),
                        )
                    ],
                },
                None,
                None,
                None,
                "*",
            )
        elif key == "cloudtrail":
            value = "arn:aws:cloudtrail:%s:%s:trail/%s" % (HOME_REGION, account.id, account.trail)
            if name == "LookupEvents":
                return (
                    {
                        "lookupAttributes": [
                            {
                                "attributeKey": "EventName",
                                "attributeValue": pick(
                                    rng, ("ConsoleLogin", "RunInstances", "CreateRole")
                                ),
                            }
                        ],
                        "maxResults": 50,
                    },
                    None,
                    None,
                    None,
                    "*",
                )
        elif key == "organizations":
            value = self.world.accounts[int(rng.random() * len(self.world.accounts))].id
        elif key in ("rds", "elasticache", "redshift", "es"):
            value = "%s-%s-%s" % (
                account.env,
                svc,
                pick(rng, ("primary", "replica", "cache", "search")),
            )
        elif key == "route53":
            value = "Z0" + stable_b32(18, self.seed, "zone", caller.affinity % 12)
        return {param: value}, None, None, None, arn


_RESOURCE_PARAM = {
    "rds": "dBInstanceIdentifier",
    "elasticloadbalancing": "targetGroupArn",
    "autoscaling": "autoScalingGroupName",
    "eks": "name",
    "cloudformation": "stackName",
    "sqs": "queueUrl",
    "sns": "topicArn",
    "route53": "hostedZoneId",
    "cloudtrail": "name",
    "config": "configRuleName",
    "organizations": "accountId",
    "events": "name",
    "states": "stateMachineArn",
    "kinesis": "streamName",
    "firehose": "deliveryStreamName",
    "elasticache": "cacheClusterId",
    "es": "domainName",
    "redshift": "clusterIdentifier",
    "sagemaker": "trainingJobName",
    "guardduty": "detectorId",
    "securityhub": "hubArn",
    "access-analyzer": "analyzerArn",
    "wafv2": "name",
    "backup": "backupVaultName",
    "appconfig": "applicationId",
    "cognito-idp": "userPoolId",
    "apigateway": "restApiId",
    "cloudfront": "id",
    "acm": "certificateArn",
    "codebuild": "projectName",
    "elasticmapreduce": "clusterId",
    "ram": "resourceShareArn",
    "sso": "instanceArn",
}
_RESOURCE_WORD = {
    "rds": "db",
    "elasticloadbalancing": "targetgroup",
    "sns": "topic",
    "states": "stateMachine",
    "kinesis": "stream",
    "securityhub": "hub",
    "access-analyzer": "analyzer",
    "acm": "certificate",
    "ram": "resource-share",
    "sso": "instance",
    "cloudformation": "stack",
    "events": "rule",
}


def _bucket_style(bucket: str) -> int:
    """Which object key layout a bucket uses; see `_s3_key`."""
    for words, style in (
        (("log", "audit", "cloudtrail"), 0),
        (("data-lake", "athena", "emr", "ml-training", "export", "report"), 1),
        (("upload", "media", "document", "static", "cdn"), 2),
        (("artifact", "lambda-package"), 3),
        (("terraform", "config"), 4),
        (("backup", "snapshot"), 5),
    ):
        if any(word in bucket for word in words):
            return style
    return 6


def _policy_document(account: Account, bucket: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": ["arn:aws:s3:::%s" % bucket, "arn:aws:s3:::%s/*" % bucket],
                }
            ],
        },
        separators=(",", ":"),
    )


def benign_bucket_policy(account: Account, bucket: str) -> Dict[str, Any]:
    """An ordinary bucket policy: TLS-only, with access for one role of the same account.

    The deny statement has `"Principal": "*"`, which is what trips a careless
    public-bucket rule.
    """
    arn = "arn:aws:s3:::" + bucket
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [arn, arn + "/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "AllowAccountRole",
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::%s:role/%s" % (account.id, account.roles[0].name)
                },
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": arn + "/*",
            },
        ],
    }


def sign_in_events(
    rng: Any,
    clock: Clock,
    account: Account,
    region: str,
    email: str,
    permission_set: str,
    identity: Dict[str, Any],
    ip: str,
    user_agent: str,
    ms: int,
) -> List[Dict[str, Any]]:
    """AssumeRoleWithSAML and ConsoleLogin for a person arriving from the access portal."""
    role_name, role_id = account.sso_roles[permission_set]
    role_arn = account.sso_role_arn(permission_set)
    provider = "arn:aws:iam::%s:saml-provider/%s" % (account.id, account.saml_provider)
    saml_identity = {
        "type": "SAMLUser",
        "principalId": "%s:%s" % (stable_b32(27, account.id, "saml"), email),
        "userName": email,
        "identityProvider": stable_b32(27, account.id, "saml"),
    }
    response = {
        "credentials": {
            "accessKeyId": identity["accessKeyId"],
            "sessionToken": "IQoJb3JpZ2luX2Vj" + rand_b64(rng, 340),
            "expiration": clock.seconds(ms + 12 * HOUR_MS),
        },
        "assumedRoleUser": {"assumedRoleId": "%s:%s" % (role_id, email), "arn": identity["arn"]},
        "subject": email,
        "subjectType": "persistent",
        "issuer": "https://portal.sso.%s.amazonaws.com/saml/assertion/%s"
        % (HOME_REGION, rand_b64(rng, 24).replace("/", "A").replace("+", "B")),
        "audience": "https://signin.aws.amazon.com/saml",
        "nameQualifier": rand_b64(rng, 27).replace("/", "A"),
    }
    assume = record(
        rng,
        saml_identity,
        account.id,
        region,
        ip,
        "aws-internal/3 aws-sdk-java/1.12.%d" % between(rng, 400, 760),
        clock.seconds(ms),
        "sts.amazonaws.com",
        "AssumeRoleWithSAML",
        {
            "sAMLAssertionID": "_" + rand_uuid(rng),
            "roleSessionName": email,
            "roleArn": role_arn,
            "principalArn": provider,
            "durationSeconds": 43200,
        },
        response,
        resources=[
            {"accountId": account.id, "type": "AWS::IAM::Role", "ARN": role_arn},
            {"accountId": account.id, "type": "AWS::IAM::SAMLProvider", "ARN": provider},
        ],
        read_only=True,
    )
    login_identity = dict(identity)
    login_identity.pop("accessKeyId", None)
    login = record(
        rng,
        login_identity,
        account.id,
        region,
        ip,
        user_agent,
        clock.seconds(ms + 900),
        "signin.amazonaws.com",
        "ConsoleLogin",
        None,
        {"ConsoleLogin": "Success"},
        additional={
            "MobileVersion": "No",
            "MFAUsed": "No",
            "SamlProviderArn": provider,
            "LoginTo": "https://console.aws.amazon.com/console/home?region=%s" % region,
        },
        read_only=False,
        event_type="AwsConsoleSignIn",
    )
    return [assume, login]
