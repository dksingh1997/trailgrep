"""Attack scenarios injected into the generated logs, and the answer key that describes them.

Each scenario is a short, ordered sequence of events tied to entities of the world model,
labelled with MITRE ATT&CK technique ids. The events are built with the same functions as
ordinary traffic, then handed to the planner, which places each one in the file that
covers its time.

Attackers always connect from 198.51.100.0/24 or 192.0.2.0/24. Ordinary traffic never
uses those ranges, so "everything from this address" is exact ground truth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import cloudtrail as ct
from . import github as gh
from . import okta as ok
from .rng import between, make_rng, pick, rand_b32, rand_b64, rand_b62, rand_hex, rand_uuid
from .timefmt import Clock, HOUR_MS, date_of, iso_millis, iso_seconds
from .world import (
    ADMIN_POLICY_ARN,
    HOME_REGION,
    Account,
    Employee,
    IamUser,
    Place,
    World,
    haversine_km,
)

MINUTE = 60000
MAX_DURATION_MS = 70 * MINUTE  # no scenario runs longer than this
KALI_AGENT = "aws-cli/2.13.5 Python/3.11.4 Linux/6.1.0-kali9-amd64 exe/x86_64.kali.2023 prompt/off"
BOTO_AGENT = (
    "Boto3/1.34.34 md/Botocore#1.34.34 ua/2.0 os/linux#6.5.0-15-generic md/arch#x86_64 "
    "lang/python#3.11.6 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.34"
)
OLD_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/109.0.0.0 Safari/537.36"
)
ID_FIELDS = {
    "cloudtrail": ("aws:cloudtrail", "eventID"),
    "okta": ("okta:system", "uuid"),
    "github": ("github:audit", "_document_id"),
}


@dataclass
class Injected:
    """One scenario event and where it belongs."""

    source: str  # cloudtrail, okta or github
    partition: str
    ms: int
    event: Dict[str, Any]
    name: str  # eventName, eventType or action
    step: str
    file: str = ""  # filled in by the planner


@dataclass
class Instance:
    """One occurrence of a scenario."""

    scenario: str
    title: str
    description: str
    techniques: List[str]
    tactics: List[str]
    entities: Dict[str, Any] = field(default_factory=dict)
    facts: Dict[str, Any] = field(default_factory=dict)
    events: List[Injected] = field(default_factory=list)
    steps: List[Dict[str, Any]] = field(default_factory=list)
    id: str = ""


class Story(object):
    """Writes the events of one scenario instance, keeping time and step labels."""

    def __init__(self, world: World, rng: Any, start: int, number: int, used: Dict[str, set]):
        self.world = world
        self.rng = rng
        self.clock = Clock()
        self.ms = start
        self.number = number
        self.used = used
        self.events = []  # type: List[Injected]
        self.steps = []  # type: List[Dict[str, Any]]

    # -- entities --------------------------------------------------------------------

    def attacker(self) -> Tuple[str, Place]:
        """A fresh attacker address and the place it geolocates to."""
        index = len(self.used["ips"])
        self.used["ips"].add(index)
        base = "198.51.100.%d" if index < 230 else "192.0.2.%d"
        places = self.world.attacker_places
        return base % (12 + index % 230), places[(index + self.world.seed) % len(places)]

    def employee(self, wanted: Callable[[Employee], bool]) -> Employee:
        """An employee matching `wanted` that no other scenario instance uses, if one is left."""
        candidates = [p for p in self.world.employees if wanted(p)]
        fresh = [p for p in candidates if p.idx not in self.used["people"]] or candidates
        if not fresh:
            raise ValueError(
                "the world has no employee that fits this scenario; use more employees"
            )
        person = fresh[int(self.rng.random() * len(fresh))]
        self.used["people"].add(person.idx)
        return person

    def iam_user(self, envs: Tuple[str, ...], mixes: Tuple[str, ...]) -> Tuple[Account, IamUser]:
        """A tool user from one of `envs`, preferring one no other instance uses.

        The busiest candidates are chosen, so that even a small dataset holds ordinary
        use of the key to compare the attack with.
        """
        choices = [
            (a, u)
            for a in self.world.accounts
            if a.env in envs
            for u in a.iam_users
            if u.mix in mixes
        ]
        fresh = [c for c in choices if c[1].arn not in self.used["users"]] or choices
        busiest = max(user.weight for _account, user in fresh)
        fresh = [c for c in fresh if c[1].weight == busiest]
        account, user = fresh[int(self.rng.random() * len(fresh))]
        self.used["users"].add(user.arn)
        return account, user

    # -- time and steps --------------------------------------------------------------

    def wait(self, low: float, high: float) -> None:
        """Let between `low` and `high` seconds pass."""
        self.ms += between(self.rng, int(low * 1000), int(high * 1000))

    def step(self, name: str, technique: str) -> None:
        self.steps.append(
            {
                "name": name,
                "technique": technique,
                "event_names": [],
                "count": 0,
                "start": None,
                "end": None,
            }
        )

    def _note(
        self, source: str, partition: str, event: Dict[str, Any], name: str
    ) -> Dict[str, Any]:
        step = self.steps[-1]
        if name not in step["event_names"]:
            step["event_names"].append(name)
        step["count"] += 1
        step["start"] = step["start"] or iso_millis(self.ms)
        step["end"] = iso_millis(self.ms)
        self.events.append(Injected(source, partition, self.ms, event, name, step["name"]))
        return event

    # -- event writers ---------------------------------------------------------------

    def aws(
        self,
        account: Account,
        identity: Dict[str, Any],
        ip: str,
        agent: str,
        source: str,
        name: str,
        params: Any = None,
        response: Any = None,
        error: Optional[Tuple[str, str]] = None,
        region: str = HOME_REGION,
        **extra: Any,
    ) -> Dict[str, Any]:
        """Add a CloudTrail record at the current time."""
        event = ct.record(
            self.rng,
            identity,
            account.id,
            region,
            ip,
            agent,
            self.clock.seconds(self.ms),
            source,
            name,
            params,
            response,
            error,
            **extra,
        )
        return self._note("cloudtrail", "%s/%s" % (account.id, region), event, name)

    def deny(
        self,
        account: Account,
        identity: Dict[str, Any],
        ip: str,
        agent: str,
        source: str,
        name: str,
        params: Any = None,
        resource: str = "*",
    ) -> Dict[str, Any]:
        """Add a CloudTrail record of a call that was refused."""
        service = source.split(".")[0]
        arn = identity.get("arn", "")
        return self.aws(
            account,
            identity,
            ip,
            agent,
            source,
            name,
            params,
            error=ct.denied(arn, service, name, resource, self.rng),
        )

    def okta(
        self,
        actor: Dict[str, Any],
        client: Dict[str, Any],
        security: Dict[str, Any],
        kind: str,
        **details: Any,
    ) -> Dict[str, Any]:
        """Add an Okta event at the current time."""
        event = ok.event(
            self.rng, self.clock.millis(self.ms), actor, client, security, kind, **details
        )
        return self._note("okta", "okta", event, kind)

    def github(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Add a GitHub event (built with `gh.git_event` or `gh.web_event` at `self.ms`)."""
        return self._note("github", "github", event, event["action"])


def _s3_extra(rng: Any, out_bytes: int = 0, anonymous: bool = False) -> Dict[str, Any]:
    extra = {
        "SignatureVersion": "SigV4",
        "CipherSuite": "TLS_AES_128_GCM_SHA256",
        "bytesTransferredIn": 0,
        "AuthenticationMethod": "AuthHeader",
        "x-amz-id-2": rand_b64(rng, 76),
        "bytesTransferredOut": out_bytes,
    }
    if anonymous:
        del extra["SignatureVersion"]
        del extra["AuthenticationMethod"]
    return extra


def _attacker_client(
    ip: str, place: Place, agent: str = OLD_CHROME
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    client = ok.client_context(ip, place, place.lat, place.lon, agent, "Windows 10", "CHROME")
    return client, ok.security_context(place, proxy=True)


def _home_client(world: World, person: Employee) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    client = ok.client_context(
        person.home_ip,
        person.place,
        person.lat,
        person.lon,
        person.browser_ua,
        person.os,
        person.browser,
    )
    return client, ok.security_context(person.place)


def _phone_client(person: Employee) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    client = ok.client_context(
        person.mobile_ip,
        person.place,
        person.lat,
        person.lon,
        "Okta Verify/9.12.0 (iPhone; iOS 17.4.1)",
        "iOS",
        "UNKNOWN",
        device="Mobile",
    )
    return client, ok.security_context(person.place)


# -- the scenarios ---------------------------------------------------------------------


def stolen_key_exfil(s: Story) -> Instance:
    """A tool's long-lived access key is used from a new network, to look around and then copy a bucket."""
    rng = s.rng
    account, user = s.iam_user(("prod", "data"), ("storage",))
    key = user.access_keys[0]
    identity = ct.user_identity(user, account, key)
    ip, place = s.attacker()
    bucket = "example-%s-customer-documents" % account.env
    arn = "arn:aws:s3:::" + bucket
    host = "%s.s3.%s.amazonaws.com" % (bucket, HOME_REGION)
    cli = lambda command: "%s command/%s" % (KALI_AGENT, command)  # noqa: E731

    s.step("stolen key used from a new network", "T1078.004")
    s.aws(
        account,
        identity,
        ip,
        cli("sts.get-caller-identity"),
        "sts.amazonaws.com",
        "GetCallerIdentity",
        response={"userId": user.user_id, "account": account.id, "arn": user.arn},
    )

    s.step("enumeration", "T1087.004")
    denied_calls = []
    s.wait(4, 15)
    for source, name, params, allowed in (
        ("iam.amazonaws.com", "ListUsers", None, False),
        ("iam.amazonaws.com", "ListRoles", None, False),
        ("iam.amazonaws.com", "ListAttachedUserPolicies", {"userName": user.name}, True),
        ("iam.amazonaws.com", "GetAccountAuthorizationDetails", None, False),
        ("ec2.amazonaws.com", "DescribeInstances", {"filterSet": {}, "instancesSet": {}}, False),
        ("secretsmanager.amazonaws.com", "ListSecrets", None, False),
        ("s3.amazonaws.com", "ListBuckets", {"Host": "s3.amazonaws.com"}, True),
    ):
        agent = cli("%s.%s" % (source.split(".")[0], name.lower()))
        if allowed:
            extra = (
                {"additional": _s3_extra(rng, between(rng, 4000, 20000))}
                if name == "ListBuckets"
                else {}
            )
            s.aws(account, identity, ip, agent, source, name, params, **extra)
        else:
            s.deny(account, identity, ip, agent, source, name, params)
            denied_calls.append(name)
        s.wait(3, 12)
    for name in ("GetBucketLocation", "GetBucketAcl", "GetBucketPolicy"):
        s.aws(
            account,
            identity,
            ip,
            cli("s3api." + name.lower()),
            "s3.amazonaws.com",
            name,
            {"bucketName": bucket, "Host": host, name[9].lower() + name[10:]: ""},
            additional=_s3_extra(rng, between(rng, 200, 900)),
            resources=[{"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn}],
        )
        s.wait(2, 8)

    s.step("bulk S3 reads", "T1530")
    prefixes = ["contracts/2026/", "kyc/passports/", "statements/2026-11/"]
    for prefix in prefixes:
        s.aws(
            account,
            identity,
            ip,
            cli("s3.sync"),
            "s3.amazonaws.com",
            "ListObjects",
            {
                "list-type": "2",
                "bucketName": bucket,
                "encoding-type": "url",
                "prefix": prefix,
                "Host": host,
            },
            additional=_s3_extra(rng, between(rng, 20000, 90000)),
            resources=[
                {"type": "AWS::S3::Object", "ARN": arn + "/" + prefix},
                {"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn},
            ],
        )
        s.wait(0.5, 3)
    objects = between(rng, 180, 420)
    total = 0
    for _ in range(objects):
        key_name = "%s%08d/%s.pdf" % (pick(rng, prefixes), between(rng, 1, 4000000), rand_uuid(rng))
        size = int(rng.lognormvariate(12.5, 1.0))
        total += size
        s.aws(
            account,
            identity,
            ip,
            cli("s3.sync"),
            "s3.amazonaws.com",
            "GetObject",
            {"bucketName": bucket, "Host": host, "key": key_name},
            additional=_s3_extra(rng, size),
            resources=[
                {"type": "AWS::S3::Object", "ARN": "%s/%s" % (arn, key_name)},
                {"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn},
            ],
        )
        s.wait(0.2, 2.2)
    return Instance(
        "stolen_key_exfil",
        "Stolen access key used from a new network, then enumeration and bulk S3 reads",
        stolen_key_exfil.__doc__ or "",
        ["T1078.004", "T1087.004", "T1580", "T1619", "T1530"],
        ["initial-access", "discovery", "collection"],
        entities={
            "account_id": account.id,
            "account_name": account.name,
            "user_name": user.name,
            "user_arn": user.arn,
            "access_key_id": key,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "bucket": bucket,
            "user_agent": KALI_AGENT,
        },
        facts={
            "usual_ips": user.ips,
            "objects_read": objects,
            "bytes_read": total,
            "denied_calls": sorted(denied_calls),
            "list_calls": len(prefixes),
            "attacker_cidr": ip.rsplit(".", 1)[0] + ".0/24",
        },
    )


def iam_persistence(s: Story) -> Instance:
    """An administrator's session creates a new IAM user, gives it an access key and attaches AdministratorAccess."""
    rng = s.rng
    person = s.employee(
        lambda p: any(
            grant == "AdministratorAccess"
            and s.world.accounts[a].env in ("dev", "shared", "prod", "sandbox")
            for a, grant in p.aws
        )
    )
    account = [
        s.world.accounts[a]
        for a, grant in person.aws
        if grant == "AdministratorAccess"
        and s.world.accounts[a].env in ("dev", "shared", "prod", "sandbox")
    ][0]
    ip, place = s.attacker()
    second_ip, _ = s.attacker()
    key = ct.session_key(s.world.seed, account.id, person.email, "hijacked", s.number)
    identity = ct.sso_identity(
        account, "AdministratorAccess", person.email, key, s.clock.seconds(s.ms - 20 * MINUTE)
    )
    new_user = "%s-%s" % (
        pick(
            rng,
            (
                "svc-backup-sync",
                "cloudwatch-export",
                "support-temp",
                "svc-metrics-relay",
                "aws-health-check",
            ),
        ),
        rand_hex(rng, 2),
    )
    new_arn = "arn:aws:iam::%s:user/%s" % (account.id, new_user)
    new_id = "AIDA" + rand_b32(rng, 17)
    new_key = "AKIA" + rand_b32(rng, 16)

    s.step("look at existing users", "T1087.004")
    s.aws(account, identity, ip, BOTO_AGENT, "iam.amazonaws.com", "ListUsers")
    s.wait(5, 30)

    s.step("create a new IAM user", "T1136.003")
    s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "iam.amazonaws.com",
        "CreateUser",
        {"userName": new_user},
        {
            "user": {
                "path": "/",
                "userName": new_user,
                "userId": new_id,
                "arn": new_arn,
                "createDate": s.clock.seconds(s.ms),
            }
        },
    )
    s.wait(3, 20)

    s.step("create an access key for the new user", "T1098.001")
    created = s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "iam.amazonaws.com",
        "CreateAccessKey",
        {"userName": new_user},
        {
            "accessKey": {
                "userName": new_user,
                "accessKeyId": new_key,
                "status": "Active",
                "createDate": s.clock.seconds(s.ms),
            }
        },
    )
    created_at = s.ms
    s.wait(3, 20)

    s.step("attach the administrator policy", "T1098.003")
    s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "iam.amazonaws.com",
        "AttachUserPolicy",
        {"userName": new_user, "policyArn": ADMIN_POLICY_ARN},
    )
    s.wait(60, 400)

    s.step("use the new key", "T1078.004")
    new_identity = {
        "type": "IAMUser",
        "principalId": new_id,
        "arn": new_arn,
        "accountId": account.id,
        "accessKeyId": new_key,
        "userName": new_user,
    }
    s.aws(
        account,
        new_identity,
        second_ip,
        KALI_AGENT + " command/sts.get-caller-identity",
        "sts.amazonaws.com",
        "GetCallerIdentity",
        response={"userId": new_id, "account": account.id, "arn": new_arn},
    )
    s.wait(2, 9)
    s.aws(
        account,
        new_identity,
        second_ip,
        KALI_AGENT + " command/s3.ls",
        "s3.amazonaws.com",
        "ListBuckets",
        {"Host": "s3.amazonaws.com"},
        additional=_s3_extra(rng, between(rng, 4000, 20000)),
    )
    return Instance(
        "iam_persistence",
        "IAM persistence: new user, new access key, administrator policy",
        iam_persistence.__doc__ or "",
        ["T1136.003", "T1098.001", "T1098.003", "T1078.004"],
        ["persistence", "privilege-escalation"],
        entities={
            "account_id": account.id,
            "account_name": account.name,
            "actor_arn": identity["arn"],
            "actor_email": person.email,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "new_user_name": new_user,
            "new_user_arn": new_arn,
            "new_access_key_id": new_key,
            "policy_arn": ADMIN_POLICY_ARN,
            "second_ip": second_ip,
        },
        facts={
            "create_access_key_event_id": created["eventID"],
            "create_access_key_time": iso_seconds(created_at),
            "new_key_used": True,
            "new_key_calls": ["GetCallerIdentity", "ListBuckets"],
            "actor_usual_ips": person.usual_ips(),
        },
    )


def cloudtrail_tampering(s: Story) -> Instance:
    """A deployment tool's key, used from an unknown address, stops CloudTrail logging and deletes the trail."""
    account, user = s.iam_user(("staging", "dev", "shared"), ("deploy", "storage"))
    key = user.access_keys[0]
    identity = ct.user_identity(user, account, key)
    ip, place = s.attacker()
    trail_arn = "arn:aws:cloudtrail:%s:%s:trail/%s" % (HOME_REGION, account.id, account.trail)

    s.step("inspect the trail", "T1580")
    s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "cloudtrail.amazonaws.com",
        "DescribeTrails",
        {"trailNameList": []},
    )
    s.wait(4, 20)
    s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "cloudtrail.amazonaws.com",
        "GetTrailStatus",
        {"name": trail_arn},
    )
    s.wait(10, 60)

    s.step("stop logging", "T1562.008")
    stopped = s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "cloudtrail.amazonaws.com",
        "StopLogging",
        {"name": trail_arn},
    )
    stopped_at = s.ms
    s.wait(20, 120)

    s.step("delete the trail", "T1562.008")
    deleted = s.aws(
        account,
        identity,
        ip,
        BOTO_AGENT,
        "cloudtrail.amazonaws.com",
        "DeleteTrail",
        {"name": trail_arn},
    )
    return Instance(
        "cloudtrail_tampering",
        "CloudTrail tampering: StopLogging then DeleteTrail",
        cloudtrail_tampering.__doc__ or "",
        ["T1562.008", "T1580", "T1078.004"],
        ["defense-evasion"],
        entities={
            "account_id": account.id,
            "account_name": account.name,
            "actor_arn": user.arn,
            "user_name": user.name,
            "access_key_id": key,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "trail_name": account.trail,
            "trail_arn": trail_arn,
        },
        facts={
            "stop_logging_event_id": stopped["eventID"],
            "stop_logging_time": iso_seconds(stopped_at),
            "delete_trail_event_id": deleted["eventID"],
            "delete_trail_time": iso_seconds(s.ms),
            "trail_deleted": True,
            "usual_ips": user.ips,
        },
    )


def s3_public_bucket(s: Story) -> Instance:
    """An engineer removes a bucket's public access block and adds a policy that lets anyone read it."""
    rng = s.rng
    wanted = ("PowerUserAccess", "AdministratorAccess", "DeveloperAccess")
    person = s.employee(
        lambda p: any(
            grant in wanted and s.world.accounts[a].env in ("dev", "staging", "prod")
            for a, grant in p.aws
        )
    )
    account_idx, grant = [
        (a, g)
        for a, g in person.aws
        if g in wanted and s.world.accounts[a].env in ("dev", "staging", "prod")
    ][0]
    account = s.world.accounts[account_idx]
    key = ct.session_key(s.world.seed, account.id, person.email, grant, s.ms // (8 * HOUR_MS))
    identity = ct.sso_identity(
        account, grant, person.email, key, s.clock.seconds(s.ms - 35 * MINUTE)
    )
    ip = person.home_ip
    reader_ip, reader_place = s.attacker()
    bucket = "example-%s-%s" % (
        account.env,
        pick(rng, ("exports", "billing-reports", "backups", "db-snapshots")),
    )
    arn = "arn:aws:s3:::" + bucket
    host = "%s.s3.%s.amazonaws.com" % (bucket, HOME_REGION)
    resources = [{"accountId": account.id, "type": "AWS::S3::Bucket", "ARN": arn}]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [arn, arn + "/*"],
            }
        ],
    }

    s.step("remove the public access block", "T1562")
    s.aws(
        account,
        identity,
        ip,
        person.browser_ua,
        "s3.amazonaws.com",
        "GetBucketPublicAccessBlock",
        {"bucketName": bucket, "Host": host, "publicAccessBlock": ""},
        additional=_s3_extra(rng, 300),
        resources=resources,
        console=True,
    )
    s.wait(8, 40)
    s.aws(
        account,
        identity,
        ip,
        person.browser_ua,
        "s3.amazonaws.com",
        "PutBucketPublicAccessBlock",
        {
            "bucketName": bucket,
            "Host": host,
            "publicAccessBlock": "",
            "PublicAccessBlockConfiguration": {
                "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
                "RestrictPublicBuckets": False,
                "BlockPublicPolicy": False,
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
            },
        },
        additional=_s3_extra(rng),
        resources=resources,
        console=True,
    )
    s.wait(15, 90)

    s.step("make the bucket public", "T1530")
    changed = s.aws(
        account,
        identity,
        ip,
        person.browser_ua,
        "s3.amazonaws.com",
        "PutBucketPolicy",
        {"bucketName": bucket, "Host": host, "policy": "", "bucketPolicy": policy},
        additional=_s3_extra(rng),
        resources=resources,
        console=True,
    )
    changed_at = s.ms
    s.wait(2, 10)
    s.aws(
        account,
        identity,
        ip,
        person.browser_ua,
        "s3.amazonaws.com",
        "GetBucketPolicyStatus",
        {"bucketName": bucket, "Host": host, "policyStatus": ""},
        additional=_s3_extra(rng, 200),
        resources=resources,
        console=True,
    )
    s.wait(300, 1500)

    s.step("anonymous reads from the internet", "T1530")
    anonymous = {"type": "AWSAccount", "principalId": "", "accountId": "ANONYMOUS_PRINCIPAL"}
    s.aws(
        account,
        anonymous,
        reader_ip,
        "[python-requests/2.31.0]",
        "s3.amazonaws.com",
        "ListObjects",
        {"list-type": "2", "bucketName": bucket, "Host": host},
        additional=_s3_extra(rng, 48000, anonymous=True),
        resources=resources,
    )
    reads = between(rng, 12, 40)
    for _ in range(reads):
        s.wait(0.3, 4)
        key_name = "%s/2026-%02d/%s.csv.gz" % (
            pick(rng, ("customers", "invoices", "payouts", "users")),
            between(rng, 1, 12),
            rand_hex(rng, 12),
        )
        s.aws(
            account,
            anonymous,
            reader_ip,
            "[python-requests/2.31.0]",
            "s3.amazonaws.com",
            "GetObject",
            {"bucketName": bucket, "Host": host, "key": key_name},
            additional=_s3_extra(rng, int(rng.lognormvariate(13, 1)), anonymous=True),
            resources=[{"type": "AWS::S3::Object", "ARN": "%s/%s" % (arn, key_name)}] + resources,
        )
    return Instance(
        "s3_public_bucket",
        "S3 bucket made public",
        s3_public_bucket.__doc__ or "",
        ["T1530", "T1562"],
        ["defense-evasion", "collection", "exfiltration"],
        entities={
            "account_id": account.id,
            "account_name": account.name,
            "bucket": bucket,
            "actor_arn": identity["arn"],
            "actor_email": person.email,
            "actor_ip": ip,
            "anonymous_ip": reader_ip,
            "anonymous_country": reader_place.country,
        },
        facts={
            "put_bucket_policy_event_id": changed["eventID"],
            "put_bucket_policy_time": iso_seconds(changed_at),
            "policy_principal": "*",
            "public_access_block_disabled": True,
            "anonymous_reads": reads,
            "anonymous_list_calls": 1,
        },
    )


def root_console_login(s: Story) -> Instance:
    """Someone signs in to the console as the root user of an account, without MFA, after two failed tries."""
    choices = [a for a in s.world.accounts if a.env in ("sandbox", "shared", "security", "data")]
    account = choices[(s.number + s.world.seed) % len(choices)]
    identity = ct.root_identity(account)
    ip, place = s.attacker()
    login_to = (
        "https://console.aws.amazon.com/console/home?hashArgs=%23&isauthcode=true&state=hashArgsFromTB_us-east-1_"
        + rand_hex(s.rng, 16)
    )

    s.step("failed root sign-ins", "T1110.001")
    for _ in range(2):
        s.aws(
            account,
            identity,
            ip,
            OLD_CHROME,
            "signin.amazonaws.com",
            "ConsoleLogin",
            None,
            {"ConsoleLogin": "Failure"},
            error=("", "Failed authentication"),
            additional={"LoginTo": login_to, "MobileVersion": "No", "MFAUsed": "No"},
            event_type="AwsConsoleSignIn",
            read_only=False,
        )
        s.wait(15, 70)

    s.step("root console login", "T1078.004")
    login = s.aws(
        account,
        identity,
        ip,
        OLD_CHROME,
        "signin.amazonaws.com",
        "ConsoleLogin",
        None,
        {"ConsoleLogin": "Success"},
        additional={"LoginTo": login_to, "MobileVersion": "No", "MFAUsed": "No"},
        event_type="AwsConsoleSignIn",
        read_only=False,
    )
    login_at = s.ms
    s.wait(20, 90)

    s.step("root looks around", "T1087.004")
    for source, name in (
        ("iam.amazonaws.com", "GetAccountSummary"),
        ("iam.amazonaws.com", "ListUsers"),
        ("iam.amazonaws.com", "ListAccessKeys"),
        ("organizations.amazonaws.com", "DescribeOrganization"),
    ):
        s.aws(account, identity, ip, OLD_CHROME, source, name, console=True)
        s.wait(5, 40)
    return Instance(
        "root_console_login",
        "Root account console login",
        root_console_login.__doc__ or "",
        ["T1078.004", "T1110.001"],
        ["initial-access", "privilege-escalation"],
        entities={
            "account_id": account.id,
            "account_name": account.name,
            "root_arn": identity["arn"],
            "attacker_ip": ip,
            "attacker_country": place.country,
        },
        facts={
            "login_event_id": login["eventID"],
            "login_time": iso_seconds(login_at),
            "mfa_used": "No",
            "failed_attempts": 2,
            "calls_after_login": 4,
        },
    )


def okta_mfa_fatigue_sso(s: Story) -> Instance:
    """Push spam until an engineer approves, then an Okta session from a new country and AWS access through SSO."""
    rng = s.rng
    world = s.world
    person = s.employee(
        lambda p: any(world.accounts[a].env in ("prod", "data", "staging") for a, _ in p.aws)
    )
    account_idx, grant = [
        (a, g) for a, g in person.aws if world.accounts[a].env in ("prod", "data", "staging")
    ][0]
    account = world.accounts[account_idx]
    mgmt = world.account("mgmt")
    ip, place = s.attacker()
    actor = ok.user_actor(person)
    client, security = _attacker_client(ip, place)
    phone, phone_security = _phone_client(person)
    session = "102" + rand_b62(rng, 22)
    push = {"factor": "OKTA_VERIFY_PUSH"}
    uri = "/api/v1/authn/factors/opf/verify"
    factor = [ok.factor_target(person)]

    s.step("MFA push spam", "T1621")
    denied = between(rng, 9, 16)
    for _ in range(denied):
        s.okta(
            actor,
            client,
            security,
            "system.push.send_factor_verify_push",
            targets=factor,
            debug=push,
            uri=uri,
        )
        s.wait(6, 25)
        s.okta(
            actor,
            phone,
            phone_security,
            "user.mfa.okta_verify.deny_push",
            targets=factor,
            debug=push,
            uri=uri,
        )
        s.wait(0.2, 1.5)
        s.okta(
            actor,
            client,
            security,
            "user.authentication.auth_via_mfa",
            result="FAILURE",
            reason="INVALID_CREDENTIALS",
            targets=[ok.user_target(person)] + factor,
            debug=push,
            uri=uri,
            severity="WARN",
        )
        s.wait(15, 70)
    s.okta(
        actor,
        client,
        security,
        "system.push.send_factor_verify_push",
        targets=factor,
        debug=push,
        uri=uri,
    )
    s.wait(8, 40)
    s.okta(
        actor,
        client,
        security,
        "user.authentication.auth_via_mfa",
        targets=[ok.user_target(person)] + factor,
        debug=push,
        uri=uri,
        auth={"authenticationProvider": "FACTOR_PROVIDER"},
    )
    s.wait(0.3, 2)

    s.step("Okta session from a new country", "T1078.004")
    started = s.okta(
        actor,
        client,
        security,
        "user.session.start",
        session=session,
        auth={
            "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
            "credentialProvider": "OKTA_CREDENTIAL_PROVIDER",
            "credentialType": "PASSWORD",
        },
    )
    session_at = s.ms
    s.wait(5, 30)
    app = world.app("AWS IAM Identity Center")
    targets = [ok.app_target(app), ok.app_user_target(app, person)]
    s.okta(
        actor,
        client,
        security,
        "policy.evaluate_sign_on",
        result="ALLOW",
        reason="Sign-on policy evaluation resulted in ALLOW",
        targets=targets,
        session=session,
    )
    s.wait(0.2, 1)
    s.okta(
        actor,
        client,
        security,
        "user.authentication.sso",
        targets=targets,
        session=session,
        uri="/app/amazon_aws_sso/%s/sso/saml" % app.id[3:],
    )
    s.wait(2, 8)

    s.step("AWS access through SSO", "T1078.004")
    portal = ct.portal_identity(mgmt, person.email)
    for name, details in (
        ("Authenticate", None),
        ("ListAccounts", None),
        ("ListAccountRoles", {"account_id": account.id}),
        ("Federate", {"role_name": grant, "account_id": account.id}),
    ):
        s.aws(
            mgmt,
            portal,
            ip,
            OLD_CHROME,
            "sso.amazonaws.com",
            name,
            event_type="AwsServiceEvent",
            read_only=name != "Federate",
            service_details=details,
        )
        s.wait(1, 6)
    key = ct.session_key(world.seed, account.id, person.email, "fatigue", s.number)
    identity = ct.sso_identity(account, grant, person.email, key, s.clock.seconds(s.ms))
    for event in ct.sign_in_events(
        rng, s.clock, account, HOME_REGION, person.email, grant, identity, ip, OLD_CHROME, s.ms
    ):
        s._note("cloudtrail", "%s/%s" % (account.id, HOME_REGION), event, event["eventName"])
        s.ms += 900
    s.wait(10, 40)
    s.aws(
        account,
        identity,
        ip,
        OLD_CHROME,
        "s3.amazonaws.com",
        "ListBuckets",
        {"Host": "s3.amazonaws.com"},
        additional=_s3_extra(rng, between(rng, 4000, 20000)),
        console=True,
    )
    s.wait(5, 30)

    s.step("read secrets", "T1555.006")
    s.aws(
        account,
        identity,
        ip,
        OLD_CHROME,
        "secretsmanager.amazonaws.com",
        "ListSecrets",
        {"maxResults": 100},
        console=True,
    )
    secrets = []
    pool = list(account.secrets)
    for _ in range(min(len(pool), between(rng, 3, 5))):
        s.wait(4, 25)
        secret = pool.pop(int(rng.random() * len(pool)))
        secrets.append(secret)
        s.aws(
            account,
            identity,
            ip,
            OLD_CHROME,
            "secretsmanager.amazonaws.com",
            "GetSecretValue",
            {"secretId": secret},
            console=True,
        )
    return Instance(
        "okta_mfa_fatigue_sso",
        "Okta MFA fatigue, session from a new country, then AWS access through SSO",
        okta_mfa_fatigue_sso.__doc__ or "",
        ["T1621", "T1078.004", "T1555.006"],
        ["credential-access", "initial-access"],
        entities={
            "user_email": person.email,
            "okta_user_id": person.okta_id,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "attacker_country_name": place.country_name,
            "attacker_city": place.city,
            "usual_country": person.place.country,
            "aws_account_id": account.id,
            "aws_account_name": account.name,
            "permission_set": grant,
            "aws_session_arn": identity["arn"],
            "aws_access_key_id": key,
        },
        facts={
            "push_denied": denied,
            "push_sent": denied + 1,
            "session_start_event_uuid": started["uuid"],
            "session_start_time": iso_seconds(session_at),
            "secrets_read": sorted(secrets),
            "secrets_read_count": len(secrets),
            "usual_ips": person.usual_ips(),
        },
    )


def okta_admin_grant(s: Story) -> Instance:
    """An Okta administrator's session, from an unknown address, makes another user a super administrator, who then creates an API token."""
    rng = s.rng
    admin = s.employee(lambda p: p.okta_admin)
    target = s.employee(lambda p: p.kind == "biz")
    ip, place = s.attacker()
    client, security = _attacker_client(ip, place)
    console = {
        "id": "0oa" + rand_b62(rng, 17),
        "type": "AppInstance",
        "alternateId": "Okta Admin Console",
        "displayName": "Okta Admin Console",
        "detailEntry": None,
    }
    admin_actor, target_actor = ok.user_actor(admin), ok.user_actor(target)
    session = "102" + rand_b62(rng, 22)

    s.step("administrator session from a new address", "T1078.004")
    s.okta(
        admin_actor,
        client,
        security,
        "user.session.start",
        session=session,
        auth={
            "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
            "credentialType": "PASSWORD",
        },
    )
    s.wait(5, 30)
    s.okta(
        admin_actor,
        client,
        security,
        "user.session.access_admin_app",
        targets=[console],
        session=session,
        uri="/admin/dashboard",
    )
    s.wait(30, 180)

    s.step("grant an administrator role", "T1098.003")
    role = "Super administrator"
    granted = s.okta(
        admin_actor,
        client,
        security,
        "user.account.privilege.grant",
        targets=[ok.user_target(target)],
        session=session,
        debug={"privilegeGranted": role},
        uri="/api/v1/users/%s/roles" % target.okta_id,
    )
    granted_at = s.ms
    s.wait(120, 600)

    s.step("the new administrator creates an API token", "T1098.001")
    second = "102" + rand_b62(rng, 22)
    s.okta(
        target_actor,
        client,
        security,
        "user.session.start",
        session=second,
        auth={
            "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
            "credentialType": "PASSWORD",
        },
    )
    s.wait(5, 40)
    s.okta(
        target_actor,
        client,
        security,
        "user.session.access_admin_app",
        targets=[console],
        session=second,
        uri="/admin/dashboard",
    )
    s.wait(20, 120)
    token_name = pick(rng, ("sync-agent", "backup-integration", "hr-connector", "reporting-export"))
    s.okta(
        target_actor,
        client,
        security,
        "system.api_token.create",
        targets=[
            {
                "id": "00T" + rand_b62(rng, 17),
                "type": "Token",
                "alternateId": "unknown",
                "displayName": token_name,
                "detailEntry": None,
            }
        ],
        session=second,
        uri="/api/internal/tokens",
    )
    return Instance(
        "okta_admin_grant",
        "Okta administrator role granted",
        okta_admin_grant.__doc__ or "",
        ["T1098.003", "T1098.001", "T1078.004"],
        ["persistence", "privilege-escalation"],
        entities={
            "actor_email": admin.email,
            "actor_okta_id": admin.okta_id,
            "target_email": target.email,
            "target_okta_id": target.okta_id,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "privilege": role,
            "api_token_name": token_name,
        },
        facts={
            "grant_event_uuid": granted["uuid"],
            "grant_time": iso_seconds(granted_at),
            "api_token_created_by": target.email,
            "actor_usual_ips": admin.usual_ips(),
            "target_department": target.department,
        },
    )


def github_token_mass_clone(s: Story) -> Instance:
    """An engineer's personal access token is used from an unknown address to clone many repositories quickly."""
    rng = s.rng
    world = s.world
    person = s.employee(lambda p: bool(p.github_login))
    ip, place = s.attacker()
    token = gh.pat_fields(person)
    agent = "git/2.39.2"
    count = min(len(world.repos) - 5, between(rng, 60, 130))
    order = list(range(len(world.repos)))
    rng.shuffle(order)
    repos = [world.repos[i] for i in order[:count]]

    s.step("token used from a new address", "T1528")
    s.github(
        gh.git_event(
            world,
            rng,
            s.ms,
            "git.clone",
            person.github_login,
            person.github_id,
            ip,
            place.country,
            repos[0],
            "http",
            agent,
            person.email,
            token,
        )
    )

    s.step("mass clone of repositories", "T1213.003")
    for repo in repos[1:]:
        s.wait(2, 11)
        s.github(
            gh.git_event(
                world,
                rng,
                s.ms,
                "git.clone",
                person.github_login,
                person.github_id,
                ip,
                place.country,
                repo,
                "http",
                agent,
                person.email,
                token,
            )
        )
    return Instance(
        "github_token_mass_clone",
        "GitHub token used to clone many repositories",
        github_token_mass_clone.__doc__ or "",
        ["T1528", "T1213.003"],
        ["credential-access", "collection"],
        entities={
            "actor": person.github_login,
            "user_email": person.email,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "hashed_token": person.github_hashed_token,
            "token_id": person.github_token_id,
            "user_agent": agent,
            "programmatic_access_type": gh.PAT_CLASSIC,
        },
        facts={
            "repos_cloned": count,
            "private_repos_cloned": sum(1 for r in repos if r.visibility != "public"),
            "repositories": sorted(r.full_name for r in repos),
            "usual_country": person.place.country,
            "usual_ips": person.usual_ips(),
        },
    )


def github_protection_disabled(s: Story) -> Instance:
    """Branch protection and secret scanning are switched off on a repository, followed by a push to main."""
    rng = s.rng
    world = s.world
    person = s.employee(lambda p: bool(p.github_login) and bool(p.repos))
    repo = world.repos[person.repos[int(rng.random() * len(person.repos))]]
    ip, place = s.attacker()
    common = dict(
        actor=person.github_login,
        actor_id=person.github_id,
        ip=ip,
        country=place.country,
        user_agent=OLD_CHROME,
        repo=repo,
        email=person.email,
    )

    s.step("delete branch protection", "T1562.001")
    removed = s.github(
        gh.web_event(world, rng, s.ms, "protected_branch.destroy", name="main", **common)
    )
    removed_at = s.ms
    s.wait(10, 60)

    s.step("disable secret scanning", "T1562.001")
    s.github(
        gh.web_event(
            world, rng, s.ms, "repository_secret_scanning_push_protection.disable", **common
        )
    )
    s.wait(3, 20)
    s.github(gh.web_event(world, rng, s.ms, "repository_secret_scanning.disable", **common))
    s.wait(60, 400)

    s.step("push to the unprotected branch", "T1195.002")
    s.github(
        gh.git_event(
            world,
            rng,
            s.ms,
            "git.push",
            person.github_login,
            person.github_id,
            ip,
            place.country,
            repo,
            "http",
            "git/2.39.2",
            person.email,
            gh.pat_fields(person),
        )
    )
    return Instance(
        "github_protection_disabled",
        "GitHub branch protection and secret scanning disabled",
        github_protection_disabled.__doc__ or "",
        ["T1562.001", "T1195.002"],
        ["defense-evasion", "initial-access"],
        entities={
            "actor": person.github_login,
            "user_email": person.email,
            "repository": repo.full_name,
            "branch": "main",
            "attacker_ip": ip,
            "attacker_country": place.country,
        },
        facts={
            "protected_branch_destroy_document_id": removed["_document_id"],
            "protected_branch_destroy_time": iso_seconds(removed_at),
            "disabled": [
                "protected_branch.destroy",
                "repository_secret_scanning.disable",
                "repository_secret_scanning_push_protection.disable",
            ],
            "pushed_after": True,
            "repository_visibility": repo.visibility,
        },
    )


def impossible_travel(s: Story) -> Instance:
    """An employee signs in to Okta at home; minutes later the same account signs in from another continent."""
    rng = s.rng
    world = s.world
    person = s.employee(lambda p: p.kind == "biz")
    ip, place = s.attacker()
    actor = ok.user_actor(person)
    home, home_security = _home_client(world, person)
    away, away_security = _attacker_client(ip, place)
    password = {
        "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
        "credentialProvider": "OKTA_CREDENTIAL_PROVIDER",
        "credentialType": "PASSWORD",
    }
    first_session, second_session = "102" + rand_b62(rng, 22), "102" + rand_b62(rng, 22)

    s.step("sign-in from the usual place", "T1078.004")
    s.okta(actor, home, home_security, "user.session.start", session=first_session, auth=password)
    first_at = s.ms
    s.wait(4, 20)
    s.okta(
        actor,
        home,
        home_security,
        "user.authentication.auth_via_mfa",
        targets=[ok.user_target(person), ok.factor_target(person)],
        session=first_session,
        debug={"factor": "OKTA_VERIFY_PUSH"},
        auth={"authenticationProvider": "FACTOR_PROVIDER"},
    )
    s.wait(18 * 60, 40 * 60)

    s.step("sign-in from a far-away country", "T1078.004")
    second = s.okta(
        actor, away, away_security, "user.session.start", session=second_session, auth=password
    )
    second_at = s.ms
    s.wait(8, 40)
    s.okta(
        actor,
        away,
        away_security,
        "user.authentication.auth_via_mfa",
        targets=[ok.user_target(person), ok.factor_target(person, "Google Authenticator")],
        session=second_session,
        debug={"factor": "GOOGLE_AUTHENTICATOR"},
        auth={"authenticationProvider": "FACTOR_PROVIDER", "credentialType": "OTP"},
    )

    s.step("apps opened from the new session", "T1078.004")
    apps = [world.apps[i] for i in person.apps[:3]]
    for app in apps:
        s.wait(10, 90)
        s.okta(
            actor,
            away,
            away_security,
            "user.authentication.sso",
            targets=[ok.app_target(app), ok.app_user_target(app, person)],
            session=second_session,
            uri="/app/%s/%s/sso/saml" % (app.label.lower().replace(" ", "_"), app.id[3:]),
        )
    distance = haversine_km(person.lat, person.lon, place.lat, place.lon)
    minutes = (second_at - first_at) / 60000.0
    return Instance(
        "impossible_travel",
        "Impossible travel between two Okta sign-ins",
        impossible_travel.__doc__ or "",
        ["T1078.004"],
        ["initial-access"],
        entities={
            "user_email": person.email,
            "okta_user_id": person.okta_id,
            "first_ip": person.home_ip,
            "first_country": person.place.country,
            "first_country_name": person.place.country_name,
            "first_city": person.place.city,
            "attacker_ip": ip,
            "attacker_country": place.country,
            "attacker_country_name": place.country_name,
            "attacker_city": place.city,
            "attacker_cidr": ip.rsplit(".", 1)[0] + ".0/24",
        },
        facts={
            "second_session_event_uuid": second["uuid"],
            "first_sign_in_time": iso_seconds(first_at),
            "second_sign_in_time": iso_seconds(second_at),
            "minutes_apart": round(minutes, 1),
            "distance_km": int(round(distance)),
            "speed_kmh": int(round(distance / (minutes / 60.0))),
            "apps_opened": [app.label for app in apps],
        },
    )


SCENARIOS = (
    stolen_key_exfil,
    iam_persistence,
    cloudtrail_tampering,
    s3_public_bucket,
    root_console_login,
    okta_mfa_fatigue_sso,
    okta_admin_grant,
    github_token_mass_clone,
    github_protection_disabled,
    impossible_travel,
)  # type: Tuple[Callable[[Story], Instance], ...]


def build_scenarios(world: World, start: int, end: int, instances: int = 1) -> List[Instance]:
    """Create every scenario `instances` times at seeded times inside `[start, end)`.

    The time range is cut into equal slots, one per instance, so scenarios are spread over
    the whole period and never begin in the first or last few minutes.
    """
    if instances <= 0:
        return []
    if end - start < 4 * HOUR_MS:
        raise ValueError(
            "attack scenarios need a time range of at least 4 hours; use --no-scenarios or more --days"
        )
    order = [(builder, n) for n in range(instances) for builder in SCENARIOS]
    make_rng(world.seed, "scenario-order").shuffle(order)
    margin = min(30 * MINUTE, (end - start) // 20)
    slot = (end - start - 2 * margin) / float(len(order))
    used = {"ips": set(), "people": set(), "users": set()}  # type: Dict[str, set]
    out = []
    for position, (builder, number) in enumerate(order):
        rng = make_rng(world.seed, "scenario", builder.__name__, number)
        slot_start = start + margin + int(position * slot)
        room = max(0, int(slot) - MAX_DURATION_MS)
        begin = slot_start + int(rng.random() * room)
        begin = max(start + 1000, min(begin, end - MAX_DURATION_MS - 1000))
        story = Story(world, rng, begin, number, used)
        instance = builder(story)
        if story.events[-1].ms >= end:
            raise ValueError(
                "scenario %s does not fit before the end of the time range" % builder.__name__
            )
        instance.id = "%s-%d" % (instance.scenario, number + 1)
        instance.events = story.events
        instance.steps = story.steps
        out.append(instance)
    out.sort(key=lambda item: (item.events[0].ms, item.id))
    return out


def instance_record(instance: Instance) -> Dict[str, Any]:
    """The answer-key entry for one scenario instance."""
    first, last = instance.events[0].ms, instance.events[-1].ms
    names = []  # type: List[str]
    sources = []  # type: List[str]
    events = []
    for item in instance.events:
        type_id, id_field = ID_FIELDS[item.source]
        if item.name not in names:
            names.append(item.name)
        if type_id not in sources:
            sources.append(type_id)
        events.append(
            {
                "time": iso_millis(item.ms),
                "type": type_id,
                "name": item.name,
                "step": item.step,
                "id_field": id_field,
                "id": item.event[id_field],
                "file": item.file,
            }
        )
    return {
        "id": instance.id,
        "scenario": instance.scenario,
        "title": instance.title,
        "description": instance.description.strip(),
        "techniques": instance.techniques,
        "tactics": instance.tactics,
        "start": iso_millis(first),
        "end": iso_millis(last),
        "date": date_of(first),
        "window_start": iso_seconds((first // (15 * MINUTE)) * 15 * MINUTE - 15 * MINUTE),
        "window_end": iso_seconds((last // (15 * MINUTE) + 2) * 15 * MINUTE),
        "sources": sources,
        "entities": instance.entities,
        "facts": instance.facts,
        "event_names": names,
        "event_count": len(events),
        "steps": instance.steps,
        "events": events,
    }
