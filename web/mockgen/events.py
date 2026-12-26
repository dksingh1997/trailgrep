"""Synthetic events for the mock backend: CloudTrail, Okta and GitHub shaped.

Everything here is invented. Account 111122223333, the example.com domain and the
documentation IP ranges (198.51.100.0/24, 203.0.113.0/24) are the reserved fake values.
The data tells one small story so demos have something to find: an access key for
`svc-backup` is used from an unfamiliar address to create a new admin user, try to stop
logging and read a finance bucket, while Okta sees a password spray from the same place.
"""

import hashlib
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional  # noqa: F401 (used in type comments)

ANCHOR = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
ACCOUNT = "111122223333"
BAD_IP = "203.0.113.66"

PEOPLE = [
    ("alice", "Alice Nguyen", "198.51.100.14", "US"),
    ("bob", "Bob Marsh", "198.51.100.27", "US"),
    ("carol", "Carol Idowu", "198.51.100.41", "GB"),
    ("dmitri", "Dmitri Vale", "198.51.100.63", "DE"),
    ("erin", "Erin Castillo", "198.51.100.88", "CA"),
]
AGENTS = [
    "aws-cli/2.15.30 Python/3.11.8 Darwin/23.4.0 source/arm64",
    "Boto3/1.34.69 md/Botocore#1.34.69 ua/2.0 os/linux#6.5.0 lang/python#3.11.8",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "APN/1.0 HashiCorp/1.0 Terraform/1.7.5 (+https://www.terraform.io)",
    "console.amazonaws.com",
]
REGIONS = ["us-east-1", "us-east-1", "us-east-1", "us-west-2", "eu-west-1"]

# (event source, event name, read only, resource type, weight)
ROUTINE = [
    ("ec2.amazonaws.com", "DescribeInstances", True, "instance", 14),
    ("s3.amazonaws.com", "ListBuckets", True, "bucket", 8),
    ("s3.amazonaws.com", "GetObject", True, "object", 12),
    ("s3.amazonaws.com", "PutObject", False, "object", 8),
    ("sts.amazonaws.com", "AssumeRole", False, "role", 12),
    ("sts.amazonaws.com", "GetCallerIdentity", True, "identity", 6),
    ("iam.amazonaws.com", "ListUsers", True, "user", 4),
    ("iam.amazonaws.com", "GetRole", True, "role", 4),
    ("kms.amazonaws.com", "Decrypt", True, "key", 9),
    ("logs.amazonaws.com", "DescribeLogGroups", True, "log-group", 5),
    ("lambda.amazonaws.com", "UpdateFunctionCode", False, "function", 3),
    ("ec2.amazonaws.com", "RunInstances", False, "instance", 2),
    ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", False, "security-group", 2),
    ("rds.amazonaws.com", "DescribeDBInstances", True, "db-instance", 4),
    ("secretsmanager.amazonaws.com", "GetSecretValue", True, "secret", 5),
    ("signin.amazonaws.com", "ConsoleLogin", False, "console", 3),
]
BUCKETS = ["example-app-assets", "example-build-artifacts", "example-finance-exports", "example-logs-archive"]


def iso(t):
    # type: (datetime) -> str
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def event_id(key, ordinal):
    # type: (str, int) -> str
    return hashlib.sha1(("%s#%d" % (key, ordinal)).encode("utf-8")).hexdigest()[:16]


def _uuid(rng):
    # type: (random.Random) -> str
    h = "%032x" % rng.getrandbits(128)
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def cloudtrail(rng, t, user, ip, country, source, name, read_only, resource_type, region=None,
               agent=None, error=None, request=None, response=None, resource=None, identity_type="IAMUser",
               access_key=None, mfa=None, ordinal=0):
    # type: (...) -> Dict[str, Any]
    region = region or rng.choice(REGIONS)
    agent = agent or rng.choice(AGENTS)
    arn = "arn:aws:iam::%s:user/%s" % (ACCOUNT, user)
    identity = {
        "type": identity_type,
        "principalId": "AIDAEXAMPLE" + hashlib.md5(user.encode()).hexdigest()[:10].upper(),
        "arn": arn,
        "accountId": ACCOUNT,
        "userName": user,
    }  # type: Dict[str, Any]
    if identity_type == "AssumedRole":
        role = user
        identity = {
            "type": "AssumedRole",
            "principalId": "AROAEXAMPLE" + hashlib.md5(role.encode()).hexdigest()[:10].upper() + ":session",
            "arn": "arn:aws:sts::%s:assumed-role/%s/session" % (ACCOUNT, role),
            "accountId": ACCOUNT,
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::%s:role/%s" % (ACCOUNT, role), "userName": role},
                "attributes": {"mfaAuthenticated": "false", "creationDate": iso(t - timedelta(minutes=12))},
            },
        }
    if identity_type == "Root":
        identity = {"type": "Root", "principalId": ACCOUNT, "arn": "arn:aws:iam::%s:root" % ACCOUNT, "accountId": ACCOUNT}
    key = access_key or ("AKIAEXAMPLE" + hashlib.md5(("key" + user).encode()).hexdigest()[:9].upper())
    if identity_type != "Root" and name != "ConsoleLogin":
        identity["accessKeyId"] = key
    file_key = "AWSLogs/%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s.json.gz" % (
        ACCOUNT, region, t.strftime("%Y/%m/%d"), ACCOUNT, region, t.strftime("%Y%m%dT%H%MZ"))
    ev = {
        "_time": iso(t),
        "_type": "aws:cloudtrail",
        "_index": "main",
        "_id": event_id(file_key, ordinal),
        "_file": file_key,
        "_ingest_time": iso(t + timedelta(seconds=rng.randint(40, 420))),
        "eventVersion": "1.09",
        "userIdentity": identity,
        "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userAgent": agent,
        "requestParameters": request,
        "responseElements": response,
        "requestID": _uuid(rng),
        "eventID": _uuid(rng),
        "readOnly": read_only,
        "eventType": "AwsConsoleSignIn" if name == "ConsoleLogin" else "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
    }  # type: Dict[str, Any]
    if mfa is not None:
        ev["additionalEventData"] = {"MFAUsed": "Yes" if mfa else "No", "LoginTo": "https://console.aws.amazon.com/console/home"}
    if error:
        ev["errorCode"] = error
        ev["errorMessage"] = "User: %s is not authorized to perform: %s:%s" % (arn, source.split(".")[0], name)
    ecs = {
        "event": {"action": name, "outcome": "failure" if error else "success", "provider": source},
        "user": {"name": user, "id": identity["arn"]},
        "source": {"ip": ip, "geo": {"country_iso_code": country}},
        "user_agent": {"original": agent},
        "cloud": {"provider": "aws", "account": {"id": ACCOUNT}, "region": region},
    }  # type: Dict[str, Any]
    if resource:
        ecs["resource"] = {"name": resource, "type": resource_type}
    if error:
        ecs["error"] = {"code": error, "message": ev["errorMessage"]}
    ev["ecs"] = ecs
    return ev


def okta(rng, t, email, name, ip, country, event_type, outcome, reason=None, target=None, ordinal=0):
    # type: (...) -> Dict[str, Any]
    file_key = "collect/okta/%s/%s.ndjson.gz" % (t.strftime("%Y/%m/%d/%H"), _uuid(rng))
    ev = {
        "_time": iso(t),
        "_type": "okta:system",
        "_index": "main",
        "_id": event_id(file_key, ordinal),
        "_file": file_key,
        "_ingest_time": iso(t + timedelta(seconds=rng.randint(20, 90))),
        "uuid": _uuid(rng),
        "published": iso(t),
        "eventType": event_type,
        "displayMessage": event_type.replace(".", " ").replace("_", " ").capitalize(),
        "severity": "WARN" if outcome == "FAILURE" else "INFO",
        "actor": {"id": "00u" + hashlib.md5(email.encode()).hexdigest()[:17], "type": "User", "alternateId": email, "displayName": name},
        "client": {
            "ipAddress": ip,
            "userAgent": {"rawUserAgent": AGENTS[2], "os": "Mac OS X", "browser": "SAFARI"},
            "geographicalContext": {"country": country, "city": {"US": "Austin", "GB": "Leeds", "DE": "Hamburg", "CA": "Toronto", "NL": "Amsterdam"}.get(country, "Unknown")},
        },
        "outcome": {"result": outcome},
        "authenticationContext": {"externalSessionId": "102" + hashlib.md5((email + ip).encode()).hexdigest()[:20]},
    }  # type: Dict[str, Any]
    if reason:
        ev["outcome"]["reason"] = reason
    if target:
        ev["target"] = [{"id": "00u" + hashlib.md5(target.encode()).hexdigest()[:17], "type": "User", "alternateId": target}]
    ecs = {
        "event": {"action": event_type, "outcome": "failure" if outcome == "FAILURE" else "success", "provider": "okta"},
        "user": {"name": email.split("@")[0], "email": email, "id": ev["actor"]["id"]},
        "source": {"ip": ip, "geo": {"country_iso_code": country}},
        "user_agent": {"original": AGENTS[2]},
    }  # type: Dict[str, Any]
    if target:
        ecs["user"]["target"] = {"name": target.split("@")[0]}
    if reason:
        ecs["error"] = {"code": reason}
    ev["ecs"] = ecs
    return ev


def github(rng, t, login, ip, country, action, repo=None, extra=None, ordinal=0):
    # type: (...) -> Dict[str, Any]
    file_key = "collect/github/%s/%s.ndjson.gz" % (t.strftime("%Y/%m/%d/%H"), _uuid(rng))
    ev = {
        "_time": iso(t),
        "_type": "github:audit",
        "_index": "main",
        "_id": event_id(file_key, ordinal),
        "_file": file_key,
        "_ingest_time": iso(t + timedelta(seconds=rng.randint(30, 200))),
        "@timestamp": int(t.timestamp() * 1000),
        "action": action,
        "actor": login,
        "actor_ip": ip,
        "actor_location": {"country_code": country},
        "org": "example-org",
        "_document_id": hashlib.md5(("%s%s%s" % (login, action, t)).encode()).hexdigest()[:22],
    }  # type: Dict[str, Any]
    # Source keys that begin with "_" are renamed with a "src" prefix at ingest.
    ev["src_document_id"] = ev.pop("_document_id")
    if repo:
        ev["repo"] = "example-org/" + repo
    if extra:
        ev.update(extra)
    ecs = {
        "event": {"action": action, "outcome": "success", "provider": "github"},
        "user": {"name": login},
        "source": {"ip": ip, "geo": {"country_iso_code": country}},
    }  # type: Dict[str, Any]
    if repo:
        ecs["resource"] = {"name": "example-org/" + repo, "type": "repository"}
    ev["ecs"] = ecs
    return ev


def _routine_cloudtrail(rng, t, n):
    # type: (random.Random, datetime, int) -> Dict[str, Any]
    weights = [r[4] for r in ROUTINE]
    source, name, read_only, rtype, _ = rng.choices(ROUTINE, weights=weights)[0]
    roll = rng.random()
    if roll < 0.22:
        role = rng.choice(["ci-deploy", "terraform-apply", "eks-node"])
        ip = rng.choice(["198.51.100.200", "198.51.100.201"])
        ev = cloudtrail(rng, t, role, ip, "US", source, name, read_only, rtype, identity_type="AssumedRole",
                        agent=AGENTS[3] if role == "terraform-apply" else AGENTS[1], ordinal=n)
        return ev
    user, _full, ip, country = rng.choice(PEOPLE)
    request = None  # type: Optional[Dict[str, Any]]
    resource = None
    error = None
    mfa = None
    if source == "s3.amazonaws.com" and name != "ListBuckets":
        bucket = rng.choice(BUCKETS[:2] if name == "PutObject" else BUCKETS)
        key = "%s/%s.%s" % (rng.choice(["reports", "builds", "exports", "tmp"]), _uuid(rng)[:8], rng.choice(["csv", "json", "zip"]))
        request = {"bucketName": bucket, "key": key}
        resource = "%s/%s" % (bucket, key)
    elif name == "AssumeRole":
        role = rng.choice(["ci-deploy", "readonly-audit", "data-pipeline"])
        request = {"roleArn": "arn:aws:iam::%s:role/%s" % (ACCOUNT, role), "roleSessionName": user}
        resource = role
    elif name == "GetSecretValue":
        request = {"secretId": rng.choice(["prod/db/password", "prod/api/stripe", "staging/db/password"])}
        resource = request["secretId"]
    elif name == "ConsoleLogin":
        mfa = True
    if rng.random() < 0.035 and name != "ConsoleLogin":
        error = rng.choice(["AccessDenied", "AccessDenied", "ThrottlingException"])
    return cloudtrail(rng, t, user, ip, country, source, name, read_only, rtype, request=request, resource=resource,
                      error=error, mfa=mfa, ordinal=n)


def _incident(rng, base):
    # type: (random.Random, datetime) -> List[Dict[str, Any]]
    """The story: `base` is when the unfamiliar address first shows up."""
    key = "AKIAEXAMPLEBACKUP0001"
    cli = "aws-cli/2.15.30 Python/3.11.8 Linux/6.5.0 source/x86_64"
    out = []  # type: List[Dict[str, Any]]

    def ct(minutes, source, name, read_only, rtype, **kw):
        out.append(cloudtrail(rng, base + timedelta(minutes=minutes, seconds=rng.randint(0, 50)), "svc-backup", BAD_IP, "NL",
                              source, name, read_only, rtype, region="us-east-1", agent=cli, access_key=key,
                              ordinal=900 + len(out), **kw))

    # Okta password spray from the same address, a little earlier.
    for i, (login, full, _ip, _c) in enumerate(PEOPLE + [("frank", "Frank Osei", "", ""), ("grace", "Grace Lind", "", "")]):
        for attempt in range(3 if login != "alice" else 9):
            out.append(okta(rng, base - timedelta(minutes=55 - i * 2, seconds=attempt * 7), "%s@example.com" % login, full, BAD_IP, "NL",
                            "user.session.start", "FAILURE", reason="INVALID_CREDENTIALS", ordinal=800 + len(out)))
    out.append(okta(rng, base - timedelta(minutes=31), "alice@example.com", "Alice Nguyen", BAD_IP, "NL", "user.session.start", "SUCCESS", ordinal=880))
    out.append(okta(rng, base - timedelta(minutes=29), "alice@example.com", "Alice Nguyen", BAD_IP, "NL", "user.mfa.factor.deactivate", "SUCCESS",
                    target="alice@example.com", ordinal=881))
    out.append(okta(rng, base - timedelta(minutes=27), "alice@example.com", "Alice Nguyen", BAD_IP, "NL", "user.account.privilege.grant", "SUCCESS",
                    target="alice@example.com", ordinal=882))

    ct(0, "sts.amazonaws.com", "GetCallerIdentity", True, "identity")
    ct(1, "iam.amazonaws.com", "ListUsers", True, "user")
    ct(2, "iam.amazonaws.com", "ListAccessKeys", True, "access-key", request={"userName": "svc-backup"})
    ct(4, "iam.amazonaws.com", "CreateUser", False, "user", request={"userName": "admin-temp"}, resource="admin-temp",
       response={"user": {"userName": "admin-temp", "arn": "arn:aws:iam::%s:user/admin-temp" % ACCOUNT}})
    ct(5, "iam.amazonaws.com", "AttachUserPolicy", False, "user",
       request={"userName": "admin-temp", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, resource="admin-temp")
    ct(6, "iam.amazonaws.com", "CreateAccessKey", False, "access-key", request={"userName": "admin-temp"}, resource="admin-temp",
       response={"accessKey": {"accessKeyId": "AKIAEXAMPLETEMPADMIN1", "status": "Active", "userName": "admin-temp"}})
    ct(7, "iam.amazonaws.com", "CreateLoginProfile", False, "user", request={"userName": "admin-temp", "passwordResetRequired": False}, resource="admin-temp")
    ct(9, "cloudtrail.amazonaws.com", "StopLogging", False, "trail", error="AccessDenied",
       request={"name": "arn:aws:cloudtrail:us-east-1:%s:trail/org-trail" % ACCOUNT}, resource="org-trail")
    ct(10, "cloudtrail.amazonaws.com", "DeleteTrail", False, "trail", error="AccessDenied",
       request={"name": "arn:aws:cloudtrail:us-east-1:%s:trail/org-trail" % ACCOUNT}, resource="org-trail")
    ct(12, "s3.amazonaws.com", "PutBucketPolicy", False, "bucket", resource="example-finance-exports",
       request={"bucketName": "example-finance-exports", "bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}})
    ct(13, "s3.amazonaws.com", "ListObjects", True, "bucket", request={"bucketName": "example-finance-exports"}, resource="example-finance-exports")
    for i in range(24):
        name = "exports/2026-%02d/payroll-%03d.csv" % (rng.randint(1, 12), i)
        ct(14 + i // 6, "s3.amazonaws.com", "GetObject", True, "object", request={"bucketName": "example-finance-exports", "key": name},
           resource="example-finance-exports/" + name)

    # Console sign-in as the new user, without MFA, after two failures.
    for i, err in enumerate(["Failed authentication", "Failed authentication", None]):
        ev = cloudtrail(rng, base + timedelta(minutes=20 + i), "admin-temp", BAD_IP, "NL", "signin.amazonaws.com", "ConsoleLogin", False, "console",
                        region="us-east-1", agent=AGENTS[2], mfa=False, ordinal=960 + i)
        ev["responseElements"] = {"ConsoleLogin": "Failure" if err else "Success"}
        if err:
            ev["errorMessage"] = err
            ev["ecs"]["event"]["outcome"] = "failure"
            ev["ecs"]["error"] = {"message": err}
        out.append(ev)

    # A value written to look like markup. It must show as text everywhere in the app.
    hostile = cloudtrail(rng, base + timedelta(minutes=24), "admin-temp", BAD_IP, "NL", "ec2.amazonaws.com", "CreateTags", False, "instance",
                         region="us-east-1", agent="<script>alert('xss')</script> curl/8.4.0", access_key="AKIAEXAMPLETEMPADMIN1",
                         request={"resourcesSet": {"items": [{"resourceId": "i-0abc12345def67890"}]},
                                  "tagSet": {"items": [{"key": "Name", "value": "<img src=x onerror=alert(1)>"},
                                                         {"key": "docs", "value": "javascript:alert(document.domain)"}]}},
                         resource="i-0abc12345def67890", ordinal=970)
    out.append(hostile)

    # GitHub, same person a little later.
    gh = [
        (30, "personal_access_token.access_granted", None, {"token_scopes": "repo,admin:org"}),
        (33, "repo.access", "billing-service", {"visibility": "public", "previous_visibility": "private"}),
        (35, "protected_branch.policy_override", "billing-service", {"branch": "main"}),
        (36, "git.clone", "billing-service", {"transport_protocol_name": "http"}),
        (37, "git.clone", "infra-live", {"transport_protocol_name": "http"}),
        (39, "org.add_member", None, {"user": "ext-contractor-77", "permission": "admin"}),
    ]
    for minutes, action, repo, extra in gh:
        out.append(github(rng, base + timedelta(minutes=minutes), "alice-ng", BAD_IP, "NL", action, repo=repo, extra=extra, ordinal=980 + len(out)))
    return out


def build_events(seed=7, scale=1):
    # type: (int, int) -> List[Dict[str, Any]]
    """About 430 events over seven days, newest first, denser in the last day. `scale`
    multiplies the routine events (the story stays as it is): 8 gives about 2,950."""
    rng = random.Random(seed)
    events = []  # type: List[Dict[str, Any]]
    n = 0
    # Routine CloudTrail: 250 events, weighted towards the last 24 hours and office hours.
    for _ in range(250 * scale):
        if rng.random() < 0.45:
            age = rng.uniform(2, 24 * 60)
        else:
            age = rng.uniform(24 * 60, 7 * 24 * 60)
        t = ANCHOR - timedelta(minutes=age, seconds=rng.randint(1, 58))
        events.append(_routine_cloudtrail(rng, t, n))
        n += 1
    # Routine Okta sign-ins.
    for _ in range(70 * scale):
        login, full, ip, country = rng.choice(PEOPLE)
        t = ANCHOR - timedelta(minutes=rng.uniform(3, 7 * 24 * 60), seconds=rng.randint(1, 58))
        kind = rng.choices(["user.session.start", "user.authentication.sso", "user.session.end", "user.authentication.auth_via_mfa"], weights=[5, 6, 2, 4])[0]
        fail = kind == "user.session.start" and rng.random() < 0.08
        events.append(okta(rng, t, "%s@example.com" % login, full, ip, country, kind, "FAILURE" if fail else "SUCCESS",
                           reason="INVALID_CREDENTIALS" if fail else None, ordinal=n))
        n += 1
    # Routine GitHub.
    for _ in range(40 * scale):
        login, _full, ip, country = rng.choice(PEOPLE)
        t = ANCHOR - timedelta(minutes=rng.uniform(5, 7 * 24 * 60), seconds=rng.randint(1, 58))
        action = rng.choices(["git.clone", "git.push", "pull_request.merge", "repo.create", "workflows.completed_workflow_run"], weights=[6, 8, 4, 1, 5])[0]
        events.append(github(rng, t, login + "-gh", ip, country, action, repo=rng.choice(["web-app", "infra-live", "billing-service", "docs"]), ordinal=n))
        n += 1
    events.extend(_incident(rng, ANCHOR - timedelta(hours=3, minutes=10)))
    events.sort(key=lambda e: e["_time"], reverse=True)
    # Event ids must be unique; a collision would break the context endpoint.
    seen = set()
    for i, ev in enumerate(events):
        while ev["_id"] in seen:
            ev["_id"] = event_id(ev["_file"], 100000 + i)
        seen.add(ev["_id"])
    return events
