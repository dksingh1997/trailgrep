"""Invented CloudTrail events for the notebook tests: one address guesses a console
password, gets in, and creates an access key, among ordinary activity."""

import time
from typing import Any, Dict, List, Optional

ACCOUNT = "111122223333"
INTRUDER = "203.0.113.50"


def _event(now: float, minutes_ago: int, name: str, source: str, user: str, address: str,
           **extra: Any) -> Dict[str, Any]:
    moment = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 60 * minutes_ago))
    event = {
        "_time": moment, "_type": "aws:cloudtrail", "eventVersion": "1.09", "eventTime": moment,
        "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
        "sourceIPAddress": address, "userAgent": "aws-cli/2.15.30 Python/3.11.8",
        "recipientAccountId": ACCOUNT,
        "userIdentity": {"type": "IAMUser", "userName": user, "accountId": ACCOUNT,
                         "arn": "arn:aws:iam::%s:user/%s" % (ACCOUNT, user)},
    }  # type: Dict[str, Any]
    event.update(extra)
    return event


def _login(now: float, minutes_ago: int, user: str, address: str, outcome: str,
           mfa: Optional[str] = "No") -> Dict[str, Any]:
    return _event(now, minutes_ago, "ConsoleLogin", "signin.amazonaws.com", user, address,
                  responseElements={"ConsoleLogin": outcome},
                  additionalEventData={"MFAUsed": mfa})


def trail_events(now: float) -> List[Dict[str, Any]]:
    """Twenty-six events in the ten hours before `now`."""
    events = [
        _login(now, 600, "alice", "198.51.100.7", "Success", "Yes"),
        _event(now, 590, "DescribeInstances", "ec2.amazonaws.com", "alice", "198.51.100.7"),
        _event(now, 580, "ListBuckets", "s3.amazonaws.com", "alice", "198.51.100.7"),
        _login(now, 400, "carol", "198.51.100.9", "Failure"),
        _login(now, 399, "carol", "198.51.100.9", "Success", "Yes"),
        _event(now, 390, "GetCallerIdentity", "sts.amazonaws.com", "carol", "198.51.100.9"),
    ]
    for step in range(4):                         # the guessing: four failures in three minutes
        events.append(_login(now, 185 - step, "bob", INTRUDER, "Failure"))
    events += [
        _login(now, 180, "bob", INTRUDER, "Success"),
        _event(now, 178, "ListUsers", "iam.amazonaws.com", "bob", INTRUDER),
        _event(now, 177, "CreateAccessKey", "iam.amazonaws.com", "bob", INTRUDER,
               requestParameters={"userName": "svc-backup"}),
        _event(now, 176, "AttachUserPolicy", "iam.amazonaws.com", "bob", INTRUDER,
               requestParameters={"userName": "svc-backup",
                                  "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
               errorCode="AccessDenied",
               errorMessage="User is not authorized to perform iam:AttachUserPolicy"),
        _event(now, 175, "StopLogging", "cloudtrail.amazonaws.com", "bob", INTRUDER,
               errorCode="AccessDenied",
               errorMessage="User is not authorized to perform cloudtrail:StopLogging"),
        _event(now, 174, "GetSecretValue", "secretsmanager.amazonaws.com", "bob", INTRUDER,
               errorCode="AccessDenied",
               errorMessage="User is not authorized to perform secretsmanager:GetSecretValue"),
        _event(now, 170, "ListBuckets", "s3.amazonaws.com", "bob", INTRUDER),
    ]
    for step in range(8):                         # ordinary work during the day
        events.append(_event(now, 150 - 10 * step, "DescribeInstances", "ec2.amazonaws.com",
                             "alice", "198.51.100.7"))
    events.append(_event(now, 30, "RunInstances", "ec2.amazonaws.com", "carol", "198.51.100.9",
                         errorCode="UnauthorizedOperation"))
    return events
