"""Any CloudWatch Logs log group, delivered through Firehose to S3 (`aws:cloudwatch`).

Use this type for log groups that have no source type of their own. Each log event keeps
its `id`, `timestamp` and `message` and gains the `owner`, `logGroup` and `logStream` of
its batch. A `message` that is a JSON object is parsed in place, so its fields are
searchable as `message.<field>`; a CloudTrail record sent to CloudWatch Logs is
normalized like `aws:cloudtrail`.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._cloudwatch import (FORMAT, KEY_REGEX, UNWRAP, cloud_fields, delivery_steps, log_event,
                          message_object)
from ._common import ecs, extend, json_object, safe, text
from .aws_cloudtrail import normalize as normalize_cloudtrail

# Log group name prefixes that AWS services use, with the service behind them.
_SERVICES = (
    ("/aws/lambda/", "lambda.amazonaws.com"),
    ("/aws/eks/", "eks.amazonaws.com"),
    ("/aws/rds/", "rds.amazonaws.com"),
    ("/aws/ecs/", "ecs.amazonaws.com"),
    ("/aws/apigateway/", "apigateway.amazonaws.com"),
    ("API-Gateway-Execution-Logs_", "apigateway.amazonaws.com"),
    ("/aws/codebuild/", "codebuild.amazonaws.com"),
    ("/aws/route53/", "route53.amazonaws.com"),
    ("/aws/vendedlogs/states/", "states.amazonaws.com"),
)


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Parse a `message` that is a JSON object; any other text stays as it is."""
    if not isinstance(line, str) or not line.strip():
        return None
    return {"message": json_object(line) or line}


def _provider(log_group: Optional[str]) -> str:
    for prefix, service in _SERVICES:
        if log_group and log_group.startswith(prefix):
            return service
    return "logs.amazonaws.com"


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one log event to the `ecs` object."""
    log_group = text(event.get("logGroup"))
    body = message_object(event)
    cloud = cloud_fields(event)
    if body and text(body.get("eventName")) and text(body.get("eventSource")):
        return extend(normalize_cloudtrail(body), cloud)
    control = text(event.get("messageType")) == "CONTROL_MESSAGE"
    fields = {
        # A control message is Firehose checking that the destination is reachable.
        "event.action": "CONTROL_MESSAGE" if control else None,
        "event.provider": _provider(log_group),
        "resource.name": log_group,
        "resource.type": "AWS::Logs::LogGroup" if log_group else None,
    }
    fields.update(cloud)
    return ecs(fields)


SETUP = """\
1. Decide which log groups to send. Each log group that should be searchable needs a
   subscription filter; several log groups can share one Firehose stream.
""" + delivery_steps(2, "aws:cloudwatch", "cloudwatch/") + """\
6. Use a more specific source type when there is one: `aws:eksaudit` for EKS control
   plane logs, `aws:lambda` for Lambda functions, `aws:ecs` for ECS containers and
   `aws:rdsaudit` for database audit logs.
"""

_CLOUDTRAIL_MESSAGE = (
    '{"eventVersion":"1.03","userIdentity":{"type":"Root","principalId":"111122223333",'
    '"arn":"arn:aws:iam::111122223333:root","accountId":"111122223333"},'
    '"eventTime":"2015-05-28T15:27:35Z","eventSource":"signin.amazonaws.com",'
    '"eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.80",'
    '"userAgent":"Mozilla/5.0","errorMessage":"Failed authentication",'
    '"requestParameters":null,"responseElements":{"ConsoleLogin":"Failure"},'
    '"eventType":"AwsConsoleSignIn","recipientAccountId":"111122223333"}'
)

# The first sample follows the example document in the CloudWatch Logs user guide (a
# CloudTrail log group), with the truncated message completed and the account id
# replaced: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/SubscriptionFilters.html
# The control message is the health check that Firehose destinations receive.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    log_event("111122223333", "CloudTrail/logs", "111122223333_CloudTrail/logs_us-east-1",
              "31953106606966983378809025079804211143289615424298221568", 1432826855000,
              _CLOUDTRAIL_MESSAGE),
    log_event("111122223333", "/app/payments/api", "api/i-0a1b2c3d4e5f60718",
              "31953106606966983378809025079804211143289615424298221569", 1432826856120,
              '{"level":"error","msg":"upstream timed out","status":504,'
              '"path":"/v1/charges","client":"198.51.100.24"}'),
    {"id": "", "timestamp": 1432826857000,
     "message": "CWL CONTROL MESSAGE: Checking health of destination Firehose.",
     "messageType": "CONTROL_MESSAGE", "owner": "CloudwatchLogs", "logGroup": "",
     "logStream": "", "subscriptionFilters": []},
)

SOURCE = register(SourceType(
    id="aws:cloudwatch",
    title="AWS CloudWatch Logs",
    category="cloud",
    connection=("s3",),
    default_format=FORMAT,
    default_compression="auto",
    key_regex=KEY_REGEX,
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    unwrap=UNWRAP,
))
