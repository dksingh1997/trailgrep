"""Amazon ECS container logs (`aws:ecs`).

Two delivery routes are covered. With the `awslogs` log driver a container's output goes
to a CloudWatch log group, in a log stream named `<prefix>/<container>/<task id>`, and
from there through Firehose to S3. With FireLens (Fluent Bit) each record is a JSON
object with the line in `log` and the keys `container_name`, `ecs_cluster`,
`ecs_task_arn` and `ecs_task_definition`. A `message` that is a JSON object is parsed in
place, so its fields are searchable as `message.<field>`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

from . import SourceType, register
from ._cloudwatch import FORMAT, KEY_REGEX, UNWRAP, cloud_fields, delivery_steps, log_event
from ._common import ecs, safe, text
from .aws_cloudwatch import parse_line

# arn:aws:ecs:<region>:<account>:task/<cluster>/<task id>
_TASK_ARN = re.compile(r"^arn:aws[a-z-]*:ecs:([a-z0-9-]+):(\d{12}):task/(?:[^/]+/)?([0-9a-f]+)$")
_TASK_ID = re.compile(r"^[0-9a-f]{32}$")


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one container log record to the `ecs` object."""
    fields = cloud_fields(event)
    task = text(event.get("ecs_task_arn"))
    kind = None
    if task:
        kind = "AWS::ECS::Task"
        arn = _TASK_ARN.match(task)
        if arn:
            fields["cloud.region"] = arn.group(1)
            fields["cloud.account.id"] = arn.group(2)
        fields["cloud.provider"] = "aws"
    else:
        stream = text(event.get("logStream"))
        tail = stream.rsplit("/", 1)[-1] if stream else None
        if tail and _TASK_ID.match(tail):
            task, kind = tail, "AWS::ECS::Task"
        elif stream:
            task, kind = stream, "AWS::Logs::LogStream"
    fields.update({
        "event.provider": "ecs.amazonaws.com",
        "resource.name": task,
        "resource.type": kind,
    })
    return ecs(fields)


SETUP = """\
1. In the task definition give each container a log configuration with the `awslogs`
   driver and the options `awslogs-group`, `awslogs-region` and `awslogs-stream-prefix`.
   The stream prefix is what puts the container name and the task id into the log
   stream name.
""" + delivery_steps(2, "aws:ecs", "ecs/") + """\
6. Tasks that use FireLens can skip CloudWatch: point the Fluent Bit `s3` or
   `kinesis_firehose` output at the same bucket and set the source's format to `jsonl`.
"""

_GROUP = "/ecs/storefront"
_TASK = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

# Log stream naming and the awslogs options are described in
# https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using_awslogs.html and the
# FireLens record keys in
# https://docs.aws.amazon.com/AmazonECS/latest/developerguide/firelens-taskdef.html
SAMPLES: Tuple[Dict[str, Any], ...] = (
    log_event("111122223333", _GROUP, "web/nginx/%s" % _TASK,
              "37250000000000000000000000000000000000000000000000000021", 1797763500250,
              '198.51.100.24 - - [20/Dec/2026:10:45:00 +0000] "GET /cart HTTP/1.1" 200 5120 '
              '"-" "Mozilla/5.0 (X11; Linux x86_64)"'),
    log_event("111122223333", _GROUP, "web/api/9f8e7d6c5b4a39281706f5e4d3c2b1a0",
              "37250000000000000000000000000000000000000000000000000022", 1797763501090,
              '{"level":"warn","msg":"login rejected","user":"mallory@example.com",'
              '"remote_addr":"203.0.113.80","reason":"bad password"}'),
    {
        # The Fluent Bit `s3` output adds the record time under `date`.
        "date": "2026-12-20T10:45:02.118Z",
        "container_id": "0a1b2c3d4e5f-1234567890",
        "container_name": "api",
        "ecs_cluster": "storefront",
        "ecs_task_arn": "arn:aws:ecs:eu-west-1:111122223333:task/storefront/%s" % _TASK,
        "ecs_task_definition": "storefront-api:42",
        "log": "payment provider returned 502 for order 81273",
        "source": "stderr",
    },
)

SOURCE = register(SourceType(
    id="aws:ecs",
    title="AWS ECS container logs",
    category="cloud",
    connection=("s3",),
    default_format=FORMAT,
    default_compression="auto",
    key_regex=KEY_REGEX,
    timestamp_paths=("timestamp", "date"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    unwrap=UNWRAP,
))
