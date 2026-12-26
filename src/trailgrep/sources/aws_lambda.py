"""AWS Lambda function logs, through CloudWatch Logs (`aws:lambda`).

Lambda writes to the log group `/aws/lambda/<function>`. A function set to the JSON log
format emits objects: application lines with `timestamp`, `level`, `requestId` and
`message`, and platform events with `time`, `type` and `record`. A function on the
default text format emits `START`, `END` and `REPORT` lines and whatever the code
prints. `parse_line` gives the text lines the same field names as the JSON format, so
one query covers both.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._cloudwatch import (FORMAT, KEY_REGEX, UNWRAP, cloud_fields, delivery_steps, log_event,
                          message_text)
from ._common import FAILURE, SUCCESS, as_dict, dig, ecs, first, json_object, safe, text

_FUNCTION = re.compile(r"^/aws/lambda/(.+)$")
_PLATFORM = re.compile(r"^(START|END|REPORT|INIT_START) ")
_PAIR = re.compile(r"([A-Za-z][A-Za-z ]*): ([^\t\n]+)")
_REQUEST_ID = re.compile(r"RequestId: (\S+)")
_VERSION = re.compile(r"(?<!Runtime )Version: (\S+)")
_RUNTIME = re.compile(r"Runtime Version: (\S+)")
_RUNTIME_ARN = re.compile(r"Runtime Version ARN: (\S+)")
# `2026-12-20T10:40:00.632Z<tab>request id<tab>LEVEL<tab>text`, as the Node.js runtime prints.
_APP_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\t([0-9a-z-]{36}|undefined)\t([A-Z]+)\t(.*)$",
                       re.S)
_TYPES = {"START": "platform.start", "END": "platform.end", "REPORT": "platform.report",
          "INIT_START": "platform.initStart"}
# REPORT line labels and the names the JSON format uses for the same numbers.
_METRICS = {"Duration": "durationMs", "Billed Duration": "billedDurationMs",
            "Memory Size": "memorySizeMB", "Max Memory Used": "maxMemoryUsedMB",
            "Init Duration": "initDurationMs", "Restore Duration": "restoreDurationMs"}
_ERROR_LEVELS = frozenset(("ERROR", "FATAL", "CRITICAL"))


def _number(value: str) -> Any:
    amount = value.split(" ", 1)[0]
    try:
        number = float(amount)
    except ValueError:
        return value
    return int(number) if number.is_integer() else number


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """Turn one Lambda log line into named fields.

    JSON-format lines are returned as their object. `START`, `END`, `REPORT` and
    `INIT_START` lines become `{"type": "platform.report", "record": {...}}` with the
    field names of the JSON format, and keep the line in `message`. Runtime lines of the
    form time, request id, level, text become `timestamp`, `requestId`, `level` and
    `message`. Anything else is `{"message": line}`. A blank line gives None.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    found = json_object(line)
    if found:
        return found
    stripped = line.strip()
    platform = _PLATFORM.match(stripped)
    if platform:
        record: Dict[str, Any] = {}
        metrics: Dict[str, Any] = {}
        for name, pattern in (("requestId", _REQUEST_ID), ("version", _VERSION),
                              ("runtimeVersion", _RUNTIME),
                              ("runtimeVersionArn", _RUNTIME_ARN)):
            found_id = pattern.search(stripped)
            if found_id:
                record[name] = found_id.group(1)
        if not record:
            return {"message": line}  # the keyword without the rest of the line
        # The numbers of a REPORT line are separated by tabs.
        for label, value in _PAIR.findall(stripped.partition("\t")[2]):
            label, value = label.strip(), value.strip()
            if label == "Status":
                record["status"] = value
            elif label in _METRICS:
                metrics[_METRICS[label]] = _number(value)
        if metrics:
            record["metrics"] = metrics
        if platform.group(1) == "REPORT":
            record.setdefault("status", "success")
        return {"type": _TYPES[platform.group(1)], "record": record, "message": stripped}
    app = _APP_LINE.match(stripped)
    if app:
        out = {"timestamp": app.group(1), "level": app.group(3), "message": app.group(4)}
        if app.group(2) != "undefined":
            out["requestId"] = app.group(2)
        return out
    return {"message": line}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one function log event to the `ecs` object."""
    fields = event
    line = message_text(event)
    if line is not None and not text(event.get("type")) and not text(event.get("level")):
        fields = dict(event)
        fields.update(parse_line(line) or {})
    kind = text(fields.get("type"))
    record = as_dict(fields.get("record"))
    level = (text(fields.get("level")) or "").upper()
    status = text(record.get("status"))
    outcome = code = message = None
    if kind in ("platform.report", "platform.runtimeDone") and status:
        outcome = SUCCESS if status == "success" else FAILURE
        code = status if outcome == FAILURE else None
        message = text(record.get("errorType")) if outcome == FAILURE else None
    elif level in _ERROR_LEVELS:
        outcome = FAILURE
        detail = fields.get("message")
        code = first(fields.get("errorType"), dig(detail, "errorType"))
        message = first(fields.get("errorMessage"), dig(detail, "errorMessage"), detail)
    match = _FUNCTION.match(text(event.get("logGroup")) or "")
    out = {
        "event.action": kind,
        "event.outcome": outcome,
        "event.provider": "lambda.amazonaws.com",
        "resource.name": match.group(1) if match else None,
        "resource.type": "AWS::Lambda::Function" if match else None,
        "error.code": code,
        "error.message": message,
    }
    out.update(cloud_fields(event))
    return ecs(out)


SETUP = """\
1. Lambda creates the log group `/aws/lambda/<function>` the first time a function
   runs. To get structured events, set the function's **Logging configuration > Log
   format** to **JSON**; the default text format works too.
""" + delivery_steps(2, "aws:lambda", "lambda/") + """\
6. Add one subscription filter per function log group. Several functions can share the
   Firehose stream; the function name stays on every event in `logGroup`.
"""

_GROUP = "/aws/lambda/process-orders"
_STREAM = "2026/12/20/[$LATEST]0a1b2c3d4e5f60718293a4b5c6d7e8f9"
_REQUEST = "8f507cfc-xmpl-4697-b07a-ac58fc914c95"

# Line formats from the Lambda developer guide, "Sending Lambda function logs to
# CloudWatch Logs" and "Configuring advanced logging controls" (text START/END/REPORT
# lines, JSON application and platform events), with the delivery shape of the
# CloudWatch Logs subscription document:
# https://docs.aws.amazon.com/lambda/latest/dg/monitoring-cloudwatchlogs.html
SAMPLES: Tuple[Dict[str, Any], ...] = (
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000011", 1797763200100,
              "START RequestId: %s Version: $LATEST\n" % _REQUEST),
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000012", 1797763200632,
              '{"timestamp":"2026-12-20T10:40:00.632Z","level":"ERROR","requestId":"%s",'
              '"message":{"errorType":"ReferenceError","errorMessage":"order is not defined",'
              '"stackTrace":["ReferenceError: order is not defined",'
              '"    at Runtime.handler (file:///var/task/index.mjs:12:3)"]}}' % _REQUEST),
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000013", 1797763200700,
              "REPORT RequestId: %s\tDuration: 15.74 ms\tBilled Duration: 16 ms\t"
              "Memory Size: 128 MB\tMax Memory Used: 56 MB\tInit Duration: 130.49 ms\t\n"
              % _REQUEST),
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000014", 1797763263010,
              '{"time":"2026-12-20T10:41:03.010Z","type":"platform.report","record":'
              '{"requestId":"79b4f56e-95b1-4643-9700-2807f4e68189","metrics":'
              '{"durationMs":3000.0,"billedDurationMs":3000,"memorySizeMB":128,'
              '"maxMemoryUsedMB":57},"status":"timeout"}}'),
)

SOURCE = register(SourceType(
    id="aws:lambda",
    title="AWS Lambda logs",
    category="cloud",
    connection=("s3",),
    default_format=FORMAT,
    default_compression="auto",
    key_regex=KEY_REGEX,
    timestamp_paths=("time", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
    unwrap=UNWRAP,
))
