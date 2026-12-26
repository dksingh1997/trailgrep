"""AWS WAF web ACL traffic logs (`aws:waf`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, as_dict, as_list, country, ecs, integer, ip,
                      safe, text)

_OUTCOMES = {"ALLOW": SUCCESS, "BLOCK": FAILURE}


def _header(request: Dict[str, Any], name: str) -> Optional[str]:
    """Value of a request header; WAF logs headers as a list of `{name, value}`."""
    for header in as_list(request.get("headers")):
        header = as_dict(header)
        found = text(header.get("name"))
        if found is not None and found.lower() == name:
            return text(header.get("value"))
    return None


def _arn_part(arn: Optional[str], index: int) -> Optional[str]:
    """Region (3) or account (4) of `arn:aws:wafv2:<region>:<account>:...`."""
    parts = arn.split(":") if arn else []
    return parts[index] or None if len(parts) > index else None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one WAF log record to the `ecs` object."""
    request = as_dict(event.get("httpRequest"))
    action = text(event.get("action"))
    outcome = _OUTCOMES.get(action.upper(), UNKNOWN) if action else None
    acl = text(event.get("webaclId"))
    return ecs({
        "event.action": action,
        "event.outcome": outcome,
        "event.provider": "wafv2.amazonaws.com",
        "source.ip": ip(request.get("clientIp")),
        "source.geo.country_iso_code": country(request.get("country")),
        "user_agent.original": _header(request, "user-agent"),
        "url.domain": _header(request, "host"),
        "url.path": text(request.get("uri")),
        "http.request.method": text(request.get("httpMethod")),
        "http.response.status_code": integer(event.get("responseCodeSent")),
        "cloud.provider": "aws",
        "cloud.account.id": _arn_part(acl, 4),
        "cloud.region": _arn_part(acl, 3),
        "resource.name": acl,
        "resource.type": "AWS::WAFv2::WebACL" if acl else None,
        # For a blocked request, the rule that stopped it is the failure detail.
        "error.code": text(event.get("terminatingRuleId")) if outcome == FAILURE else None,
    })


SETUP = """\
1. Create an S3 bucket whose name starts with `aws-waf-logs-`. AWS WAF only delivers to
   buckets with that prefix.
2. In the AWS console open **WAF & Shield > Web ACLs**, choose the web ACL, and under
   **Logging and metrics** enable logging with that bucket as the destination.
3. Redact the fields you do not want stored, for example the `authorization` and
   `cookie` headers.
4. Optionally add a logging filter that keeps only `BLOCK`, `CAPTCHA` and `CHALLENGE`
   requests; logging every allowed request is expensive on a busy site.
5. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
6. In Trailgrep add an S3 source of type `aws:waf` with the bucket and the prefix that
   contains `AWSLogs/`.
"""

_ACL = ("arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/example-web-acl/"
        "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "timestamp": 1797764400000,
        "formatVersion": 1,
        "webaclId": _ACL,
        "terminatingRuleId": "Default_Action",
        "terminatingRuleType": "REGULAR",
        "action": "ALLOW",
        "terminatingRuleMatchDetails": [],
        "httpSourceName": "ALB",
        "httpSourceId": "111122223333-app/example-alb/0a1b2c3d4e5f6071",
        "ruleGroupList": [],
        "rateBasedRuleList": [],
        "nonTerminatingMatchingRules": [],
        "requestHeadersInserted": None,
        "responseCodeSent": None,
        "httpRequest": {
            "clientIp": "198.51.100.24",
            "country": "IE",
            "headers": [
                {"name": "Host", "value": "app.example.com"},
                {"name": "User-Agent", "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                                "Chrome/131.0.0.0 Safari/537.36"},
                {"name": "Accept", "value": "application/json"},
            ],
            "uri": "/api/v1/orders",
            "args": "page=2",
            "httpVersion": "HTTP/2.0",
            "httpMethod": "GET",
            "requestId": "1-6765a1f0-0a1b2c3d4e5f607182930a1b",
        },
        "ja3Fingerprint": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
    },
    {
        "timestamp": 1797764700000,
        "formatVersion": 1,
        "webaclId": _ACL,
        "terminatingRuleId": "AWS-AWSManagedRulesSQLiRuleSet",
        "terminatingRuleType": "MANAGED_RULE_GROUP",
        "action": "BLOCK",
        "terminatingRuleMatchDetails": [
            {"conditionType": "SQL_INJECTION", "location": "QUERY_STRING",
             "matchedData": ["1", "OR", "1", "=", "1"]}
        ],
        "httpSourceName": "ALB",
        "httpSourceId": "111122223333-app/example-alb/0a1b2c3d4e5f6071",
        "ruleGroupList": [
            {
                "ruleGroupId": "AWS#AWSManagedRulesSQLiRuleSet",
                "terminatingRule": {"ruleId": "SQLi_QUERYARGUMENTS", "action": "BLOCK",
                                    "ruleMatchDetails": None},
                "nonTerminatingMatchingRules": [],
                "excludedRules": None,
            }
        ],
        "rateBasedRuleList": [],
        "nonTerminatingMatchingRules": [],
        "requestHeadersInserted": None,
        "responseCodeSent": 403,
        "httpRequest": {
            "clientIp": "203.0.113.80",
            "country": "NL",
            "headers": [
                {"name": "host", "value": "app.example.com"},
                {"name": "user-agent", "value": "sqlmap/1.8.4#stable (https://sqlmap.org)"},
            ],
            "uri": "/api/v1/orders",
            "args": "id=1%27%20OR%20%271%27%3D%271",
            "httpVersion": "HTTP/1.1",
            "httpMethod": "GET",
            "requestId": "1-6765a31c-1b2c3d4e5f60718293a4b5c6",
        },
        "labels": [{"name": "awswaf:managed:aws:sql-database:SQLi_QueryArguments"}],
    },
)

SOURCE = register(SourceType(
    id="aws:waf",
    title="AWS WAF logs",
    category="network",
    connection=("s3",),
    default_format="jsonl",
    default_compression="gzip",
    # AWSLogs/<account>/WAFLogs/<region>/<web acl>/YYYY/MM/DD/HH/mm/<file>.log.gz
    key_regex=(r"(^|/)AWSLogs/\d{12}/WAFLogs/[^/]+/[^/]+/"
               r"\d{4}/\d{2}/\d{2}/\d{2}/\d{2}/[^/]+\.log\.gz$"),
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
