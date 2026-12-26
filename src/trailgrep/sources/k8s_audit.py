"""Kubernetes API server audit events, `audit.k8s.io/v1` (`k8s:audit`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, UNKNOWN, as_dict, dig, ecs, email, first, integer, ip, ips,
                      safe, status_outcome, text)


def _resource(ref: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """`namespace/name` and `resource[/subresource]` of the object a request touched."""
    name = text(ref.get("name"))
    namespace = text(ref.get("namespace"))
    if name and namespace:
        name = "%s/%s" % (namespace, name)
    kind = text(ref.get("resource"))
    subresource = text(ref.get("subresource"))
    if kind and subresource:
        kind = "%s/%s" % (kind, subresource)
    return name or namespace, kind


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit event to the `ecs` object."""
    user = as_dict(event.get("user"))
    status = as_dict(event.get("responseStatus"))
    code = integer(status.get("code"))
    # Events from the RequestReceived stage have no response yet.
    outcome = status_outcome(code) or UNKNOWN
    resource_name, resource_type = _resource(as_dict(event.get("objectRef")))
    failed = outcome == FAILURE
    addresses = ips(event.get("sourceIPs"))
    return ecs({
        "event.action": text(event.get("verb")),
        "event.outcome": outcome,
        "event.provider": "kubernetes",
        "user.name": text(user.get("username")),
        "user.id": text(user.get("uid")),
        "user.email": email(user.get("username")),
        # Amazon EKS names the AWS access key the caller signed in with.
        "user.access_key.id": text(dig(user, "extra", "accessKeyId", 0)),
        "user.target.name": text(dig(event, "impersonatedUser", "username")),
        # The first address is the client; a proxy or load balancer adds its own after.
        "source.ip": addresses[0] if addresses else None,
        "related.ip": addresses,
        "user_agent.original": text(event.get("userAgent")),
        "resource.name": resource_name,
        "resource.type": resource_type,
        "error.code": first(status.get("reason"), code) if failed else None,
        "error.message": text(status.get("message")) if failed else None,
    })


SETUP = """\
1. Write an audit policy file. Log at `Metadata` level for most resources, and at
   `RequestResponse` only where you need request bodies; never log the bodies of
   Secrets or ConfigMaps.
2. Self-managed clusters: start the API server with `--audit-policy-file` and
   `--audit-log-path`, then ship the log file to an S3 bucket with the log forwarder
   you already run (one JSON event per line). Alternatively set
   `--audit-webhook-config-file` to post events to a Trailgrep push receiver.
3. Amazon EKS: turn on the **audit** log type under the cluster's logging settings,
   then deliver the CloudWatch log group to S3 with Amazon Data Firehose. Have the
   delivery stream extract the `message` field so each line is a plain audit event.
4. Google GKE: audit entries arrive through Cloud Audit Logs; use the `gcp:audit`
   source instead.
5. In Trailgrep add an S3 source (or a push receiver) of type `k8s:audit`.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": "3f1a9c52-7d0e-4b6a-9e2f-8c1d0a7b6e51",
        "stage": "ResponseComplete",
        "requestURI": "/api/v1/namespaces/payments/secrets/db-credentials",
        "verb": "get",
        "user": {
            "username": "alice@example.com",
            "uid": "aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE",
            "groups": ["platform-admins", "system:authenticated"],
            "extra": {"sessionName": ["alice@example.com"]},
        },
        "sourceIPs": ["198.51.100.24"],
        "userAgent": "kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46",
        "objectRef": {
            "resource": "secrets",
            "namespace": "payments",
            "name": "db-credentials",
            "apiVersion": "v1",
        },
        "responseStatus": {"metadata": {}, "code": 200},
        "requestReceivedTimestamp": "2026-12-20T10:07:00.101220Z",
        "stageTimestamp": "2026-12-20T10:07:00.105871Z",
        "annotations": {
            "authorization.k8s.io/decision": "allow",
            "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding "
                                           "\"platform-admins\" of ClusterRole \"cluster-admin\" "
                                           "to Group \"platform-admins\"",
        },
    },
    {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": "8b2e4d17-6c3f-4a90-b1d5-2e7f9a0c4d62",
        "stage": "ResponseComplete",
        "requestURI": "/api/v1/namespaces/payments/pods/api-7c9d8b6f5-x2k4q/exec"
                      "?command=sh&stdin=true&tty=true",
        "verb": "create",
        "user": {
            "username": "system:serviceaccount:ci:build-runner",
            "uid": "6d5c4b3a-2f1e-4d0c-9b8a-7f6e5d4c3b2a",
            "groups": ["system:serviceaccounts", "system:serviceaccounts:ci",
                       "system:authenticated"],
        },
        "sourceIPs": ["10.42.3.17", "203.0.113.80"],
        "userAgent": "kubectl/v1.29.4 (linux/amd64) kubernetes/55019c8",
        "objectRef": {
            "resource": "pods",
            "namespace": "payments",
            "name": "api-7c9d8b6f5-x2k4q",
            "apiVersion": "v1",
            "subresource": "exec",
        },
        "responseStatus": {
            "metadata": {},
            "status": "Failure",
            "message": "pods \"api-7c9d8b6f5-x2k4q\" is forbidden: User "
                       "\"system:serviceaccount:ci:build-runner\" cannot create resource "
                       "\"pods/exec\" in API group \"\" in the namespace \"payments\"",
            "reason": "Forbidden",
            "details": {"name": "api-7c9d8b6f5-x2k4q", "kind": "pods"},
            "code": 403,
        },
        "requestReceivedTimestamp": "2026-12-20T10:09:41.550301Z",
        "stageTimestamp": "2026-12-20T10:09:41.551942Z",
        "annotations": {
            "authorization.k8s.io/decision": "forbid",
            "authorization.k8s.io/reason": "",
        },
    },
    {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": "c4d5e6f7-0a1b-4c2d-8e3f-4a5b6c7d8e73",
        "stage": "RequestReceived",
        "requestURI": "/api/v1/namespaces/default/pods?watch=true",
        "verb": "watch",
        "user": {"username": "system:anonymous", "groups": ["system:unauthenticated"]},
        "impersonatedUser": {"username": "bob@example.com", "groups": ["developers"]},
        "sourceIPs": ["2001:db8:0:1::25"],
        "userAgent": "curl/8.7.1",
        "objectRef": {"resource": "pods", "namespace": "default", "apiVersion": "v1"},
        "requestReceivedTimestamp": "2026-12-20T10:12:30.000000Z",
        "stageTimestamp": "2026-12-20T10:12:30.000000Z",
    },
)

SOURCE = register(SourceType(
    id="k8s:audit",
    title="Kubernetes audit log",
    category="cloud",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("requestReceivedTimestamp", "stageTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
