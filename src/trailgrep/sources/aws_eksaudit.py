"""Amazon EKS control plane audit logs, through CloudWatch Logs (`aws:eksaudit`).

EKS writes the Kubernetes API server audit log to the log group
`/aws/eks/<cluster>/cluster`, in log streams named `kube-apiserver-audit-<id>`. Each log
event's `message` is one `audit.k8s.io/v1` event as JSON. Its fields become the fields of
the event, so `verb`, `user.username` and `objectRef.resource` are searchable under the
same names as in `k8s:audit`. Lines from the other control plane log streams are kept as
text.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

from . import SourceType, register
from ._cloudwatch import (FORMAT, KEY_REGEX, UNWRAP, cloud_fields, delivery_steps, json_or_text,
                          log_event, message_object)
from ._common import dig, ecs, extend, first, safe, text
from .k8s_audit import normalize as normalize_k8s

_CLUSTER = re.compile(r"^/aws/eks/([^/]+)/cluster$")


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one control plane log event to the `ecs` object."""
    audit = event if text(event.get("auditID")) or text(event.get("verb")) else None
    if audit is None:
        audit = message_object(event)
    cloud = cloud_fields(event)
    if audit and (text(audit.get("auditID")) or text(audit.get("verb"))):
        # The IAM authenticator records the caller's IAM identity beside the user name.
        cloud["user.id"] = first(dig(audit, "user", "extra", "arn", 0),
                                 dig(audit, "user", "extra", "canonicalArn", 0))
        return extend(normalize_k8s(audit), cloud)
    match = _CLUSTER.match(text(event.get("logGroup")) or "")
    fields = {
        "event.provider": "eks.amazonaws.com",
        "resource.name": match.group(1) if match else text(event.get("logGroup")),
        "resource.type": "AWS::EKS::Cluster" if match else None,
    }
    fields.update(cloud)
    return ecs(fields)


SETUP = """\
1. In the EKS console open the cluster, choose **Observability > Manage logging** and
   turn on the **Audit** log type. EKS writes it to the CloudWatch log group
   `/aws/eks/<cluster>/cluster`.
""" + delivery_steps(2, "aws:eksaudit", "eks-audit/") + """\
6. To send only the audit log, set the subscription filter's log stream prefix to
   `kube-apiserver-audit`. Without it the API server, authenticator, controller
   manager and scheduler logs arrive too, as text lines.
"""

_GROUP = "/aws/eks/prod-cluster/cluster"
_STREAM = "kube-apiserver-audit-0a1b2c3d4e5f60718293a4b5c6d7e8f9"

# Audit events follow the `audit.k8s.io/v1` Event type
# (https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) with the `user.extra`
# keys that the EKS IAM authenticator adds; the delivery shape is the CloudWatch Logs
# subscription document (https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html).
SAMPLES: Tuple[Dict[str, Any], ...] = (
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000001", 1797762600412,
              '{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata",'
              '"auditID":"5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d","stage":"ResponseComplete",'
              '"requestURI":"/api/v1/namespaces/payments/secrets/db-credentials",'
              '"verb":"get","user":{"username":"kubernetes-admin",'
              '"uid":"aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE",'
              '"groups":["system:masters","system:authenticated"],"extra":{'
              '"accessKeyId":["ASIAIOSFODNN7EXAMPLE"],'
              '"arn":["arn:aws:sts::111122223333:assumed-role/Admin/alice@example.com"],'
              '"canonicalArn":["arn:aws:iam::111122223333:role/Admin"],'
              '"sessionName":["alice@example.com"]}},"sourceIPs":["198.51.100.24"],'
              '"userAgent":"kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46",'
              '"objectRef":{"resource":"secrets","namespace":"payments",'
              '"name":"db-credentials","apiVersion":"v1"},'
              '"responseStatus":{"metadata":{},"code":200},'
              '"requestReceivedTimestamp":"2026-12-20T10:30:00.401123Z",'
              '"stageTimestamp":"2026-12-20T10:30:00.409871Z",'
              '"annotations":{"authorization.k8s.io/decision":"allow",'
              '"authorization.k8s.io/reason":""}}'),
    log_event("111122223333", _GROUP, _STREAM,
              "37250000000000000000000000000000000000000000000000000002", 1797762665090,
              '{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata",'
              '"auditID":"6b7c8d9e-0f1a-4b2c-9d3e-4f5a6b7c8d9e","stage":"ResponseComplete",'
              '"requestURI":"/api/v1/namespaces/payments/pods/api-7d9c5b6f4-x2k8p/exec'
              '?command=sh&stdin=true&tty=true","verb":"create",'
              '"user":{"username":"system:serviceaccount:ci:deployer",'
              '"uid":"0f1a2b3c-4d5e-4f6a-8b7c-9d0e1f2a3b4c",'
              '"groups":["system:serviceaccounts","system:serviceaccounts:ci",'
              '"system:authenticated"]},"sourceIPs":["203.0.113.80"],'
              '"userAgent":"kubectl/v1.30.1 (linux/amd64) kubernetes/6911225",'
              '"objectRef":{"resource":"pods","namespace":"payments",'
              '"name":"api-7d9c5b6f4-x2k8p","apiVersion":"v1","subresource":"exec"},'
              '"responseStatus":{"metadata":{},"status":"Failure","message":"pods '
              '\\"api-7d9c5b6f4-x2k8p\\" is forbidden: User '
              '\\"system:serviceaccount:ci:deployer\\" cannot create resource '
              '\\"pods/exec\\" in API group \\"\\" in the namespace \\"payments\\"",'
              '"reason":"Forbidden","code":403},'
              '"requestReceivedTimestamp":"2026-12-20T10:31:05.081004Z",'
              '"stageTimestamp":"2026-12-20T10:31:05.083310Z",'
              '"annotations":{"authorization.k8s.io/decision":"forbid",'
              '"authorization.k8s.io/reason":""}}'),
    log_event("111122223333", _GROUP, "authenticator-0a1b2c3d4e5f60718293a4b5c6d7e8f9",
              "37250000000000000000000000000000000000000000000000000003", 1797762670000,
              'time="2026-12-20T10:31:10Z" level=info msg="access granted" '
              'arn="arn:aws:iam::111122223333:role/Admin" client="127.0.0.1:51822" '
              'groups="[system:masters]" method=POST path=/authenticate '
              'uid="aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE" '
              'username=kubernetes-admin'),
)

SOURCE = register(SourceType(
    id="aws:eksaudit",
    title="AWS EKS audit logs",
    category="cloud",
    connection=("s3",),
    default_format=FORMAT,
    default_compression="auto",
    key_regex=KEY_REGEX,
    timestamp_paths=("requestReceivedTimestamp", "stageTimestamp", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=json_or_text,
    unwrap=UNWRAP,
))
