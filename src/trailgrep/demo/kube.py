"""Kubernetes API server audit events for the demo (`k8s:audit`).

One JSON object per line, in files named the way the API server names a rotated audit log
(`audit-<time>.log`), gzipped by the log shipper and stored per cluster and day.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from . import world as w
from .objects import Output, Period, by_hour, folders, gz, iso_micros, machine_weight, ndjson, \
    people_weight, spread

SOURCE = "k8s:audit"
SHARE = 0.10
PREFIX = "k8s/"

KUBECTL = "kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46"
KUBECTL_LINUX = "kubectl/v1.31.2 (linux/amd64) kubernetes/5864a46"
CONTROLLER = "kube-controller-manager/v1.31.2 (linux/amd64) kubernetes/5864a46"
KUBELET = "kubelet/v1.31.2 (linux/amd64) kubernetes/5864a46"
_GROUPS = {"deployments": "apps", "replicasets": "apps", "daemonsets": "apps",
           "statefulsets": "apps", "leases": "coordination.k8s.io",
           "ingresses": "networking.k8s.io", "horizontalpodautoscalers": "autoscaling",
           "jobs": "batch", "clusterrolebindings": "rbac.authorization.k8s.io"}
_VERSIONS = {"autoscaling": "v2"}


def service_account(namespace: str, name: str) -> Dict[str, Any]:
    return {"username": "system:serviceaccount:%s:%s" % (namespace, name),
            "uid": w.uuid_from_text("%s/%s" % (namespace, name)),
            "groups": ["system:serviceaccounts", "system:serviceaccounts:%s" % namespace,
                       "system:authenticated"]}


def person_user(world: w.World, person: w.Person) -> Dict[str, Any]:
    """An engineer who reaches the cluster with their Identity Center role."""
    return {"username": person.email,
            "uid": "aws-iam-authenticator:%s:%s" % (
                w.ACCOUNT_PROD, world.role_id(w.ACCOUNT_PROD, world.sso_role(
                    person.aws_role or "DeveloperAccess"))),
            "groups": ["platform-admins" if person.department == "platform" else "developers",
                       "system:authenticated"],
            "extra": {"sessionName": [person.email]}}


def audit(world: w.World, rng: Any, moment: float, user: Dict[str, Any], verb: str,
          resource: str, namespace: Optional[str] = None, name: Optional[str] = None,
          subresource: Optional[str] = None, code: int = 200,
          sources: Optional[List[str]] = None, agent: str = CONTROLLER,
          request_object: Any = None, query: str = "",
          reason: Optional[str] = None) -> Dict[str, Any]:
    """One `audit.k8s.io/v1` event at the ResponseComplete stage."""
    group = _GROUPS.get(resource, "")
    version = _VERSIONS.get(group, "v1")
    uri = "/apis/%s/%s" % (group, version) if group else "/api/v1"
    if namespace:
        uri += "/namespaces/%s" % namespace
    uri += "/%s" % resource
    if name and verb != "create":
        uri += "/%s" % name
    elif name and subresource:
        uri += "/%s" % name
    if subresource:
        uri += "/%s" % subresource
    reference: Dict[str, Any] = {"resource": resource}
    if namespace:
        reference["namespace"] = namespace
    if name:
        reference["name"] = name
    if group:
        reference["apiGroup"] = group
    reference["apiVersion"] = version
    if subresource:
        reference["subresource"] = subresource
    allowed = code < 400
    out: Dict[str, Any] = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata" if request_object is None else "RequestResponse",
        "auditID": w.uuid_from(rng), "stage": "ResponseComplete", "requestURI": uri + query,
        "verb": verb, "user": user, "sourceIPs": sources or ["10.0.0.5"], "userAgent": agent,
        "objectRef": reference,
        "responseStatus": {"metadata": {}, "code": code} if allowed else {
            "metadata": {}, "status": "Failure", "reason": "Forbidden", "code": code},
    }
    if request_object is not None:
        out["requestObject"] = request_object
    out["requestReceivedTimestamp"] = iso_micros(moment)
    out["stageTimestamp"] = iso_micros(moment + 0.002 + rng.random() * 0.03)
    out["annotations"] = {
        "authorization.k8s.io/decision": "allow" if allowed else "forbid",
        "authorization.k8s.io/reason": reason if reason is not None else (
            "RBAC: allowed by ClusterRoleBinding" if allowed else "")}
    return out


def pod_name(rng: Any, workload: str) -> str:
    return "%s-%s-%s" % (workload, w.text_from(rng, "0123456789bcdf", 9),
                         w.text_from(rng, "bcdfghjklmnpqrstvwxz2456789", 5))


def _workload(rng: Any, namespaces: Any = w.NAMESPACES) -> Tuple[str, str]:
    namespace = w.pick(rng, namespaces)
    return namespace, w.pick(rng, w.WORKLOADS[namespace])


def _machine(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    roll = rng.random()
    if roll < 0.32:       # the kubelets reporting on their nodes and pods
        slot = int(rng.random() * len(world.nodes))
        node = world.nodes[slot]
        user = {"username": "system:node:%s" % node,
                "groups": ["system:nodes", "system:authenticated"]}
        sources = [world.node_ips[slot]]
        kind = rng.random()
        if kind < 0.4:
            return audit(world, rng, moment, user, "patch", "nodes", name=node,
                         subresource="status", sources=sources, agent=KUBELET, reason="")
        if kind < 0.75:
            namespace, workload = _workload(rng)
            return audit(world, rng, moment, user, "patch", "pods", namespace,
                         pod_name(rng, workload), "status", sources=sources, agent=KUBELET,
                         reason="")
        return audit(world, rng, moment, user, "update", "leases", "kube-node-lease", node,
                     sources=sources, agent=KUBELET, reason="")
    if roll < 0.58:       # the controllers
        controller = w.pick(rng, ("deployment-controller", "replicaset-controller",
                                  "horizontal-pod-autoscaler", "endpoint-controller"))
        user = service_account("kube-system", controller)
        namespace, workload = _workload(rng)
        if controller == "horizontal-pod-autoscaler":
            return audit(world, rng, moment, user, "update", "horizontalpodautoscalers",
                         namespace, workload, "status")
        if controller == "endpoint-controller":
            return audit(world, rng, moment, user, "update", "endpoints", namespace, workload)
        resource = "deployments" if controller == "deployment-controller" else "replicasets"
        return audit(world, rng, moment, user, "update", resource, namespace, workload,
                     "status")
    if roll < 0.80:       # Prometheus discovering what to scrape
        user = service_account("monitoring", "prometheus")
        resource = w.pick(rng, ("pods", "endpoints", "services", "nodes"))
        namespace = None if resource == "nodes" else w.pick(rng, w.NAMESPACES)
        return audit(world, rng, moment, user, w.pick(rng, ("list", "watch")), resource,
                     namespace, sources=["10.0.2.61"], agent="Prometheus/2.55.1",
                     query="?limit=500" if rng.random() < 0.5 else "")
    if roll < 0.90:       # the ingress controller
        user = service_account("ingress", "ingress-nginx")
        if rng.random() < 0.5:
            return audit(world, rng, moment, user, "update", "leases", "ingress",
                         "ingress-nginx-leader", sources=["10.0.1.88"],
                         agent="nginx-ingress-controller/v1.11.3 (linux/amd64)")
        return audit(world, rng, moment, user, "list", "ingresses",
                     w.pick(rng, ("payments", "web")), sources=["10.0.1.88"],
                     agent="nginx-ingress-controller/v1.11.3 (linux/amd64)")
    component = w.pick(rng, ("kube-scheduler", "kube-controller-manager"))
    return audit(world, rng, moment, {"username": "system:%s" % component,
                                      "groups": ["system:authenticated"]},
                 "update", "leases", "kube-system", component, sources=["10.0.0.5"],
                 agent="%s/v1.31.2 (linux/amd64) kubernetes/5864a46/leader-election" % component)


def _pipeline(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    """The deployment pipeline rolling out a new image from its runner pods in the cluster."""
    user = service_account("ci", "deployer")
    namespace, workload = _workload(rng, ("payments", "web", "data"))
    sources = ["10.0.2.%d" % w.pick(rng, (71, 72, 73))]
    verb = w.weighted(rng, (("patch", 5), ("get", 4)))
    return audit(world, rng, moment, user, verb, "deployments", namespace, workload,
                 sources=sources, agent=KUBECTL_LINUX)


def _person(world: w.World, rng: Any, moment: float) -> Dict[str, Any]:
    person = w.pick(rng, world.platform)
    for _ in range(3):
        if people_weight(moment, person.place()[6]) >= 0.3:
            break
        person = w.pick(rng, world.platform)
    user = person_user(world, person)
    sources = [person.address(rng.random() < 0.6)]
    agent = KUBECTL_LINUX if person.linux else KUBECTL
    namespace, workload = _workload(rng)
    kind = rng.random()
    if kind < 0.45:
        return audit(world, rng, moment, user, "list", "pods", namespace, sources=sources,
                     agent=agent, query="?limit=500")
    if kind < 0.70:
        return audit(world, rng, moment, user, "get", "pods", namespace,
                     pod_name(rng, workload), "log", sources=sources, agent=agent)
    if kind < 0.90:
        return audit(world, rng, moment, user, "get", "deployments", namespace, workload,
                     sources=sources, agent=agent)
    return audit(world, rng, moment, user, "list", "nodes", sources=sources, agent=agent)


def background(world: w.World, rng: Any, period: Period,
               total: int) -> List[Tuple[float, Any]]:
    out: List[Tuple[float, Any]] = []
    for share, weight, make in ((0.88, machine_weight, _machine),
                                (0.04, people_weight, _pipeline),
                                (0.08, people_weight, _person)):
        for moment in spread(rng, period, int(total * share), weight):
            out.append((moment, make(world, rng, moment)))
    return out


def write(world: w.World, out: Output, records: List[Tuple[float, Any]]) -> None:
    for hour, chunk in by_hour(records):
        stamp = time.strftime("%Y-%m-%dT%H-%M-%S", time.gmtime(hour + 3600))
        key = "%s%s/%s/audit-%s.000.log.gz" % (PREFIX, w.CLUSTER, folders(hour + 3600), stamp)
        out.put(SOURCE, key, gz(ndjson(record for _, record in chunk)), len(chunk),
                chunk[0][0], chunk[-1][0], hour + 3600 + 120)
