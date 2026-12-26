"""Sigma log sources mapped to Trailgrep source types and field names.

A Sigma rule names its log source with `product`, `service` and `category`. Each
`Pipeline` here says which of those it answers, which `_type` the events have in Trailgrep,
and how the field names (and a few values) used by Sigma rules for that source are written
in the events Trailgrep stores. Trailgrep keeps source fields untouched, so for sources whose
Sigma rules already use the vendor's own field names the mapping only fixes spelling.

A pipeline is `open` when any field not listed may be used as written, and closed when
Sigma rules for the source use another schema: then a field with no entry is a reason to
refuse the rule, because guessing would make a rule that never fires.

Field lookup ignores case. `segments` are spellings applied to each dot-separated part of
a field name that has no entry of its own (`eventname` becomes `eventName`).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .result import Unsupported

__all__ = ["Pipeline", "PIPELINES", "resolve", "generic", "describe"]


def _strip_suffix(suffix: str) -> Callable[[str], str]:
    def change(value: str) -> str:
        return value[:-len(suffix)] if value.lower().endswith(suffix) else value
    return change


class Pipeline(object):
    """One row of the log source table.

    products, services, categories: lower-case names this pipeline answers. An empty
        tuple means "not looked at". A rule matches when each attribute it gives is in the
        matching tuple (or the tuple is empty), and at least one attribute matched.
    source_types: the `_type` values the rule is limited to; empty for none.
    index: the index to search, or None for every index the caller may read.
    fields: Sigma field name (any case) to Trailgrep field path.
    segments: canonical spellings of path segments, applied when `fields` has no entry.
    values: Trailgrep field path to a function that rewrites a string value.
    open: accept fields that have no entry.
    notes: recorded on every rule converted through this pipeline.
    """

    def __init__(self, id: str, title: str, products: Sequence[str] = (),
                 services: Sequence[str] = (), categories: Sequence[str] = (),
                 source_types: Sequence[str] = (), index: Optional[str] = None,
                 fields: Optional[Mapping[str, str]] = None, segments: Sequence[str] = (),
                 values: Optional[Mapping[str, Callable[[str], str]]] = None,
                 open: bool = True, notes: Sequence[str] = ()):
        self.id = id
        self.title = title
        self.products = tuple(products)
        self.services = tuple(services)
        self.categories = tuple(categories)
        self.source_types = tuple(source_types)
        self.index = index
        self.fields: Dict[str, str] = {k.lower(): v for k, v in (fields or {}).items()}
        self.segments: Dict[str, str] = {s.lower(): s for s in segments}
        self.values: Dict[str, Callable[[str], str]] = dict(values or {})
        self.open = open
        self.notes = tuple(notes)

    def matches(self, product: Optional[str], service: Optional[str],
                category: Optional[str]) -> bool:
        hit = False
        for given, accepted in ((product, self.products), (service, self.services),
                                (category, self.categories)):
            if accepted:
                if given is None or given not in accepted:
                    return False
                hit = True
        return hit

    def field(self, name: str) -> str:
        """The Trailgrep field path for a Sigma field name. Raises Unsupported for a field a
        closed pipeline does not know."""
        mapped = self.fields.get(name.lower())
        if mapped is not None:
            return mapped
        if not self.open:
            raise Unsupported(
                "the field `%s` has no equivalent in %s events" % (name, self.title),
                "Fields that can be used: %s." % ", ".join(sorted(set(self.fields.values()))))
        if not self.segments:
            return name
        return ".".join(self.segments.get(part.lower(), part) for part in name.split("."))

    def value(self, field: str, value: str) -> str:
        change = self.values.get(field)
        return change(value) if change is not None else value

    def with_overrides(self, source_type: Optional[str] = None,
                       index: Optional[str] = None) -> "Pipeline":
        if source_type is None and index is None:
            return self
        # A note about a missing `_type` no longer holds once the caller names one.
        notes = () if source_type is not None and not self.source_types else self.notes
        copy = Pipeline(self.id, self.title, self.products, self.services, self.categories,
                        self.source_types if source_type is None else (source_type,),
                        self.index if index is None else index, None, (), self.values,
                        self.open, notes)
        copy.fields = dict(self.fields)
        copy.segments = dict(self.segments)
        return copy


_CLOUDTRAIL_SEGMENTS = (
    "eventVersion", "userIdentity", "eventTime", "eventSource", "eventName", "awsRegion",
    "sourceIPAddress", "userAgent", "errorCode", "errorMessage", "requestParameters",
    "responseElements", "additionalEventData", "requestID", "eventID", "eventType",
    "apiVersion", "managementEvent", "readOnly", "resources", "recipientAccountId",
    "serviceEventDetails", "sharedEventID", "vpcEndpointId", "eventCategory", "tlsDetails",
    "sessionContext", "sessionIssuer", "principalId", "accountId", "accessKeyId", "userName",
    "invokedBy", "ARN", "arn", "MFAUsed", "ConsoleLogin",
)

_OKTA_SEGMENTS = (
    "eventType", "displayMessage", "legacyEventType", "alternateId", "displayName",
    "detailEntry", "ipAddress", "userAgent", "rawUserAgent", "geographicalContext",
    "postalCode", "debugContext", "debugData", "requestUri", "requestId", "dtHash",
    "authenticationContext", "externalSessionId", "authenticationStep",
    "authenticationProvider", "credentialProvider", "credentialType", "securityContext",
    "asNumber", "asOrg", "isProxy", "ipChain", "logOnlySecurityData", "threatSuspected",
    "deviceFingerprint",
)

_K8S_SEGMENTS = (
    "auditID", "requestURI", "objectRef", "apiGroup", "apiVersion", "resourceVersion",
    "sourceIPs", "userAgent", "responseStatus", "requestObject", "responseObject",
    "requestReceivedTimestamp", "stageTimestamp", "impersonatedUser", "hostPath",
    "hostNetwork", "hostPID", "hostIPC", "securityContext", "allowPrivilegeEscalation",
)

_M365_FIELDS = {
    # Names used by Sigma's m365 rules, read against the Office 365 Management Activity
    # API schema that `m365:audit` events have.
    "eventSource": "Workload", "eventName": "Operation", "status": "ResultStatus",
}

_M365_SEGMENTS = (
    "Operation", "Workload", "UserId", "UserKey", "UserType", "ClientIP", "ClientIPAddress",
    "ObjectId", "ResultStatus", "RecordType", "OrganizationId", "UserAgent", "CreationTime",
    "Parameters", "ExtendedProperties", "ModifiedProperties", "ItemType", "SiteUrl",
    "SourceFileName", "SourceFileExtension", "SourceRelativeUrl", "EventSource", "ErrorCode",
    "LogonError", "ApplicationId", "ActorIpAddress", "ExternalAccess", "MailboxOwnerUPN",
)

_SIGNIN_FIELDS = {
    # Sigma's Azure sign-in rules use the column names of the Log Analytics SigninLogs
    # table; `entra:signin` events use the Microsoft Graph names.
    "ResultType": "status.errorCode", "ResultDescription": "status.failureReason",
    "UserPrincipalName": "userPrincipalName", "UserDisplayName": "userDisplayName",
    "UserId": "userId", "AppDisplayName": "appDisplayName", "AppId": "appId",
    "IPAddress": "ipAddress", "Location": "location.countryOrRegion",
    "ClientAppUsed": "clientAppUsed", "ConditionalAccessStatus": "conditionalAccessStatus",
    "ResourceDisplayName": "resourceDisplayName", "ResourceId": "resourceId",
    "RiskState": "riskState", "RiskDetail": "riskDetail",
    "RiskLevelDuringSignIn": "riskLevelDuringSignIn",
    "RiskLevelAggregated": "riskLevelAggregated", "RiskEventTypes": "riskEventTypes",
    "IsInteractive": "isInteractive", "UserAgent": "userAgent",
    "CorrelationId": "correlationId", "AuthenticationRequirement": "authenticationRequirement",
    "HomeTenantId": "homeTenantId", "ResourceTenantId": "resourceTenantId",
    "DeviceDetail.deviceId": "deviceDetail.deviceId",
    "DeviceDetail.displayName": "deviceDetail.displayName",
    "DeviceDetail.operatingSystem": "deviceDetail.operatingSystem",
    "DeviceDetail.browser": "deviceDetail.browser",
    "DeviceDetail.isCompliant": "deviceDetail.isCompliant",
    "DeviceDetail.isManaged": "deviceDetail.isManaged",
    "DeviceDetail.trustType": "deviceDetail.trustType",
    "DeviceDetail.trusttype": "deviceDetail.trustType",
    "Status.errorCode": "status.errorCode", "Status.failureReason": "status.failureReason",
    "Status.additionalDetails": "status.additionalDetails",
    "LocationDetails.city": "location.city", "LocationDetails.state": "location.state",
    "LocationDetails.countryOrRegion": "location.countryOrRegion",
}

_ACTIVITY_FIELDS = {
    "operationName": "operationName", "OperationNameValue": "operationName",
    "properties.message": "properties.message", "CategoryValue": "category",
    "category": "category", "ResourceId": "resourceId", "resourceId": "resourceId",
    "Caller": "caller", "CallerIpAddress": "callerIpAddress",
    "ActivityStatusValue": "resultType", "resultType": "resultType",
    "resultSignature": "resultSignature", "Level": "level", "level": "level",
    "CorrelationId": "correlationId", "SubscriptionId": "subscriptionId",
    "TenantId": "tenantId", "location": "location",
    "properties.statusCode": "properties.statusCode",
    "properties.eventCategory": "properties.eventCategory",
    "properties.entity": "properties.entity",
    "identity.authorization.action": "identity.authorization.action",
    "identity.authorization.scope": "identity.authorization.scope",
    "identity.authorization.evidence.role": "identity.authorization.evidence.role",
    "identity.authorization.evidence.principalType":
        "identity.authorization.evidence.principalType",
}

_WORKSPACE_FIELDS = {
    # The Reports API puts the application in `id.applicationName` and the activity name in
    # `events.name`. Activity parameters are a list of name and value pairs, which a filter
    # cannot pair up, so they are not mapped.
    "eventService": "id.applicationName", "eventName": "events.name",
    "eventType": "events.type", "actor.email": "actor.email", "ipAddress": "ipAddress",
    "actor.profileId": "actor.profileId",
}

_ZEEK_SERVICES = ("conn", "dns", "http", "ssl", "notice")

_WINDOWS_NOTE = ("Trailgrep has no built-in source type for Windows process creation, so the "
                 "query has no `_type` term and uses Sigma's generic field names (`Image`, "
                 "`CommandLine`, `ParentImage`). Add the `_type` of your endpoint source, or "
                 "pass `source_type`, to keep it from searching every index.")

PIPELINES: Tuple[Pipeline, ...] = (
    Pipeline("aws-cloudtrail", "AWS CloudTrail", products=("aws",), services=("cloudtrail",),
             source_types=("aws:cloudtrail",), segments=_CLOUDTRAIL_SEGMENTS),
    Pipeline("okta", "Okta System Log", products=("okta",), services=("okta",),
             source_types=("okta:system",), segments=_OKTA_SEGMENTS),
    Pipeline("github-audit", "GitHub audit log", products=("github",), services=("audit",),
             source_types=("github:audit",)),
    Pipeline("google-workspace", "Google Workspace activity",
             products=("gcp", "google_workspace", "google"),
             services=("google_workspace.admin", "google_workspace.login",
                       "google_workspace.drive", "google_workspace.token",
                       "google_workspace.groups", "google_workspace.saml",
                       "google_workspace.user_accounts", "google_workspace"),
             source_types=("google:workspace",), fields=_WORKSPACE_FIELDS, open=False,
             values={"id.applicationName": _strip_suffix(".googleapis.com")}),
    Pipeline("azure-activity", "Azure Activity Log", products=("azure",),
             services=("activitylogs", "azureactivity"), source_types=("azure:activity",),
             fields=_ACTIVITY_FIELDS, open=False),
    Pipeline("azure-signin", "Microsoft Entra sign-in", products=("azure",),
             services=("signinlogs",), source_types=("entra:signin",), fields=_SIGNIN_FIELDS,
             open=False),
    Pipeline("m365", "Microsoft 365 audit", products=("m365",),
             services=("audit", "threat_management", "threat_detection", "exchange"),
             source_types=("m365:audit",), fields=_M365_FIELDS, segments=_M365_SEGMENTS,
             notes=("Field names follow the Office 365 Management Activity API: Sigma's "
                    "`eventSource`, `eventName` and `status` are read as `Workload`, "
                    "`Operation` and `ResultStatus`.",)),
    Pipeline("kubernetes-audit", "Kubernetes audit log", products=("kubernetes",),
             services=("audit",), source_types=("k8s:audit", "aws:eksaudit"),
             segments=_K8S_SEGMENTS),
    Pipeline("kubernetes-application", "Kubernetes audit log", products=("kubernetes",),
             categories=("application",), source_types=("k8s:audit", "aws:eksaudit"),
             segments=_K8S_SEGMENTS),
) + tuple(
    Pipeline("zeek-" + name, "Zeek %s log" % name, products=("zeek",), services=(name,),
             source_types=("zeek:" + name,))
    for name in _ZEEK_SERVICES
) + (
    Pipeline("windows-process-creation", "process creation",
             categories=("process_creation",), notes=(_WINDOWS_NOTE,)),
)


def generic(source_type: Optional[str], index: Optional[str] = None) -> Pipeline:
    """A pipeline that keeps field names as written, for a caller who names the source
    type themselves."""
    return Pipeline("generic", source_type or "any source",
                    source_types=(source_type,) if source_type else (), index=index)


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip().lower()
    return text or None


def resolve(logsource: Any, source_type: Optional[str] = None,
            index: Optional[str] = None) -> Pipeline:
    """The pipeline for a Sigma `logsource`. Raises Unsupported when none answers it and
    the caller gave no `source_type`."""
    if not isinstance(logsource, dict):
        logsource = {}
    product = _text(logsource.get("product"))
    service = _text(logsource.get("service"))
    category = _text(logsource.get("category"))
    best: Optional[Pipeline] = None
    best_score = 0
    for pipeline in PIPELINES:
        if pipeline.matches(product, service, category):
            score = sum(1 for accepted in (pipeline.products, pipeline.services,
                                           pipeline.categories) if accepted)
            if score > best_score:
                best, best_score = pipeline, score
    if best is not None:
        return best.with_overrides(source_type, index)
    if source_type is not None:
        return generic(source_type, index)
    given = ", ".join("%s: %s" % (key, value) for key, value in
                      (("product", product), ("service", service), ("category", category))
                      if value)
    raise Unsupported(
        "no pipeline for the log source (%s)" % (given or "none given"),
        "Pass `source_type` to convert it against one of your own source types.")


def describe() -> List[Dict[str, Any]]:
    """The table as plain data, for the docs page and the API."""
    return [{"id": p.id, "title": p.title, "product": list(p.products),
             "service": list(p.services), "category": list(p.categories),
             "source_types": list(p.source_types), "open": p.open,
             "fields": dict(sorted(p.fields.items()))} for p in PIPELINES]
