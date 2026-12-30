"""Incident sinks: PagerDuty (Events API v2) and Opsgenie (Alert API)."""

import re
from typing import Any, Dict, List
from urllib.parse import quote

from . import escape, kinds
from .base import SinkType, clip, dedup_key, register
from .errors import SinkConfigError
from .model import SEVERITY_LABEL, Field, Request, as_dict
from .tmpl_filters import parse_time

PAGERDUTY_URLS = {"us": "https://events.pagerduty.com/v2/enqueue",
                  "eu": "https://events.eu.pagerduty.com/v2/enqueue"}
PAGERDUTY_SEVERITIES = ("critical", "error", "warning", "info")
PAGERDUTY_SEVERITY = {"critical": "critical", "high": "error", "medium": "warning",
                      "low": "info", "info": "info"}
OPSGENIE_URLS = {"us": "https://api.opsgenie.com", "eu": "https://api.eu.opsgenie.com"}
OPSGENIE_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}
_ROUTING_KEY = re.compile(r"^[A-Za-z0-9]{32}$")


def detail_map(detection: Dict[str, Any], rendered: Any) -> Dict[str, Any]:
    """The facts about an alert as a flat map, for destinations with a details table."""
    details = kinds.details(detection, rendered.severity,
                            rendered.rich.truncated(4000).to_plain() or None,
                            rendered.link, rendered.runbook)
    if details is not None:     # a report or a playbook message: nothing about a rule
        for item in rendered.fields:
            if item["label"] and item["label"] not in details:
                details[item["label"]] = clip(item["value"], 2000)
        return {key: value for key, value in details.items()
                if value not in (None, "", [], {})}
    details = {
        "rule_id": detection.get("rule_id"),
        "rule_name": detection.get("rule_name"),
        "severity": rendered.severity,
        "detection_id": detection.get("detection_id"),
        "count": detection.get("count"),
        # Made from a part of its window: `count` is a lower bound. Absent otherwise.
        "partial": True if detection.get("partial") is True else None,
        "window_start": detection.get("window_start"),
        "window_end": detection.get("window_end"),
        "tags": detection.get("tags") or None,
        "group": detection.get("group") or None,
        "description": rendered.rich.truncated(4000).to_plain() or None,
        "alert_url": rendered.link,
        "runbook": rendered.runbook,
    }
    for item in rendered.fields:
        if item["label"] and item["label"] not in details:
            details[item["label"]] = clip(item["value"], 2000)
    return {key: value for key, value in details.items() if value not in (None, "", [], {})}


def _severity_map(config: Dict[str, Any], key: str, allowed: Any, default: Dict[str, str]) \
        -> Dict[str, str]:
    merged = dict(default)
    for severity, target in (config.get(key) or {}).items():
        if severity not in default:
            raise SinkConfigError("%s has an unknown Trailgrep severity as a key" % key, key)
        if target not in allowed:
            raise SinkConfigError("%s values must be one of: %s" % (key, ", ".join(allowed)), key)
        merged[severity] = target
    return merged


class PagerDutySink(SinkType):
    name = "pagerduty"
    label = "PagerDuty"
    summary = "Triggers and resolves incidents through the Events API v2."
    supports_resolve = True
    fields = [
        Field("routing_key", "secret", required=True, secret=True,
              help="Integration key of an Events API v2 integration (32 characters)."),
        Field("region", "enum", default="us", choices=["us", "eu"],
              help="Service region of your PagerDuty account."),
        Field("severity_map", "map",
              help="Trailgrep severity to PagerDuty severity (critical, error, warning, info)."),
        Field("source", "string", default="trailgrep",
              help="Value of payload.source when the rule does not set one."),
        Field("component", "string", help="Value of payload.component."),
        Field("group", "string", help="Value of payload.group."),
        Field("class", "string", help="Value of payload.class."),
        Field("api_url", "url", help="Events endpoint. Overrides region."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"routing_key": "0123456789abcdef0123456789abcdef"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not _ROUTING_KEY.match(config["routing_key"]):
            raise SinkConfigError("routing_key must be the 32-character integration key",
                                  "routing_key")
        _severity_map(config, "severity_map", PAGERDUTY_SEVERITIES, PAGERDUTY_SEVERITY)

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        over = rendered.overrides
        url = config.get("api_url") or PAGERDUTY_URLS[config.get("region") or "us"]
        key = clip(str(over.get("dedup_key") or dedup_key(detection)), 255, "")
        if rendered.action == "resolve":
            return self.json_request(url, {"routing_key": config["routing_key"],
                                           "event_action": "resolve", "dedup_key": key})
        mapping = _severity_map(config, "severity_map", PAGERDUTY_SEVERITIES, PAGERDUTY_SEVERITY)
        severity = over.get("severity")
        if severity not in PAGERDUTY_SEVERITIES:
            severity = mapping[rendered.severity]
        details = detail_map(detection, rendered)
        extra = over.get("custom_details")
        if isinstance(extra, dict):
            details.update({str(k): v for k, v in extra.items() if v not in (None, "")})
        payload = {
            "summary": clip(escape.one_line(str(over.get("summary") or kinds.headline(
                detection, rendered.severity, rendered.title))), 1024),
            "source": clip(str(over.get("source") or config.get("source") or "trailgrep"), 255),
            "severity": severity,
            "custom_details": details,
        }  # type: Dict[str, Any]
        for timestamp in (over.get("timestamp"), detection.get("_time")):
            # PagerDuty rejects the whole event for a timestamp it cannot read, so one
            # that is not a time is left out and PagerDuty uses the arrival time.
            try:
                moment = parse_time(timestamp)
            except (ValueError, TypeError, OverflowError, OSError):
                continue
            payload["timestamp"] = moment.strftime("%Y-%m-%dT%H:%M:%S.") + \
                "%03dZ" % (moment.microsecond // 1000)
            break
        for name in ("component", "group", "class"):
            value = over.get(name) or config.get(name)
            if value:
                payload[name] = clip(str(value), 255)
        links = []  # type: List[Dict[str, str]]
        if rendered.link:
            links.append({"href": rendered.link,
                          "text": kinds.link_text(detection, rendered.link)})
        if rendered.runbook:
            links.append({"href": rendered.runbook, "text": "Runbook"})
        for item in rendered.actions:
            links.append({"href": item["url"], "text": item["label"]})
        for item in over.get("links") or []:
            item = as_dict(item) if isinstance(item, dict) else {}
            href = escape.safe_url(item.get("href"))
            if href:
                links.append({"href": href, "text": clip(str(item.get("text") or href), 200)})
        event = {
            "routing_key": config["routing_key"],
            "event_action": "trigger",
            "dedup_key": key,
            "payload": payload,
            "client": clip(str(over.get("client") or "Trailgrep"), 100),
        }  # type: Dict[str, Any]
        client_url = escape.safe_url(over.get("client_url")) or rendered.link
        if client_url:
            event["client_url"] = client_url
        if links:
            event["links"] = links
        return self.json_request(url, event)


class OpsgenieSink(SinkType):
    name = "opsgenie"
    label = "Opsgenie"
    summary = "Creates and closes alerts through the Opsgenie Alert API."
    supports_resolve = True
    fields = [
        Field("api_key", "secret", required=True, secret=True,
              help="API key of an API integration with create and close rights."),
        Field("region", "enum", default="us", choices=["us", "eu"],
              help="Region of your Opsgenie account."),
        Field("responders", "list", help="Team names to notify."),
        Field("priority_map", "map", help="Trailgrep severity to Opsgenie priority (P1 to P5)."),
        Field("tags", "list", help="Tags added to every alert, besides the rule's tags."),
        Field("api_url", "url", help="API base URL. Overrides region."),
    ]
    _PRIORITIES = ("P1", "P2", "P3", "P4", "P5")

    def example_config(self) -> Dict[str, Any]:
        return {"api_key": "00000000-0000-0000-0000-000000000000", "responders": ["secops"]}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        _severity_map(config, "priority_map", self._PRIORITIES, OPSGENIE_PRIORITY)

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        over = rendered.overrides
        base = (config.get("api_url") or OPSGENIE_URLS[config.get("region") or "us"]).rstrip("/")
        headers = {"Authorization": "GenieKey %s" % config["api_key"]}
        alias = clip(str(over.get("alias") or dedup_key(detection)), 512, "")
        if rendered.action == "resolve":
            url = "%s/v2/alerts/%s/close?identifierType=alias" % (base, quote(alias, safe=""))
            return self.json_request(url, {"source": "Trailgrep", "note": "Closed in Trailgrep"},
                                     headers)
        priority = over.get("priority")
        if priority not in self._PRIORITIES:
            priority = _severity_map(config, "priority_map", self._PRIORITIES,
                                     OPSGENIE_PRIORITY)[rendered.severity]
        tags = []  # type: List[str]
        for tag in list(detection.get("tags") or []) + list(config.get("tags") or []):
            tag = clip(escape.one_line(str(tag)), 50, "")
            if tag and tag not in tags:
                tags.append(tag)
        description = rendered.rich.truncated(12000).to_plain()
        for label, url in [(kinds.link_noun(detection, rendered.link), rendered.link),
                           ("Runbook", rendered.runbook)] \
                + [(item["label"], item["url"]) for item in rendered.actions]:
            if url:
                description += "\n%s: %s" % (label, url)
        details = {key: clip(_flat(value), 8000)
                   for key, value in detail_map(detection, rendered).items()
                   if key != "description"}
        payload = {
            "message": clip(escape.one_line(str(over.get("message") or rendered.title)), 130),
            "alias": alias,
            "description": clip(description.strip(), 15000),
            "priority": priority,
            "source": "Trailgrep",
            # The entity of an alert is its rule. A report or a playbook message has none.
            "entity": clip(str(over.get("entity") or (
                detection.get("rule_id") if rendered.kind == kinds.ALERT
                else detection.get("rule_name")) or ""), 512),
            "tags": tags[:20],
            "details": details,
        }  # type: Dict[str, Any]
        responders = over.get("responders") or config.get("responders") or []
        if isinstance(responders, list) and responders:
            payload["responders"] = [{"name": clip(str(name), 100), "type": "team"}
                                     for name in responders]
        return self.json_request("%s/v2/alerts" % base, payload, headers)


def _flat(value: Any) -> str:
    """Opsgenie detail values must be strings."""
    if isinstance(value, dict):
        return ", ".join("%s=%s" % (key, value[key]) for key in sorted(value))
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


register(PagerDutySink())
register(OpsgenieSink())
