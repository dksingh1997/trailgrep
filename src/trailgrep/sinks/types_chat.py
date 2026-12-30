"""Chat sinks: Slack and Microsoft Teams."""

import json
import re
from typing import Any, Dict, List

from . import escape, kinds
from .base import SinkType, clip, register
from .errors import SinkConfigError
from .model import (SEVERITY_COLOR, SEVERITY_LABEL, Field, Outcome, Request, Response,
                    severity_rank)
from .tmpl_filters import f_date

SLACK_POST_MESSAGE = "https://slack.com/api/chat.postMessage"
_SLACK_CHANNEL = re.compile(r"^(?:[CGD][A-Z0-9]{2,}|#[a-z0-9][a-z0-9._\-]{0,79})$")
_SLACK_MENTION = re.compile(r"^(?:here|channel|everyone|[UW][A-Z0-9]{2,}|S[A-Z0-9]{2,})$")
_SLACK_RETRYABLE = ("ratelimited", "rate_limited", "internal_error", "fatal_error",
                    "service_unavailable", "request_timeout")


def context_line(detection: Dict[str, Any], rendered: Any) -> List[str]:
    """Short facts every chat card shows under the body, as (already plain) strings."""
    other = kinds.facts(detection, rendered.severity,
                        f_date(detection["_time"], "%Y-%m-%d %H:%M UTC")
                        if detection.get("_time") else None)
    if other is not None:
        return other            # a report or a playbook message: no rule, no event count
    parts = ["Severity: %s" % SEVERITY_LABEL[rendered.severity]]
    if detection.get("digest"):
        # A digest or a rate-limit summary counts alerts and belongs to no single rule.
        parts.append("Alerts: %s" % detection.get("count", len(detection.get("alerts") or [])))
    else:
        if detection.get("rule_id"):
            parts.append("Rule: %s" % detection["rule_id"])
        if detection.get("count") is not None:
            # A detection made from a part of its window counted a lower bound.
            parts.append("Events: %s%s" % ("at least " if detection.get("partial") is True
                                           else "", detection["count"]))
    if detection.get("_time"):
        parts.append(f_date(detection["_time"], "%Y-%m-%d %H:%M UTC"))
    return parts


def link_buttons(rendered: Any, limit: int = 5) -> List[Dict[str, str]]:
    """The link to the alert (or the report, or the run), the runbook and the rule's own
    actions, in that order."""
    buttons = []
    if rendered.link:
        buttons.append({"label": rendered.link_label, "url": rendered.link})
    if rendered.runbook:
        buttons.append({"label": "Runbook", "url": rendered.runbook})
    buttons.extend(rendered.actions)
    return buttons[:limit]


class SlackSink(SinkType):
    name = "slack"
    label = "Slack"
    summary = "Posts a Block Kit message through an incoming webhook or a bot token."
    secret_url = True
    fields = [
        Field("webhook_url", "url", secret=True,
              help="Incoming webhook URL. Use this or bot_token with channel."),
        Field("bot_token", "secret", secret=True,
              help="Bot token (xoxb-...) with the chat:write scope. Needs channel."),
        Field("channel", "string",
              help="Channel ID such as C0123456789, or #name. Required with bot_token."),
        Field("mention", "list",
              help="Who to notify: here, channel, everyone, a user ID (U...) or a user "
                   "group ID (S...)."),
        Field("mention_min_severity", "enum", default="critical",
              choices=["info", "low", "medium", "high", "critical"],
              help="Mention only for alerts at or above this severity."),
        Field("api_url", "url", default=SLACK_POST_MESSAGE,
              help="chat.postMessage endpoint. Change only for a Slack-compatible server."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"webhook_url": "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        has_webhook = bool(config.get("webhook_url"))
        has_token = bool(config.get("bot_token"))
        if has_webhook == has_token:
            raise SinkConfigError("set either webhook_url or bot_token (with channel), not both "
                                  "and not neither", "webhook_url")
        if has_token:
            if not config.get("channel"):
                raise SinkConfigError("channel is required with bot_token", "channel")
            if not _SLACK_CHANNEL.match(config["channel"]):
                raise SinkConfigError("channel must be a channel ID (C0123456789) or #name",
                                      "channel")
            if any(char.isspace() for char in config["bot_token"]):
                raise SinkConfigError("bot_token must not contain spaces", "bot_token")
        for item in config.get("mention") or []:
            if not _SLACK_MENTION.match(item):
                raise SinkConfigError("mention entries must be here, channel, everyone, a user "
                                      "ID (U...) or a user group ID (S...)", "mention")

    def _mentions(self, config: Dict[str, Any], rendered: Any) -> str:
        wanted = list(config.get("mention") or [])
        extra = rendered.overrides.get("mention")
        if isinstance(extra, str):
            extra = [part.strip() for part in extra.split(",")]
        for item in extra or []:
            if isinstance(item, str) and _SLACK_MENTION.match(item) and item not in wanted:
                wanted.append(item)
        floor = config.get("mention_min_severity") or "critical"
        if not wanted or rendered.action == "resolve" \
                or severity_rank(rendered.severity) < severity_rank(floor):
            return ""
        out = []
        for item in wanted:
            if item in ("here", "channel", "everyone"):
                out.append("<!%s>" % item)
            elif item.startswith("S"):
                out.append("<!subteam^%s>" % item)
            else:
                out.append("<@%s>" % item)
        return " ".join(out) + " "

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        title = escape.slack(clip(rendered.title, 250))
        blocks = []  # type: List[Dict[str, Any]]
        body = rendered.rich.fit(lambda rich: rich.to_slack(), 2900)
        if body:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": body}})
        fields = [{"type": "mrkdwn", "text": "*%s*\n%s" % (
            escape.slack(clip(item["label"], 100)),
            escape.slack(clip(item["value"], 600)) or "-")} for item in rendered.fields[:30]]
        for start in range(0, len(fields), 10):
            blocks.append({"type": "section", "fields": fields[start:start + 10]})
        facts = context_line(detection, rendered)
        blocks.append({"type": "context", "elements": [
            {"type": "mrkdwn", "text": escape.slack(clip("  |  ".join(facts), 1500))}]})
        buttons = link_buttons(rendered)
        if buttons:
            blocks.append({"type": "actions", "elements": [
                {"type": "button", "action_id": "trailgrep_link_%d" % index,
                 "text": {"type": "plain_text", "text": clip(button["label"], 75), "emoji": False},
                 "url": clip(button["url"], 3000, "")}
                for index, button in enumerate(buttons)]})
        fallback = kinds.headline(detection, rendered.severity, title)
        payload = {
            "text": "%s*%s*" % (self._mentions(config, rendered), title),
            "attachments": [{"color": SEVERITY_COLOR[rendered.severity] if
                             rendered.action != "resolve" else "#2F9E44",
                             "fallback": fallback, "blocks": blocks}],
            "unfurl_links": False,
            "unfurl_media": False,
        }  # type: Dict[str, Any]
        if config.get("webhook_url"):
            return self.json_request(config["webhook_url"], payload)
        channel = str(rendered.overrides.get("channel") or "")
        payload["channel"] = channel if _SLACK_CHANNEL.match(channel) else config["channel"]
        return self.json_request(config.get("api_url") or SLACK_POST_MESSAGE, payload, {
            "Authorization": "Bearer %s" % config["bot_token"],
            "Content-Type": "application/json; charset=utf-8"})

    def interpret(self, response: Response) -> Outcome:
        outcome = SinkType.interpret(self, response)
        if not outcome.ok:
            return outcome
        # chat.postMessage answers 200 even when it refuses the message.
        try:
            answer = json.loads(response.text)
        except ValueError:
            return outcome
        if isinstance(answer, dict) and answer.get("ok") is False:
            error = str(answer.get("error") or "unknown_error")
            return Outcome(False, error in _SLACK_RETRYABLE, "Slack error: %s" % clip(error, 80))
        return outcome


class TeamsSink(SinkType):
    name = "teams"
    label = "Microsoft Teams"
    summary = "Posts an adaptive card to a Teams workflow webhook."
    secret_url = True
    fields = [
        Field("webhook_url", "url", required=True, secret=True,
              help="URL of a workflow that starts with 'When a Teams webhook request is "
                   "received'."),
    ]
    _STYLE = {"critical": "attention", "high": "attention", "medium": "warning",
              "low": "accent", "info": "emphasis"}

    def example_config(self) -> Dict[str, Any]:
        return {"webhook_url": "https://prod-00.westus.logic.azure.com/workflows/"
                               "00000000000000000000000000000000/triggers/manual/paths/invoke"
                               "?api-version=2016-06-01&sig=EXAMPLE"}

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        style = "good" if rendered.action == "resolve" else self._STYLE[rendered.severity]
        body = [{
            "type": "Container", "style": style, "bleed": True, "items": [
                {"type": "TextBlock", "text": kinds.badge(detection, rendered.severity),
                 "size": "Small", "weight": "Bolder", "spacing": "None"},
                {"type": "TextBlock", "text": escape.teams(clip(rendered.title, 250)),
                 "size": "Medium", "weight": "Bolder", "wrap": True, "spacing": "Small"},
            ]}]  # type: List[Dict[str, Any]]
        text = rendered.rich.fit(lambda rich: rich.to_teams(), 6000)
        if text:
            body.append({"type": "TextBlock", "text": text, "wrap": True})
        facts = [{"title": escape.teams(clip(item["label"], 100)),
                  "value": escape.teams(clip(item["value"], 600)) or "-"}
                 for item in rendered.fields[:30]]
        for fact in context_line(detection, rendered):
            label, _sep, value = fact.partition(": ")
            facts.append({"title": escape.teams(label) if value else "Time",
                          "value": escape.teams(value or label)})
        body.append({"type": "FactSet", "facts": facts})
        card = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "msteams": {"width": "Full"},
            "body": body,
        }  # type: Dict[str, Any]
        buttons = link_buttons(rendered)
        if buttons:
            card["actions"] = [{"type": "Action.OpenUrl", "title": clip(button["label"], 60),
                                "url": button["url"]} for button in buttons]
        payload = {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None, "content": card}]}
        return self.json_request(config["webhook_url"], payload)


register(SlackSink())
register(TeamsSink())
