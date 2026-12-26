"""Ticket sinks: Jira (create issue) and GitHub (create issue)."""

import base64
import re
from typing import Any, Dict, List

from . import escape, kinds
from .base import USER_AGENT, SinkType, clip, register
from .errors import SinkConfigError
from .model import SEVERITY_LABEL, Field, Outcome, Request, Response
from .types_chat import context_line

JIRA_PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low",
                 "info": "Lowest"}
GITHUB_API = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
_JIRA_PROJECT = re.compile(r"^(?:[A-Z][A-Z0-9_]{1,19}|[0-9]{1,12})$")
_GITHUB_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,38})$")
_GITHUB_REPO = re.compile(r"^[A-Za-z0-9._\-]{1,100}$")
_LABEL_SPACE = re.compile(r"\s+")


def jira_label(text: Any) -> str:
    """Jira labels cannot contain spaces."""
    return clip(_LABEL_SPACE.sub("-", escape.strip_control(str(text)).strip()), 255, "")


def _text(text: str, *marks: Dict[str, Any]) -> Dict[str, Any]:
    node = {"type": "text", "text": text}  # type: Dict[str, Any]
    if marks:
        node["marks"] = list(marks)
    return node


class JiraSink(SinkType):
    name = "jira"
    label = "Jira"
    summary = "Creates an issue in a Jira Cloud project."
    fields = [
        Field("base_url", "url", required=True,
              help="Your Jira site, for example https://example.atlassian.net."),
        Field("project", "string", required=True, help="Project key, for example SEC."),
        Field("issue_type", "string", default="Task", help="Issue type name."),
        Field("email", "string", required=True,
              help="Email address of the account that owns the API token."),
        Field("api_token", "secret", required=True, secret=True, help="Atlassian API token."),
        Field("labels", "list", help="Labels added to every issue, besides the rule's tags."),
        Field("priority_map", "map",
              help="Trailgrep severity to Jira priority name. Default: Highest, High, Medium, "
                   "Low, Lowest."),
        Field("set_priority", "boolean", default=True,
              help="Turn off when the project's issue type has no priority field."),
        Field("components", "list", help="Component names to set."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"base_url": "https://example.atlassian.net", "project": "SEC",
                "issue_type": "Task", "email": "alerts@example.com",
                "api_token": "example-api-token"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not _JIRA_PROJECT.match(config["project"]):
            raise SinkConfigError("project must be a project key such as SEC", "project")
        if "@" not in config["email"] or ":" in config["email"]:
            raise SinkConfigError("email must be an email address", "email")
        for severity, priority in (config.get("priority_map") or {}).items():
            if severity not in JIRA_PRIORITY or not isinstance(priority, str) or not priority:
                raise SinkConfigError("priority_map maps a Trailgrep severity to a Jira priority "
                                      "name", "priority_map")

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        over = rendered.overrides
        document = rendered.rich.truncated(20000).to_adf()
        facts = []  # type: List[Dict[str, Any]]
        for fact in context_line(detection, rendered):
            label, _sep, value = fact.partition(": ")
            facts.append((label if value else "Time", value or label))  # type: ignore
        facts.extend((item["label"], clip(item["value"], 2000)) for item in rendered.fields[:50])
        document["content"].append({"type": "bulletList", "content": [
            {"type": "listItem", "content": [{"type": "paragraph", "content": [
                _text(escape.plain(str(label)) + ": ", {"type": "strong"}),
                _text(escape.plain(str(value)) or "-")]}]}
            for label, value in facts]})
        links = []  # type: List[Dict[str, Any]]
        for label, url in [(kinds.link_text(detection, rendered.link), rendered.link),
                           ("Runbook", rendered.runbook)] \
                + [(item["label"], item["url"]) for item in rendered.actions]:
            if url:
                if links:
                    links.append(_text(" | "))
                links.append(_text(clip(label, 100), {"type": "link", "attrs": {"href": url}}))
        if links:
            document["content"].append({"type": "paragraph", "content": links})

        labels = []  # type: List[str]
        wanted = over.get("labels") if isinstance(over.get("labels"), list) else \
            ["trailgrep", "severity-%s" % rendered.severity] + list(detection.get("tags") or [])
        if rendered.kind == kinds.REPORT and not isinstance(over.get("labels"), list):
            wanted = ["trailgrep", "report"]       # a report has no severity and no rule tags
        for label in list(wanted) + list(config.get("labels") or []):
            label = jira_label(label)
            if label and label not in labels:
                labels.append(label)
        project = config["project"]
        fields = {
            "project": {"id": project} if project.isdigit() else {"key": project},
            "issuetype": {"name": str(over.get("issue_type") or config.get("issue_type")
                                      or "Task")},
            "summary": clip(escape.one_line(str(over.get("summary") or kinds.headline(
                detection, rendered.severity, rendered.title))), 255),
            "description": document,
            "labels": labels,
        }  # type: Dict[str, Any]
        if config.get("set_priority", True):
            mapping = dict(JIRA_PRIORITY)
            mapping.update(config.get("priority_map") or {})
            fields["priority"] = {"name": str(over.get("priority") or mapping[rendered.severity])}
        components = over.get("components") or config.get("components") or []
        if isinstance(components, list) and components:
            fields["components"] = [{"name": str(name)} for name in components]
        token = base64.b64encode(("%s:%s" % (config["email"], config["api_token"]))
                                 .encode("utf-8")).decode("ascii")
        return self.json_request(config["base_url"].rstrip("/") + "/rest/api/3/issue",
                                 {"fields": fields},
                                 {"Authorization": "Basic %s" % token,
                                  "Accept": "application/json"})

    def secrets(self, config: Dict[str, Any]) -> list:
        found = SinkType.secrets(self, config)
        if config.get("email") and config.get("api_token"):
            found.append(base64.b64encode(("%s:%s" % (config["email"], config["api_token"]))
                                          .encode("utf-8")).decode("ascii"))
        return found


class GitHubIssueSink(SinkType):
    name = "github"
    label = "GitHub issue"
    summary = "Opens an issue in a GitHub repository."
    fields = [
        Field("owner", "string", required=True, help="User or organization that owns the repo."),
        Field("repo", "string", required=True, help="Repository name."),
        Field("token", "secret", required=True, secret=True,
              help="Fine-grained token with read and write access to issues on the repo."),
        Field("labels", "list", help="Labels to add. Labels that do not exist are created "
                                     "only if the token may do so."),
        Field("tags_as_labels", "boolean", default=False,
              help="Also add each rule tag as a label."),
        Field("assignees", "list", help="User names to assign."),
        Field("api_url", "url", default=GITHUB_API,
              help="API base URL. For GitHub Enterprise Server: https://HOST/api/v3."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"owner": "example-org", "repo": "security-alerts",
                "token": "github_pat_EXAMPLE0000000000000000", "labels": ["trailgrep"]}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not _GITHUB_OWNER.match(config["owner"]):
            raise SinkConfigError("owner is not a valid GitHub user or organization name",
                                  "owner")
        if not _GITHUB_REPO.match(config["repo"]) or config["repo"] in (".", ".."):
            raise SinkConfigError("repo is not a valid repository name", "repo")

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        over = rendered.overrides
        parts = [rendered.rich.truncated(30000).to_markdown()]
        rows = []  # type: List[str]
        for fact in context_line(detection, rendered):
            label, _sep, value = fact.partition(": ")
            rows.append((label if value else "Time", value or label))  # type: ignore
        rows.extend((item["label"], clip(item["value"], 2000)) for item in rendered.fields[:50])
        table = ["| Field | Value |", "| --- | --- |"]
        for label, value in rows:
            table.append("| %s | %s |" % (escape.markdown(escape.one_line(str(label))),
                                          escape.markdown(escape.one_line(str(value))) or "-"))
        parts.append("\n".join(table))
        links = ["[%s](%s)" % (escape.markdown(clip(label, 100)), url)
                 for label, url in [(kinds.link_text(detection, rendered.link), rendered.link),
                                    ("Runbook", rendered.runbook)]
                 + [(item["label"], item["url"]) for item in rendered.actions] if url]
        if links:
            parts.append(" | ".join(links))
        labels = []  # type: List[str]
        wanted = over.get("labels") if isinstance(over.get("labels"), list) else \
            list(config.get("labels") or [])
        if config.get("tags_as_labels"):
            wanted = list(wanted) + list(detection.get("tags") or [])
        for label in wanted:
            label = clip(escape.one_line(str(label)), 50, "")
            if label and label not in labels:
                labels.append(label)
        payload = {
            "title": clip(escape.one_line(kinds.headline(
                detection, rendered.severity, rendered.title)), 256),
            "body": "\n\n".join(part for part in parts if part),
        }  # type: Dict[str, Any]
        if labels:
            payload["labels"] = labels
        if config.get("assignees"):
            payload["assignees"] = list(config["assignees"])
        url = "%s/repos/%s/%s/issues" % ((config.get("api_url") or GITHUB_API).rstrip("/"),
                                         config["owner"], config["repo"])
        return self.json_request(url, payload, {
            "Authorization": "Bearer %s" % config["token"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": USER_AGENT})

    def interpret(self, response: Response) -> Outcome:
        outcome = SinkType.interpret(self, response)
        # GitHub signals its rate limits with 403 as well as 429.
        if response.status == 403 and (response.header("retry-after")
                                       or response.header("x-ratelimit-remaining") == "0"):
            return Outcome(False, True, "HTTP 403 (rate limited)")
        return outcome


register(JiraSink())
register(GitHubIssueSink())
