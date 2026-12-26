"""Tickets and incidents opened by a step, each built as one HTTP request.

    jira.create_issue           POST {base_url}/rest/api/2/issue
    github.create_issue         POST /repos/{owner}/{repo}/issues
    pagerduty.create_incident   POST /incidents

Each gives back `key` (what people call the ticket: SEC-24, example/repo#7, #1234),
`url` (its page) and `id`, so a later step of the same run can name it:

    {"action": "add_alert_note", "params": {"note": "Ticket {{ steps.ticket.key }}: "
                                                    "{{ steps.ticket.url }}"}}

They are low risk: a ticket changes nothing in the system it is about. None is repeated
after a failure, because a request that did arrive would open a second ticket.

Not tested against the real services: every test uses a transport that records the
request and answers from a script. What is less certain than the rest:

- Jira: version 2 of the REST API is used because it takes a plain-text description on
  Jira Cloud and on Jira Data Center alike. With `email` the request signs in with basic
  authentication (Cloud); without it the token is sent as a bearer token (a Data Center
  personal access token).
- PagerDuty: `incident_key` is set from the step's idempotency key. As remembered,
  PagerDuty refuses a second incident with the same key on the same service while the
  first is open; that refusal was not seen.
"""

import base64
import json
import re
from typing import Any, Dict, Optional

from .actions import (LOW, USER_AGENT, Action, ActionError, Env, Param, ParamError,
                      check_url_template, register)
from .endpoint import json_body, short_id

_PROJECT = re.compile(r"^[A-Z][A-Z0-9_]{1,19}\Z|^[0-9]{1,12}\Z")
_SLUG = re.compile(r"^[A-Za-z0-9._-]{1,100}\Z")
_OWNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
_PD_ID = re.compile(r"^[A-Z0-9]{5,20}\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_LINK = re.compile(r"^https?://[^\s\x00-\x1f\x7f<>\"']{1,500}\Z")
PAGERDUTY = {"us": "https://api.pagerduty.com", "eu": "https://api.eu.pagerduty.com"}


def _link(value: Any) -> Optional[str]:
    """An address a service returned, kept only when it is one: it ends up in notes."""
    return value if isinstance(value, str) and _LINK.match(value) else None


def _title(env: Env, name: str, limit: int) -> str:
    """The rendered title on one line, cut to what the service takes. Alert data may be
    long or hold line breaks; a ticket with a shortened title is worth more than a step
    that stopped. A title that comes out empty does stop the step."""
    found = " ".join(_CONTROL.sub(" ", env.text(name, limit=4000)).split())[:limit].strip()
    if not found:
        raise ActionError("`%s` is empty for this run. Its template is %r; check that the "
                          "alert or the input has that value." % (name, env.params.get(name)))
    return found


class _Ticket(Action):
    risk = LOW
    outputs = ("key", "url", "id")


class JiraIssue(_Ticket):
    name = "jira.create_issue"
    label = "Jira: create an issue"
    about = ("Creates an issue in a Jira project and gives its key and address back to the "
             "run.")
    params = (
        Param("base_url", "text", True, "your Jira address, such as "
                                        "https://example.atlassian.net"),
        Param("project", "text", True, "the project key, such as SEC"),
        Param("issue_type", "text", help="the issue type name; Task when left out"),
        Param("email", "text", help="the account the token belongs to (Jira Cloud); leave "
                                    "out to send the token as a bearer token"),
        Param("api_token", "secret", True, "an API token, or a personal access token"),
        Param("summary", "template", True, "the title of the issue"),
        Param("description", "template", help="the text of the issue"),
        Param("labels", "strings", help="labels; a label has no spaces"),
        Param("priority", "text", help="a priority name of your Jira, such as High"),
        Param("allow_private", "bool", help="permit a private address, for a Jira inside "
                                            "your network"),
    )
    binding = ("base_url", "email", "allow_private")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        check_url_template(params["base_url"], "%s.base_url" % field,
                           params.get("allow_private") is True)
        if "?" in params["base_url"] or "#" in params["base_url"]:
            raise ParamError("base_url is the address of Jira itself, without a query",
                             "%s.base_url" % field)
        if not _PROJECT.match(params["project"]):
            raise ParamError("project must be a project key such as SEC", "%s.project" % field)
        if "email" in params and ("@" not in params["email"] or ":" in params["email"]):
            raise ParamError("email must be an email address", "%s.email" % field)
        for label in params.get("labels") or []:
            if " " in label:
                raise ParamError("a Jira label has no spaces: %r" % label,
                                 "%s.labels" % field)

    def run(self, env: Env) -> Dict[str, Any]:
        params = env.params
        base = params["base_url"].rstrip("/")
        project = params["project"]
        fields = {"project": {"id": project} if project.isdigit() else {"key": project},
                  "issuetype": {"name": params.get("issue_type") or "Task"},
                  "summary": _title(env, "summary", 255)}
        if params.get("description"):
            fields["description"] = env.text("description", limit=30000)
        if params.get("labels"):
            fields["labels"] = list(params["labels"])
        if params.get("priority"):
            fields["priority"] = {"name": params["priority"]}
        if params.get("email"):
            basic = base64.b64encode(("%s:%s" % (params["email"], params["api_token"]))
                                     .encode("utf-8")).decode("ascii")
            env.mask.add(basic)
            authorization = "Basic %s" % basic
        else:
            authorization = "Bearer %s" % params["api_token"]
        env.summary = "Create a Jira issue in %s: %s" % (project, fields["summary"])
        response = env.send(
            "POST", base + "/rest/api/2/issue",
            {"Authorization": authorization, "Accept": "application/json",
             "Content-Type": "application/json", "User-Agent": USER_AGENT},
            json.dumps({"fields": fields}, sort_keys=True).encode("utf-8"), ok=(201,),
            what="Jira", allow_private=params.get("allow_private") is True)
        if response is None:
            return {"project": project}
        found = json_body(response, "Jira")
        key = found.get("key")
        if not isinstance(key, str) or not re.match(r"^[A-Z][A-Z0-9_]{1,19}-[0-9]{1,12}\Z", key):
            raise ActionError("Jira answered 201 without the key of the new issue.")
        return {"key": key, "url": "%s/browse/%s" % (base, key),
                "id": short_id(found.get("id")), "project": project}


class GithubIssue(_Ticket):
    name = "github.create_issue"
    label = "GitHub: create an issue"
    about = "Creates an issue in a repository and gives its number and address back to the run."
    params = (
        Param("owner", "text", True, "the user or organization that owns the repository"),
        Param("repo", "text", True, "the repository"),
        Param("token", "secret", True, "a token that may write issues in the repository"),
        Param("title", "template", True, "the title of the issue"),
        Param("body", "template", help="the text of the issue, in Markdown"),
        Param("labels", "strings"),
        Param("assignees", "strings", help="logins to assign"),
        Param("api_url", "text", help="for GitHub Enterprise Server, such as "
                                      "https://github.example.com/api/v3"),
        Param("allow_private", "bool", help="permit a private address, for a server inside "
                                            "your network"),
    )
    binding = ("api_url", "owner", "repo", "allow_private")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        if not _OWNER.match(params["owner"]):
            raise ParamError("owner must be a GitHub login", "%s.owner" % field)
        if not _SLUG.match(params["repo"]) or params["repo"] in (".", ".."):
            raise ParamError("repo must be the name of a repository", "%s.repo" % field)
        if "api_url" in params:
            check_url_template(params["api_url"], "%s.api_url" % field,
                               params.get("allow_private") is True)
        elif params.get("allow_private") is True:
            raise ParamError("allow_private goes with api_url", "%s.allow_private" % field)

    def run(self, env: Env) -> Dict[str, Any]:
        params = env.params
        base = (params.get("api_url") or "https://api.github.com").rstrip("/")
        where = "%s/%s" % (params["owner"], params["repo"])
        body = {"title": _title(env, "title", 256)}  # type: Dict[str, Any]
        if params.get("body"):
            body["body"] = env.text("body", limit=60000)
        for name in ("labels", "assignees"):
            if params.get(name):
                body[name] = list(params[name])
        env.summary = "Create a GitHub issue in %s: %s" % (where, body["title"])
        response = env.send(
            "POST", "%s/repos/%s/issues" % (base, where),
            {"Authorization": "Bearer %s" % params["token"],
             "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
             "Content-Type": "application/json", "User-Agent": USER_AGENT},
            json.dumps(body, sort_keys=True).encode("utf-8"), ok=(201,), what="GitHub",
            allow_private=params.get("allow_private") is True)
        if response is None:
            return {"repository": where}
        found = json_body(response, "GitHub")
        number = found.get("number")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ActionError("GitHub answered 201 without the number of the new issue.")
        return {"key": "%s#%d" % (where, number), "url": _link(found.get("html_url")),
                "id": short_id(found.get("id")), "number": number, "repository": where}


class PagerDutyIncident(_Ticket):
    name = "pagerduty.create_incident"
    label = "PagerDuty: create an incident"
    about = ("Opens an incident on a PagerDuty service, which pages whoever is on call for "
             "it, and gives its number and address back to the run.")
    params = (
        Param("api_key", "secret", True, "a REST API key that may write incidents"),
        Param("from_email", "text", True, "the email address of a PagerDuty user; the "
                                          "incident is opened in their name"),
        Param("service_id", "text", True, "the id of the service, such as PWIXJZS"),
        Param("title", "template", True, "the title of the incident"),
        Param("details", "template", help="the text of the incident"),
        Param("urgency", "choice", choices=("high", "low"), help="the service's own rule "
                                                                 "when left out"),
        Param("escalation_policy_id", "text", help="page this policy and not the "
                                                   "service's own"),
        Param("region", "choice", choices=tuple(PAGERDUTY), default="us",
              help="eu for an account in the EU service region"),
    )
    binding = ("region", "service_id", "from_email")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        if "@" not in params["from_email"] or " " in params["from_email"]:
            raise ParamError("from_email must be an email address", "%s.from_email" % field)
        for name in ("service_id", "escalation_policy_id"):
            if name in params and not _PD_ID.match(params[name]):
                raise ParamError("%s must be a PagerDuty id such as PWIXJZS" % name,
                                 "%s.%s" % (field, name))

    def run(self, env: Env) -> Dict[str, Any]:
        params = env.params
        incident = {"type": "incident", "title": _title(env, "title", 255),
                    "service": {"id": params["service_id"], "type": "service_reference"},
                    "incident_key": "trailgrep-%s" % env.key}  # type: Dict[str, Any]
        if params.get("details"):
            incident["body"] = {"type": "incident_body",
                                "details": env.text("details", limit=30000)}
        if params.get("urgency"):
            incident["urgency"] = params["urgency"]
        if params.get("escalation_policy_id"):
            incident["escalation_policy"] = {"id": params["escalation_policy_id"],
                                             "type": "escalation_policy_reference"}
        env.summary = "Open a PagerDuty incident on the service %s: %s" % (
            params["service_id"], incident["title"])
        response = env.send(
            "POST", PAGERDUTY[params.get("region") or "us"] + "/incidents",
            {"Authorization": "Token token=%s" % params["api_key"],
             "Accept": "application/vnd.pagerduty+json;version=2",
             "Content-Type": "application/json", "From": params["from_email"],
             "User-Agent": USER_AGENT},
            json.dumps({"incident": incident}, sort_keys=True).encode("utf-8"), ok=(201,),
            what="PagerDuty")
        if response is None:
            return {"service_id": params["service_id"]}
        found = json_body(response, "PagerDuty").get("incident")
        if not isinstance(found, dict) or not isinstance(found.get("id"), str) \
                or short_id(found["id"]) is None:
            raise ActionError("PagerDuty answered 201 without the new incident.")
        number = found.get("incident_number")
        return {"key": "#%s" % number if isinstance(number, int) else found["id"],
                "url": _link(found.get("html_url")), "id": found["id"],
                "service_id": params["service_id"]}


for _action in (JiraIssue(), GithubIssue(), PagerDutyIncident()):
    register(_action)
