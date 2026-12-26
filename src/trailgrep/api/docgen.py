"""Build the REST API reference pages from the real router.

    /usr/bin/python3 -m trailgrep.api.docgen            # write docs/site/api/reference/*.md
    /usr/bin/python3 -m trailgrep.api.docgen --check    # exit 1 when a page on disk is stale

    pages = build_pages()        # {"api/reference/cases.md": "---\\ntitle: ...", ...}

One page per route module (`trailgrep/api/routes/<module>.py`), plus an index page, plus
the page about the OpenAPI document (`operations/openapi.md`), which counts the
endpoints by where their summary comes from and lists the ones nobody wrote one for.
Nothing
about an endpoint is typed in here: the method, path, permission, audit action and the
public and CSRF flags come from the `Route` objects that `load_all` registers, the
summary from the handler's docstring (or, when it has none, from the line for that route
in the module's docstring), and the parameters from the route pattern and from the
`request.*_query(...)` and `body.get(...)` calls in the handler's source.

What is written by hand is small and is checked against the router by the tests:
`TITLES` (a page title per module), `GUIDES` (the guide page each module links to) and
`SAMPLE_IDS` (the made-up ids used in the example request lines). A route module that is
not in `TITLES` still gets a page, titled after the module and listed last.
"""

from __future__ import annotations

import inspect
import os
import re
import sys
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

from .router import Route, Router

__all__ = ["build_pages", "collect", "describe", "stale", "write", "main",
           "REFERENCE_DIR", "TITLES", "GUIDES", "OPENAPI_PAGE", "openapi_page",
           "summary_counts", "SUMMARY_SOURCES"]

#: Where the pages go, relative to `docs/site/`.
REFERENCE_DIR = "api/reference"
#: The page about the OpenAPI document, relative to `docs/site/`.
OPENAPI_PAGE = "operations/openapi.md"
#: Where a summary can come from, best first: the handler's docstring, `SUMMARIES`
#: below, the route's line in its module's docstring, or the method and the path.
SUMMARY_SOURCES = ("handler", "table", "module", "path")
#: The address used in example request lines: the default of the `listen` setting.
EXAMPLE_BASE = "http://127.0.0.1:8280"

#: module -> (page title, one sentence for the front matter description).
TITLES = OrderedDict((
    ("query", ("Query", "Run, validate, export and schedule queries over the API.")),
    ("saved", ("Saved queries", "Store, list, change and delete saved queries over the API.")),
    ("indexes", ("Indexes",
                 "List, create, change and delete indexes, and read an index's fields.")),
    ("connections", ("Connections", "Browse the source catalog and create, test, pause and "
                                    "rotate connections.")),
    ("collect", ("Collect and push", "Manage storage accounts, index rules, collect rules and "
                                     "backfills, and push events over HTTP.")),
    ("lookups", ("Lookup tables", "Create, replace, append to, roll back and refresh lookup "
                                  "tables.")),
    ("detections", ("Rules, alerts and sinks", "Manage detection rules, exceptions, alerts "
                                               "and alert destinations.")),
    ("rulepacks", ("Rule packs", "List the rule packs shipped with Trailgrep and install or "
                                 "upgrade one.")),
    ("translate", ("Translation", "Translate a query from another language and convert "
                                  "Sigma rules.")),
    ("cases", ("Cases", "Open cases, link alerts, add notes, tasks and pins, and export a "
                        "case.")),
    ("entities", ("Entities", "Search entities, read an entity page and its timeline, and "
                              "keep notes and a watchlist.")),
    ("dashboards", ("Dashboards", "Store, run, clone, export and import dashboards, and "
                                  "install the built-in ones.")),
    ("reports", ("Scheduled reports", "Store, preview and run scheduled reports, and read "
                                      "the output of their runs.")),
    ("compliance", ("Compliance packs", "List the compliance packs, build their evidence "
                                        "for a period and install one as a report.")),
    ("playbooks", ("Response playbooks", "Store response playbooks, run or dry-run one, and "
                                         "approve, reject or cancel a run.")),
    ("health", ("Health", "Read the health of sources, rules, sinks, the engine, ingest and "
                          "storage.")),
    ("sysindex", ("Usage", "Read usage roll-ups and the cost estimate.")),
    ("admin", ("Administration", "Manage users, roles, API keys, settings, single sign-on, "
                                 "sessions, and read the audit log and usage.")),
    ("auth", ("Sign-in and identity", "Sign in, sign out, read the caller's identity and "
                                      "permissions, and reach the SCIM endpoints.")),
    ("agent", ("AI analyst", "Start a triage or an investigation run and read earlier "
                             "runs.")),
    ("mcp", ("MCP endpoint", "Send Model Context Protocol requests to the server.")),
    ("core", ("Status and Home", "Check liveness, read the server status, load the Home "
                                 "page data, scrape the metrics and fetch the OpenAPI "
                                 "document.")),
    ("demo", ("Demo data", "Load, inspect and remove the demo data set.")),
))

#: module -> (link text, path relative to docs/site/) of the guide that explains it.
GUIDES = {
    "query": ("Query and analysis", "query/index.md"),
    "saved": ("Query and analysis", "query/index.md"),
    "indexes": ("Index profiles", "ingestion/index-profiles.md"),
    "connections": ("Connections and the guided setup", "ingestion/connections.md"),
    "collect": ("Index rules", "ingestion/index-rules.md"),
    "lookups": ("Lookup tables", "transform/lookup-tables.md"),
    "detections": ("Detections and alerting", "detections/index.md"),
    "rulepacks": ("Rule packs", "detections/rule-packs.md"),
    "translate": ("Import Sigma rules", "detections/sigma.md"),
    "cases": ("Cases", "triage/cases.md"),
    "entities": ("Entities and timelines", "triage/entities.md"),
    "dashboards": ("Dashboards", "dashboards/index.md"),
    "health": ("Health and self-monitoring", "operations/health.md"),
    "sysindex": ("Usage and cost", "operations/usage-and-cost.md"),
    "admin": ("Administration", "admin/index.md"),
    "auth": ("Authentication", "api/authentication.md"),
    "agent": ("AI analyst", "ai/ai-analyst.md"),
    "mcp": ("MCP server", "ai/mcp.md"),
    "core": ("Health and self-monitoring", "operations/health.md"),
    "reports": ("Scheduled reports", "reports/index.md"),
    "compliance": ("Compliance evidence", "compliance/index.md"),
    "playbooks": ("Response playbooks", "respond/index.md"),
    "demo": ("Demo data", "getting-started/demo-data.md"),
}

#: Made-up values for path parameters in the example request lines. The first matching
#: `(path prefix, parameter name)` wins; `("", name)` is the fallback for a name.
SAMPLE_IDS = (
    ("/v1/rules", "id", "aws.iam.access-key-created"),
    ("/v1/rules", "eid", "exc_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/alerts", "id", "alr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/sinks", "id", "sink_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/rule-packs", "id", "aws"),
    ("/v1/cases", "id", "case_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/cases", "alert_id", "alr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/cases", "note_id", "note_01"),
    ("/v1/cases", "task_id", "task_01"),
    ("/v1/cases", "pin_id", "pin_01"),
    ("/v1/entities", "kind", "user"),
    ("/v1/entities", "value", "alice@example.com"),
    ("/v1/entities", "note_id", "note_01"),
    ("/v1/dashboards/builtin", "name", "aws-activity"),
    ("/v1/dashboards", "id", "dash_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/connections", "id", "con_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/storage-accounts", "id", "sa_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/index-rules", "id", "ir_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/collect-rules", "id", "cr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/backfills", "id", "bf_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/collect/http", "receiver_id", "cr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/indexes", "name", "aws-cloudtrail"),
    ("/v1/lookup-tables", "name", "assets"),
    ("/v1/saved-queries", "id", "sq_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/query/jobs", "id", "job_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/agent/triage", "alert_id", "alr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/agent/runs", "id", "arun_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/users", "id", "usr_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/roles", "id", "analyst"),
    ("/v1/api-keys", "id", "key_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/settings", "name", "pricing"),
    ("/v1/sso-connections", "id", "sso_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/scim-tokens", "id", "scim_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/sessions", "id", "ses_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/reports", "id", "rep_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/reports", "run_id", "run_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/compliance/packs", "id", "soc2"),
    ("/v1/playbooks", "id", "pb_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/v1/playbook-runs", "id", "run_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("/scim/v2", "rest", "Users"),
    ("", "id", "id_01jf3q8z6m4k2v9x7c5b1n0d8a"),
    ("", "name", "example"),
)

#: Summaries for handlers that have no docstring and whose line in the module docstring
#: is shared with other routes, is a sketch of the body, or does not exist. A handler
#: docstring always wins over an entry here; the tests fail when a key names no route.
SUMMARIES = {
    # query
    "POST /v1/query": "Run a query and wait for the result. The body holds `query`, "
                      "`start`, `end`, `limit` and `max_scan`.",
    "POST /v1/query/suggest": "Autocomplete: field names, values, stage names or functions "
                              "for the query text at a cursor offset.",
    "POST /v1/query/export": "Run a query and stream the result as CSV or JSON lines.",
    "POST /v1/query/jobs": "Start a query in the background and return the job.",
    "GET /v1/query/jobs": "List the caller's query jobs, newest first.",
    "GET /v1/query/jobs/{id}": "Read a query job: its state, its progress and, when it is "
                               "done, a page of its rows.",
    "POST /v1/query/translate": "Translate a query from SPL, Sigma or the competitor's "
                                "syntax into the Trailgrep query language, with notes on "
                                "what changed.",
    "POST /v1/rules/import-sigma": "Convert Sigma rules into Trailgrep rule files, and store "
                                   "them in staging when `save` is true.",
    # saved queries
    "POST /v1/saved-queries": "Save a query under a name.",
    "GET /v1/saved-queries/{id}": "Read one saved query.",
    "PUT /v1/saved-queries/{id}": "Replace a saved query.",
    "DELETE /v1/saved-queries/{id}": "Delete a saved query.",
    # connections
    "GET /v1/connections": "List connections. `source_type`, `method`, `state` and `status` "
                           "narrow the list.",
    "POST /v1/connections": "Create a connection and the storage, collect and index rule "
                            "records behind it.",
    "GET /v1/connections/{id}": "Read one connection.",
    "PUT /v1/connections/{id}": "Change a connection.",
    "POST /v1/connections/{id}/pause": "Pause a connection: nothing is collected or indexed "
                                       "until it is resumed.",
    "POST /v1/connections/{id}/resume": "Resume a paused connection.",
    "POST /v1/connections/{id}/rotate": "Replace the credentials of a connection, or the "
                                        "receiver token of a push connection.",
    # collect
    "POST /v1/index-rules/preview": "Show which objects a draft index rule matches and how "
                                    "their first events parse. Nothing is saved.",
    "POST /v1/backfills": "Start a backfill of an index rule.",
    "POST /v1/backfills/estimate": "Estimate the objects, GB and time of a backfill before "
                                   "starting one.",
    "DELETE /v1/backfills/{id}": "Cancel a backfill. It stops after the object being read.",
    "POST /services/collector": "Splunk HEC events; the same receiver as "
                                "`/services/collector/event`.",
    "POST /services/collector/event/1.0": "Splunk HEC events; the same receiver as "
                                          "`/services/collector/event`.",
    "POST /services/collector/raw/1.0": "Splunk HEC raw lines; the same receiver as "
                                        "`/services/collector/raw`.",
    "GET /services/collector/health": "Splunk HEC health check: answers in HEC's own "
                                      "format when the receiver is ready.",
    "GET /services/collector/health/1.0": "Splunk HEC health check; the same as "
                                          "`/services/collector/health`.",
    # detections
    "GET /v1/rules/{id}/exceptions": "List the exceptions of a rule.",
    "POST /v1/rules/{id}/exceptions": "Add an exception to a rule. The body holds `filter`, "
                                      "`reason` and an optional `expires_at`.",
    "DELETE /v1/rules/{id}/exceptions/{eid}": "Delete one exception of a rule.",
    "GET /v1/alerts": "List alerts, newest first. `status`, `severity`, `rule_id`, "
                      "`assignee`, `tag`, `start` and `end` narrow the list.",
    "PATCH /v1/alerts/{id}": "Change one alert: status, assignee, note, verdict or case.",
    # cases
    "POST /v1/cases/{id}/alerts": "Link alerts to a case. The body holds `alerts`, a list "
                                  "of alert ids.",
    "DELETE /v1/cases/{id}/alerts/{alert_id}": "Unlink one alert from a case.",
    "POST /v1/cases/{id}/notes": "Add a note to a case. The body holds `text` (Markdown).",
    "DELETE /v1/cases/{id}/notes/{note_id}": "Delete one note of a case.",
    "POST /v1/cases/{id}/tasks": "Add a task to a case. The body holds `text` and an "
                                 "optional `assignee`.",
    "PATCH /v1/cases/{id}/tasks/{task_id}": "Tick, rename or assign a task of a case.",
    "DELETE /v1/cases/{id}/tasks/{task_id}": "Delete one task of a case.",
    "DELETE /v1/cases/{id}/pins/{pin_id}": "Remove one pin from a case.",
    "GET /v1/cases/{id}/timeline": "The timeline of a case, oldest first.",
    "GET /v1/cases/{id}/export": "The case as a Markdown or JSON document.",
    "POST /v1/cases/{id}/merge": "Merge another case into this one. The body holds "
                                 "`source`, the id of the case to merge in.",
    # entities
    "DELETE /v1/entities/{kind}/{value}/notes/{note_id}": "Delete one note of an entity.",
    # rule packs
    "POST /v1/rule-packs/{id}/install": "Install or upgrade a rule pack. The body may hold "
                                        "`status` and `force`.",
    # agent
    "POST /v1/agent/ask": "Ask the AI analyst a question. The body holds `question` and "
                          "optional `start` and `end`.",
    # admin
    "GET /v1/api-keys": "List API keys: the caller's own, or another user's with "
                        "`keys:manage`.",
    "POST /v1/api-keys": "Create an API key. The key is in the answer once and is never "
                         "shown again.",
    "DELETE /v1/api-keys/{id}": "Revoke an API key.",
    "GET /v1/scim-tokens": "List SCIM tokens.",
    "POST /v1/scim-tokens": "Create a SCIM token. The token is in the answer once and is "
                            "never shown again.",
    "DELETE /v1/scim-tokens/{id}": "Revoke a SCIM token.",
    "GET /v1/sso-connections": "List single sign-on connections.",
    "POST /v1/sso-connections": "Create a single sign-on connection.",
    "GET /v1/sso-connections/{id}": "Read one single sign-on connection.",
    "PUT /v1/sso-connections/{id}": "Replace a single sign-on connection.",
    "DELETE /v1/sso-connections/{id}": "Delete a single sign-on connection.",
    "GET /v1/sessions": "List sign-in sessions: the caller's own, or everyone's with "
                        "`users:manage`.",
    "DELETE /v1/sessions/{id}": "End a sign-in session.",
    "GET /v1/usage": "Bytes ingested and scanned per day, from the store's daily counters.",
    # reports
    "GET /v1/reports": "List reports. `q` and `enabled` narrow the list.",
    "POST /v1/reports": "Create a scheduled report.",
    "PUT /v1/reports/{id}": "Replace a report.",
    "PATCH /v1/reports/{id}": "Change only the keys of a report that are sent.",
    "DELETE /v1/reports/{id}": "Delete a report and its kept runs.",
    "GET /v1/reports/{id}/runs/{run_id}": "Read one run of a report.",
    "GET /v1/reports/{id}/runs/{run_id}/download": "Download the output of a run. `file` "
                                                   "names one file of it.",
    # demo
    "GET /v1/demo": "Whether the demo data is loaded, its summary and, while it is being "
                    "loaded, how far that is.",
    "POST /v1/demo/seed": "Load the demo data. The body may hold `days`, `events`, `seed` "
                          "and `wait`.",
}

_METHOD = r"(?:GET|POST|PUT|PATCH|DELETE|\*)"
_SPEC = re.compile(r"^\s*(%s(?:\s*[/,]\s*%s)*)\s+(/\S+)(.*)$" % (_METHOD, _METHOD))
_MORE = re.compile(r"^,?\s*(%s(?:\s*[/,]\s*%s)*)\s+(/\S+)(.*)$" % (_METHOD, _METHOD))
_QUERY_CALL = re.compile(
    r"request\.(str|int|bool|list)_query\(\s*[\"']([A-Za-z0-9_.\[\]-]+)[\"']\s*(?:,\s*([^,)\n]+))?")
_BODY_FIELD = re.compile(r"\bbody(?:\.get\(\s*|\[|,\s*)[\"']([A-Za-z0-9_]+)[\"']")
_CALLED = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(\s*(?:app,\s*)?(?:request|body)\b")
_KIND = {"str": "text", "int": "integer", "bool": "boolean", "list": "list"}
_ALL_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


class Endpoint(object):
    """Everything the page prints about one route."""

    def __init__(self, route: Route, module: str):
        self.route = route
        self.module = module
        self.method = route.method
        self.path = route.pattern
        self.summary = ""
        self.summary_from = ""          # "handler", "module" or "path"
        self.query: List[Tuple[str, str, Optional[str]]] = []   # name, kind, default
        self.body: List[str] = []

    @property
    def access(self) -> str:
        route = self.route
        if route.permission:
            names = " or ".join("`%s`" % name for name in route.permission)
            return names
        if route.auth:
            return "Any signed-in caller"
        if self.path.startswith(("/v1/collect/", "/services/collector")):
            return "The receiver's own token"
        if self.path.startswith("/scim/"):
            return "A SCIM token"
        return "Public"


# --------------------------------------------------------------------------- collecting


def load_router() -> Router:
    """A router with every route module registered, as the server builds it."""
    from .routes import load_all
    router = Router()
    load_all(router, strict=True)
    return router


def _module_of(route: Route) -> str:
    return str(getattr(route.handler, "__module__", "")).rsplit(".", 1)[-1]


def _first_paragraph(text: Optional[str]) -> str:
    if not text:
        return ""
    paragraph = inspect.cleandoc(text).split("\n\n", 1)[0]
    return " ".join(paragraph.split())


def _split_methods(text: str) -> List[str]:
    found = [part.strip() for part in re.split(r"[/,]", text) if part.strip()]
    if "*" in found:
        return list(_ALL_METHODS)
    return found


def _expand(path: str) -> List[str]:
    """`/a/{id}/pause|resume|rotate` -> three paths. Query strings are cut off."""
    path = path.split("?", 1)[0].rstrip(",")
    if path.endswith("/..."):
        path = path[:-3] + "{rest:path}"
    head, _, last = path.rpartition("/")
    if "|" in last:
        return [head + "/" + part for part in last.split("|")]
    return [path]


def _query_names(path: str) -> List[str]:
    if "?" not in path:
        return []
    names = []
    for part in path.split("?", 1)[1].rstrip(",").split("&"):
        name = part.split("=", 1)[0].strip()
        if name and re.match(r"^[A-Za-z0-9_]+$", name):
            names.append(name)
    return names


def module_table(doc: Optional[str]) -> Dict[Tuple[str, str], Tuple[str, List[str]]]:
    """The route lines of a route module's docstring.

    Returns `{(method, path): (description, query parameter names)}`. A line looks like
    `GET /v1/cases?status=&q=   list, newest first`. A line that names several methods
    (`GET/POST`) or several routes gives the query names but no description: what it
    says is about the group, not about one route. So does a description that is only a
    sketch of the body (`{"text": "..."}`).
    """
    table: Dict[Tuple[str, str], Tuple[str, List[str]]] = {}
    if not doc:
        return table
    for line in inspect.cleandoc(doc).split("\n"):
        match = _SPEC.match(line)
        if not match:
            continue
        groups = []
        rest = ""
        while match:
            methods, path, rest = match.group(1), match.group(2), match.group(3)
            groups.append((methods, path))
            match = _MORE.match(rest.strip()) if path.endswith(",") or \
                rest.strip().startswith(",") else None
        description = " ".join(rest.split())
        entries = []
        for methods, path in groups:
            names = _query_names(path) + _query_names(description)
            for method in _split_methods(methods):
                for full in _expand(path):
                    entries.append((method, full, names))
        if len(entries) != 1 or description.startswith(("{", "(")) or "{\"" in description:
            description = ""
        for method, full, names in entries:
            table.setdefault((method, full), (description, names))
    return table


def _noun(path: str) -> Tuple[str, bool]:
    """The thing a path is about, and whether the path names one of them."""
    parts = [part for part in path.split("/") if part and part != "v1"]
    one = bool(parts) and parts[-1].startswith("{")
    words = [part for part in parts if not part.startswith("{")]
    noun = (words[-1] if words else "resource").replace("-", " ")
    return noun, one


def _singular(noun: str) -> str:
    if noun.endswith("ies"):
        return noun[:-3] + "y"
    if noun.endswith("xes"):
        return noun[:-2]
    if noun.endswith("s") and not noun.endswith("ss"):
        return noun[:-1]
    return noun


def path_summary(method: str, path: str, siblings: List[str]) -> str:
    """A summary worked out from the method and the path alone, for a handler that has
    no docstring and no line in its module's docstring."""
    parts = [part for part in path.split("/") if part and part != "v1"]
    if method == "POST" and len(parts) >= 3 and parts[-2].startswith("{") \
            and not parts[-1].startswith("{") and not parts[-3].startswith("{"):
        thing = _singular(parts[-3].replace("-", " "))
        return "%s %s %s." % (parts[-1].replace("-", " ").capitalize(),
                              "an" if thing[:1] in "aeio" else "a", thing)
    noun, one = _noun(path)
    single = _singular(noun)
    article = "an" if single[:1] in "aeio" else "a"
    if one:
        return {"GET": "Read one %s." % single,
                "PUT": "Replace %s %s." % (article, single),
                "PATCH": "Change %s %s." % (article, single),
                "DELETE": "Delete %s %s." % (article, single),
                "POST": "Act on one %s." % single}[method]
    if method == "GET":
        return "List %s." % noun if noun.endswith("s") else "Read %s." % noun
    if method == "POST" and "GET" in siblings:
        return "Create %s %s." % (article, single)
    return {"POST": "Run %s." % noun, "PUT": "Replace %s." % noun,
            "PATCH": "Change %s." % noun, "DELETE": "Delete %s." % noun}[method]


_BARE = ("create", "replace", "delete", "list", "read", "update", "change")
_LISTED = re.compile(r"^list(?:, [^()]+)? \(([^)]*)\)$")


def polish(summary: str, method: str, path: str, siblings: List[str]) -> str:
    """Turn a one-word line of a module docstring (`create`, `list (q, tag)`) into a
    sentence that names the thing; any other line is returned as it is."""
    low = summary.rstrip(".").strip().lower()
    if low in _BARE:
        return path_summary(method, path, siblings)
    if low == "change only the keys sent":
        return path_summary(method, path, siblings) + " Only the keys that are sent change."
    match = _LISTED.match(low)
    if match:
        names = [name.strip() for name in match.group(1).split(",") if name.strip()]
        if names and all(re.match(r"^[a-z0-9_]+$", name) for name in names):
            return "%s Query parameters: %s." % (
                path_summary(method, path, siblings),
                ", ".join("`%s`" % name for name in names))
    return summary


def _sources(handler: Callable[..., Any]) -> str:
    """The handler's source and that of the same-module helpers it hands `request` or
    `body` to (as the first argument, or the second after `app`)."""
    module = inspect.getmodule(handler)
    seen = set()
    pending = [handler]
    text = []
    depth = 0
    while pending and depth < 3:
        following = []
        for func in pending:
            if func in seen:
                continue
            seen.add(func)
            try:
                source = inspect.getsource(func)
            except (OSError, TypeError):
                continue
            text.append(source)
            for name in _CALLED.findall(source):
                other = getattr(module, name, None)
                if inspect.isfunction(other) and other.__module__ == handler.__module__ \
                        and other not in seen and name != "register":
                    following.append(other)
        pending = following
        depth += 1
    return "\n".join(text)


def describe(route: Route, table: Dict[Tuple[str, str], Tuple[str, List[str]]],
             siblings: List[str]) -> Endpoint:
    """Work out the summary and the parameters of one route."""
    endpoint = Endpoint(route, _module_of(route))
    listed = table.get((route.method, route.pattern))
    summary = _first_paragraph(getattr(route.handler, "__doc__", None))
    written = SUMMARIES.get("%s %s" % (route.method, route.pattern))
    if summary:
        endpoint.summary_from = "handler"
    elif written:
        summary = written
        endpoint.summary_from = "table"
    elif listed and listed[0]:
        summary = listed[0][:1].upper() + listed[0][1:]
        if not summary.endswith("."):
            summary += "."
        summary = polish(summary, route.method, route.pattern, siblings)
        endpoint.summary_from = "module"
    else:
        summary = path_summary(route.method, route.pattern, siblings)
        endpoint.summary_from = "path"
    endpoint.summary = summary
    source = _sources(route.handler)
    found: "OrderedDict[str, Tuple[str, Optional[str]]]" = OrderedDict()
    for kind, name, default in _QUERY_CALL.findall(source):
        default = default.strip() if default else None
        if default in ("None", "", "False") or (default and not re.match(
                r"^(-?\d+|True|\"[^\"]*\"|'[^']*')$", default)):
            default = None
        elif default:
            default = default.strip("\"'").replace("True", "true") or None
        found.setdefault(name, (_KIND[kind], default))
    for name in (listed[1] if listed else []):
        found.setdefault(name, ("text", None))
    endpoint.query = [(name, kind, default) for name, (kind, default) in found.items()]
    if route.method in ("POST", "PUT", "PATCH"):
        endpoint.body = list(OrderedDict.fromkeys(_BODY_FIELD.findall(source)))
    return endpoint


def collect(router: Optional[Router] = None) -> "OrderedDict[str, List[Endpoint]]":
    """Every route of the router, grouped by route module, in registration order."""
    router = router or load_router()
    methods_at: Dict[str, List[str]] = {}
    for route in router.routes():
        methods_at.setdefault(route.pattern, []).append(route.method)
    tables: Dict[str, Dict[Tuple[str, str], Tuple[str, List[str]]]] = {}
    grouped: "OrderedDict[str, List[Endpoint]]" = OrderedDict()
    for route in router.routes():
        module = _module_of(route)
        if module not in tables:
            tables[module] = module_table(getattr(inspect.getmodule(route.handler),
                                                  "__doc__", None))
        grouped.setdefault(module, []).append(
            describe(route, tables[module], methods_at[route.pattern]))
    return grouped


# --------------------------------------------------------------------------- rendering


def _sample(path: str, name: str) -> str:
    for prefix, wanted, value in SAMPLE_IDS:
        if wanted == name and path.startswith(prefix):
            return value
    return "example"


def example_request(endpoint: Endpoint) -> str:
    """One `curl` line for the route, with made-up ids in place of the path parameters."""
    route = endpoint.route
    path = route.pattern
    for name in route.names:
        value = _sample(route.pattern, name)
        path = re.sub(r"\{%s(:path)?\}" % re.escape(name), value.replace("\\", r"\\"), path)
    parts = ["curl"]
    if route.method != "GET":
        parts.append("-X %s" % route.method)
    parts.append("\"%s%s\"" % (EXAMPLE_BASE, path))
    if route.auth:
        parts.append("-H \"Authorization: Bearer $API_KEY\"")
    elif endpoint.path.startswith(("/v1/collect/", "/services/collector")) \
            and route.method != "GET":
        scheme = "Splunk" if endpoint.path.startswith("/services/") else "Bearer"
        parts.append("-H \"Authorization: %s $RECEIVER_TOKEN\"" % scheme)
    elif endpoint.path.startswith("/scim/"):
        parts.append("-H \"Authorization: Bearer $SCIM_TOKEN\"")
    if route.method in ("POST", "PUT", "PATCH") and not endpoint.path.startswith("/scim/"):
        parts.append("-H \"Content-Type: application/json\"")
        parts.append("-d @body.json")
    return " \\\n  ".join(parts)


def anchor(endpoint: Endpoint) -> str:
    """The heading text of an endpoint: `GET /v1/cases/{id}`."""
    return "%s %s" % (endpoint.method, endpoint.path)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_module(module: str, endpoints: List[Endpoint], order: int) -> str:
    title, description = TITLES.get(module, (module.replace("_", " ").capitalize(),
                                             "Endpoints of the %s route module." % module))
    lines = ["---", "title: \"%s\"" % title, "description: \"%s\"" % description,
             "order: %d" % order, "---", "",
             "# %s" % title, "",
             "This page lists the %d endpoint%s that `trailgrep/api/routes/%s.py` registers. "
             "It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand."
             % (len(endpoints), "" if len(endpoints) == 1 else "s", module), ""]
    guide = GUIDES.get(module)
    shared = ("[Authentication](../authentication.md), [errors](../errors.md) and "
              "[paging](../paging.md) work the same on every endpoint.")
    if guide:
        lines += ["What these endpoints are for is explained in [%s](%s). %s"
                  % (guide[0], "../../" + guide[1], shared), ""]
    else:
        lines += [shared, ""]
    lines += ["> **Note** The request lines below are built from the route table. They were "
              "not sent to a running server. `$API_KEY` stands for an API key and "
              "`body.json` for a file that holds the JSON body.", "",
              "## Endpoints", "",
              "| Method | Path | Permission | Summary |", "|---|---|---|---|"]
    for endpoint in endpoints:
        lines.append("| `%s` | `%s` | %s | %s |" % (
            endpoint.method, endpoint.path, endpoint.access,
            _cell(endpoint.summary.split(". ")[0].rstrip(".") + ".")))
    lines.append("")
    for endpoint in endpoints:
        route = endpoint.route
        lines += ["## %s" % anchor(endpoint), "", endpoint.summary, ""]
        facts = ["- Permission: %s." % endpoint.access]
        if route.audit:
            facts.append("- Audit action: `%s`." % route.audit)
        elif route.method != "GET" and route.auth:
            facts.append("- Audit action: `%s %s` (the default for a write)."
                         % (route.method, route.pattern))
        if not route.csrf:
            facts.append("- Exempt from the browser CSRF check.")
        lines += facts + [""]
        rows = []
        for name in route.names:
            rows.append("| `%s` | path | text | Required. For example `%s` |" % (
                name, _sample(route.pattern, name)))
        for name, kind, default in endpoint.query:
            note = "Default `%s`" % default if default is not None else "Optional"
            rows.append("| `%s` | query | %s | %s |" % (name, kind, note))
        for name in endpoint.body:
            rows.append("| `%s` | body | JSON | Read by the handler |" % name)
        if rows:
            lines += ["| Parameter | In | Type | Notes |", "|---|---|---|---|"] + rows + [""]
        elif route.method in ("POST", "PUT", "PATCH"):
            lines += ["The handler passes the whole body to the service.%s"
                      % (" The guide page linked above lists its fields." if guide else ""),
                      ""]
        lines += ["```bash", example_request(endpoint), "```", ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def render_index(grouped: "OrderedDict[str, List[Endpoint]]", ordered: List[str]) -> str:
    total = sum(len(items) for items in grouped.values())
    lines = ["---", "title: \"REST API reference\"",
             "description: \"Find every endpoint of the Trailgrep API by area, with its method, "
             "path and permission.\"", "order: 1", "---", "",
             "# REST API reference", "",
             "The API has %d endpoints in %d groups. Each group below is one page, generated "
             "from the routes the server registers, so a page cannot name an endpoint that "
             "does not exist." % (total, len(grouped)), "",
             "Read [authentication](../authentication.md), [errors](../errors.md), "
             "[paging](../paging.md), [rate limits](../rate-limits.md) and "
             "[idempotency](../idempotency.md) first: they apply to every endpoint.", "",
             "| Group | Endpoints | What it covers |", "|---|---|---|"]
    for module in ordered:
        title, description = TITLES.get(module, (module, ""))
        lines.append("| [%s](%s.md) | %d | %s |" % (title, module, len(grouped[module]),
                                                   description))
    lines += ["", "## Every endpoint", "", "| Method | Path | Permission | Page |",
              "|---|---|---|---|"]
    for module in ordered:
        title = TITLES.get(module, (module, ""))[0]
        for endpoint in grouped[module]:
            lines.append("| `%s` | `%s` | %s | [%s](%s.md) |" % (
                endpoint.method, endpoint.path, endpoint.access, title, module))
    lines += ["", "## How these pages are made", "",
              "```bash", "/usr/bin/python3 -m trailgrep.api.docgen", "```", "",
              "The command imports every route module, reads the registered routes and "
              "writes this folder. A test fails when a page on disk differs from what the "
              "command would write, so the reference cannot fall behind the code.", ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def build_pages(router: Optional[Router] = None) -> "OrderedDict[str, str]":
    """Every generated page: `{path relative to docs/site: text}`."""
    grouped = collect(router)
    ordered = [name for name in TITLES if name in grouped]
    ordered += sorted(name for name in grouped if name not in TITLES)
    pages: "OrderedDict[str, str]" = OrderedDict()
    pages["%s/index.md" % REFERENCE_DIR] = render_index(grouped, ordered)
    for position, module in enumerate(ordered):
        pages["%s/%s.md" % (REFERENCE_DIR, module)] = render_module(
            module, grouped[module], 10 + position)
    return pages


# --------------------------------------------------------------------------- OpenAPI page


def summary_counts(grouped: "OrderedDict[str, List[Endpoint]]") -> Dict[str, int]:
    """How many summaries came from each of `SUMMARY_SOURCES`."""
    counts = OrderedDict((name, 0) for name in SUMMARY_SOURCES)
    for endpoints in grouped.values():
        for endpoint in endpoints:
            counts[endpoint.summary_from] = counts.get(endpoint.summary_from, 0) + 1
    return dict(counts)


def render_openapi(grouped: "OrderedDict[str, List[Endpoint]]", ordered: List[str]) -> str:
    """The page about `GET /v1/openapi.json`: what the document holds, and how many
    endpoints still have no summary of their own."""
    total = sum(len(items) for items in grouped.values())
    counts = summary_counts(grouped)
    missing = total - counts["handler"]
    lines = ["---", "title: \"OpenAPI document\"",
             "description: \"Fetch the OpenAPI 3 description of the Trailgrep API, know what "
             "it holds, and see which endpoints still lack a written summary.\"",
             "order: 16", "---", "",
             "# OpenAPI document", "",
             "The server describes its own API as an OpenAPI 3 document. It is built from "
             "the routes the running server registered, so it names every endpoint that "
             "exists and none that does not. This page is generated from the same routes "
             "by `trailgrep.api.docgen`; do not edit it by hand.", "",
             "## The shortest example", "",
             "```bash",
             "curl \"%s/v1/openapi.json\" \\" % EXAMPLE_BASE,
             "  -H \"Authorization: Bearer $API_KEY\" -o trailgrep-openapi.json",
             "```", "",
             "Any signed-in caller may read `GET /v1/openapi.json`. The document has %d "
             "operations in %d groups. It was not fetched from a running server for this "
             "page; the numbers below are read from the route table."
             % (total, len(grouped)), "",
             "## What the document holds", "",
             "| Part | Where it comes from |", "|---|---|",
             "| Paths and methods | The routes the server registered |",
             "| `x-permission` | The permissions the route asks for; any one of them is "
             "enough. An empty list with `x-public` false means any signed-in caller |",
             "| `x-public` | True for a route that needs no sign-in, such as a push "
             "receiver, which checks its own token |",
             "| `x-audit-action` | The action recorded in the audit log for a successful "
             "call, when the route names one |",
             "| `x-csrf-exempt` | True for a route that skips the browser CSRF check |",
             "| `x-max-body-bytes` | The largest body the route accepts, when the route "
             "declares its own limit |",
             "| `summary` and `description` | The handler's docstring. Without one: the "
             "route's line in the table of `trailgrep.api.docgen`, then its line in the "
             "docstring of its route module, then words worked out from the method and "
             "the path |",
             "| `x-summary-source` | Which of those four the summary came from: `handler`, "
             "`table`, `module` or `path` |",
             "| Parameters | Path parameters from the route pattern, query parameters "
             "from the names the handler reads |",
             "| `x-trailgrep-summaries` | At the top of the document: the counts in the next "
             "section |",
             "", "## Summaries by source", "",
             "%d of the %d handlers have a docstring of their own. The other %d fall back "
             "to a line written elsewhere, and %d of those have no written line at all, so "
             "their summary is worked out from the method and the path."
             % (counts["handler"], total, missing, counts["path"]), "",
             "| Group | Endpoints | Handler docstring | Table in docgen | Module "
             "docstring | Worked out from the path |", "|---|---|---|---|---|---|"]
    for module in ordered:
        title = TITLES.get(module, (module, ""))[0]
        here = summary_counts(OrderedDict(((module, grouped[module]),)))
        lines.append("| [%s](../api/reference/%s.md) | %d | %d | %d | %d | %d |" % (
            title, module, len(grouped[module]), here["handler"], here["table"],
            here["module"], here["path"]))
    lines.append("| Total | %d | %d | %d | %d | %d |" % (
        total, counts["handler"], counts["table"], counts["module"], counts["path"]))
    lines += ["", "## Endpoints without a written summary", ""]
    unwritten = [endpoint for module in ordered for endpoint in grouped[module]
                 if endpoint.summary_from == "path"]
    if unwritten:
        lines += ["These %d endpoints have no docstring and no line in a table. The "
                  "summary in the document is a guess from the method and the path. A "
                  "docstring on the handler replaces it." % len(unwritten), "",
                  "| Method | Path | Route module | Summary in the document |",
                  "|---|---|---|---|"]
        for endpoint in unwritten:
            lines.append("| `%s` | `%s` | `%s` | %s |" % (
                endpoint.method, endpoint.path, endpoint.module, _cell(endpoint.summary)))
    else:
        lines += ["Every endpoint has a written summary."]
    lines += ["", "## Limits", "",
              "- The document has no request or response schemas. Handlers do not declare "
              "them, so every body is described as a JSON object and the fields a handler "
              "reads are listed by name only. A generated client gets paths, parameters, "
              "security and the error shape right and treats bodies as free-form.",
              "- The document describes the server that answers. A route module that "
              "failed to load at start is absent from it; the start-up text names such "
              "modules.",
              "- The document is not served without a sign-in.",
              "- The reference pages under [REST API reference](../api/reference/index.md) "
              "are generated from the same routes and say the same in prose.", ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def openapi_page(router: Optional[Router] = None) -> Tuple[str, str]:
    """`(path relative to docs/site, text)` of the page about the OpenAPI document."""
    grouped = collect(router)
    ordered = [name for name in TITLES if name in grouped]
    ordered += sorted(name for name in grouped if name not in TITLES)
    return OPENAPI_PAGE, render_openapi(grouped, ordered)


def openapi_stale(site: Optional[str] = None, router: Optional[Router] = None) -> List[str]:
    """`[OPENAPI_PAGE]` when the page on disk is missing or differs, else `[]`."""
    rel, text = openapi_page(router)
    try:
        with open(os.path.join(site or default_site(), *rel.split("/")),
                  encoding="utf-8") as handle:
            return [] if handle.read() == text else [rel]
    except OSError:
        return [rel]


def write_openapi(site: Optional[str] = None, router: Optional[Router] = None) -> List[str]:
    """Write the page when it changed. Returns `[OPENAPI_PAGE]` or `[]`."""
    if not openapi_stale(site, router):
        return []
    rel, text = openapi_page(router)
    path = os.path.join(site or default_site(), *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return [rel]


# --------------------------------------------------------------------------- files


def default_site() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    return os.path.join(root, "docs", "site")


def stale(site: Optional[str] = None, router: Optional[Router] = None) -> List[str]:
    """Generated pages whose file is missing or differs, and files in the reference
    folder that no route module stands behind any more."""
    site = site or default_site()
    pages = build_pages(router)
    found = []
    for rel, text in pages.items():
        path = os.path.join(site, *rel.split("/"))
        try:
            with open(path, encoding="utf-8") as handle:
                same = handle.read() == text
        except OSError:
            same = False
        if not same:
            found.append(rel)
    folder = os.path.join(site, *REFERENCE_DIR.split("/"))
    if os.path.isdir(folder):
        for name in sorted(os.listdir(folder)):
            rel = "%s/%s" % (REFERENCE_DIR, name)
            if name.endswith(".md") and rel not in pages:
                found.append(rel)
    return found


def write(site: Optional[str] = None, router: Optional[Router] = None) -> List[str]:
    """Write the pages that changed. Returns their paths relative to `docs/site`."""
    site = site or default_site()
    pages = build_pages(router)
    changed = []
    for rel, text in pages.items():
        path = os.path.join(site, *rel.split("/"))
        try:
            with open(path, encoding="utf-8") as handle:
                if handle.read() == text:
                    continue
        except OSError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        changed.append(rel)
    return changed


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    site = None
    if "--out" in args:
        position = args.index("--out")
        if position + 1 >= len(args):
            print("usage: python3 -m trailgrep.api.docgen [--check] [--out docs/site]")
            return 2
        site = args[position + 1]
        del args[position:position + 2]
    if args and args != ["--check"]:
        print("usage: python3 -m trailgrep.api.docgen [--check] [--out docs/site]")
        return 2
    if args == ["--check"]:
        found = stale(site)
        # The OpenAPI page is required in the documentation tree. In another folder
        # (`--out`) it is checked when it is there: `write()` alone does not write it.
        if site is None or os.path.isfile(os.path.join(site, *OPENAPI_PAGE.split("/"))):
            found += openapi_stale(site)
        for rel in found:
            print("stale: docs/site/%s" % rel)
        if found:
            print("run: /usr/bin/python3 -m trailgrep.api.docgen")
        return 1 if found else 0
    changed = write(site) + write_openapi(site)
    for rel in changed:
        print("wrote docs/site/%s" % rel)
    print("%d page(s) written" % len(changed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
