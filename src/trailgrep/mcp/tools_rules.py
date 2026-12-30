"""Rule tools: list and read detection rules, propose a new one, backtest one.

`propose_rule` is the only way an agent adds a rule, and it can only ever add a rule in
`staging`: the status in the submitted text is ignored, an existing rule that is not in
staging is never overwritten, and the stored record is read back and checked. A staging
rule is evaluated and records detections but delivers to no sink. Making it active
needs a person with the permission `rules:promote`.
"""

from typing import Any, Dict, List, Tuple

from trailgrep.core.promotion import Refused, settle
from trailgrep.query import QueryError, parse

from .common import END, START, bounded
from .context import iso
from .registry import ToolError, tool
from .render import clip
from .tools_partial import env_int

STAGING = "staging"
#: The environment variable for `RULE_SCAN`.
RULE_SCAN_VARIABLE = "TRAILGREP_MCP_RULE_SCAN"


def _rule_scan() -> int:
    """`TRAILGREP_MCP_RULE_SCAN`, read once when the program starts: from 200 to
    1,000,000 rules; 20,000 when it is not set or is no number."""
    return env_int(RULE_SCAN_VARIABLE, 20000, 200, 1000000)


#: The most matching rules one call of `list_rules` counts. A call that stops here says
#: that `matching` is a lower bound.
RULE_SCAN = _rule_scan()
MAX_RULE_BYTES = 64 * 1024
_STATUSES = ["active", "staging", "paused"]
_REQUIRED = ("id", "name", "severity", "query")
_TEST_HINT = ("Add at least one test under `tests:` with events that must raise an alert "
              "and one with events that must not, for example:\n"
              "tests:\n"
              "  - name: fires on a foreign key\n"
              "    now: \"2026-12-20T10:05:00Z\"\n"
              "    events:\n"
              "      - {_time: \"2026-12-20T10:01:00Z\", _type: \"aws:cloudtrail\", "
              "eventName: CreateAccessKey}\n"
              "    expect: {alerts: 1}")


def _store(ctx: Any) -> Any:
    store = getattr(ctx.app, "store", None)
    if store is None:
        raise ToolError("The control store is not available.", code="unavailable",
                        hint="Try again in a moment.")
    return store


def _rule_row(body: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    out = {"id": rule_id, "name": clip(body.get("name") or "", 140),
           "severity": body.get("severity"), "status": body.get("status", "active"),
           "type": body.get("type") if body.get("type") == "correlation" else None,
           "tags": list(body.get("tags") or [])[:8]}
    return {key: value for key, value in out.items() if value not in (None, [])}


def _has_tag(body: Dict[str, Any], wanted: str) -> bool:
    wanted = wanted.strip().lower()
    for tag in body.get("tags") or []:
        text = str(tag).lower()
        if text == wanted or text.startswith(wanted + ".") or text == "attack." + wanted \
                or text.startswith("attack." + wanted + "."):
            return True
    return False


@tool(
    "list_rules",
    title="List detection rules",
    description="""Lists detection rules with id, name, severity, status and tags.
    Filter by status (active, staging, paused) and by tag. Tags follow the ATT&CK
    convention: `attack.t1098` (a technique, which also matches its sub-techniques such
    as attack.t1098.001) or `attack.persistence` (a tactic); the `attack.` prefix may be
    left out. `matching` is the number of rules that match, unless the result says
    `matching_exact: false`: then the count stopped early and it is a lower bound. Use
    it to see what is already detected before you write a rule or hunt.""",
    permission="rules:read",
    input_schema={
        "properties": {
            "tag": {"type": "string", "minLength": 1, "maxLength": 100,
                    "description": "A tag, for example attack.t1098 or persistence."},
            "status": {"type": "string", "enum": _STATUSES,
                       "description": "Only rules in this status."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 500,
                      "description": "Rules to return. Default 100."},
        },
    },
    examples=[{"status": "active"}, {"tag": "attack.t1098", "limit": 20}],
)
def list_rules(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    limit = bounded(args.get("limit"), 100, 1, 500)
    filters = {"status": args["status"]} if args.get("status") else None
    found = []  # type: List[Dict[str, Any]]
    total = 0
    cursor = None
    while True:
        page = _store(ctx).list("rules", filters, limit=200, cursor=cursor)
        for record in page.items:
            body = record.body or {}
            if args.get("tag") and not _has_tag(body, args["tag"]):
                continue
            total += 1
            if len(found) < limit:
                found.append(_rule_row(body, record.id))
        cursor = page.next_cursor
        if cursor is None or total >= RULE_SCAN:
            break
        ctx.check_cancelled()
    out = {"rules": found, "returned": len(found), "matching": total}  # type: Dict[str, Any]
    if cursor is not None:
        # The count ended at its bound with rules unread: it is not the number that match.
        out["matching_exact"] = False
        out["partial"] = True
        out["note"] = ("Not all rules were looked at: the count stopped at %d matching "
                       "rules, the most one call counts, so `matching` is a lower bound. "
                       "Filter by tag or status." % total)
    elif not found:
        out["note"] = "No rule matches these filters."
    return out


list_rules.lists = ("rules",)  # type: ignore[attr-defined]
list_rules.more = "Filter by tag or status, or pass a smaller limit."  # type: ignore[attr-defined]


@tool(
    "get_rule",
    title="Read one detection rule",
    description="""Returns one detection rule in full: its query, window, evaluation
    interval, group_by, dedup, severity, status, tags, description, alert template,
    references and inline tests. Read it to understand why an alert fired, what the
    rule's known false positives are, and as the starting point for tuning: change the
    text and send it to propose_rule under a new id.""",
    permission="rules:read",
    input_schema={
        "properties": {"id": {"type": "string", "minLength": 1, "maxLength": 128,
                              "description": "Rule id, for example "
                                             "aws.iam.backdoor-user-created."}},
        "required": ["id"],
    },
    examples=[{"id": "aws.iam.backdoor-user-created"}],
)
def get_rule(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    record = _store(ctx).find("rules", args["id"])
    if record is None:
        raise ToolError("There is no rule %s." % args["id"], code="not_found",
                        hint="list_rules shows the ids that exist.")
    body = dict(record.body or {})
    body.setdefault("id", record.id)
    tests = body.get("tests") if isinstance(body.get("tests"), list) else []
    out = {"rule": body, "tests": len(tests), "updated_at": record.updated_at}
    return out


def _problems(err: Any) -> List[Dict[str, Any]]:
    found = []
    for name, message in getattr(err, "problems", None) or []:
        found.append({"field": name, "message": message})
    return found[:8]


def _load_rule(text: str) -> Tuple[Any, Dict[str, Any]]:
    """`(rule, document)` from rule text. `rule` is a `trailgrep.detect.Rule` when the
    detection package is installed, else None and the document was checked here."""
    if not isinstance(text, str) or not text.strip():
        raise ToolError("`yaml` is empty.", code="invalid_rule",
                        hint="Send one rule as YAML with id, name, severity and query.")
    if len(text.encode("utf-8")) > MAX_RULE_BYTES:
        raise ToolError("The rule is larger than %d bytes." % MAX_RULE_BYTES,
                        code="invalid_rule", hint="Shorten the tests' events.")
    try:
        from trailgrep.detect import RuleError, parse_rule_text
    except Exception:  # noqa: BLE001
        return None, _plain_rule(text)
    try:
        rule = parse_rule_text(text)
    except RuleError as err:
        raise ToolError("The rule is not valid: %s" % (err,), code="invalid_rule",
                        position=getattr(err, "position", None), problems=_problems(err),
                        hint="Fix the named field. Required: id, name, severity, query. "
                             "Durations look like 5m or 1h. get_rule on an existing rule "
                             "shows the format.")
    return rule, rule.to_dict()


def _plain_rule(text: str) -> Dict[str, Any]:
    import yaml

    from trailgrep.core import yamlnumber
    try:
        doc = yamlnumber.safe_load(text)
    except yaml.YAMLError as err:
        raise ToolError("The rule is not valid YAML: %s" % " ".join(str(err).split()),
                        code="invalid_rule", hint="Send one YAML mapping.")
    if not isinstance(doc, dict):
        raise ToolError("A rule is one YAML mapping.", code="invalid_rule",
                        hint="Start with `id:`, `name:`, `severity:` and `query:`.")
    for name in _REQUIRED:
        if not isinstance(doc.get(name), str) or not doc[name].strip():
            raise ToolError("The rule needs `%s`." % name, code="invalid_rule",
                            hint="Required: id, name, severity, query.")
    try:
        parse(doc["query"])
    except QueryError as err:
        raise ToolError("The rule's query does not parse: %s" % (err,), code="invalid_rule",
                        position=getattr(err, "position", None),
                        hint="Test the query with explain_query first.")
    return doc


def _run_tests(rule: Any) -> Dict[str, Any]:
    from trailgrep.detect import run_rule_tests
    report = run_rule_tests([rule])
    return {"passed": report.passed, "failed": report.failed,
            "failures": [{"test": item.name, "message": clip(item.message, 300)}
                         for item in report.failures()[:5]]}


@tool(
    "propose_rule",
    title="Propose a detection rule (staging only)",
    description="""Submits a new detection rule as YAML. The server validates it, runs
    the rule's own tests and, if they all pass, saves it in status `staging`. This tool
    can never create or change an active rule: any status in the text is replaced by
    staging, and an existing rule that is active or paused is not overwritten (choose a
    new id). A staging rule is evaluated and records detections but notifies nobody; a
    person with the permission rules:promote reviews and activates it. The rule must
    include at least one test (events that should raise an alert; add one that should
    not). Needs the permission rules:write. Required keys: id, name, severity, query.
    Use explain_query and backtest_rule before proposing.""",
    permission="rules:write",
    read_only=False,
    input_schema={
        "properties": {
            "yaml": {"type": "string", "minLength": 1,
                     "description": "One rule in the rule file format (YAML), with "
                                    "tests."},
        },
        "required": ["yaml"],
    },
    examples=[{"yaml": "id: aws.iam.console-login-without-mfa\n"
                       "name: Console sign-in without MFA\n"
                       "severity: medium\n"
                       "query: |\n"
                       "  _type=aws:cloudtrail eventName=ConsoleLogin "
                       "additionalEventData.MFAUsed=No not errorMessage:*\n"
                       "window: 5m\n"
                       "group_by: [userIdentity.arn]\n"
                       "tags: [attack.initial-access, attack.t1078]\n"
                       "tests:\n"
                       "  - name: fires without MFA\n"
                       "    now: \"2026-12-20T10:05:00Z\"\n"
                       "    events:\n"
                       "      - {_time: \"2026-12-20T10:01:00Z\", _type: \"aws:cloudtrail\", "
                       "eventName: ConsoleLogin, additionalEventData: {MFAUsed: \"No\"}, "
                       "userIdentity: {arn: \"arn:aws:iam::111122223333:user/alice\"}}\n"
                       "    expect: {alerts: 1}\n"}],
)
def propose_rule(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    rule, doc = _load_rule(args["yaml"])
    given = getattr(rule, "doc", None)
    asked = (given if isinstance(given, dict) else doc).get("status")
    if rule is not None:
        rule.status = STAGING
        try:
            from trailgrep.detect.rules import storage_doc
            doc = storage_doc(rule)
        except Exception:  # noqa: BLE001 - an older detection package
            doc = rule.to_dict()
    doc["status"] = STAGING
    rule_id = str(doc["id"])
    store = _store(ctx)
    existing = store.find("rules", rule_id)
    old_status = None  # type: Optional[str]
    if existing is not None:
        old_status = (existing.body or {}).get("status", "active")
        if old_status != STAGING:
            raise ToolError("A rule with the id %s already exists and is %s. An agent "
                            "cannot change it." % (rule_id, old_status), code="conflict",
                            hint="Propose your version under a new id, for example "
                                 "%s-v2, and say in its description which rule it "
                                 "replaces." % rule_id)
    authorise = getattr(getattr(ctx.app, "access", None), "authorize_rule_change", None)
    if callable(authorise) and getattr(ctx.principal, "kind", None) in ("user", "api_key"):
        try:
            authorise(ctx.principal, old_status, STAGING)
        except Exception as err:  # noqa: BLE001 - the auth package's Forbidden
            raise ToolError("Your role does not allow saving this rule: %s" % (err,),
                            code="forbidden", hint="It needs the permission rules:write.")
    tests = doc.get("tests") if isinstance(doc.get("tests"), list) else []
    if not tests:
        raise ToolError("The rule has no tests, so nothing shows that it works.",
                        code="tests_required", hint=_TEST_HINT)
    report = None
    if rule is not None:
        report = _run_tests(rule)
        if report["failed"]:
            raise ToolError("%d of the rule's tests failed; the rule was not saved."
                            % report["failed"], code="tests_failed",
                            failures=report["failures"],
                            hint="Fix the query or the test's expectation and propose "
                                 "again. explain_query shows how the query was read.")
    doc.setdefault("author", "AI agent through MCP (%s)"
                   % (getattr(ctx.principal, "username", None) or ctx.owner))
    # What may be done to the rule is asked where every writer of a rule asks, as a
    # caller who may not promote, whatever the caller's role: this tool writes staging
    # rules only. The answer also holds what the rule keeps through the rewrite: when
    # it was made active, and the mark of a rule that was active and went back.
    try:
        _, stamps = settle(existing.body if existing is not None else None, STAGING, False,
                           getattr(ctx.principal, "username", None) or ctx.owner)
    except Refused as err:
        raise ToolError("A rule with the id %s already exists and is not in staging. An "
                        "agent cannot change it. %s" % (rule_id, err.message),
                        code="conflict", hint="Propose your version under a new id.")
    doc.update((key, value) for key, value in stamps.items() if value is not None)
    # The tests above took a while. The write names the version that was read before
    # them, so the store refuses it when the rule was promoted, paused, changed or
    # deleted meanwhile, and a create is refused when the id was taken meanwhile: the
    # staging rule that was looked at is the only thing this tool ever writes over.
    try:
        if existing is None:
            saved = store.create("rules", doc, actor=ctx.principal)
        else:
            saved = store.update("rules", rule_id, doc, version=existing.version,
                                 actor=ctx.principal)
    except Exception as err:  # noqa: BLE001 - the store's validation and conflict errors
        if getattr(err, "status", 500) >= 500:
            raise
        if getattr(err, "code", None) in ("version_conflict", "duplicate", "not_found"):
            raise ToolError("The rule %s was created, changed or deleted by someone else "
                            "while this proposal was being tested. Nothing was changed."
                            % rule_id, code="conflict",
                            hint="Read it with get_rule. If it is still in staging and you "
                                 "still want to replace it, propose again; otherwise "
                                 "propose your version under a new id.")
        raise ToolError("The store refused the rule: %s" % (err,), code="invalid_rule",
                        hint="Fix the named field and propose again.")
    # What the write stored, as the store read it back inside that write. A promotion
    # that lands right after it is somebody's decision and is left alone.
    if getattr(saved, "body", None) is None:
        saved = store.find("rules", rule_id)       # a store that does not answer its writes
    if saved is None or (saved.body or {}).get("status") != STAGING:
        # Never leave anything behind that is not in staging.
        if saved is not None and existing is None:
            store.delete("rules", rule_id, version=getattr(saved, "version", None),
                         actor=ctx.principal)
        raise ToolError("The rule could not be saved in staging.", code="not_saved",
                        hint="Tell a person; nothing was changed.")
    out = {"saved": True, "rule_id": rule_id, "status": STAGING,
           "replaced_staging_rule": existing is not None,
           "next": "A person with rules:promote reviews and activates the rule. "
                   "backtest_rule(rule_id=\"%s\") shows how often it would have fired."
                   % rule_id}  # type: Dict[str, Any]
    if report is not None:
        out["tests"] = {"passed": report["passed"], "failed": 0}
    else:
        out["tests"] = {"note": "The detection package is not installed, so the tests "
                                "were not run. A person must run them before promoting."}
    if asked and asked != STAGING:
        out["note"] = ("The text asked for status %s. Proposed rules are always saved as "
                       "staging." % asked)
    return out


def _group_text(group: Any) -> str:
    if not isinstance(group, dict) or not group:
        return "(all)"
    return ", ".join("%s=%s" % (name, group[name]) for name in sorted(group))


def _stored_exceptions(ctx: Any, rule_id: str) -> List[Dict[str, Any]]:
    """Every stored exception of the rule, so the backtest counts what the live rule
    would. The live evaluator reads them all (`trailgrep.detect.rulebook`), and so does
    this: a backtest that applied only some of them would report alerts the rule never
    raises. Only a store that has no such kind gives none; any other failure of the
    read stops the backtest, because a result without the exceptions is not the rule's."""
    from trailgrep.store.errors import UnknownKindError
    try:
        records = _store(ctx).list_all("rule_exceptions", {"rule_id": rule_id})
    except UnknownKindError:
        return []
    found = []
    for record in records:
        body = dict(record.body or {})
        body.setdefault("id", record.id)
        found.append(body)
    return found


def _backtest_rule(ctx: Any, args: Dict[str, Any]) -> Any:
    """The `trailgrep.detect.Rule` to backtest, from a stored rule or from text."""
    if bool(args.get("rule_id")) == bool(args.get("yaml")):
        raise ToolError("Give exactly one of rule_id and yaml.", code="invalid_request",
                        hint="rule_id for a stored rule, yaml for a draft.")
    if args.get("yaml"):
        rule, _ = _load_rule(args["yaml"])
        return rule
    record = _store(ctx).find("rules", args["rule_id"])
    if record is None:
        raise ToolError("There is no rule %s." % args["rule_id"], code="not_found",
                        hint="list_rules shows the ids that exist.")
    doc = dict(record.body or {})
    doc.setdefault("id", record.id)
    try:
        from trailgrep.detect import RuleError
        from trailgrep.detect.rules import validate_rule
    except Exception:  # noqa: BLE001
        return None
    try:
        return validate_rule(doc)
    except RuleError as err:
        raise ToolError("The stored rule %s is not valid: %s" % (record.id, err),
                        code="invalid_rule", problems=_problems(err),
                        hint="Tell a person; the rule needs fixing before it can be "
                             "backtested.")


@tool(
    "backtest_rule",
    title="Backtest a detection rule",
    description="""Replays a rule over past data and reports what it would have raised,
    with the same windows, grouping, exceptions and dedup as the live evaluator: alerts,
    repeats held back by dedup (`suppressed`), alerts per day, the groups that fired
    most and a few example detections. Give `rule_id` for a stored rule or `yaml` for a
    draft you have not proposed. Default range: the last 24 hours; at most 366 days. The
    events are read as you, so your role's data scope applies. Nothing is written: no
    detection, no alert, no delivery. Use it before propose_rule to check a new rule is
    quiet enough, and when tuning to compare a change against the current rule.
    Correlation rules are not supported; backtest their member rules, or use
    backtest_rules, which checks many rules at once and handles correlation rules.""",
    permission=("rules:read", "query:run"),
    input_schema={
        "properties": {
            "rule_id": {"type": "string", "minLength": 1, "maxLength": 128,
                        "description": "Id of a stored rule."},
            "yaml": {"type": "string", "minLength": 1,
                     "description": "Rule text, instead of rule_id."},
            "start": START, "end": END,
        },
    },
    examples=[{"rule_id": "aws.iam.backdoor-user-created", "start": "-7d"},
              {"yaml": "id: test.failed-console-logins\nname: Failed console sign-ins\n"
                       "severity: low\n"
                       "query: eventName=ConsoleLogin ecs.event.outcome=failure\n"
                       "window: 15m\n", "start": "-24h"}],
)
def backtest_rule(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    rule = _backtest_rule(ctx, args)
    try:
        from trailgrep.detect.backtesting import BacktestError, backtest
        from trailgrep.query import format_query
    except Exception:  # noqa: BLE001
        rule = None
    if rule is None:
        raise ToolError("Backtesting is not installed on this server.", code="not_available",
                        hint="Estimate the rule's noise with count_by over the rule's "
                             "filter instead.")
    if getattr(rule, "is_correlation", False):
        raise ToolError("Correlation rules cannot be backtested with this tool.",
                        code="unsupported", hint="Backtest each member rule instead.")
    start, end = ctx.times(args)
    assert start is not None and end is not None
    notes = []  # type: List[str]
    # Searches that returned fewer events than match, and the ones that were read on.
    cut, went_on = set(), set()  # type: Tuple[set, set]

    def run(query: Any, low: Any, high: Any, limit: Any, after: Any = None) -> Any:
        # `after`: the cursor of an earlier result of this search. With it a rule that is
        # run through the engine reads a window on that holds more events than the
        # server returns for one query, instead of evaluating it on the newest ones.
        text = query if isinstance(query, str) else format_query(query)
        result = ctx.query(text, int(low), int(high), limit=int(limit), after=after)
        meta = result.meta or {}
        if meta.get("partial") and _SCAN_NOTE not in notes:
            notes.append(_SCAN_NOTE)
        matched = meta.get("matched")
        shown = len(result.events or [])
        # Fewer events than were asked for, and more match: the server says so (`more`),
        # or its count does. The count alone is not enough: under a filter that is
        # checked event by event it is the number read, which is never above `shown`.
        behind = bool(meta.get("more")) or (isinstance(matched, int) and matched > shown)
        if after is not None:
            went_on.add((text, int(low), int(high)))
        elif not getattr(result, "is_table", False) and shown < int(limit) and behind \
                and not meta.get("partial"):
            cut.add((text, int(low), int(high)))
        return result

    try:
        report = backtest(rule, None, float(start), float(end), run=run,
                          exceptions=_stored_exceptions(ctx, rule.id),
                          max_events=BACKTEST_EVENTS, max_returned=3)
    except BacktestError as err:
        raise ToolError(str(err), code="invalid_request",
                        hint="Shorten the range with start and end.")
    # A search that returned fewer events than match and was not read on left events
    # unseen. One that was read on is a window: the report says when it is not whole.
    if cut - went_on:
        notes.append(_ROWS_NOTE)
    days = max((end - start) / 86400.0, 1.0 / 24)
    fired = [[item["day"], item["alerts"], item["suppressed"]] for item in report["days"]
             if item["alerts"] or item["suppressed"]]
    out = {
        "rule_id": report["rule_id"],
        "range": {"start": iso(start), "end": iso(end)},
        "window": report["window"], "every": report["every"],
        # how often the rule was evaluated in this run: the report's own figure, which
        # is the rule's `every` unless the backtest was asked for another step
        "step": report["step"], "dedup": report["dedup"],
        "method": report["mode"],
        "evaluations": report["evaluations"],
        "alerts": report["alerts"],
        "suppressed": report["suppressed"],
        "alerts_per_day": round(report["alerts"] / days, 2),
        "days": fired[-31:],
        "groups": report["group_count"],
        "top_groups": [[clip(_group_text(item["group"]), 120), item["alerts"],
                        item["suppressed"]] for item in report["groups"][:10]],
        "examples": [{"title": clip(item.get("title") or "", 160),
                      "window_end": item.get("window_end"), "count": item.get("count"),
                      "group": _group_text(item.get("group"))}
                     for item in report["detections"][:3]],
        "note": "Nothing was written. `days` and `top_groups` list [name, alerts, "
                "suppressed]; days without a detection are left out.",
    }  # type: Dict[str, Any]
    if len(fired) > len(out["days"]):
        # The days listed are the last ones that fired, not every day of the range.
        out["days_not_listed"] = len(fired) - len(out["days"])
        out["note"] += (" `days` lists the last %d days with a detection; "
                        "`days_not_listed` earlier ones are left out, and `alerts` and "
                        "`suppressed` count them too." % len(out["days"]))
    if report.get("events_read") is not None:
        out["events_read"] = report["events_read"]
    warnings = list(report.get("warnings") or []) + notes
    if warnings:
        out["warnings"] = warnings
    if report.get("approximate") or report.get("partial") or notes:
        out["approximate"] = True
    # The report's own marks of a result made from part of the range, beside the
    # warnings that explain them: the counts are then lower bounds.
    if report.get("partial") or notes:
        out["partial"] = True
    if report.get("lower_bound") or notes:
        out["lower_bound"] = True
    if report.get("complete_from"):
        out["complete_from"] = report["complete_from"]
    return out


BACKTEST_EVENTS = 20000
_SCAN_NOTE = ("A read hit the scan limit, so some events were not seen; the counts are a "
              "lower bound. Shorten the range.")
_ROWS_NOTE = ("The server returned fewer events than match (your role's row limit), so "
              "the earliest part of the range is incomplete. Shorten the range.")
backtest_rule.lists = ("days", "top_groups", "examples")  # type: ignore[attr-defined]
backtest_rule.more = "Shorten the range with start and end."  # type: ignore[attr-defined]
