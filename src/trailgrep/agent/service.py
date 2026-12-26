"""The `agent` service: triage an alert, answer a question, list runs.

    service = app.service("agent")
    service.status()
    service.triage(request, "alr_...")
    service.ask(request, "Which users signed in from a new address today?")

What a run may do is decided here, not by the model:

- no run starts unless the analyst is configured (`AgentConfig.reason()` is None);
- the only write is one note on the alert, made by this module after the run. The note
  can never change the alert's status: the status is read before and checked after;
- the evidence list is built from the tool calls the server recorded, with the queries
  as they were run, so a person can re-run each one. What the model says a tool
  returned is not trusted;
- a `likely_benign` verdict over data that contained text aimed at an AI reader is
  changed to `needs_review`;
- every run is written to the run store and to the audit log with its prompt, its tool
  calls and its token counts.
"""

import time
from typing import Any, Callable, Dict, List, Mapping, Optional

from trailgrep.api import ApiError

from . import VERDICTS
from .config import AgentConfig
from .guard import scrub
from .prompts import ASK_SCHEMA, SYSTEM_ASK, SYSTEM_TRIAGE, TRIAGE_SCHEMA, ask_task, triage_task
from .runner import AgentUnavailable, Backend, Outcome, default_client
from .runs import MemoryRuns, RunStore

__all__ = ["NAME", "create", "AgentService", "AgentUnavailable", "note_text", "AUTHOR"]

NAME = "agent"
AUTHOR = "AI analyst"
PERMISSION = "agents:use"
MAX_QUESTION_CHARS = 4000
MAX_NOTE_CHARS = 6000
_STOPPED = {
    "step_limit": "The analyst reached its limit on model calls before it finished.",
    "token_limit": "The analyst reached its token limit before it finished.",
    "time_limit": "The analyst ran out of time before it finished.",
    "refusal": "The model declined to continue this investigation.",
    "max_tokens": "The model's answer was cut off before it finished.",
    "schema_failed": "The model did not return an answer in the required format.",
    "invalid_output": "The model's answer was not in the required format.",
    "error": "The run failed before the analyst reached a conclusion.",
}


def create(app: Any) -> "AgentService":
    return AgentService(app)


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _owner(principal: Any) -> str:
    return str(getattr(principal, "user_id", None) or getattr(principal, "id", None)
               or "unknown")


class AgentService(object):
    def __init__(self, app: Any, environ: Optional[Mapping[str, str]] = None,
                 client_factory: Optional[Callable[[AgentConfig], Any]] = None,
                 sdk_present: Optional[bool] = None,
                 clock: Optional[Callable[[], float]] = None):
        self.app = app
        self._environ = environ
        self._client_factory = client_factory
        #: An injected client stands in for the SDK, so the SDK need not be installed.
        self._sdk_present = True if (client_factory is not None and sdk_present is None) \
            else sdk_present
        self._clock = clock
        store = getattr(app, "store", None)
        self.runs_store = RunStore(store) if store is not None else MemoryRuns()

    # -- configuration ----------------------------------------------------------------

    def config(self) -> AgentConfig:
        return AgentConfig.from_env(self._environ, sdk_present=self._sdk_present)

    def status(self) -> Dict[str, Any]:
        return self.config().status()

    def _require(self) -> AgentConfig:
        config = self.config()
        reason = config.reason()
        if reason is not None:
            raise ApiError(503, "agent_not_configured", reason)
        return config

    def _backend(self, config: AgentConfig) -> Backend:
        try:
            client = (self._client_factory or default_client)(config)
        except AgentUnavailable as err:
            raise ApiError(503, "agent_not_configured", str(err))
        if config.backend == "managed":
            from .managed import ManagedRunner
            return ManagedRunner(client, config, clock=self._clock)
        from trailgrep.mcp.service import get as mcp_server
        from .runner import MessagesRunner
        return MessagesRunner(client, mcp_server(self.app), config, clock=self._clock)

    # -- runs -------------------------------------------------------------------------

    def triage(self, request: Any, alert_id: str) -> Dict[str, Any]:
        """Triage one alert and write the result as a note on it."""
        config = self._require()
        self._need(request, "alerts:read")
        store = self.app.store
        alert = store.find("alerts", alert_id)
        if alert is not None:
            from trailgrep.server.visibility import Visibility
            if Visibility.of(request).alert(dict(alert.body, id=alert.id)) is None:
                alert = None                  # outside the caller's data scope
        if alert is None:
            raise ApiError.not_found("There is no alert with the id %s." % alert_id)
        task = triage_task(alert.id)
        started = self.app.now()
        outcome = self._backend(config).run(request, SYSTEM_TRIAGE, task, TRIAGE_SCHEMA)
        result = self._result("triage", outcome)
        run = self._record(request, "triage", alert.id, task, outcome, result, started)
        note_id = self._write_note(request, alert.id, run)
        if note_id:
            run["note_id"] = note_id
        return run

    def ask(self, request: Any, question: Any, start: Any = None, end: Any = None
            ) -> Dict[str, Any]:
        """Answer a free-form question with evidence. Writes nothing but the run."""
        if not isinstance(question, str) or not question.strip():
            raise ApiError.bad_request("Send the question as `question`.", field="question")
        if len(question) > MAX_QUESTION_CHARS:
            raise ApiError.bad_request("The question may be at most %d characters."
                                       % MAX_QUESTION_CHARS, field="question")
        config = self._require()
        self._need(request, "query:run")
        task = ask_task(question, start, end)
        started = self.app.now()
        outcome = self._backend(config).run(request, SYSTEM_ASK, task, ASK_SCHEMA)
        result = self._result("ask", outcome)
        return self._record(request, "ask", None, task, outcome, result, started)

    def runs(self, request: Any, kind: Optional[str] = None, target: Optional[str] = None,
             limit: int = 50, cursor: Optional[str] = None) -> Dict[str, Any]:
        """The caller's runs, newest first; every run for a caller with `audit:read`.

        Answers as every list does: `{"items": [...], "next": cursor or None}`. Send
        `next` back as `cursor` for the following page."""
        owner = None if self._sees_all(request) else _owner(request.principal)
        items, following = self.runs_store.list(owner=owner, kind=kind, target=target,
                                                limit=max(1, min(int(limit), 200)),
                                                cursor=cursor)
        return {"items": [self._brief(item) for item in items], "next": following}

    def run(self, request: Any, run_id: str) -> Dict[str, Any]:
        found = self.runs_store.get(run_id)
        if found is None or not (self._sees_all(request)
                                 or found.get("owner") == _owner(request.principal)):
            raise ApiError.not_found("There is no run with the id %s." % run_id)
        return found

    # -- helpers ----------------------------------------------------------------------

    def _need(self, request: Any, permission: str) -> None:
        access = getattr(request, "access", None)
        if access is None or not access.allowed(permission):
            raise ApiError.forbidden("Your role does not allow this. It needs the "
                                     "permission %s." % permission, needs=[permission])

    def _sees_all(self, request: Any) -> bool:
        access = getattr(request, "access", None)
        return access is not None and bool(access.allowed("audit:read"))

    @staticmethod
    def _brief(run: Dict[str, Any]) -> Dict[str, Any]:
        result = run.get("result") or {}
        out = {key: run.get(key) for key in ("id", "kind", "target", "status",
                                             "stopped_reason", "backend", "model",
                                             "started_at", "finished_at", "requested_by",
                                             "usage")}
        for key in ("verdict", "confidence"):
            if key in result:
                out[key] = result[key]
        out["tool_calls"] = len(run.get("tool_calls") or [])
        return out

    def _result(self, kind: str, outcome: Outcome) -> Dict[str, Any]:
        """The run's result: the model's structured answer where there is one, the
        evidence list from the recorded tool calls, and the guardrail decisions."""
        output = outcome.output or {}
        calls = outcome.tool_calls
        warnings = list(outcome.warnings)
        cited = set()
        findings = []
        for item in output.get("findings") or []:
            numbers = [number for number in item.get("tool_calls") or []
                       if isinstance(number, int) and 1 <= number <= len(calls)]
            cited.update(numbers)
            findings.append({"finding": item.get("finding"), "tool_calls": numbers})
        evidence = []
        for call in calls:
            if call.get("refused"):
                warnings.append("The model tried to call %s, which the analyst may not use. "
                                "The call was not run." % call.get("tool"))
                continue
            evidence.append({"n": call["n"], "tool": call["tool"],
                             "arguments": call.get("arguments") or {},
                             "queries": call.get("queries") or [],
                             "result": call.get("summary") or "",
                             "error": bool(call.get("is_error")),
                             "cited": call["n"] in cited})
        result = {"findings": findings, "evidence": evidence,
                  "next_steps": list(output.get("next_steps") or [])}  # type: Dict[str, Any]
        stopped = outcome.stopped
        if kind == "ask":
            result["answer"] = output.get("answer") if output else _STOPPED.get(
                stopped, _STOPPED["error"])
            result["confidence"] = output.get("confidence", "low")
        else:
            verdict = output.get("verdict") if output else "needs_review"
            if verdict not in VERDICTS:
                verdict = "needs_review"
            result["confidence"] = output.get("confidence", "low")
            result["summary"] = output.get("summary") if output else _STOPPED.get(
                stopped, _STOPPED["error"])
            result["timeline"] = list(output.get("timeline") or [])
            steered = any(call.get("instruction_like_text") for call in calls)
            if steered and verdict == "likely_benign":
                result["model_verdict"] = verdict
                verdict = "needs_review"
                warnings.append("The model's verdict was likely_benign, but the evidence "
                                "contains text aimed at an AI reader. The verdict was changed "
                                "to needs_review so that a person looks at it.")
            result["verdict"] = verdict
            if not output and not result["next_steps"]:
                result["next_steps"] = ["Triage this alert by hand. The evidence gathered "
                                        "before the run stopped is listed."]
        if outcome.error:
            warnings.append("Run error: %s" % outcome.error)
        result["warnings"] = warnings
        return result

    def _record(self, request: Any, kind: str, target: Optional[str], task: str,
                outcome: Outcome, result: Dict[str, Any], started: float) -> Dict[str, Any]:
        """Save the run and write its audit entry. Returns the run as the API shows it."""
        principal = request.principal
        finished = self.app.now()
        body = {
            "kind": kind, "target": target,
            "status": "completed" if outcome.stopped == "completed" else "stopped",
            "stopped_reason": outcome.stopped,
            "backend": outcome.backend, "model": outcome.model,
            "started_at": _iso(started), "finished_at": _iso(finished),
            "owner": _owner(principal),
            "requested_by": getattr(principal, "username", None) or _owner(principal),
            "prompt": {"system": kind, "task": scrub(task)},
            "tool_calls": outcome.tool_calls[:200],
            "usage": dict(outcome.usage, redactions=outcome.redactions),
            "result": result,
        }  # type: Dict[str, Any]
        if outcome.session_id:
            from .managed import TRACE_URL
            body["session_id"] = outcome.session_id
            body["trace_url"] = TRACE_URL % outcome.session_id
        run_id = self.runs_store.save(body, actor=principal)
        usage = outcome.usage or {}
        detail = {
            "run_id": run_id, "backend": outcome.backend, "model": outcome.model,
            "prompt": scrub(task)[:1000],
            "tool_calls": [{"n": call.get("n"), "tool": call.get("tool"),
                            "arguments": call.get("arguments"),
                            "queries": call.get("queries"), "is_error": call.get("is_error")}
                           for call in outcome.tool_calls[:50]],
            "tokens": {"input": usage.get("input_tokens", 0),
                       "output": usage.get("output_tokens", 0),
                       "total": usage.get("total_tokens", 0)},
            "model_calls": usage.get("model_calls", 0),
            "stopped_reason": outcome.stopped,
        }
        if "verdict" in result:
            detail["verdict"] = result["verdict"]
        try:
            self.app.audit(request, "agent.%s" % kind, target, detail,
                           "success" if outcome.stopped == "completed" else "failure")
            self.app.record_usage("agent_runs", 1, actor=_owner(principal), source="agent",
                                  kind=kind)
            self.app.record_usage("agent_tokens", int(usage.get("total_tokens", 0)),
                                  actor=_owner(principal), source="agent", kind=kind)
        except Exception as err:  # noqa: BLE001 - recording must not lose the run
            self.app.log("agent: could not audit run %s: %s" % (run_id, err))
        return dict(body, id=run_id)

    def _write_note(self, request: Any, alert_id: str, run: Dict[str, Any]
                    ) -> Optional[str]:
        """Append the triage note to the alert. Nothing else on the alert is touched:
        not its status, its assignee, its resolution or its case."""
        text = scrub(note_text(run))[:MAX_NOTE_CHARS]
        author = "%s (asked by %s)" % (AUTHOR, run.get("requested_by"))
        made = {}  # type: Dict[str, Any]

        def change(body: Dict[str, Any]) -> None:
            notes = list(body.get("notes") or [])
            note = {"id": "n%d" % (len(notes) + 1), "author": author, "text": text,
                    "time": _iso(self.app.now()), "source": "agent", "run_id": run["id"]}
            notes.append(note)
            body["notes"] = notes
            made.update(note)

        try:
            self.app.store.mutate("alerts", alert_id, change, actor=request.principal)
        except Exception as err:  # noqa: BLE001 - the run is kept even if the note is not
            self.app.log("agent: could not write the note on %s: %s" % (alert_id, err))
            run.setdefault("result", {}).setdefault("warnings", []).append(
                "The note could not be written on the alert.")
            return None
        return made.get("id")


def note_text(run: Dict[str, Any]) -> str:
    """The triage result as the note a person reads on the alert."""
    result = run.get("result") or {}
    lines = ["AI analyst triage: %s (confidence %s)" % (result.get("verdict"),
                                                        result.get("confidence")),
             "", str(result.get("summary") or "")]
    if result.get("findings"):
        lines += ["", "Findings:"]
        for item in result["findings"]:
            cites = ", ".join(str(number) for number in item.get("tool_calls") or [])
            lines.append("- %s%s" % (item.get("finding"), " [evidence %s]" % cites
                                     if cites else ""))
    if result.get("evidence"):
        lines += ["", "Evidence (each line can be run again):"]
        for item in result["evidence"]:
            queries = item.get("queries") or []
            if queries:
                for query in queries[:3]:
                    lines.append("%d. %s: %s (start %s, end %s) -> %s" % (
                        item["n"], item["tool"], query.get("query"), query.get("start"),
                        query.get("end"), item.get("result")))
            else:
                lines.append("%d. %s %s -> %s" % (item["n"], item["tool"],
                                                  item.get("arguments") or "",
                                                  item.get("result")))
    if result.get("timeline"):
        lines += ["", "Timeline:"]
        lines += ["- %s  %s" % (item.get("time"), item.get("event"))
                  for item in result["timeline"]]
    if result.get("next_steps"):
        lines += ["", "Suggested next steps:"]
        lines += ["- %s" % step for step in result["next_steps"]]
    if result.get("warnings"):
        lines += ["", "Warnings:"]
        lines += ["- %s" % warning for warning in result["warnings"]]
    lines += ["", "Written by the AI analyst (run %s, %s). It did not change this alert's "
                  "status or take any action. Check the evidence before you act."
              % (run.get("id"), run.get("model"))]
    return "\n".join(lines)
