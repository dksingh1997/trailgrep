"""The hosted backend: a managed agent that connects to this server's MCP endpoint.

    runner = ManagedRunner(client, config)
    outcome = runner.run(request, system, task, schema)

The agent, its environment and the vault that holds the MCP API key are created once
from the files in `recipe/` (see docs/site/ai/ai-analyst.md). A run starts one session,
sends the task and reads the session's events until the agent is idle.

How this differs from the in-process backend, and why it matters:

- The agent loop and the container its tools run in are hosted by Anthropic, not by
  this server. The session's history is kept there until it is deleted.
- The agent calls the tools over HTTP on `/mcp` with the API key stored in the vault.
  Tool calls are therefore authorised and audited as that key (give it the role
  `agent`), not as the user who asked for the run.
- The system prompt is the agent definition's; `system` here is not sent.
- Tool results travel from this server to the agent directly, so the reversible
  redaction of the in-process backend does not apply. The role of the vault's key is
  the control: mask the fields the agent must not see.

A tool call the agent definition marks `always_ask` is denied, because nobody is
watching an automatic run.
"""

import json
import re
import time
from typing import Any, Callable, Dict, List, Optional

from trailgrep.mcp import schema as jsonschema

from .config import AgentConfig
from .guard import Budget, instruction_in, scrub, summarize
from .prompts import MANAGED_SUFFIX
from .runner import Backend, Outcome, _get

__all__ = ["ManagedRunner", "last_json", "TRACE_URL"]

TRACE_URL = "https://platform.claude.com/workspaces/default/agents/sessions/%s"
_FENCED = re.compile(r"```(?:json)?\s*\n(.*?)```", re.DOTALL)


def last_json(text: str) -> Optional[Any]:
    """The JSON object the agent finished with: the last fenced block that parses, or
    the whole text when it is JSON."""
    for block in reversed(_FENCED.findall(text or "")):
        try:
            return json.loads(block)
        except ValueError:
            continue
    try:
        return json.loads((text or "").strip())
    except ValueError:
        return None


class ManagedRunner(Backend):
    name = "managed"

    def __init__(self, client: Any, config: AgentConfig,
                 clock: Optional[Callable[[], float]] = None):
        self.client = client
        self.config = config
        self.clock = clock or time.monotonic

    def _session(self, title: str) -> Any:
        params = {
            "agent": self.config.agent_id,
            "environment_id": self.config.environment_id,
            "vault_ids": [self.config.vault_id],
            "budget": {"type": "limit",
                       "max_list_cost": {"amount": str(int(self.config.budget_cents)),
                                         "currency": "USD"}},
            "title": title,
        }  # type: Dict[str, Any]
        if not self.config.async_tools:
            return self.client.beta.sessions.create(**params)
        try:
            return self.client.beta.sessions.create(async_tools={"type": "enabled"}, **params)
        except Exception as err:  # noqa: BLE001 - only one refusal is retried
            if "async_tools_unsupported" not in str(err):
                raise
            return self.client.beta.sessions.create(**params)

    def run(self, request: Any, system: str, task: str, schema: Dict[str, Any]) -> Outcome:
        outcome = Outcome()
        outcome.backend = self.name
        outcome.model = self.config.model
        budget = Budget(self.config.max_steps, self.config.max_tokens, self.config.max_seconds,
                        self.clock)
        text = scrub(task) + MANAGED_SUFFIX % ", ".join(schema["required"])
        messages = []  # type: List[str]
        calls = {}  # type: Dict[str, Dict[str, Any]]
        try:
            session = self._session("Trailgrep analyst: %s" % task[:60])
            outcome.session_id = _get(session, "id")
            with self.client.beta.sessions.events.stream(session_id=outcome.session_id) as stream:
                self.client.beta.sessions.events.send(
                    session_id=outcome.session_id,
                    events=[{"type": "user.message",
                             "content": [{"type": "text", "text": text}]}])
                outcome.stopped = self._read(stream, outcome, budget, messages, calls)
        except Exception as err:  # noqa: BLE001 - the SDK's typed errors, network faults
            outcome.stopped = "error"
            outcome.error = "%s: %s" % (type(err).__name__, " ".join(str(err).split())[:300])
        if outcome.stopped == "completed":
            value = last_json(messages[-1] if messages else "")
            if isinstance(value, dict) and not jsonschema.validate(value, schema):
                outcome.output = value
            else:
                outcome.stopped = "invalid_output"
        outcome.usage = budget.usage()
        return outcome

    def _read(self, stream: Any, outcome: Outcome, budget: Budget, messages: List[str],
              calls: Dict[str, Dict[str, Any]]) -> str:
        """Read events until the turn ends. Returns why it ended."""
        for event in stream:
            kind = _get(event, "type")
            if kind == "agent.message":
                parts = [_get(block, "text") or "" for block in _get(event, "content") or []
                         if _get(block, "type") == "text"]
                if parts:
                    messages.append("".join(parts))
            elif kind == "agent.mcp_tool_use":
                record = {"n": len(outcome.tool_calls) + 1, "tool": _get(event, "name"),
                          "arguments": _get(event, "input") or {}, "queries": [],
                          "is_error": False, "summary": ""}
                outcome.tool_calls.append(record)
                calls[str(_get(event, "id"))] = record
                if _get(event, "evaluated_permission") == "ask":
                    record["refused"] = True
                    record["is_error"] = True
                    self.client.beta.sessions.events.send(
                        session_id=outcome.session_id,
                        events=[{"type": "user.tool_confirmation",
                                 "tool_use_id": _get(event, "id"), "result": "deny"}])
            elif kind == "agent.mcp_tool_result":
                record = calls.get(str(_get(event, "mcp_tool_use_id")))
                shown = " ".join(str(_get(block, "text") or "")
                                 for block in _get(event, "content") or [])
                if record is not None:
                    record["is_error"] = bool(_get(event, "is_error"))
                    try:
                        record["summary"] = summarize(json.loads(shown))
                    except ValueError:
                        record["summary"] = shown[:300]
                found = instruction_in(shown)
                if found is not None:
                    if record is not None:
                        record["instruction_like_text"] = found
                    outcome.warnings.append(
                        "A tool result contains text that reads like an instruction to an "
                        "AI: \"%s\"." % found)
            elif kind == "span.model_request_end":
                budget.steps += 1
                budget.add_usage(_get(event, "model_usage"))
            elif kind == "session.status_idle":
                reason = _get(_get(event, "stop_reason"), "type")
                if reason == "requires_action":
                    continue
                if reason == "budget_reached":
                    return "token_limit"
                if reason == "retries_exhausted":
                    outcome.error = outcome.error or "the session gave up after retrying"
                    return "error"
                outcome.error = None  # an error the session recovered from
                return "completed"
            elif kind == "session.status_terminated":
                outcome.error = outcome.error or "the session was terminated"
                return "error"
            elif kind == "session.error":
                # Not the end: the session may retry. What ends the run is the idle or
                # terminated event that follows, or the wall-time cap.
                detail = _get(_get(event, "error"), "message") or _get(event, "message")
                outcome.error = "the session reported an error%s" % (
                    ": %s" % " ".join(str(detail).split())[:200] if detail else "")
            if budget.elapsed() >= budget.max_seconds:
                return "time_limit"
        outcome.error = outcome.error or "the event stream ended before the agent finished"
        return "error"
