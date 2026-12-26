"""The in-process backend: the tool-use loop on the Messages API.

    runner = MessagesRunner(client, mcp_server, config)
    outcome = runner.run(request, system, task, schema)

`client` is an `anthropic.Anthropic` client, or anything with the same
`messages.create` and `beta.messages.create` methods; tests pass a scripted fake. The
loop is the manual one, because every tool call has to pass the guardrails:

- only read-only tools the caller's role allows are offered, and a call to any other
  name is answered with an error and never run;
- arguments are validated and the tool is run by `McpServer.call_tool`, as the caller,
  so it is authorised and audited like any MCP call (`source` is `agent`);
- the result is redacted, wrapped as data and only then added to the conversation,
  which is append-only: nothing already sent is edited later;
- tools run only when the response stopped for `tool_use`. Any other stop ends the run
  without running the calls it may contain.
"""

import json
import time
from typing import Any, Callable, Dict, List, Optional

from trailgrep.mcp import schema as jsonschema
from trailgrep.mcp.registry import get_tool

from .config import INSTALL_HINT, AgentConfig
from .guard import Budget, Vault, compact, instruction_in, new_nonce, summarize, wrap
from .prompts import tool_definitions

__all__ = ["Backend", "MessagesRunner", "Outcome", "AgentUnavailable", "default_client",
           "analyst_tools", "FALLBACK_BETA"]

FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOOL_CALLS_PER_TURN = 8


class AgentUnavailable(Exception):
    """The analyst cannot run: not configured, or the SDK is missing."""


class Outcome(object):
    """What one run produced, whichever backend ran it."""

    def __init__(self) -> None:
        self.output = None  # type: Optional[Dict[str, Any]]
        #: completed, step_limit, token_limit, time_limit, refusal, max_tokens,
        #: schema_failed, invalid_output or error
        self.stopped = "error"
        self.error = None  # type: Optional[str]
        self.tool_calls = []  # type: List[Dict[str, Any]]
        self.warnings = []  # type: List[str]
        self.usage = {}  # type: Dict[str, Any]
        self.model = None  # type: Optional[str]
        self.backend = "messages"
        self.session_id = None  # type: Optional[str]
        self.redactions = 0


class Backend(object):
    """The one interface both backends implement."""

    name = "backend"

    def run(self, request: Any, system: str, task: str, schema: Dict[str, Any]) -> Outcome:
        raise NotImplementedError


def default_client(config: AgentConfig) -> Any:
    """The SDK client, imported only now. Credentials are found by the SDK."""
    try:
        import anthropic
    except ImportError:
        raise AgentUnavailable(INSTALL_HINT)
    return anthropic.Anthropic().with_options(timeout=float(config.max_seconds), max_retries=2)


def analyst_tools(server: Any, request: Any) -> List[Any]:
    """The tools the analyst may use: read-only ones the caller's role allows."""
    return [tool for tool in server.visible_tools(request) if tool.read_only]


def _get(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def final_json(content: Any) -> Optional[Any]:
    """The JSON value in the last text block of a response, or None."""
    for block in reversed(list(content or [])):
        if _get(block, "type") == "text":
            try:
                return json.loads(_get(block, "text") or "")
            except ValueError:
                return None
    return None


class MessagesRunner(Backend):
    name = "messages"

    def __init__(self, client: Any, server: Any, config: AgentConfig,
                 clock: Optional[Callable[[], float]] = None):
        self.client = client
        self.server = server
        self.config = config
        self.clock = clock or time.monotonic

    def _create(self, system: str, tools: List[Dict[str, Any]], messages: List[Dict[str, Any]],
                schema: Dict[str, Any]) -> Any:
        params = {
            "model": self.config.model,
            "max_tokens": self.config.max_output_tokens,
            "system": system,
            "tools": tools,
            "messages": messages,
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self.config.effort,
                              "format": {"type": "json_schema", "schema": schema}},
        }  # type: Dict[str, Any]
        if self.config.fallbacks:
            return self.client.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default",
                                                    **params)
        return self.client.messages.create(**params)

    def run(self, request: Any, system: str, task: str, schema: Dict[str, Any]) -> Outcome:
        outcome = Outcome()
        outcome.backend = self.name
        outcome.model = self.config.model
        vault = Vault()
        nonce = new_nonce()
        budget = Budget(self.config.max_steps, self.config.max_tokens, self.config.max_seconds,
                        self.clock)
        allowed = {tool.name: tool for tool in analyst_tools(self.server, request)}
        tools = tool_definitions(list(allowed.values()))
        messages = [{"role": "user", "content": vault.redact(task)}]  # type: List[Dict[str, Any]]
        schema_retries = 0
        while True:
            reason = budget.exceeded()
            if reason is not None:
                outcome.stopped = reason
                break
            budget.steps += 1
            try:
                response = self._create(system, tools, messages, schema)
            except AgentUnavailable:
                raise
            except Exception as err:  # noqa: BLE001 - the SDK's typed errors, network faults
                outcome.stopped = "error"
                outcome.error = "%s: %s" % (type(err).__name__, " ".join(str(err).split())[:300])
                break
            budget.add_usage(_get(response, "usage"))
            outcome.model = _get(response, "model") or outcome.model
            stop = _get(response, "stop_reason")
            content = _get(response, "content") or []
            if stop == "end_turn":
                value = final_json(content)
                if isinstance(value, dict) and not jsonschema.validate(value, schema):
                    outcome.output = value
                    outcome.stopped = "completed"
                else:
                    outcome.stopped = "invalid_output"
                break
            if stop == "pause_turn":
                messages.append({"role": "assistant", "content": content})
                continue
            if stop == "tool_use":
                messages.append({"role": "assistant", "content": content})
                results = []
                for block in content:
                    if _get(block, "type") == "tool_use":
                        results.append(self._tool_result(block, request, allowed, vault, nonce,
                                                         outcome, len(results)))
                messages.append({"role": "user", "content": results})
                continue
            if stop == "schema_enforcement_failed" and schema_retries < 1:
                schema_retries += 1  # discard the response, run none of its calls, resend
                continue
            outcome.stopped = {"refusal": "refusal", "max_tokens": "max_tokens",
                               "schema_enforcement_failed": "schema_failed"}.get(
                                   stop, "error")
            if outcome.stopped == "error":
                outcome.error = "the model stopped with %r" % (stop,)
            break
        outcome.usage = budget.usage()
        outcome.redactions = len(vault)
        return outcome

    def _tool_result(self, block: Any, request: Any, allowed: Dict[str, Any], vault: Vault,
                     nonce: str, outcome: Outcome, position: int) -> Dict[str, Any]:
        """Run one tool call and return its `tool_result` block. Never raises."""
        number = len(outcome.tool_calls) + 1
        name = str(_get(block, "name") or "")
        sent = _get(block, "input")
        record = {"n": number, "tool": name, "arguments": {}, "queries": [],
                  "is_error": True, "summary": ""}  # type: Dict[str, Any]
        outcome.tool_calls.append(record)
        tool = allowed.get(name)
        if position >= MAX_TOOL_CALLS_PER_TURN:
            payload = {"error": "Too many tool calls in one turn (the limit is %d). This "
                                "call was not run." % MAX_TOOL_CALLS_PER_TURN,
                       "code": "too_many_calls", "hint": "Call it again in the next turn."}
            failed = True
        elif tool is None:
            exists = get_tool(name) is not None
            payload = {"error": "The analyst cannot use the tool %s%s. It was not run."
                                % (name[:80], " because it changes data" if exists and
                                   not get_tool(name).read_only else ""),
                       "code": "tool_not_available",
                       "hint": "Use only these tools: %s." % ", ".join(sorted(allowed))}
            failed = True
            record["refused"] = True
        elif not isinstance(sent, dict):
            payload = {"error": "The tool input must be an object.", "code": "invalid_arguments",
                       "hint": "Send the arguments as a JSON object."}
            failed = True
        else:
            arguments = vault.restore(sent)
            record["arguments"] = arguments
            try:
                payload, failed = self.server.call_tool(tool, arguments, request,
                                                        source="agent", record=record)
            except Exception as err:  # noqa: BLE001 - a server fault must not end the run
                payload = {"error": "The tool failed on the server (%s). It is not your "
                                    "input." % type(err).__name__, "code": "internal",
                           "hint": "Try a different tool or a narrower query."}
                failed = True
        text = compact(payload)
        found = instruction_in(text)
        if found is not None:
            warning = ("A tool result (call %d, %s) contains text that reads like an "
                       "instruction to an AI: \"%s\". It was passed to the model as data only."
                       % (number, name, found))
            record["instruction_like_text"] = found
            outcome.warnings.append(warning)
        record["is_error"] = bool(failed)
        record["queries"] = [dict(query) for query in record.get("queries") or []][:10]
        record["summary"] = summarize(payload)
        result = {"type": "tool_result", "tool_use_id": _get(block, "id"),
                  "content": wrap(nonce, number, name, vault.redact(text))}  # type: Dict[str, Any]
        if failed:
            result["is_error"] = True
        return result
