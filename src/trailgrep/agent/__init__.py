"""The AI analyst: triage an alert, or answer a question, with the MCP tools.

    service = app.service("agent")
    service.status()                         # configured or not, and why
    run = service.triage(request, alert_id)  # verdict, confidence, evidence, timeline
    run = service.ask(request, "Who created access keys yesterday?")

Two backends sit behind the one interface (`trailgrep.agent.runner.Backend`):

- `messages` (`runner.py`): the tool-use loop runs in this process against the Messages
  API. Tools are called in-process through `trailgrep.mcp.McpServer.call_tool`, as the user
  who asked, so each call is authorised with that user's role and audited.
- `managed` (`managed.py`): a hosted managed agent connects to this server's `/mcp`
  endpoint with its own API key. The recipe for it is in `recipe/`.

Nothing here runs unless an API credential is configured, and the model SDK
(`anthropic`) is imported only when a run starts. Without either, the rest of the
product works and `status()` says what is missing.

Guardrails (`guard.py`): every tool result is wrapped as untrusted data, values that
look like credentials are replaced before text leaves the server, each run has a cap on
model calls, tokens and wall time, the analyst gets read-only tools, and the only thing
it writes is one note on the alert. It never changes an alert's status.
"""

__all__ = ["AgentConfig", "AgentService", "AgentUnavailable", "VERDICTS"]

VERDICTS = ("likely_true_positive", "likely_benign", "needs_review")


def __getattr__(name):
    if name == "AgentConfig":
        from .config import AgentConfig
        return AgentConfig
    if name in ("AgentService", "AgentUnavailable"):
        from . import service
        return getattr(service, name)
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
