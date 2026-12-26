"""Start one session of the hosted Trailgrep analyst by hand and print its result.

    python3 start_session.py triage alr_01JFZ3M0Q8R6Y5T4W3V2U1S0PA
    python3 start_session.py ask "Which users created access keys in the last day?"

It needs the ids that `ant apply` printed and a credential the SDK can find:

    export TRAILGREP_AGENT_ID=agent_...
    export TRAILGREP_AGENT_ENVIRONMENT_ID=env_...
    export TRAILGREP_AGENT_VAULT_ID=vlt_...
    ant auth login          # or set ANTHROPIC_API_KEY

The server does the same thing for `POST /v1/agent/triage/{alert_id}` when
TRAILGREP_AGENT_BACKEND=managed; this script is for trying the recipe before you switch
the server over. It starts a session, sends the task and reads events until the agent
is idle. The session is kept on the hosting side until you delete it; the script prints
its id and the page where you can read it.

Async tools are on by default, so a slow tool call does not block the session. They can
add cost past the session budget before the cap pauses the session. Turn them off with
TRAILGREP_AGENT_ASYNC_TOOLS=off. The budget is TRAILGREP_AGENT_BUDGET_CENTS (default 200,
which is 2.00 US dollars).
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(HERE))))


def main(argv=None, client=None, out=None, environ=None):
    from trailgrep.agent.config import INSTALL_HINT, AgentConfig
    from trailgrep.agent.managed import TRACE_URL, ManagedRunner
    from trailgrep.agent.prompts import ASK_SCHEMA, TRIAGE_SCHEMA, ask_task, triage_task

    args = list(sys.argv[1:] if argv is None else argv)
    out = out or sys.stdout
    if len(args) != 2 or args[0] not in ("triage", "ask"):
        out.write("usage: start_session.py triage <alert id> | ask \"<question>\"\n")
        return 2
    env = dict(os.environ if environ is None else environ)
    env["TRAILGREP_AGENT_BACKEND"] = "managed"
    config = AgentConfig.from_env(env, sdk_present=True if client is not None else None)
    reason = config.reason()
    if reason is not None:
        out.write("Not started: %s\n" % reason)
        return 2
    if client is None:
        try:
            import anthropic
        except ImportError:
            out.write(INSTALL_HINT + "\n")
            return 2
        client = anthropic.Anthropic()
    if args[0] == "triage":
        task, schema = triage_task(args[1]), TRIAGE_SCHEMA
    else:
        task, schema = ask_task(args[1]), ASK_SCHEMA
    outcome = ManagedRunner(client, config).run(None, "", task, schema)
    if outcome.session_id:
        out.write("Session: %s\nTrace:   %s\n" % (outcome.session_id,
                                                TRACE_URL % outcome.session_id))
    out.write("Stopped: %s%s\n" % (outcome.stopped,
                                   " (%s)" % outcome.error if outcome.error else ""))
    out.write("Tool calls: %d, tokens: %s\n" % (len(outcome.tool_calls),
                                              outcome.usage.get("total_tokens", 0)))
    out.write(json.dumps(outcome.output, indent=2) + "\n")
    return 0 if outcome.stopped == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
