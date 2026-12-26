---
title: AI analyst
description: Turn on the built-in analyst that triages an alert or answers a question with evidence you can re-run, and choose where it runs.
order: 4
---

# AI analyst

The AI analyst is a built-in agent that does a first pass on an alert. It gathers context
with the same [tools](tools.md) any MCP client uses, returns a verdict with the queries
behind it, and writes the result as a note on the alert. It can also answer a free-form
question about your logs. Use it to shorten the time between an alert and a person
knowing where to look.

The analyst never changes an alert's status, never assigns it, and takes no action. It
reads, and it writes one note.

It is off until you configure a model credential. Without one, no model is called and
the rest of Trailgrep works the same.

> **Note** No live model call was made while this feature was built or tested. Every test
> uses a scripted stand-in for the model API. The requests follow the published API, but
> the first real run is yours: start with one alert and read the run record.

## The shortest example

```bash
export ANTHROPIC_API_KEY=your_key_here
pip install anthropic
```

Restart the API server, then check the status and triage an alert:

```text
GET /v1/agent/status
POST /v1/agent/triage/alr_01JFZ3M0Q8R6Y5T4W3V2U1S0PA
```

```json
{
  "configured": true,
  "reason": "Ready.",
  "backend": "messages",
  "model": "claude-opus-5-6",
  "effort": "medium",
  "credential": "ANTHROPIC_API_KEY",
  "sdk_installed": true,
  "fallbacks": "default",
  "limits": {"max_steps": 20, "max_tokens": 400000, "max_seconds": 300}
}
```

The triage call returns the run. Its `result` looks like this:

```json
{
  "verdict": "likely_true_positive",
  "confidence": "medium",
  "summary": "bob created a key for deploy-bot from an address new to him.",
  "findings": [
    {"finding": "bob created an access key for deploy-bot, a user other than himself.", "tool_calls": [4]}
  ],
  "evidence": [
    {
      "n": 4,
      "tool": "run_query",
      "arguments": {
        "start": "2026-12-24T09:00:00Z",
        "end": "2026-12-24T09:30:00Z",
        "query": "eventName=CreateAccessKey ecs.user.name=bob | stats count() as n by requestParameters.userName"
      },
      "queries": [
        {
          "query": "eventName=CreateAccessKey ecs.user.name=bob | stats count() as n by requestParameters.userName",
          "start": "2026-12-24T09:00:00Z",
          "end": "2026-12-24T09:30:00Z",
          "matched": 5,
          "scanned": 0,
          "partial": false
        }
      ],
      "result": "result_id=res_c822dec6481e1acc, kind=table, range=2026-12-24T09:00:00Z..2026-12-24T09:30:00Z, rows_total=1, matched=5, scanned=0, columns: 2, rows=[deploy-bot:5]",
      "error": false,
      "cited": true
    }
  ],
  "timeline": [{"time": "2026-12-24T09:00:00Z", "event": "CreateAccessKey by bob"}],
  "next_steps": ["Ask bob whether he made the key."],
  "warnings": []
}
```

The evidence list here is shortened to one entry; the run had four tool calls. Each entry
holds the query and the time range the server ran, so you can run it again:

```query
eventName=CreateAccessKey ecs.user.name=bob | stats count() as n by requestParameters.userName
```

> **Note** This result is from a test in which a scripted stand-in played the model. The
> tool calls and their results are real output of the tools on invented events; the
> summary, findings and next steps are the script's text, not a model's.

## What a result contains

| Field | Meaning |
|---|---|
| `verdict` | `likely_true_positive`, `likely_benign` or `needs_review`. |
| `confidence` | `low`, `medium` or `high`. |
| `summary` | Two or three sentences. |
| `findings` | Claims, each citing tool calls by number. A number that is not a real call is dropped. |
| `evidence` | One entry per tool call, built from what the server recorded, not from what the model said: the tool, its arguments, the queries with their time range, a summary of the result. |
| `timeline` | Events in order. |
| `next_steps` | Suggestions for a person. |
| `warnings` | Guardrail decisions: a refused tool call, text in the evidence that reads like an instruction, a run that stopped early. |

When a run stops before the model answers, the verdict is `needs_review` with confidence
`low`, and the evidence gathered so far is kept.

The note on the alert carries the verdict, the summary, the findings, the evidence lines,
the timeline and the next steps, and ends with:

```text
Written by the AI analyst (run arun_01majj0g6w87et4ebstwm63v43, claude-opus-5-6). It did not change this alert's status or take any action. Check the evidence before you act.
```

## Routes

All five need the permission `agents:use`.

| Route | What it does | Also needs |
|---|---|---|
| `POST /v1/agent/triage/{alert_id}` | Triages one alert, writes the note, returns the run. | `alerts:read` |
| `POST /v1/agent/ask` | Answers a question. Body: `question` (up to 4,000 characters), optional `start` and `end`. | `query:run` |
| `GET /v1/agent/runs` | Your runs, newest first. Query parameters: `limit` (1 to 200), `kind` (`triage` or `ask`), `alert_id`, `cursor`. | |
| `GET /v1/agent/runs/{id}` | One run in full. | |
| `GET /v1/agent/status` | Whether the analyst is configured, and why not. Never calls a model. | |

A caller sees only their own runs. A caller with `audit:read` sees all of them.

When the analyst is not configured, the two `POST` routes answer `503` with the code
`agent_not_configured` and the reason. The status route says the same without an error:

```json
{
  "configured": false,
  "reason": "No API credential is configured. Set ANTHROPIC_API_KEY for the server, or sign in with `ant auth login` and set TRAILGREP_AGENT_CREDENTIALS=profile. Until then no model is called and everything else works."
}
```

The other status fields are left out here.

## Configure it

The analyst calls Claude through the `anthropic` Python package. The package is optional:
Trailgrep imports it only when a run starts, and tells you how to install it when it is
missing.

Give the server a credential in one of two ways:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

If you sign in with `ant auth login` instead of setting a key, also set
`TRAILGREP_AGENT_CREDENTIALS=profile` so that Trailgrep knows a credential exists.

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_AGENT_BACKEND` | `messages` | `messages` runs the loop in the API server. `managed` starts a hosted session. See below. |
| `TRAILGREP_AGENT_MODEL` | `claude-opus-5-6` | The model id. |
| `TRAILGREP_AGENT_EFFORT` | `medium` | `low`, `medium`, `high`, `xhigh` or `max`. Higher reads more and costs more. |
| `TRAILGREP_AGENT_MAX_STEPS` | `20` | Model calls per run. |
| `TRAILGREP_AGENT_MAX_TOKENS` | `400000` | Input plus output tokens per run. |
| `TRAILGREP_AGENT_MAX_SECONDS` | `300` | Wall time per run. |
| `TRAILGREP_AGENT_FALLBACKS` | `default` | Server-side fallbacks, described below. `off` turns them off. |
| `TRAILGREP_AGENT_CREDENTIALS` | | `profile` when the SDK finds the credential itself. |

A setting that cannot be read, for example `TRAILGREP_AGENT_MAX_STEPS=many`, turns the
analyst off, and the status route names the variable.

### Model and data retention

The default model, Claude Opus 5.6, requires 30-day data retention on your Anthropic
organization. If your organization uses zero data retention, set
`TRAILGREP_AGENT_MODEL=claude-opus-5-5`, unless Anthropic has authorized your organization
for Opus 5.6.

### Fallbacks are on

The model's safety classifiers can decline a request. Security logs contain attack
strings, so this can happen on honest work. Trailgrep therefore opts in to server-side
fallbacks: each request is sent with the beta `server-side-fallback-2026-07-01` and
`fallbacks: "default"`, which lets the API route a declined request to another model. A
run can then be answered by a model other than the one you configured; the run record
shows the model that answered. Set `TRAILGREP_AGENT_FALLBACKS=off` to send plain requests. A
declined request then ends the run with the stop reason `refusal`.

## Two ways to run it

Both sit behind the same routes and return the same run record.

| | In-process (`messages`) | Hosted (`managed`) |
|---|---|---|
| Where the agent loop runs | In your API server | On Anthropic's platform |
| What leaves your server | Each model request: the prompt and the tool results, after redaction | The same content, read by the hosted agent through your `/mcp` endpoint |
| Who the tools run as | The person or key that asked | The API key stored in the vault |
| Network | Outbound HTTPS to the model API | Outbound HTTPS, and `/mcp` reachable from the hosting side |
| State | Nothing kept outside your server beyond the provider's API retention | Session history kept on the hosting side until you delete it |

### In-process

This is the default. The API server runs the loop: it sends the task and the tool list to
the Messages API, runs each tool the model asks for with the caller's permissions, wraps
and redacts the result, and sends it back, until the model returns its answer or a cap is
reached. Choose this when you want to host the agent yourself, or when you need zero data
retention or HIPAA coverage.

### Hosted: Claude Managed Agents

With Managed Agents, Anthropic hosts the agent loop and the container where its tools
run. State these facts to whoever approves the deployment:

- Managed Agents is in beta.
- It bills session runtime on top of tokens.
- It keeps session history until you delete it.
- It is not eligible for Zero Data Retention or a HIPAA BAA.
- The alternative that you host yourself is the Messages API, which is the in-process
  backend above.

The hosted agent calls your `/mcp` endpoint from Anthropic's infrastructure. That endpoint
must be reachable over HTTPS from outside your network, with a valid certificate. The
agent authenticates with a Trailgrep API key that you store in a vault, so its tool calls are
authorized and audited as that key, not as the person who pressed the button. Give that
key the role `agent` and nothing more.

The recipe is in `src/trailgrep/agent/recipe/`:

| File | What it defines |
|---|---|
| `agents/trailgrep-analyst/agent.md` | The agent: model, system prompt, your MCP server, and the 24 read-only tools enabled by name. The three tools that can write are not listed, and every tool not listed is off. |
| `agents/trailgrep-analyst/environment.yaml` | The container: cloud, limited networking, MCP servers allowed. |
| `agents/trailgrep-analyst/vault.yaml` | An empty vault for the Trailgrep API key. |
| `start_session.py` | Starts one session by hand and prints the result. |

The steps use the `ant` command-line tool, version 2.18.0 or later.

1. Copy the `agents/` folder and `start_session.py` from the recipe into the repository
   where you keep infrastructure files. Run the commands below from that repository's
   root, and commit the `claude-lock.json` that `ant apply` writes there.
2. Edit the `url` under `mcp_servers` in `agents/trailgrep-analyst/agent.md` to your own
   `/mcp` address.
3. Print the plan, read it, then apply the three files by name:

```bash
ant apply --dry-run -v agents/trailgrep-analyst/agent.md agents/trailgrep-analyst/environment.yaml agents/trailgrep-analyst/vault.yaml
ant apply agents/trailgrep-analyst/agent.md agents/trailgrep-analyst/environment.yaml agents/trailgrep-analyst/vault.yaml
```

4. Add the Trailgrep API key to the vault. Do this yourself, in your own terminal. Paste the
   key at the silent prompt. Never put the key in `agent.md`, in the system prompt, in a
   file or in a chat. Change the URL to the one you wrote in `agent.md`: the platform
   sends the key only to that address.

```bash
VAULT_ID=$(jq -r '.resources["./agents/trailgrep-analyst/vault.yaml"].id' claude-lock.json)
read -rs CMA_TRAILGREP_KEY && export CMA_TRAILGREP_KEY

jq -n -f /dev/stdin <<'JQ' | ant beta:vaults:credentials create --vault-id "$VAULT_ID"
{
  display_name: "Trailgrep MCP",
  auth: {
    type: "static_bearer",
    mcp_server_url: "https://trailgrep.example.com/mcp",
    token: (env.CMA_TRAILGREP_KEY // error("CMA_TRAILGREP_KEY is not set"))
  }
}
JQ
unset CMA_TRAILGREP_KEY
```

5. Try one session before you switch the server over. The script needs the `trailgrep`
   package on `PYTHONPATH` and the `anthropic` package installed:

```bash
export TRAILGREP_AGENT_ID=$(jq -r '.resources["./agents/trailgrep-analyst/agent.md"].id' claude-lock.json)
export TRAILGREP_AGENT_ENVIRONMENT_ID=$(jq -r '.resources["./agents/trailgrep-analyst/environment.yaml"].id' claude-lock.json)
export TRAILGREP_AGENT_VAULT_ID=$VAULT_ID
python3 start_session.py triage alr_01JFZ3M0Q8R6Y5T4W3V2U1S0PA
```

6. Set the same three variables and `TRAILGREP_AGENT_BACKEND=managed` for the API server.

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_AGENT_ID`, `TRAILGREP_AGENT_ENVIRONMENT_ID`, `TRAILGREP_AGENT_VAULT_ID` | | The ids from `ant apply`. All three are required. |
| `TRAILGREP_AGENT_BUDGET_CENTS` | `200` | Spend cap per session in US cents. |
| `TRAILGREP_AGENT_ASYNC_TOOLS` | `on` | Async tools, described below. `off` turns them off. |

Async tools are on by default, so a slow tool call does not block the session. They can
add cost past the session budget before the cap pauses the session. Set
`TRAILGREP_AGENT_ASYNC_TOOLS=off` to turn them off. If the platform answers that async tools
are not supported, Trailgrep starts the session again without them.

The run record of a hosted run has `session_id` and `trace_url`, the page on the Claude
Console where you can read the session. Trailgrep does not delete sessions; delete them
there when you no longer need them.

> **Note** The `ant` commands and `start_session.py` were not run against the platform:
> that needs an Anthropic account and a Trailgrep server reachable from the internet.
> `start_session.py` and the hosted backend were tested with a scripted stand-in for the
> sessions API. The recipe files are checked by a test for their shape and for listing
> exactly the read-only tools.

### What differs in the hosted backend

- The system prompt is the body of `agent.md`, not the one in the API server. Keep the
  two in step if you edit either.
- Tool results reach the agent through `/mcp` directly. The API server does not wrap them
  in a per-run tag and does not replace secrets with placeholders, as the in-process
  backend does. The tools' own limits still apply: the key's permissions and data scope,
  masked fields, byte limits. Mask the fields that hold secrets in the role you give the
  key; [Data scope](../admin/data-scope.md) says what a mask covers.
- The step cap does not apply. The token cap is replaced by the session budget, and the
  wall-time cap still stops Trailgrep from waiting.
- The evidence list is built from the tool calls the session reports, not from calls the
  API server ran itself. It has the tool and its arguments, but not the queries the tool
  ran; those are in the audit log under the vault key.
- A tool call that the agent definition marks as needing approval is denied, because
  nobody watches an automatic run.

Two checks are the same in both backends: text in a tool result that reads like an
instruction to an AI is reported in `warnings`, and a `likely_benign` verdict from such a
run is changed to `needs_review`.

## Stop reasons

Each run has a `status` (`completed` or `stopped`) and a `stopped_reason`:

| Reason | Meaning |
|---|---|
| `completed` | The model returned an answer in the expected shape. |
| `step_limit`, `token_limit`, `time_limit` | A cap was reached. |
| `refusal` | The model declined the request. |
| `max_tokens` | One answer was cut off at the output limit. |
| `schema_failed` | The answer did not fit the expected shape twice in a row. |
| `invalid_output` | The answer was not the expected JSON. |
| `error` | The model API or the session failed. The message is in `warnings`. |

## What is recorded

Every run is stored and can be read through `GET /v1/agent/runs/{id}`: the task, each tool
call with its arguments and the queries it ran, the tokens used, the model, the result.
Every run also writes one audit entry, `agent.triage` or `agent.ask`, with the same
detail, and each tool call inside the run writes its own `mcp.tool.<name>` entry with the
source `agent`. Usage records count runs and tokens per caller.

## Limits

- No live model call was made in any test. See the note at the top of this page.
- A triage run is synchronous: the request stays open until the run ends, up to
  `TRAILGREP_AGENT_MAX_SECONDS`.
- The analyst does not triage alerts on its own. Something has to call the route: a
  person, a script, or a rule sink you build.
- Token counts are the ones the API reports. Trailgrep does not convert them to a price.
- Runs are stored in the config store under the kind `agent_runs`. There is no retention
  setting for them yet.
