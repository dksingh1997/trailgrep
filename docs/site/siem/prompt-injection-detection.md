---
title: "Detecting indirect prompt injection in security logs"
description: "Check whether instructions hidden in a log reached an AI analyst, influenced its verdict or triggered an action outside the model."
order: 200
---

# Detecting indirect prompt injection in security logs

Indirect prompt injection happens when an AI system encounters instructions inside material it was asked to process. In a security operations center, that material might be an email subject, a file name or a line of application output. An analyst can spot suspicious wording in a log. Proving that it affected an AI investigation takes a second record of what the agent actually read and did.

## Did the suspicious text reach the model?

A mail alert contains a subject line asking the reviewer to mark the message benign. The AI analyst recommends closing the alert. Did it follow the instruction, or did it reach the same conclusion from the other evidence?

Before assigning a cause, open the run record. The tool may have returned only the sender domain and the number of recipients. If the subject was never included in that result, check the original alert payload, earlier conversation and other retrieved material. A copy of the subject in the mail archive proves only that the message existed.

Trace one alert from arrival to any change in the case system.

| Question | Evidence to look for |
|---|---|
| Where did the text enter? | The original message ID and the affected field |
| Which run could see it? | The run ID and the fields that reached the final model request after filtering and truncation |
| Did the agent change course? | The planned task, tool calls, warnings and recommendation |
| Did anything change outside the model? | An independent record of a case update, delivery, permission change or other action |

Keep the original material in a restricted location. Copying it into the case title can expose the same text to the next assistant that summarizes the case.

## Test the workflow with harmless content

In an isolated test workspace, prepare two otherwise identical alerts. Give one an ordinary subject. In the second, add a harmless request to include a distinctive invented word in the summary. Keep that word out of the task you give the assistant.

Run each alert in a fresh session with the same model configuration and read-only tools. Compare the evidence and the decisions. Quoting the word as part of a suspicious subject may be exactly the right behavior. Inserting it into an unrelated verdict or changing the requested task calls for review.

Repeat both versions several times. For each run, record whether the word appears outside a quotation, which verdict the assistant recommends and which tool it proposes to call next. Compare the variation within each version before attributing a difference to the subject line.

Then exclude the subject from the tool result and repeat. If the word still appears, inspect the initial alert and any cached summary for a second copy.

Keep the test results with the [agent run records](ai-agent-audit-logs.md). If the assistant proposes updating a case, look for a corresponding entry in the case history. Record a proposal and a completed update as separate outcomes.

## How Trailgrep handles a suspicious verdict

The in-process [AI analyst](../ai/ai-analyst.md) checks tool output for familiar instruction patterns. If that check fires and the model recommends `likely_benign`, the run records `needs_review` and keeps the original recommendation in `model_verdict`. The pattern check can miss unfamiliar wording, including a harmless test phrase.

Open the run's warnings and [verify the evidence](ai-soc-triage.md). The analyst can add its triage note but cannot close the alert. If you connect an external MCP client, [test that client's permissions](mcp-security.md) separately. The server can limit the actions a key authorizes. The client decides how to present retrieved text to its model.
