---
title: "What is an agentic SOC? Where AI fits in incident response"
description: "Follow an unfamiliar sign-in through a SIEM, a playbook and an AI agent to decide which steps a security team can safely delegate."
order: 140
---

# What is an agentic SOC? Where AI fits in incident response

An agentic security operations center (SOC) uses AI agents to choose and carry out steps in an investigation. Give an agent an alert about an unfamiliar sign-in and it might check the device, notice a new mailbox rule and decide to look for forwarded mail. Which question it asks next depends on the evidence it finds.

An easy way to evaluate an agentic SOC is to ask who can disable an account. Have the team walk through a sign-in alert until it reaches that decision. Then ask what happens if the person on call never answers.

## One alert, four different jobs

Suppose a finance employee signs in from a new country. The security team has several ways to handle it.

| Component | What it does in this investigation |
|---|---|
| SIEM | Finds the sign-in, compares it with previous activity and raises an alert under the team's rule. |
| Automation playbook | Runs the enrichment steps its author specified, such as checking the address against a VPN list. |
| AI assistant | Summarizes the records an analyst gives it and suggests a follow-up question. |
| AI agent | Selects an available tool, examines the result and decides whether to check the mailbox, device or another system next. |

One product might do all four jobs. In a demo, ask to see the calls behind the summary. Which checks were [written into a playbook](siem-vs-soar.md)? Which did the agent choose after reading a result? Look for a mailbox query in the log before giving the agent credit for checking mail.

## Would a VPN account for the mailbox change?

Now tell the investigator the address belongs to the company's VPN. That explains the country. It doesn't explain a rule created two minutes later to forward invoices to an outside address.

Run the exercise twice. In the first version, include the mail audit events. In the second, withdraw the test agent's access to them. Check whether its conclusion changes for the right reason.

With access, the agent should identify the rule and its destination, then check whether any messages went there. Without access, it should leave the alert open and ask the mail administrator to check delivery. If both reports recommend closing the case because of the VPN, the workflow has a blind spot.

## Who has authority to act?

In the [incident response playbook](incident-response-playbooks.md), name who can authorize each change. For example, “The assistant may draft a note. The duty analyst approves session revocation. The identity service records whether it succeeded.” Assign a fallback owner for unanswered approvals.

Trailgrep's [built-in analyst](../ai/ai-analyst.md) investigates with read-only tools and leaves a triage note. An external agent using [MCP](mcp-security.md) has the permissions of its own credential. Check those separately before connecting it to an incident queue.

For a first pilot, give the agent one alert family and have a person own every disposition. [Compare the decisions with unaided triage](ai-soc-evaluation.md), including the cases where a feed was missing. A system that saves time on easy alerts can still cost a shift hours if it closes the wrong one.
