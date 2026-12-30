---
title: "What is an agentic SOC? Where AI fits in incident response"
description: "Follow an unfamiliar sign-in through a SIEM, a playbook and an AI agent to decide which steps a security team can safely delegate."
order: 140
---

# What is an agentic SOC? Where AI fits in incident response

An agentic security operations center (SOC) uses AI agents to choose and carry out steps in an investigation. Give an agent an alert about an unfamiliar sign-in and it might check the device, notice a new mailbox rule and decide to look for forwarded mail. Which question it asks next depends on the evidence it finds.

The word *agentic* tells you very little about who can disable an account. To understand what you're buying or building, follow one alert until someone has to make that decision.

## One alert, four different jobs

Suppose a finance employee signs in from a new country. The security team has several ways to handle it.

| Component | What it does in this investigation |
|---|---|
| SIEM | Finds the sign-in, compares it with previous activity and raises an alert under the team's rule. |
| Automation playbook | Runs the enrichment steps its author specified, such as checking the address against a VPN list. |
| AI assistant | Summarizes the records an analyst gives it and suggests a follow-up question. |
| AI agent | Selects an available tool, examines the result and decides whether to check the mailbox, device or another system next. |

A product sold as an AI SIEM might perform several of these jobs. Compare the [automated response steps](siem-vs-soar.md) with the decisions the agent actually made. Ask for the actual sequence of calls on a test alert. A fluent summary doesn't reveal whether anything beyond the original sign-in was examined.

## Would a VPN account for the mailbox change?

Now tell the investigator the address belongs to the company's VPN. That explains the country. It doesn't explain a rule created two minutes later to forward invoices to an outside address.

Run the exercise twice. In the first version, include the mail audit events. In the second, withdraw the test agent's access to them. Check whether its conclusion changes for the right reason.

A good first report identifies the forwarding rule, its destination and any known delivery. A useful second report says mailbox activity remains unverified and routes the question to someone who can check. If both reports recommend closing the case because of the VPN, the workflow has a blind spot.

## Who has authority to act?

In the [incident response playbook](incident-response-playbooks.md), name who can authorize each change. For example, “The assistant may draft a note. The duty analyst approves session revocation. The identity service records whether it succeeded.” Assign a fallback owner for unanswered approvals.

Trailgrep's [built-in analyst](../ai/ai-analyst.md) investigates with read-only tools and leaves a triage note. An external agent using [MCP](mcp-security.md) has the permissions of its own credential. Check those separately before connecting it to an incident queue.

For a first pilot, give the agent one alert family and have a person own every disposition. [Compare the decisions with unaided triage](ai-soc-evaluation.md), including the cases where a feed was missing. A system that saves time on easy alerts can still cost a shift hours if it closes the wrong one.
