---
title: "SOC metrics that explain why alerts wait"
description: "Calculate acknowledgment time and target compliance for seven alerts, including two still waiting, and trace a slow response to the team that can fix it."
order: 720
---

# SOC metrics that explain why alerts wait

At noon, a SOC dashboard shows a median acknowledgment time of four minutes. One critical alert has been sitting untouched for 52 minutes. Both numbers are accurate.

An acknowledgment time exists only once somebody acknowledges the alert. When a team falls behind, its slowest work can disappear from the very measure people use to spot the delay. Read completed times, outstanding work and missed targets together.

## Do the calculation for seven alerts

Seven critical alerts opened this morning. Each has a 15-minute acknowledgment target. At noon, five have an acknowledgment time and two are still waiting.

| Alerts | What happened | How to count them |
|---|---|---|
| A, B, C and D | Acknowledged in 2, 3, 4 and 5 minutes | Four met the target. |
| E | Acknowledged in 21 minutes | One missed the target. |
| F | Still waiting after 52 minutes | One missed the target and still needs an owner. |
| G | Still waiting after 3 minutes | One is pending. |

The five measured waits add up to 35 minutes. The **mean time to acknowledge**, often abbreviated MTTA, is seven minutes. The median is the middle value, four minutes. Neither figure includes F or G.

Four alerts met the target and two missed it. That's **66.7% compliance** among the six whose outcomes are known. Reporting four out of five would drop the oldest unanswered alert. Reporting four out of seven as the final score would treat G as a miss before its deadline.

Assign F immediately. If someone acknowledges it at noon, the mean jumps from seven minutes to 14.5 minutes as the 52-minute wait enters the calculation. The queue just improved while the metric got worse. Check whether the page reached the correct rotation and who was available to take it.

## Put the clocks on one timeline

Consider a separate incident. The first confirmed unauthorized action happened at 08:00. The event became searchable at 08:12, an alert opened at 08:15, an analyst acknowledged it at 08:18 and the service owner verified containment at 09:05.

- The collection and indexing path took 12 minutes.
- The rule added three more minutes before opening the alert.
- The queue accounted for three minutes.
- Investigation and containment took another 47 minutes from acknowledgment.

Report the starting point whenever you use “time to detect” or “time to respond.” The first event you can prove may be later than the actual compromise. If the team uses MTTR, spell out whether the endpoint is response, resolution or recovery. Closing the ticket can happen hours after service returns.

## Keep the reporting period consistent

Trailgrep's [alert metrics](../detections/alert-response-times.md) count alerts opened in the selected interval. The open backlog also includes older alerts still outstanding. Save the observation time, severity and targets with each report. Targets can change, and an alert still pending today can breach tomorrow.

Closing an alert directly counts as acknowledgment at closure. Reopening preserves the first acknowledgment and resolution times. Check reopened alerts and sample the underlying decisions before treating faster closure as progress.

For a weekly review, pair each timing measure with a question. Are old alerts concentrated in one rotation? Did a new rule add [repeat work](soc-alert-fatigue.md)? Are faster decisions missing evidence? A short review of [matched cases](ai-soc-evaluation.md) can tell you whether the change deserves a wider rollout.
