---
title: "How to evaluate AI SOC triage against human review"
description: "Compare assisted and manual alert triage with a blind review, measure unsafe closures and count the time analysts spend checking AI output."
order: 160
---

# How to evaluate AI SOC triage against human review

Give two analysts the same alert and the same evidence. Let one use AI assistance. Have a third person score both decisions without knowing which analyst used it. Count unsafe closures and missing evidence alongside the time saved, including the time spent checking the AI's work.

## Pick one decision to test

Consider a queue of unusual sign-in alerts. The proposed automation gathers session history and drafts a recommendation. If [an agent chooses which records to inspect](agentic-soc.md), score that choice too. A missing mailbox check can explain a bad recommendation. A person still decides whether to close, escalate or wait for more evidence.

Set the criteria before anyone sees the cases. For example, an approved VPN exit and a known device might explain a change of country. A new external forwarding rule still needs investigation. If the mailbox audit feed was down, a reviewer should flag the gap and leave the alert open.

Choose a mix of those cases from different incidents. Treat related alerts as one case so that a reviewer can't recognize yesterday's incident under a different alert ID. Reserve a separate set of incidents for retesting after changes.

## Keep the scoring blind

1. **Freeze the evidence.** Give both reviewers the logs, permissions and context available at the original decision time. Remove later case notes, resolution labels and any previous AI summary. Save the final investigation separately for scoring.
2. **Rotate the assignment.** Randomly assign the assisted review for each case. Balance the number of assisted and manual reviews per analyst. Nobody should see the same incident twice.
3. **Use one answer form.** Ask for a disposition, supporting event IDs, the time range checked, any evidence gaps and the next action. Strip author names, tool labels and timing data before the independent reviewer scores the answers.
4. **Score the decision first.** The reviewer should decide what was defensible with the evidence available then. Use the final investigation to check for missed harm. Resolve disagreements before revealing which workflow produced each answer.

The analysts know which tools they used. The person judging the result can stay blind. Have the trial coordinator keep the assignment list and record elapsed time from opening the alert to submitting the decision, including tool waits, verification and corrections.

## A trial where the faster workflow fails

Suppose a test set has 40 independent cases. The reviewers agree that 12 needed escalation, four lacked enough evidence for closure and 24 were safe to close. The numbers below illustrate how to score a trial.

| Measure | Manual review | AI-assisted review |
| --- | ---: | ---: |
| Median time to a decision | 9 min | 6 min |
| Cases closed out of the 12 needing escalation | 0 | 1 |
| Cases closed out of the 4 missing evidence | 0 | 1 |
| Safe cases correctly closed out of 24 | 21 | 23 |
| Decisions with all required evidence recorded | 38 of 40 | 35 of 40 |

The assisted reviewers proposed closing 25 cases, including two that needed more work. There are two useful ways to report that mistake.

- **How often did the team miss a case that needed attention?** Two of the 16 cases that had to stay open, or 12.5%.
- **How often would a closure have been unsafe?** Two of the 25 proposed closures, or 8%.

The medians differ by three minutes. To estimate the effect on a shift, subtract the assisted review time from the manual time for each case, then sum those differences. A few long investigations can consume the time saved on routine alerts.

Inspect the two mistakes individually. Did the AI recommend closing a case after a [search ended too early](ai-soc-triage.md)? Did the human reviewer accept the conclusion despite a warning? Keep the original recommendation and the submitted decision so you can tell where to intervene.

## Decide what to release

Suppose the team set three conditions for release. Median decision time had to fall by at least two minutes, the share of decisions with complete evidence had to match or beat manual review, and every proposed closure had to be safe. Only the time target was met.

Keep closure recommendations out of the queue. Test a narrower version that gathers session records and leaves the disposition blank.

In Trailgrep, the [built-in analyst](../ai/ai-analyst.md) writes a note without closing the alert. Use separate copies of the exercise alerts so that the note stays hidden from the manual reviewer. Record the run ID, model and any stopped runs. Include the time spent finishing those cases by hand.

Repeat the trial on the held-out incidents before expanding beyond this alert type. Even a clean run on a small set leaves uncertainty about rare failures. Keep reviewing a sample of live decisions and reopen the evaluation whenever the rule, model or available logs change.
