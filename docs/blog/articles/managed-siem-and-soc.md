# Who answers the page when you buy a managed SIEM?

It is 02:10. An analyst sees a service account reading an unusual number of objects. The service provider has opened a ticket. The person who could suspend the account is asleep. How long can that ticket wait?

A SIEM is a system for collecting, investigating and detecting security activity. A security operations center, or SOC, is the group responsible for acting on that information. A managed service can take on parts of that work. The boundaries matter most during a handoff.

## Walk through one missed call

When evaluating offerings from providers such as Arctic Wolf, Blumira or ConnectWise, take the same exercise to each conversation. The exact service agreement determines the answers.

1. Ask the analyst for the identity, time window, relevant records and reason for escalating.
2. Let the first contact miss the test page. Observe which alternate contact receives it and how long that takes.
3. Ask who may suspend a production identity and what approval they need.
4. Have the person taking over rebuild the investigation from the records they can actually access.
5. Request an export of the evidence and a list of sources that were unavailable during the incident.

Agree on when the response clock starts. Measuring from ticket creation hides delays between source activity and detection. Track those intervals separately so the right team can fix them.

## Put a concrete handoff in the contract

A defensible handoff names the owner, the next decision, the deadline and the fallback. “Investigating” leaves all four unanswered. Include a drill for an expired export credential, since silence can otherwise look like a successful shift.

## Practice the handoff in Trailgrep

Select the last 14 days of the [example workspace](../../site/getting-started/demo-data.md).

```query
_type=aws:cloudtrail eventName=GetObject | stats count() by userIdentity.arn
```

Use [a case](../../site/triage/cases.md) to preserve a sample read and hand it to a second analyst. Check what their role can see before treating the handoff as complete.
