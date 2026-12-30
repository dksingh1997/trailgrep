---
title: "How to investigate an impossible travel alert"
description: "Check whether a VPN explains both sign-ins, identify which session reached an application and decide when to revoke access."
order: 760
---

# How to investigate an impossible travel alert

At 08:14 UTC a consultant signs in from Lisbon. At 08:19 the same account appears in Toronto. The consultant is working in Lisbon and the company has a VPN exit in Toronto. Is that enough to close the alert?

Check whether the VPN carried the second request. A list of corporate addresses can tell you who owns an exit. It can't tell you whose traffic went through it at 08:19.

## Find the two events the detector compared

An impossible travel alert means two activities appear too far apart for the elapsed time. They usually come from the public IP addresses that a service saw. Those addresses can belong to network gateways far from the user. A phone on mobile data and a laptop on a VPN can put one person in two countries.

Open the events named by the alert and record the tenant, account ID, UTC times, addresses, applications and results. Check whether the detector compared two sign-ins or two actions inside existing sessions. Microsoft Defender for Cloud Apps can compare application activities. A search of interactive sign-ins alone can miss both.

For a pair of interactive sign-ins in [Microsoft Entra ID](../ingestion/sources/entra-signin.md), substitute the user's object ID and select an interval that includes the start of the workday. Keep failed attempts visible.

```query
_type=entra:signin userId=4c3b2a19-0f8e-4d7c-b6a5-0123456789ab
| sort _time
| table _time, id, ipAddress, location.city, appDisplayName, deviceDetail.deviceId, status.errorCode
```

The connector's sample returns a single successful sign-in with an empty device ID. It can't establish a trip. With a real pair, check the outcome of each attempt. A failed sign-in abroad can reflect a rejected password or an MFA challenge after a correct password. If the same address tried many other accounts, investigate a [possible password spray](password-spraying-detection.md).

## Does the VPN explanation fit the clock?

Suppose the Toronto gateway shows a connection for the consultant's managed laptop from 08:16 to 08:43. Verify the public exit in use during that connection. Then check the routing policy for the second application. With split tunneling, the laptop can reach some sites directly even while the VPN is connected.

| What you find at 08:19 | How it affects the case |
| --- | --- |
| The gateway records the laptop reaching the second app through the Toronto exit. Both sign-ins identify that laptop. | The network path explains the apparent trip. Check that the actions match the user's work. |
| The VPN connected at 08:26. | This connection started seven minutes too late. Look for another route or session. |
| The laptop used the VPN, but the app was excluded from it. | The VPN record doesn't explain this request. Check a browser proxy or a remote desktop session. |

A blank device ID provides no match. If the gateway only records connections, use endpoint or proxy logs to narrow the path and describe what remains uncertain.

## Which session needs containment?

Ask the user through a trusted channel which applications they opened. Check the activity after **both** events. The nearer address could belong to an unauthorized session too.

If the user disputes a successful session or you find an unexpected [mailbox change](business-email-compromise.md), involve the identity team and revoke affected sessions under your incident procedure. Check the application itself for continuing access. If the VPN explains the pair, save the gateway evidence with the alert. Limit any [tuning exception](../detections/tuning-and-exceptions.md) to the verified route and keep alerts for unfamiliar devices and sensitive changes.
