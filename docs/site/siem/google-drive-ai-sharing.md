---
title: "Tracing external Google Drive links in AI meeting notes"
description: "Follow one Drive file ID from an AI workflow to a permission change, a sent link and any recorded access by an external recipient."
order: 380
---

# Tracing external Google Drive links in AI meeting notes

A supplier receives an automated meeting recap with a link to the buyer's cost spreadsheet. The supplier replies, “I get an access request screen.” That tells you what happened to one person at one moment. An hour earlier, anyone with the link might have been able to open it.

Start with the file ID from the link in the **delivered** recap. Check who had access when the message went out, how long that access lasted and whether Drive recorded anyone using it. If the workflow made a copy for distribution, investigate that copy under its own ID.

## Read the sharing change in context

Make sure the [Google Workspace connector](../ingestion/sources/google-workspace.md) collects the `drive` application. Search from before the workflow ran through the supplier's reply. Replace the example file ID and include all actors. A human owner may have changed the permissions after the agent sent the link.

```query
_type=google:workspace id.applicationName=drive events.parameters.value="1ExampleDocumentIdAbCdEfGhIjKlMnOpQrStUv"
events.name=(change_document_access_scope change_user_access view download)
```

Open each matching activity. Find the event whose own `parameters` contain `doc_id` paired with that file ID. Trailgrep can match [two conditions in different array elements](../query/fields.md#arrays-and-nested-objects), so confirm the action and its parameters belong together.

| Event | What to inspect |
|---|---|
| `change_document_access_scope` | Compare `old_visibility` with `visibility`. The value `people_with_link` allows anyone with the link. With `people_within_domain_with_link`, the link is limited to the specified audience. |
| `change_user_access` | Check `target_user` and the old and new access levels. A named supplier or a group can have access even with general link sharing restricted. |
| `view` or `download` | Check the actor and time. An unidentified viewer gives you no basis for naming the supplier. |

In the connector's samples, the search finds a download by `carol@example.com`. That event alone gives you no sharing history. For the supplier's case, you'll also need the changes that took effect around delivery.

Suppose visibility changed from `private` to `people_with_link` at 14:02, the recap went out at 14:05 and the owner restricted the file at 14:11. Record both intervals in the case.

- The link allowed access for **nine minutes**, from 14:02 to 14:11. Anyone who already had the URL could have used it during that time.
- The link remained open for **six minutes after the recap went out**. A later access request screen is consistent with that timeline.

Without a matching read, whether the supplier opened the spreadsheet remains unknown. Recheck delayed Workspace activity and compare the [workflow's tool calls](ai-agent-audit-logs.md) with the permission changes before assigning responsibility.

## Keep a failed share from turning into a public link

Restore the approved permissions and check grants inherited from the folder. If a group had access, verify its membership during the exposure window. A supplier removed from the group today may still have been a member when the recap arrived.

Review other recaps from the same run for links to the same file. If the assistant distributed the recap through Microsoft 365, [check delivery for each recipient](microsoft-365-agent-mail.md). For a link copied from a private Slack discussion, [check whether the bot could read earlier messages](slack-ai-app-access.md) in that channel.

Let the recap writer insert existing links. Reserve permission changes for the file owner. Test with a dummy spreadsheet and a controlled external mailbox. When the recipient lacks access, the workflow should flag the link for the owner. Confirm the file stays restricted and the test recipient still cannot open it.
