---
title: "How to investigate a suspicious OAuth consent grant in Entra ID"
description: "Identify the app and users behind a consent alert, distinguish delegated access from application permissions and check for actual API calls."
order: 810
---

# How to investigate a suspicious OAuth consent grant in Entra ID

A user reports approving a calendar add-in that asked to read mail. The help desk resets the user's password. The add-in still appears under enterprise applications.

Check the grant on the app's service principal in the affected tenant. A password reset leaves the consent record in place. The immediate questions are whose data the app could reach, whether it exercised that access and which permission needs to be removed.

## Find the app behind the display name

In [Entra directory audit logs](../ingestion/sources/entra-audit.md), start before the reported consent. Include administrative assignments. A second grant may cover more users than the one who called.

```query
_type=entra:audit activityDisplayName=("Consent to application" "Add delegated permission grant" "Add app role assignment to service principal")
| sort _time
| table _time, activityDisplayName, result, initiatedBy.user.userPrincipalName, initiatedBy.app.displayName, correlationId, id
```

Open the successful events. Inspect each entry in `targetResources` with its own `modifiedProperties`. Save the tenant ID, application ID, local service principal object ID, affected API and initiating identity.

Check the current enterprise application's publisher and owner against your approved inventory. Two apps can share the same name and icon. If the same integration also manages Okta users, [review its Okta grants and admin roles](okta-ai-oauth-grants.md) separately.

Compare the audit history with the current delegated permission grants and app role assignments. A grant can survive the audit log's retention period. The alert can also refer to a permission someone has since removed.

## Who consented, and whose mail was in scope?

In Microsoft Graph, `clientId` on an `oAuth2PermissionGrant` means the **object ID of the client service principal**. Using the app registration's application ID here can make a real grant look absent. Resolve `resourceId` to the service principal for the API before interpreting the space-separated `scope` values.

Consider two grants for the same client and Microsoft Graph.

| Consent type | Principal | Scope | What to investigate |
| --- | --- | --- | --- |
| `Principal` | The caller's user object ID | `Mail.Read` | Mail requests on behalf of this user |
| `AllPrincipals` | Empty | `Calendars.Read` | Calendar requests on behalf of users across the tenant |

Only the first row grants delegated mail access. The second allows delegated calendar access without each user consenting individually. Neither row gives the app permission to read mail without a user. Check separately for a Graph **application** role such as `Mail.Read` assigned to the service principal and for any Exchange restrictions on mailbox scope.

## Did the add-in read messages?

If Microsoft Graph activity logging was enabled, find requests for the application ID and service principal ID. Match the user ID, method, URI, time and response status. A successful list request can return an empty collection. Even a successful request for one message may have selected only the subject and sender. Check the fields requested before reporting that the app received a message body. Keep the request details in restricted evidence.

Have the identity responder block an unauthorized app, preserve the grant details and remove the relevant grants and assignments. Review other users of the same client. An access token issued before the block may remain valid until it expires.

Verify the permission inventory again and watch for fresh grants or successful requests after containment. If mail was involved, check for [changes to payment instructions](business-email-compromise.md) or other effects in the mailbox.
