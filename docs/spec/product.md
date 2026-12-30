# Spec: product

Status: v1, 24 Dec 2026. This is the product contract: who uses Trailgrep, what they see
after they sign in, how a connection is set up, how access is controlled, how it is
priced, and the full list of what a SIEM must do with where each part lives. The web app,
the API and every feature package follow it.

## 1. Who it is for

| Person | Their job | What they need from us in the first hour |
|---|---|---|
| Security engineer at a cloud-first company of 50 to 2,000 people, often the first security hire | Know what happened in AWS, Okta, GitHub and the laptops; get alerted on the things that matter | Connect three sources, search them, turn on good default rules, get alerts in Slack |
| Detection engineer | Write, test, tune and ship rules | Rules as code, tests, backtests over history, staging, coverage map, low noise |
| On-call analyst or incident responder | Decide fast whether an alert is real, then scope it | Alert with the evidence attached, one-click pivots, entity timeline, case notes |
| Compliance lead | Prove logs are kept, access is reviewed and alerts are handled | Retention settings, audit log, saved evidence queries, scheduled reports |
| Platform engineer who installs it | Run it cheaply and safely | One command locally, templates for the cloud account, health page, predictable cost |
| AI agent working for any of the above | Investigate and draft rules through tools | Compact tool results, a query language summary, read-only by default |

## 2. Principles

1. **Ten minutes to the first search.** Local demo in one command; a real source in one
   guided flow. Nothing in the first hour needs a config file.
2. **Every screen says what to do next.** Empty states carry the next action. Errors say
   what failed, why, and the fix.
3. **Everything in the UI is also in the API, the CLI and as code.** No UI-only feature.
4. **The price is a formula.** One flat base fee a month and one meter (GB ingested) at
   one rate, no charge for queries, users, rules, sources or alerts. The usage page shows
   the same arithmetic as the invoice.
5. **Honest status.** Health, lag, bad records, rule errors and failed deliveries are
   visible, never hidden. A feature that is partial says so.
6. **Safe by default.** Deny by default, least privilege, secrets never shown again,
   agents read-only unless a person approves.

## 3. After sign-in: navigation

Left navigation, in this order. An item is hidden when the caller lacks permission for it.

| Item | Contains |
|---|---|
| Home | The overview in section 4 |
| Search | Query editor, time histogram, field sidebar, results, event detail with pivots |
| Alerts | Alert queue, alert detail, cases |
| Detections | Rules, rule packs, ATT&CK coverage, correlation rules, tuning (exceptions), sync status |
| Connections | Catalog, connected sources, storage accounts, backfills, transforms |
| Entities | Users, IP addresses, hosts, access keys, domains, hashes |
| Dashboards | Dashboards and scheduled reports |
| Library | Saved queries, lookup tables, threat intelligence feeds, notebooks |
| Settings | Users and roles, single sign-on, API keys, sinks, indexes and retention, usage and cost, audit log, AI agents and MCP, system health |

A global search box (press `/`) and a time picker sit in the top bar on every page. The
top bar also shows the workspace name, a health dot (green, amber, red, linking to system
health) and the user menu.

## 4. Home

Home answers three questions in this order: is anything on fire, is the system healthy,
what should I do next. It is one API call (`GET /v1/home`) so it renders at once.

| Panel | Content | Empty state |
|---|---|---|
| Needs attention | Open critical and high alerts (count, oldest age), sources that went quiet, rules that error, sinks that fail, credentials expiring within 14 days. Each row links to the fix | "Nothing needs attention" with the time of the last check |
| Getting started | Checklist until all are done: connect storage, connect a source, see events, enable starter rules, add an alert destination, invite a teammate | Hidden once complete |
| Ingest | GB and events per day for 7 days, stacked by source; today against the 7-day average | "No data yet. Connect a source" button |
| Alerts | Alerts per day for 14 days by severity; median time to acknowledge | "No alerts in 14 days" |
| Top entities | The five users and five IP addresses with the most alerts in 7 days | Hidden |
| Detection coverage | Rules active, in staging and paused; ATT&CK tactics covered; sources with no active rule | "Enable recommended rules" button |
| This month | GB ingested, the rate, the amount: the exact formula from section 8 | Shown at zero |
| Recent activity | The last ten audit events (rule changed, source added, role granted) | Hidden |

Home is role-aware: an analyst sees alerts first and no cost panel; an ingest-only role
sees connections health only.

## 5. Connections

A **connection** is what the user thinks in: "CloudTrail from this bucket", "Okta from
this tenant". Underneath it is a storage account plus an index rule (files in object
storage), or a collect rule (API pull, HTTP push, stream) plus the index rule that reads
what the collector wrote. The UI and the API expose connections; the lower-level objects
stay available for automation.

### 5.1 Catalog

A searchable grid of every source type, grouped by category (cloud, identity, code,
endpoint, network, SaaS, custom). Each card shows the name, how it connects (badges: S3,
API pull, push, stream), the typical setup time, and how many detection rules ship for it.
Connected sources show a health dot on their card. Search matches name, vendor and
category. A "Custom" group covers any JSON, CSV or text in a bucket, HTTP push and syslog.

### 5.2 Setup flow

Four steps, always the same shape, with a progress bar and a way back at every step.

1. **Choose.** What this source is, what it costs to run (API calls, expected volume), the
   exact permissions needed, and the setup time.
2. **Authorize.**
   - *Object storage*: pick a linked storage account or link one. Linking offers three
     ways side by side: a one-click CloudFormation launch link with the external id
     filled in, a Terraform snippet, and AWS CLI commands. A "Check access" button reads
     the bucket and reports each permission as pass or fail with the fix for each failure.
   - *API pull*: the fields the vendor needs (domain, token, client id and secret), each
     with a one-line hint and a link to the vendor's page where it is created, and the
     minimum scopes listed. "Test connection" makes one real read call and shows the
     vendor's answer in plain words.
   - *HTTP push*: we generate the endpoint and a token and show ready-to-paste settings
     for the sender (curl, Fluent Bit, Vector, Cribl, the vendor's webhook form). The step
     waits and shows "Waiting for the first event" until one arrives.
   - *Stream*: brokers or stream name, auth, then "Test connection" lists topics or shards.
3. **Preview.** For storage we scan the bucket, recognise known layouts by key pattern and
   propose the prefix and source type. Then we parse the newest files or the first events
   and show, per sample event: raw, parsed, normalised fields, the timestamp we chose, and
   any warning (unparsed lines, missing time, unknown fields). The user can adjust format,
   compression and transform steps here and see the preview update.
4. **Go live.** Choose the index (default: one per source type), the retention, and
   whether to backfill history and how far back (with the estimated GB and time). The
   final button creates the connection and lands on its detail page with a live event
   counter.

After go-live the page offers the next actions: "Enable the N recommended rules for this
source", "Open in Search", "Add another source".

### 5.3 Connection detail and health

- Status: `healthy`, `delayed`, `quiet`, `failing`, `paused` or `waiting`, with the reason in
  words. `waiting` is a connection that has received no new event yet: just created, or
  loaded only by a backfill. It is not a fault and never turns into `quiet` before the
  first event arrives.
- Last event time, ingest lag (p50, p95), events and GB per hour for 7 days, bad records,
  API errors and throttling for pull sources, queue depth for storage notifications.
- **Quiet source detection**: each connection has an expected cadence, learned from its
  first week and editable. When it is quiet for longer than expected, the connection turns
  amber, appears in Home under "Needs attention", and raises a system alert
  (`system.source.quiet`) through the normal sinks. Same for repeated auth failures
  (`system.source.auth-failed`) and a credential that expires soon.
- Tabs: Overview, Sample events, Fields (fill rate and top values), Transforms (with
  preview), Rules (rules available for this source and their state), Backfills, History
  (audit of changes).
- Actions: pause, resume, edit, rotate credentials, backfill, delete (asks for the name).

### 5.4 API

| Method and path | Purpose |
|---|---|
| `GET /v1/connections`, `POST /v1/connections`, `GET/PUT/DELETE /v1/connections/{id}` | Connections as the user sees them. `POST` creates the underlying storage, collect and index rules in one transaction |
| `POST /v1/connections/test` | Run the authorize check for a draft connection without saving it. Returns per-check pass or fail with a fix |
| `POST /v1/connections/discover` | For storage: list top prefixes and the source types recognised under each |
| `POST /v1/connections/preview` | Parse sample files or events for a draft connection; returns per-event raw, parsed, normalised, warnings |
| `GET /v1/connections/{id}/health` | Status, reason, lag, volumes, errors |
| `POST /v1/connections/{id}/pause`, `/resume`, `/rotate` | Lifecycle |

## 6. Search, alerts, cases, entities, detections

**Search.** Editor with syntax highlighting, autocomplete for fields, values, stages and
functions (`POST /v1/query/suggest`), an underline at the error position, a time picker
with relative and absolute ranges, an events-over-time histogram (`POST
/v1/query/histogram`), a field sidebar (top fields with counts; click to include or
exclude), table and JSON views, column picker, event detail drawer with "show surrounding
events" pivots by user, IP, host or key, save and share (a link that carries query and
time range), export as CSV or JSON lines, "create rule from this query", "add to
dashboard", and a line of query facts (exact or verified, pushed down or scanned, events
scanned, time).

**Alerts.** Queue with filters (status, severity, rule, source, assignee, tag, time) and
bulk actions. Alert detail shows why it fired (rule, query, window, count), the sample
events, entity chips that open entity pages, earlier alerts with the same group value, the
runbook link, and a notes thread. Status: `open` → `acknowledged` → `closed` with a
resolution (`true_positive`, `false_positive`, `benign`, `duplicate`). "Tune rule" opens
an exception pre-filled from the alert's group value.

**Cases.** A case groups alerts that belong to one investigation: title, severity, owner,
status (`open`, `in_progress`, `resolved`), linked alerts, pinned events and saved
queries, a timeline that merges alert times, notes and status changes, tasks with
checkboxes, and an export (Markdown and JSON) for the post-incident report.

**Entities.** Kinds: `user`, `ip`, `host`, `access_key`, `domain`, `hash`. Entity values
come from the normalised `ecs.*` fields. An entity page shows first and last seen, which
sources mention it, activity over time, a compact newest-first timeline across all
sources, related alerts and cases, related entities (for a user: IPs and hosts seen with
it), and lookups (GeoIP, threat intelligence matches).

**Detections.** Rule list with status, severity, hits in 7 days, last fired, errors and a
noise figure (alerts per day, share closed as false positive). Rule editor with YAML and a
form side by side, inline tests, a backtest over a chosen history range, and a preview of
the alert as each sink will render it. Staging to active is an explicit promotion.
Exceptions are first-class: a list of filters per rule (each with author, reason and
optional expiry) that are AND-NOT-ed onto the rule's filter. Rule packs can be installed
and updated with a diff. The ATT&CK matrix shows covered techniques by tactic and what is
missing for the sources connected.

## 7. Access control

The user documentation of this section is `docs/site/admin/roles-and-permissions.md` (roles,
permissions, how roles combine) and `docs/site/admin/data-scope.md` (where a data scope
applies). Code: `trailgrep.auth` (`permissions`, `rbac`, `scope`, `globs`),
`trailgrep.server.scoped` (searches), `trailgrep.server.derived` (normalised values of masked
fields) and `trailgrep.server.visibility` (records made from events).

### 7.1 Permissions and roles

- **Permissions** are named `resource:action` (`query:run`, `alerts:write`,
  `rules:write`, `rules:promote`, `connections:write`, `sinks:write`, `lookups:write`,
  `cases:write`, `dashboards:write`, `users:manage`, `keys:manage`, `settings:write`,
  `audit:read`, `usage:read`, `health:read`, `agents:use`, `ingest:write`). Read permissions
  exist for each resource. The catalogue is `trailgrep.auth.permissions`; a name that is not in
  it is refused for everyone.
- **Built-in roles**: `admin` (everything), `detection_engineer` (rules, lookups,
  dashboards, read everything else), `analyst` (query, alerts, cases, entities,
  dashboards; no rule or connection changes), `reader` (read only), `ingest` (push
  endpoints only), `agent` (what an AI agent gets by default: query, read alerts and
  rules, propose rules into staging; nothing else). Custom roles combine permissions.
- A principal with several roles gets the union of permissions.
- Every decision is made on the server. The UI hides what a role cannot do; the API
  refuses it regardless. Denials are written to the audit index as `access.denied`.
- Bodies that decide who may do what are strict: an unknown field in a role, a user, an
  API key or a SCIM token is a 400 (`unknown_field`, or `invalid_role` for a role) and
  nothing is saved, so a misspelt `restriction_filter` cannot store a role that limits
  less than its author meant.
- **Steps that need more than the resource's write permission.** What can silence or
  open alerts for everyone is held to the higher permission:
  - Making a rule active, pausing an active rule, deleting a rule that is not in
    `staging` and a sync need `rules:promote`. Without it, a change to what an active
    rule detects is saved and sends the rule back to `staging`. A maintenance window,
    an override and an exception on an **active** rule need `rules:promote` too; on a
    rule in `staging` or paused, `rules:write` is enough. So do another `pack` or other
    `tags` for an active rule (a pack's maintenance windows mute its rules, sinks route
    by tag), and sending a pack with an active or a paused rule back to `staging`. A
    window made without `rules:promote` never mutes an active rule. Removing an exception needs
    `rules:write` only.
  - `POST /v1/rules/backtest` reads events as the caller. With `open_alerts` it also
    needs `alerts:write` and an unrestricted data scope (403 with `reason: data_scope`
    otherwise): an alert is a shared record and is opened only from all of the data.
  - A playbook run that waits for approval is not approved by whoever asked for it. An
    API key counts as its owner and as the person who made it (`reason: requester_key`).
- **Sign-in.** Passwords follow a policy (length, not the user name, not a common
  password: `password_reject_username`, `password_reject_common`). A second step with an
  authenticator app is offered to every user and required for all when `require_mfa` is
  on. A user sees and ends their own browser sessions (`GET /v1/sessions`). User
  documentation: `docs/site/admin/authentication.md` and `docs/site/admin/mfa.md`.
- **Who made a key.** An API key records its owner and who made it (`created_by_id`,
  `created_by_name`, `created_by_other`, `created_by_note`). A key made for another
  person needs `keys:manage`, is audited as `api_key.create_for_other`, and is refused
  when `keys_for_other_people` is off.

### 7.2 Data scope

Every role carries a data scope with three parts:

| Part | Role field | Meaning |
|---|---|---|
| Indexes | `indexes` | Index name patterns the role may read (`*` is any run of characters). The built-in indexes are never matched by a pattern: `_audit` needs `audit:read`, `_usage` needs `usage:read`, `_detections` needs `alerts:read` |
| Restriction filter | `restriction_filter` | A filter in the query language (no stages, no `_index`, no `let`, no subquery). An event that does not pass it is invisible to the role |
| Masked fields | `masked_fields` | Field globs (`*` inside one path segment, `**` across segments). A masked field, or anything below a masked object, is removed from what the role is shown, together with the normalised `ecs.*` values computed from it, and may not be named by it |

Several roles combine **per index**, so that more roles never reveal less than one of
them alone and never more than the roles together allow: index patterns are a union; for
one index, an unrestricted grant wins, otherwise restriction filters are OR-ed; a field
is masked only if every role that grants the index masks it.

### 7.3 Searches

Every search runs through `App.query` as the caller: `POST /v1/query`, query jobs,
exports, the histogram, field listings, autocomplete, the context view, dashboard panels,
entity pages, rule backtests, compliance evidence queries, report queries and every MCP
tool that reads events.

- **Indexes.** A query and each of its subqueries is rewritten to name exactly the
  indexes it reads. Without `_index` that is every ordinary index the caller may read. A
  built-in index is read only when named. Naming an index outside the scope is a 403.
  `_detections` is not searchable by a caller whose scope is limited in any way, because
  a detection carries text and sample events from any index; such a caller reads alerts
  through the alert routes.
- **Restriction filter.** AND-ed into the query and every subquery, at every depth.
- **Masked fields.** A query that names a masked field, or a field glob that could reach
  one, is refused with 403 `masked_field`, so a value cannot leak through a filter or a
  group-by. Masked fields are removed from every event and result table.
- **Values that a query moves.** A mask is a path in the stored event. The executor
  applies it to the events as they are read (`execute`'s `mask`): always to the events of
  a subquery (a `join`, a `let`, a set, `toscalar`), and to the events of the main query
  before `rename`, the one stage that moves an object with everything in it. So
  `rename user as u` moves `user` without the masked `user.email`. Every other stage
  reads only the leaves of the fields it names, and those names are checked.
- **Normalised values.** Every source writes an `ecs` object computed from the vendor's
  fields, so a masked value may be stored a second time (`ecs.source.ip` from CloudTrail's
  `sourceIPAddress`, `ecs.user.target.name` from `requestParameters.userName`). For a
  caller with masks this is decided per event, with no table of field pairs
  (`trailgrep.server.derived.mask_event`): remove the masked fields, run the normaliser of
  the event's source type again on what is left, and keep only the `ecs` values that come
  out equal to the stored ones. A value the normaliser can no longer produce, or would
  now take from another field, is removed and nothing is put in its place. An explicit
  mask on an `ecs.*` path hides that path only.
- **Free text.** A bare term searches every field. For a caller with masked fields, hits
  are checked again after masking and only those that still match are kept; the reported
  count is the count kept.
- **Queries that name a normalised field.** The engine cannot tell which events took an
  `ecs` value from a masked field. When the caller's role masks anything and the query
  names an `ecs.*` field, or a field glob whose first segment holds a wildcard, the query
  is answered from the events as the caller sees them, not by the engine: a filter on a
  masked copy matches nothing and a group-by on it shows no values.
- **In memory.** Three cases are run in memory (scan, mask, stages) within the scan limit
  (`query_max_scan`, 200,000 events by default; `meta.partial` when the scan stops there):
  the indexes of one query are restricted or masked differently; a caller with masks uses
  a bare term; a caller with masks names a normalised field. A query with subqueries or
  `let` bindings cannot be run that way and is refused with 400 `scope_conflict` and a
  message that says what to change (name one index; name the field to search; use the
  vendor's own field in place of the `ecs.*` one).

### 7.4 Records made from events

Alerts are kept in the metadata store, not in an index, so the search rules do not
reach them. `trailgrep.server.visibility` is the one rule, used by the alert, case, entity
and playbook routes, Home, the MCP tools, the AI analyst and compliance evidence.

| Part | Rule for an alert |
|---|---|
| Indexes | Shown only when the caller may read every index its events came from (`provenance.indexes` and the `_index` of each sample). `provenance.indexes` is taken from what was read, never from the samples: the indexes a search went over and those its subqueries name, the index of every event counted at ingest or held by a replay, the indexes of the member detections of a correlation rule (`provenance.indexes_from: "read"`). Where the read does not say it, it is every index the rule names (`"rule"`), `*` when it names none. A record without `indexes_from` was made before 30 Dec 2026 and is given the indexes of its rule when the detect service starts |
| Restriction filter | Shown only when every event the alert was made from passes the caller's filter for its index: each sample event is judged, and the alert has to show the same for the events it only counted (`provenance.events`, below) |
| Masked fields | Masked fields are removed from the sample events, with the normalised values computed from them (7.3). The title, summary fields, group values and runbook link are shown only when none of the event fields they were made from is masked. A withheld title becomes the rule's name |
| Masked fields, text made from `ecs.*` | An alert keeps a few sample events, not the events its text came from, so text made from a normalised field cannot be traced. For a caller with masks, a group value or a summary field made from exactly one normalised field is shown only when a sample event the caller sees carries that value in that field; a title, a runbook link or any text made from several fields of which one is normalised is withheld |

Masks and filters are rules about the stored event. An alert records how its sample
events relate to the stored events (`provenance.samples`, written by
`trailgrep.detect.alerting.provenance`): `{"stored": true}` for stored events (a rule
that only filters, a table rule, a first-seen rule); `{"stored": false, "changed":
[...], "made": {...}}` for a rule that returns events and wrote, renamed or dropped
fields in them; `{"stored": false}` when that cannot be said (a join, a `let`, a
correlation rule). For changed samples a caller with masks is shown a field the query
made only when none of its sources is masked, and never the `ecs` object; a caller
with a filter is not shown the alert when the query changed a field the filter reads.
When it cannot be said, or the alert has no such record and was not made at ingest,
the samples are withheld from a caller with masks and the alert is not shown to a
caller with a filter.

A count and a text are made from every event of a group, and an alert keeps five. So an
alert also records what holds for every event it was made from (`provenance.events`,
written by `trailgrep.detect.alerting.events_made`): `all`, true when the alert is
made from its samples alone (for a rule that returns events, every record of the group
is a sample and the count is their number; for a table, the rule's stages run over the
samples alone give the rows of the group again, so a count is never taken on trust);
`where`, the and-ed parts of the rule's filter, each as a text
that is the same wherever the same part is written; `same`, the group fields whose
group value is the field's own value in each of those events. A caller with a
restriction filter is shown the alert when `all` is true, or when each and-ed part of
their filter is one of `where` or is `field=value` with `field` in `same` and the
alert's group value equal to `value` (an `or` needs one side). A rule that reads rows
through another query, a correlation rule and an alert without the record show
nothing, and are not shown to such a caller. A first-seen rule never says `all`.

An alert that lost something carries `redacted` (a list of `sample_events`, `title`,
`fields`, `group`, `runbook_url`) and `redacted_note`. An alert outside the scope is
answered exactly like one that does not exist (404), is left out of lists and totals, and
is listed under `failed` in a bulk change.

| Reader | Rule |
|---|---|
| Cases | A case is shown only when the caller may see every linked alert and every pinned event in full (nothing withheld). Otherwise 404, and left out of lists and counts. Linking an alert needs the alert in full. A pinned event counts as seen in full only when the server read it from an index itself (by `event_id`, or an `event` that is the same as the stored one) and recorded that on the pin (`stored`: the index, whether the copy is whole, the mark of the scope it was read under); any other pinned event hides the case from a caller with a limited scope, and such a caller is refused an `event` that cannot be checked |
| Home | Alert counts and top entities are counted alert by alert |
| Entity pages | Events through `App.query`; related alerts and cases through the rules above |
| MCP tools, AI analyst | Events through `App.query`; alerts and cases through the rules above; triage of a hidden alert is a 404. The hosted agent backend calls the tools with its own API key, so that key's role is the limit |
| Playbook runs | A run is shown only when the caller may see its alert in full, or, for a run with no alert, to the person who asked for it. A limited caller cannot start a run for an alert they do not see in full |
| Report output | A kept run records a fingerprint of the scope it was made with. A limited caller may read it only when their own fingerprint is the same; each run carries `readable` |
| Compliance evidence | Queries run as the requesting account. Platform items need the permission that reads them directly. Alert and case counts include only what the account may see, and the note says so |

### 7.5 Who things run as

- **Detection rules** run as the system, not as their author, and are therefore not
  scoped; who may create or change them is (`rules:write`, `rules:promote`). The alerts
  they make are scoped per reader as above.
- **Scheduled reports** run as their **owner**, with the owner's current roles and data
  scope (or as the API key the report was saved with). Only the owner may change a
  report; anyone else with `dashboards:write` takes ownership first, and it then runs as
  them. When the owner is gone, disabled or no longer holds `dashboards:write` and
  `query:run`, the run fails and says so. "Run now" and preview run as the caller.
- **Query jobs** run as the principal that created them and are readable only by it.
- **Sinks** deliver alerts as stored. A data scope does not apply to what leaves through
  a sink.
- **Dashboards and saved queries** have an owner, a `visibility` (`workspace`, the
  default; `roles` with `shared_with_roles`; or `private`) and `editors`, a list of roles
  whose holders may change them. The owner, the holders of a named role and a caller with
  `settings:write` see one; to anyone else it does not exist (404). Only the owner
  changes who may see or change it, and only the owner deletes it; anyone else with
  `dashboards:write` takes ownership first, which is audited. Sharing decides who sees
  the definition, never the data: every panel runs as the person looking at it
  (`trailgrep.dashboards.sharing`).

### 7.6 Failing closed

When the server cannot tell whether a caller may see something, it is not shown: an
alert that does not record its indexes, an alert without sample events for a caller with
a restriction filter, a restriction filter that no longer parses (searches answer 403
`restriction_invalid`), alert text whose source fields are not recorded, a caller whose
scope cannot be read, and a report run without a scope fingerprint.

### 7.7 Limits of masking

Stated in `docs/site/admin/data-scope.md` under "What masking does not cover":

1. **Path globs, not values.** A mask hides the paths it matches and the normalised
   values computed from them. `userIdentity.accessKeyId` does not cover
   `responseElements.accessKey.accessKeyId`; `**.accessKeyId` covers both. Free text that
   happens to hold a value is not covered.
2. **Sources without a normaliser.** An event whose `_type` is unknown, or whose source
   has no normaliser (custom sources), cannot be checked: a caller with masks gets it
   without its `ecs` object.
3. **Enrichment.** Fields added by transform steps (lookups, GeoIP, threat intelligence)
   are not recomputed. They are masked by their own names.
4. **Normaliser changes.** After an upgrade that changes a normaliser, older events may
   show fewer `ecs` values to a role with masks, because the stored value is no longer
   reproduced. Never more.

A mask on a field that every event of a source carries makes every alert of that source
`redacted` for the holder, and a case that links one is then hidden (7.4).

## 8. Price

The price is defined in one place: `docs/spec/pricing.md`. In short:

- One meter: **GB ingested**, measured as the uncompressed size in bytes of each event's
  source fields as indexed (before we add normalised fields). It is recorded per event
  batch in the `_usage` index, so a customer can recompute the bill with one query.
- Not metered: queries, scanned bytes, users, API calls, rules, alerts, sources, agents.
- Three plans. **Open source, self-hosted** is free under the open-source licence; the
  customer pays their own cloud bill. **Startup**, hosted, is $20 a month for a workspace,
  charged for every calendar month, plus $0.10 per GB ingested with the index in the
  customer's bucket. When we keep the index, each GB costs $0.005 more for each month of
  retention. **Enterprise** has no list price: talk to us.
- The rate is the same for every index, whatever its profile, and no GB is free. The
  monthly amount is `base fee + sum over indexes (GB this month × rate of that index)`,
  with fixed rules for rounding, so the same usage always gives the same bill.
- The hosted service does not exist yet, so the Startup price is a proposal. A
  self-hosted install still shows what its usage would cost at the list price, or at a
  price table the administrator sets (internal chargeback), which can hold a rate per
  profile, a free allowance and its own base fee.
- The cost model (`bench/costmodel.py`, output in `bench/results/costmodel.json`) turns
  the measured ingest CPU time, index size and bucket requests of the built-in engine
  into the infrastructure cost per GB, self-hosted and hosted, and into the margin the
  list price leaves on each measured data set. It computes every published example with
  the product's own bill function.

## 9. What a SIEM must do, and where it lives

| Capability | Where | Notes |
|---|---|---|
| Collect from cloud storage, vendor APIs, HTTP push, syslog, streams | `sources/`, `collect/`, `ingest/`, `objstore/`, `aws/`, `streams/` | Guided setup in section 5 |
| Parse, normalise, transform, redact, enrich | `ingest/`, `sources/`, `enrich/` | Normalised `ecs.*` fields; lookup tables, GeoIP, threat intelligence |
| Store with retention per index, cheaply | The search engine, `engine/`: the built-in engine on a folder or object storage by default, Quickwit by a setting | Retention per index; legal hold flag stops deletion |
| Search and analyse | `query/` | Query language with stages, joins, subqueries |
| Detect: single-event, threshold, sequence, correlation, baseline, new-value, threat-intel match | `detect/`, `rules/` | Streaming and scheduled; Sigma import; rule packs |
| Alert and notify | `sinks/` | Routing, digests, retries |
| Triage and cases | `cases/`, web app | Alert workflow, cases, notes, export |
| Investigate entities | `entities/`, web app, MCP | Entity pages and timelines |
| Dashboards and scheduled reports | `dashboards/`, `reports/` | Panels are queries; reports by email or to object storage |
| Compliance evidence | `reports/`, `rules/compliance/` | Control-mapped report packs; retention and access evidence |
| Response actions | `respond/` | Playbooks with approval: webhook, disable user, revoke key, with an audit trail |
| Access control, SSO, SCIM, audit | `auth/`, `store/`, `sysindex/` | Section 7; `_audit` index |
| Self-monitoring | `health/`, `sysindex/` | Quiet sources, lag, rule errors, sink failures, capacity |
| Usage and cost | `sysindex/`, web app | `_usage` index; section 8 |
| API, SDK, CLI, notebooks | `api/`, `sdk/`, `cli/`, `notebooks/` | Everything scriptable |
| AI agents | `mcp/`, `agent/`, `skills/` | MCP server, triage agent, skills |
| Detection engineering workflow | `detect/`, CLI | Tests, backtests, staging, exceptions, git sync, coverage |
| Deploy, upgrade, back up | `deploy/` | Local, Docker, AWS templates, Helm |

## 10. Not in v1

- Multi-tenant workspaces inside one deployment. Use one deployment per tenant, or
  index-scoped roles for teams that share one.
- SAML single sign-on (OIDC is supported).
- An endpoint agent. We read what endpoint products and forwarders already export.
- Packet capture and network sensors.
