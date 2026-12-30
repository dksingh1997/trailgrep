---
title: Alert formatting
description: Write the title, body and fields of an alert with templates, and control what each sink sends.
order: 50
---

# Alert formatting

An alert has a title, a body, a list of fields and a few links. A detection rule sets
them in its `alert` block with templates that take values from the event that matched.
Each sink then lays the alert out for its destination. Read this page to write those
templates, to give one sink its own text, and to see how event data is kept from changing
the layout of a message.

## The shortest example

Take an email sink:

```yaml
name: secops-email
type: email
config:
  smtp_host: smtp.example.com
  from: Trailgrep <alerts@example.com>
  to: [secops@example.com]
```

and a detection rule with this `alert` block:

```yaml
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.userName }}"
  body: |
    **{{ userIdentity.userName }}** created an access key for `{{ requestParameters.userName }}` from {{ sourceIPAddress }}.

    {% if severity in ["high", "critical"] %}
    Look at this today. Start with the [runbook]({{ runbook }}).
    {% endif %}
  fields:
    - {label: Actor, value: "{{ userIdentity.arn }}"}
    - {label: Error, value: '{{ errorCode | default("none") }}'}
  runbook: https://example.com/runbooks/iam-keys
```

For the [sample alert](#the-sample-alert) the sink sends this message. The HTML part of
the message has the same content and is left out here.

```text
SMTP smtp://smtp.example.com:587
Date: Sun, 20 Dec 2026 10:05:00 GMT
Subject: [Trailgrep] [HIGH] Access key created for deploy-bot by alice
From: Trailgrep <alerts@example.com>
To: secops@example.com
Message-ID: <fd46fc03d1989ed91b1a4a59e26fa075@example.com>
X-Trailgrep-Event: alert.triggered
Auto-Submitted: auto-generated

Access key created for deploy-bot by alice

alice created an access key for deploy-bot from 198.51.100.7.

Look at this today. Start with the runbook (https://example.com/runbooks/iam-keys).

Severity: High
Rule: aws.iam.access-key-created-for-another-user
Events: 1
Time: 2026-12-20 10:05 UTC
Actor: arn:aws:iam::111122223333:user/alice
Error: none

View alert: https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C
Runbook: https://example.com/runbooks/iam-keys
```

- `title` becomes the subject and the first line.
- `body` is the text under it. The `{% if %}` block is kept because the severity is
  `high`.
- `fields` are added after the lines that the email sink always shows.
- `runbook` is shown as a link by every sink that has a place for one.

All four keys are optional. See [Defaults](#defaults) for what a rule gets without them.

> **Note** The examples on this page were produced with the Python functions that the server calls (`render_preview`, `deliver` with a stand-in for the network). Nothing was sent to a live service.

## The sample alert

Every example on this page is rendered against this alert:

```json
{
  "_time": "2026-12-20T10:05:00.000Z",
  "_type": "trailgrep:detection",
  "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "IAM access key created for another user",
  "severity": "high",
  "status": "active",
  "tags": ["attack.persistence", "attack.t1098.001"],
  "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
  "window_start": "2026-12-20T10:00:00.000Z",
  "window_end": "2026-12-20T10:05:00.000Z",
  "count": 1,
  "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "fields": [{"label": "Source IP", "value": "198.51.100.7"}],
  "samples": [
    {
      "_time": "2026-12-20T10:01:00.000Z",
      "_type": "aws:cloudtrail",
      "eventName": "CreateAccessKey",
      "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"},
      "requestParameters": {"userName": "deploy-bot"},
      "sourceIPAddress": "198.51.100.7"
    }
  ],
  "mode": "stream",
  "latency_ms": 840
}
```

Its rule has the ID `aws.iam.access-key-created-for-another-user`, the name
`IAM access key created for another user`, the window `5m` and this description: *A
principal created an access key for a different IAM user, a common persistence step.*

`title` and `fields` hold what the rule's own templates produced when the alert was
raised. An `alert` block on this page stands for the whole `alert` block of that rule,
and its example shows the alert as the changed rule raises it.

## Placeholders

`{{ name }}` prints a value. A name is a field of the event that matched, or one of the
[names that Trailgrep supplies](#names-you-can-use). A dot reaches into a nested object and
`[0]` picks an item of a list.

| Template | Result |
|---|---|
| `{{ eventName }}` | `CreateAccessKey` |
| `{{ userIdentity.arn }}` | `arn:aws:iam::111122223333:user/alice` |
| `{{ requestParameters.userName }}` | `deploy-bot` |
| `{{ errorCode }}` | (empty) |
| `{{ tags[0] }}` | `attack.persistence` |
| `{{ tags[-1] }}` | `attack.t1098.001` |
| `{{ samples[0].sourceIPAddress }}` | `198.51.100.7` |
| `{{ group.userIdentity.arn }}` | `arn:aws:iam::111122223333:user/alice` |
| `{{ tags }}` | `attack.persistence, attack.t1098.001` |
| `{{ group }}` | `{"userIdentity.arn":"arn:aws:iam::111122223333:user/alice"}` |

- A value that does not exist prints nothing. It is not an error, because events of one
  rule do not all have the same fields.
- A list prints its items with a comma between them. An object prints as JSON.
- A field name that itself contains a dot, such as the keys of `group`, is found as well.
  The nested reading is tried first.
- `{# text #}` is a comment. It prints nothing.

## Names you can use

| Name | Holds | Example | Result |
|---|---|---|---|
| An event field | A field of the first sample event of the alert. | `{{ eventName }}` | `CreateAccessKey` |
| `event` | The first sample event as a whole. | `{{ event._type }}` | `aws:cloudtrail` |
| `samples` | The sample events stored with the alert. `rows` is another name for it. | `{{ samples \| length }}` | `1` |
| `row` | The result row that raised the alert when the alert carries one, otherwise the first sample event. | `{{ row.sourceIPAddress }}` | `198.51.100.7` |
| `rule` | `id`, `name`, `severity`, `description`, `tags`, `query`, `window`, `author` and `references` of the rule. | `{{ rule.name }}` | `IAM access key created for another user` |
| `severity` | The severity of the alert. | `{{ severity }}` | `high` |
| `status` | The status of the rule that raised the alert. | `{{ status }}` | `active` |
| `count` | How many events matched. For an alert that was raised from a part of its window this is a lower bound, and `detection.partial` is `true`. See [Rule health](rule-health.md). | `{{ count }}` | `1` |
| `window` | The window of the rule. | `{{ window }}` | `5m` |
| `window_start`, `window_end` | The time range the rule looked at. | `{{ window_start }}` | `2026-12-20T10:00:00.000Z` |
| `time` | The time of the alert. | `{{ time }}` | `2026-12-20T10:05:00.000Z` |
| `title` | The title of the alert. In a `body` it is the finished title. | `{{ title }}` | `Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice` |
| `fields` | The fields of the alert, each with a `label` and a `value`. | `{{ fields[0].value }}` | `198.51.100.7` |
| `tags` | The tags of the rule. | `{{ tags \| last }}` | `attack.t1098.001` |
| `group` | The `group_by` values of this alert, by field name. | `{{ group \| keys }}` | `userIdentity.arn` |
| `detection_id` | The ID of the alert. | `{{ detection_id }}` | `d_01JFM3Z8Q4X7T2V9B6KDNRHW5C` |
| `detection` | The whole alert record, as shown above. | `{{ detection.mode }}` | `stream` |
| `link` | The address of the alert in Trailgrep. Empty when the server does not know its own public address. | `{{ link }}` | `https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C` |
| `runbook` | The runbook link of the rule. | `{{ runbook }}` | `https://example.com/runbooks/iam-keys` |
| `sink` | The `name` and `type` of the sink the text is for. | `{{ sink.type }}` | `slack` |
| `action` | `trigger`, or `resolve` when the alert was closed. | `{{ action }}` | `trigger` |
| `test` | `true` in a test alert. | `{{ test }}` | `false` |
| `digest`, `alerts`, `suppressed_count` | Set in a digest and in a rate-limit summary. See [Sinks](sinks.md#digests). | `{{ digest }}` | `false` |

A name in this table wins over an event field of the same name. When your events have a
field called `severity`, read it with `{{ event.severity }}`.

## Filters

A filter changes a value. It follows the value after a `|`, as in
`{{ severity | upper }}`. Filters run from left to right, so
`{{ errorCode | default(eventName) | upper }}` falls back first and changes the case
second. An argument is a quoted text, a number or a name.

| Filter | What it does | Example | Result |
|---|---|---|---|
| `default(x)` | Uses `x` when the value is missing, null or empty. | `{{ errorCode \| default("none") }}` | `none` |
| `upper`, `lower` | Changes the case. | `{{ severity \| upper }}` | `HIGH` |
| `capitalize` | Makes the first letter a capital. | `{{ severity \| capitalize }}` | `High` |
| `title` | Makes the first letter of every word a capital. | `{{ rule.name \| title }}` | `Iam Access Key Created For Another User` |
| `trim` | Removes spaces and line breaks at both ends. | `{{ "  deploy-bot " \| trim }}` | `deploy-bot` |
| `truncate(n)` | Cuts to at most `n` characters and ends with `...`. `truncate(n, "")` cuts without the dots. Default: 200. | `{{ rule.description \| truncate(40) }}` | `A principal created an access key for...` |
| `replace(a, b)` | Replaces every `a` with `b`. | `{{ requestParameters.userName \| replace("-", " ") }}` | `deploy bot` |
| `mask(n)` | Shows the last `n` characters and hides the rest. Default: 4. | `{{ userIdentity.arn \| mask(5) }}` | `*******************************alice` |
| `join(x)` | Joins a list with `x` between the items. Default: a comma and a space. | `{{ tags \| join(" and ") }}` | `attack.persistence and attack.t1098.001` |
| `length` | Counts the items of a list or the characters of a text. `count` is the same filter. | `{{ tags \| length }}` | `2` |
| `first`, `last` | Picks the first or the last item of a list. | `{{ tags \| first }}` | `attack.persistence` |
| `limit(n)` | Keeps the first `n` items. Default: 10. | `{{ tags \| limit(1) }}` | `attack.persistence` |
| `sort` | Sorts a list. | `{{ tags \| sort \| last }}` | `attack.t1098.001` |
| `unique` | Removes repeated items. | `{{ tags \| unique \| length }}` | `2` |
| `keys` | Lists the keys of an object. | `{{ userIdentity \| keys }}` | `arn, userName` |
| `json` | Prints the value as JSON. `json(2)` indents by two spaces. | `{{ tags \| json }}` | `["attack.persistence","attack.t1098.001"]` |
| `round(n)` | Rounds a number to `n` decimals. Default: 0. | `{{ 0.84 \| round(1) }}` | `0.8` |
| `int` | Turns a value into a whole number. | `{{ "42" \| int }}` | `42` |
| `string` | Turns a value into text. | `{{ count \| string }}` | `1` |
| `urlencode` | Percent-encodes a value. | `{{ userIdentity.arn \| urlencode }}` | `arn%3Aaws%3Aiam%3A%3A111122223333%3Auser%2Falice` |
| `date(f)` | Formats a time in UTC with `strftime` codes. Default: `%Y-%m-%d %H:%M:%S UTC`. A value that is not a time is left as it is. | `{{ time \| date("%Y-%m-%d %H:%M") }}` | `2026-12-20 10:05` |

An unknown filter is an error. The message lists the filters that exist.

## Conditions

`{% if %}` keeps a part of the text only when a condition holds. `{% elif %}` and
`{% else %}` are optional.

| Template | Result |
|---|---|
| `{% if severity == "critical" %}Page now{% elif severity == "high" %}Look today{% else %}Review this week{% endif %}` | `Look today` |
| `{% if errorCode %}Failed: {{ errorCode }}{% else %}Succeeded{% endif %}` | `Succeeded` |
| `{{ count }} event{% if count != 1 %}s{% endif %}` | `1 event` |
| `{% if "attack.persistence" in tags %}persistence{% endif %}` | `persistence` |
| `{% if tags \| length > 1 %}several tags{% endif %}` | `several tags` |
| `{% if not errorCode %}no error{% endif %}` | `no error` |

A value on its own is false when it is missing, null, `false`, `0`, an empty text, an
empty list or an empty object. Every other value is true, including the text `"false"`.

## Loops

`{% for %}` repeats a part of the text for every item of a list, or for every key and
value of an object.

| Template | Result |
|---|---|
| `{% for tag in tags %}{{ tag }}{% if not loop.last %}, {% endif %}{% endfor %}` | `attack.persistence, attack.t1098.001` |
| `{% for tag in tags %}{{ loop.index }}. {{ tag }}{% if not loop.last %}; {% endif %}{% endfor %}` | `1. attack.persistence; 2. attack.t1098.001` |
| `{% for key, value in group %}{{ key }} is {{ value }}{% endfor %}` | `userIdentity.arn is arn:aws:iam::111122223333:user/alice` |
| `{% for row in samples %}{{ row.eventName }} from {{ row.sourceIPAddress }}{% endfor %}` | `CreateAccessKey from 198.51.100.7` |
| `{% for tag in tags \| limit(1) %}{{ tag }}{% endfor %}` | `attack.persistence` |
| `{% for item in missing %}{{ item }}{% else %}nothing{% endfor %}` | `nothing` |

- Inside a loop, `loop.index` counts from 1 and `loop.index0` from 0. `loop.first` and
  `loop.last` are true for the first and the last item. `loop.length` is the number of
  items.
- `{% else %}` inside a loop is used when there is nothing to loop over.
- A loop stops after 500 items.

## Expressions

A placeholder or a condition can hold an expression instead of one name. Expressions use
the expression syntax of the query language, so what works after `where` in a query
works here.

| Operators | Meaning | Example | Result |
|---|---|---|---|
| `==`, `!=` | Equal and not equal. Text is compared with its case. A number equals its text form. | `{{ severity == "high" }}` | `true` |
| `<`, `<=`, `>`, `>=` | Smaller and larger. | `{{ count >= 1 }}` | `true` |
| `and`, `or`, `not` | Combine conditions. The result is `true` or `false`. | `{{ severity == "critical" or count > 100 }}` | `false` |
| `in` | The value is one of a list. | `{{ eventName in ["CreateAccessKey", "CreateLoginProfile"] }}` | `true` |
| `+`, `-`, `*`, `/`, `%` | Arithmetic on numbers. | `{{ (count + 4) * 2 }}` | `10` |

`+` adds numbers only. With a value that is not a number the result is empty. To join
text, write placeholders next to each other: `{{ eventName }}/{{ sourceIPAddress }}`.

### Query functions

An expression can call the functions of the query language. The result can go through
filters like any other value.

| Query function | Example | Result |
|---|---|---|
| `upper`, `lower` | `{{ upper(eventName) }}` | `CREATEACCESSKEY` |
| `coalesce` | `{{ coalesce(errorCode, "none") }}` | `none` |
| `if` | `{{ if(count > 1, "many", "one") }}` | `one` |
| `concat` | `{{ concat(eventName, "/", sourceIPAddress) }}` | `CreateAccessKey/198.51.100.7` |
| `substr` | `{{ substr(eventName, 0, 6) }}` | `Create` |
| `cidrmatch` | `{{ cidrmatch("198.51.100.0/24", sourceIPAddress) }}` | `true` |
| `round` | `{{ round(detection.latency_ms / 1000, 1) }}` | `0.8` |
| `concat` with a filter | `{{ concat(rule.id, "/", count) \| truncate(12) }}` | `aws.iam.a...` |

To count the items of a list, use the `length` filter and not a function.

## Whitespace

Text outside the tags is kept as you write it. Two rules keep a template readable:

- A `{% %}` tag or a comment that stands alone on its line leaves no empty line behind.
- A dash inside a tag removes the whitespace on that side of the tag. `{%-` removes it
  before the tag and `-%}` after it.

```yaml
alert:
  body: |
    {{ eventName }} by {{ userIdentity.userName }}.
    {% if errorCode %}
    The call failed with {{ errorCode }}.
    {% endif %}

    Tags:
    {% for tag in tags %}
    - {{ tag }}
    {% endfor %}
```

As plain text, with the default title, this alert reads:

```text
IAM access key created for another user

CreateAccessKey by alice.

Tags:

- attack.persistence
- attack.t1098.001
```

| Template | Result |
|---|---|
| `[ {%- if count == 1 -%} one {%- endif -%} ]` | `[one]` |

In YAML, write a body of several lines as a `|` block. In a one-line value, put the
template in single quotes when it contains double quotes, as the `Error` field in
[the shortest example](#the-shortest-example) does.

## Text formatting

A `body` accepts a small set of marks. Each sink turns them into the format of its
destination.

```text
**bold**   _italic_   `code`   [label](https://example.com/page)
- a list item
```

- A line break in the template is a line break in the message. An empty line starts a
  new paragraph.
- A backslash in front of a mark prints the mark itself.
- Headings, numbered lists, tables and images are not supported. Their marks are printed
  as text.
- `title`, field labels and field values are plain text. Marks in them are printed as
  they are.

This is one body as each destination receives it:

```text
template  **{{ eventName }}** by `{{ userIdentity.userName }}` from _{{ sourceIPAddress }}_. See the [runbook]({{ runbook }}).
slack     *CreateAccessKey* by `alice` from _198.51.100.7_. See the <https://example.com/runbooks/iam-keys|runbook>.
email     <p><strong>CreateAccessKey</strong> by <code>alice</code> from <em>198.51.100.7</em>. See the <a href="https://example.com/runbooks/iam-keys">runbook</a>.</p>
github    **CreateAccessKey** by `alice` from _198\.51\.100\.7_\. See the [runbook](https://example.com/runbooks/iam-keys)\.
teams     **CreateAccessKey** by alice from _198.51.100.7_. See the [runbook](https://example.com/runbooks/iam-keys).
jira      [{"type":"text","text":"CreateAccessKey","marks":[{"type":"strong"}]},{"type":"text","text":" by "},{"type":"text","text":"alice","marks":[{"type":"code"}]},{"type":"text","text":" from "},{"type":"text","text":"198.51.100.7","marks":[{"type":"em"}]},{"type":"text","text":". See the "},{"type":"text","text":"runbook","marks":[{"type":"link","attrs":{"href":"https://example.com/runbooks/iam-keys"}}]},{"type":"text","text":"."}]
plain     CreateAccessKey by alice from 198.51.100.7. See the runbook (https://example.com/runbooks/iam-keys).
```

| Line | Used for |
|---|---|
| `slack` | The Slack message. |
| `email` | The HTML part of an email. |
| `github` | The body of a GitHub issue. |
| `teams` | The text of the Teams card. Teams has no code style, so that mark is dropped. |
| `jira` | The Jira description, in Atlassian Document Format. The line shows the content of one paragraph. |
| `plain` | PagerDuty, Opsgenie, Amazon SNS, syslog, the text part of an email, and the `trailgrep.text` value of the webhook record. |

## Escaping

Alert text is built from event data, and an attacker can often choose what an event
contains: a user agent, a file name, a user name. Trailgrep therefore treats three kinds of
text differently:

- **Text you write in a template.** The marks listed under
  [Text formatting](#text-formatting) take effect.
- **Values from events.** They are always printed as literal text, escaped for the
  destination. A value cannot add bold text, a link, a mention, a header or a field.
- **Values from the rule or from Trailgrep**, such as `rule.id`, `link` and `runbook`. They
  are literal text as well, and they may be used as the address of a link.

In this example the `userAgent` field of the event holds the text on the `value` line. It
tries to notify a Slack channel, to add formatting and to add a link. `[ZWSP]` stands for
a zero-width space, a character that takes no room on screen.

```text
template  **Agent:** {{ userAgent }}
value     <!channel> *urgent* <https://evil.example.net|click> @here
slack     *Agent:* &lt;!channel&gt; *[ZWSP]urgent*[ZWSP] &lt;https://evil.example.net|click&gt; @[ZWSP]here
email     <p><strong>Agent:</strong> &lt;!channel&gt; *urgent* &lt;https://evil.example.net|click&gt; @here</p>
github    **Agent\:** &lt;\!channel&gt; \*urgent\* &lt;https\://evil\.example\.net\|click&gt; @[ZWSP]here
teams     **Agent:** <!channel> \*urgent\* <https://evil.example.net|click> @here
jira      [{"type":"text","text":"Agent:","marks":[{"type":"strong"}]},{"type":"text","text":" <!channel> *urgent* <https://evil.example.net|click> @here"}]
plain     Agent: <!channel> *urgent* <https://evil.example.net|click> @here
```

- **Slack:** `<`, `>` and `&` become entities, so `<!channel>` and the link are shown as
  text. A zero-width space after `@` and next to `*`, `_`, `~` and a backtick stops
  mentions and formatting.
- **Email:** the value is HTML-escaped. In a subject or another header, line breaks are
  removed, so a value cannot add a header.
- **GitHub:** every Markdown mark gets a backslash, `<` and `>` become entities, and a
  zero-width space after `@` stops GitHub from notifying a user.
- **Teams:** the Markdown marks that a card understands get a backslash.
- **Jira:** the value is one text node. A text node has no markup.
- **Plain:** the text has no markup meaning at the destination and is sent as it is.

The same is true for text you type that is not one of the marks: a template cannot
mention `@here` either. To notify people in Slack, use the `mention` setting of the
[Slack sink](sinks/slack.md).

> **Note** The escaping was checked against the documented formats of the destinations, not in their live clients. A destination may still turn a bare address inside a value, such as `https://example.net`, into a link on its own.

### Links

A link is the one place where a wrong value does harm without any markup, because it
decides where a click goes. These rules apply to links in a `body`, to `runbook`, to
`actions` and to link values in sink overrides:

- An address must start with `http://` or `https://`.
- The scheme and the host must be written in the template, or come from a value that the
  rule or Trailgrep supplies. Event data cannot provide them.
- After the host, event data is allowed and is percent-encoded.

| Link template | Result |
|---|---|
| `https://example.com/users/{{ userIdentity.userName }}?ip={{ sourceIPAddress }}` | `https://example.com/users/alice?ip=198.51.100.7` |
| `https://example.com/search?q={{ userIdentity.arn }}` | `https://example.com/search?q=arn%3Aaws%3Aiam%3A%3A111122223333%3Auser%2Falice` |
| `{{ link }}?tab=events` | `https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C?tab=events` |
| `https://{{ sourceIPAddress }}/admin` | (refused) |
| `https://example.com{{ eventName }}` | (refused) |
| `{{ userIdentity.arn }}` | (refused) |

A refused link in a `body` is printed as text, the label followed by the address in
parentheses. A refused `runbook`, action or override link is left out. Rule validation
reports a `runbook` or an override link that puts event data in front of the host, so
you see the mistake when you save the rule.

### JSON bodies

The webhook sink can send a JSON body that you write as a template. See
[Webhook sink](sinks/webhook.md#change-the-body). In such a template a placeholder inside
a JSON string is escaped as string content, and a placeholder outside a string is written
as a complete JSON value.

| JSON template | Result |
|---|---|
| `{"user": "{{ requestParameters.userName }}"}` | `{"user": "deploy-bot"}` |
| `{"count": {{ count }}, "tags": {{ tags }}}` | `{"count": 1, "tags": ["attack.persistence", "attack.t1098.001"]}` |
| `{"error": {{ errorCode }}}` | `{"error": null}` |
| `{"test": {{ test }}}` | `{"test": false}` |

Event data cannot end a string early or add a key. This protects the JSON only. What the
text means after that is decided by your receiver: if it posts the text to a chat tool, it
must escape the text for that tool.

## Defaults

Every key of the `alert` block is optional.

| Key | Kind of template | Without it |
|---|---|---|
| `title` | Plain text on one line. | The name of the rule. |
| `body` | Text with [formatting marks](#text-formatting). | The description of the rule, then a sentence with the number of events, the window and the `group_by` values. |
| `fields` | A list of `label` and `value`, both plain text. | No extra fields. Each sink still shows its standard lines, such as severity, rule and time. |
| `runbook` | A [link](#links). | No runbook link. |
| `actions` | A list of `label` and `url`. Each is one more link: a button in Slack and Teams, a link line in the other sinks that show links. | No extra links. |
| `sinks` | [Overrides for one sink](#per-sink-overrides). | Every sink gets the same text. |

A rule that sets only a runbook gets the default title and body:

```yaml
alert:
  runbook: https://example.com/runbooks/iam-keys
```

```text
IAM access key created for another user

A principal created an access key for a different IAM user, a common persistence step.

1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.
```

When the alert was raised from a part of its window, the sentence begins with
`At least`. A `body` of your own can say it with
`{% if detection.partial %}at least {% endif %}{{ count }}`.

Trailgrep puts `Resolved: ` in front of the title of a resolve notification and `[TEST] ` in
front of the title of a test alert. Digests and rate-limit summaries have their own text.
See [Sinks](sinks.md#digests).

## Per-sink overrides

`alert.sinks` gives one sink its own text. The key is the name of a sink or a sink type.
When both match, the name wins.

```yaml
alert:
  title: "Access key created for {{ requestParameters.userName }}"
  body: "{{ userIdentity.arn }} created an access key for {{ requestParameters.userName }}."
  sinks:
    slack:
      title: "New key: {{ requestParameters.userName }}"
    secops-email:
      body: |
        {{ userIdentity.arn }} created an access key for {{ requestParameters.userName }}.

        Source address: {{ sourceIPAddress }}
        Window: {{ window_start | date("%H:%M") }} to {{ window_end | date("%H:%M") }} UTC
      fields:
        - {label: Event time, value: "{{ event._time }}"}
```

Every Slack sink gets the short title. The sink named `secops-email` from
[the shortest example](#the-shortest-example) keeps the rule's title and sends its own
body and field:

```text
SMTP smtp://smtp.example.com:587
Date: Sun, 20 Dec 2026 10:05:00 GMT
Subject: [Trailgrep] [HIGH] Access key created for deploy-bot
From: Trailgrep <alerts@example.com>
To: secops@example.com
Message-ID: <fd46fc03d1989ed91b1a4a59e26fa075@example.com>
X-Trailgrep-Event: alert.triggered
Auto-Submitted: auto-generated

Access key created for deploy-bot

arn:aws:iam::111122223333:user/alice created an access key for deploy-bot.

Source address: 198.51.100.7
Window: 10:00 to 10:05 UTC

Severity: High
Rule: aws.iam.access-key-created-for-another-user
Events: 1
Time: 2026-12-20 10:05 UTC
Event time: 2026-12-20T10:01:00.000Z

View alert: https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C
```

| Key in an override | Meaning |
|---|---|
| `title`, `body`, `fields`, `actions`, `runbook` | Replace the rule's own value for this sink. |
| `payload` | A JSON body for a webhook, Tines or Torq sink. See [Webhook sink](sinks/webhook.md#change-the-body). |
| Any other key | Belongs to one sink type. The page of the sink lists its keys under **Customize per rule**: [Slack](sinks/slack.md), [PagerDuty](sinks/pagerduty.md), [Opsgenie](sinks/opsgenie.md), [Jira](sinks/jira.md), [GitHub](sinks/github.md), [Teams](sinks/teams.md) and [email](sinks/email.md). |

## Customize PagerDuty fields

PagerDuty routes and groups incidents by the fields of an event, so a rule often needs
to set them. Put them under `alert.sinks.pagerduty`. Every value is a template.

```yaml
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.userName }}"
  fields:
    - {label: Source IP, value: "{{ sourceIPAddress }}"}
  runbook: https://example.com/runbooks/iam-keys
  sinks:
    pagerduty:
      summary: "{{ requestParameters.userName }}: access key created by {{ userIdentity.userName }}"
      severity: '{% if requestParameters.userName == "root" %}critical{% else %}warning{% endif %}'
      source: "{{ sourceIPAddress }}"
      component: iam
      group: aws-identity
      class: "{{ tags | first }}"
      custom_details:
        actor: "{{ userIdentity.arn }}"
        target_user: "{{ requestParameters.userName }}"
        first_seen: '{{ window_start | date("%H:%M UTC") }}'
      links:
        - href: "https://example.com/wiki/iam/{{ requestParameters.userName }}"
          text: "IAM notes for {{ requestParameters.userName }}"
```

A PagerDuty sink sends this event for the sample alert. The routing key is hidden the way
a delivery record hides it.

```text
POST https://events.pagerduty.com/v2/enqueue
Content-Type: application/json
User-Agent: trailgrep-sinks/1

{
  "client": "Trailgrep",
  "client_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "dedup_key": "aws.iam.access-key-created-for-another-user:977367eda7c4fae3",
  "event_action": "trigger",
  "links": [
    {
      "href": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "text": "View alert in Trailgrep"
    },
    {"href": "https://example.com/runbooks/iam-keys", "text": "Runbook"},
    {"href": "https://example.com/wiki/iam/deploy-bot", "text": "IAM notes for deploy-bot"}
  ],
  "payload": {
    "class": "attack.persistence",
    "component": "iam",
    "custom_details": {
      "Source IP": "198.51.100.7",
      "actor": "arn:aws:iam::111122223333:user/alice",
      "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "count": 1,
      "description": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
      "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "first_seen": "10:00 UTC",
      "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
      "rule_id": "aws.iam.access-key-created-for-another-user",
      "rule_name": "IAM access key created for another user",
      "runbook": "https://example.com/runbooks/iam-keys",
      "severity": "high",
      "tags": ["attack.persistence", "attack.t1098.001"],
      "target_user": "deploy-bot",
      "window_end": "2026-12-20T10:05:00.000Z",
      "window_start": "2026-12-20T10:00:00.000Z"
    },
    "group": "aws-identity",
    "severity": "warning",
    "source": "198.51.100.7",
    "summary": "deploy-bot: access key created by alice",
    "timestamp": "2026-12-20T10:05:00.000Z"
  },
  "routing_key": "[redacted]"
}
```

- `summary` replaces the default, which is the title with the severity in front.
- `severity` must render to `critical`, `error`, `warning` or `info`. Here the rule sends
  `warning` unless the key belongs to `root`. Any other text is ignored and the sink's
  severity mapping is used.
- `source`, `component`, `group` and `class` fill the PagerDuty fields of the same name.
- `custom_details` adds keys to the details that the sink always sends. A key with the
  name of a default, such as `count`, replaces it.
- `links` are added after the alert link and the runbook. The host of `href` is written
  in the template, so the user name can only change the path.
- The alert field `Source IP` is sent as a detail under its label.

The [PagerDuty sink](sinks/pagerduty.md) page lists every key, including `dedup_key`,
`client`, `client_url` and `timestamp`.

## Preview and check a template

`render_preview` shows what a rule's alert looks like for a sink type without sending
anything. `check_alert_templates` finds mistakes in an `alert` block without any event
data. This example runs as shown:

```python
from trailgrep.sinks import check_alert_templates, render_preview, sample_rule

rule = sample_rule()
rule["alert"]["title"] = "{{ severity | upper }}: {{ eventName }} by {{ userIdentity.userName }}"
shown = render_preview(rule, sink_type="slack")
print(shown["ok"], shown["title"])
print(shown["body_format"], shown["request"]["method"], shown["request"]["url"])

rule["alert"]["title"] = "{{ severity | uper }}"
rule["alert"]["runbook"] = "https://{{ sourceIPAddress }}/runbook"
for problem in check_alert_templates(rule["alert"]):
    print(problem["path"], problem["line"], problem["column"], problem["message"][:21])
```

```text
True HIGH: CreateAccessKey by alice
slack POST https://hooks.slack.com/[redacted]
alert.title 1 1 unknown filter 'uper'
alert.runbook 1 9 event data may appear
```

- `render_preview(rule, sample_detection, sink_type)` uses the alert on this page when
  you pass no sample, and the example settings of the sink type when you pass no
  settings. So it works before a sink exists.
- The result holds `title`, `body` in the format of the destination, `body_format`,
  `body_plain`, `fields`, `actions`, `link`, `runbook`, `severity` and `request`. The
  request has the method, the address, the headers and the body, with secrets hidden.
- On a template mistake the result has `ok` set to `false` and an `error` with a
  `message`, a `line` and a `column`.

## When a template fails

- **When you save the rule.** Rule validation calls `check_alert_templates`. It reports
  the key, the line and the column of an unknown filter, an unknown or unclosed tag, an
  expression that does not parse, and a link whose host would come from event data.
- **When an alert is delivered.** Some mistakes show only with real data, such as a
  filter that gets an argument of the wrong kind. The sink then uses the default for
  that part of the alert and sends the alert anyway. The delivery record lists the
  mistake under `template_errors`.

An alert is not dropped because of a template.

## Limits

- A template can be at most 64 KB long. Rendered text above 200 KB is cut and ends with
  ` [truncated]`. Each sink also shortens text to what its destination accepts. The page
  of the sink gives the numbers.
- A loop stops after 500 items. Tags nest at most 24 levels deep.
- There are no variables, macros, includes or filters of your own. An argument of a
  filter is a quoted text, a number or a name. It cannot be an expression.
- `title` and `fields` are rendered when the alert is raised and are stored with it.
  `body`, `actions` and the overrides are rendered when a sink delivers the alert, from
  the stored alert. A value that the query computes, such as a `stats` count, is not part
  of a sample event. These templates see it only when the alert record carries its result
  row as `row`. When a body needs such a value, put it in `fields` and read it with
  `{{ fields[0].value }}`.
- The escaping for each destination was checked against its documented format, not in
  its live client.
