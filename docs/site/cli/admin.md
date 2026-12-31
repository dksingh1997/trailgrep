---
title: Lookup tables, users and API keys
description: Upload lookup tables, add and refresh threat feeds, create users and the first administrator, issue API keys, manage passwords, sessions and two-step sign-in, set the ingest budget, quote a cost and rotate the secret key from the terminal.
order: 70
---

# Lookup tables, users and API keys

These commands cover the administration you most often script: keeping a lookup table
in step with a file, creating the first users of an installation, and issuing API keys
for CI jobs and agents. The page also covers threat feeds, which fill lookup tables
(`trailgrep feeds`), passwords, sessions and two-step sign-in (`trailgrep auth`), the ingest
budget and cost quotes (`trailgrep usage`), rotating the secret key
(`trailgrep admin rotate-secrets`), and acknowledging the keys and users a restore gave
back (`trailgrep admin acknowledge-restore`).

```bash
trailgrep keys create --name ci-sync --role detection_engineer --expires-in-days 90
```

```text
id       key_01makqwh80vpyt4a1veysj62ws
name     ci-sync
roles    detection_engineer
owner    svc-ci-sync
expires  2027-03-24T10:00:00Z
key      tgk_3cc07152a3be116cb6d2d39a44b4652d
```

> **Note** The outputs on this page come from test runs on a data directory. The key
> above belongs to a throwaway test directory and opens nothing.

## trailgrep lookup

A lookup table maps a key to more columns, for example a user to a team or a network to
a zone. Queries read it with the `lookup` stage.

```bash
trailgrep lookup put vips vips.csv --description 'People whose accounts get extra attention'
```

```text
Saved the lookup table vips: 2 rows, key column user (exact), version 1.
```

The file `vips.csv` in this example:

```text
user,team,tier
alice,finance,1
bob,platform,2
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The table name, as queries write it |
| `<file>` | A `.csv`, `.jsonl`, `.json` or `.mmdb` file. The format follows the file name |
| `--key-column NAME` | The column rows are looked up by. Default: the first column |
| `--key-type` | How keys match: `exact` (default), `ci` to ignore case, or `cidr` for networks |
| `--description TEXT` | What the table is for |

`lookup put` with the name of an existing table replaces its content. The version before
is kept, so a wrong upload can be rolled back:

```text
Saved the lookup table vips: 3 rows, key column user (exact), version 2.
```

A table keyed by network matches addresses inside each network:

```bash
trailgrep lookup put networks nets.csv --key-type cidr
```

```text
Saved the lookup table networks: 2 rows, key column cidr (cidr), version 1.
```

Use the table in a query right away:

```query
@index=cloudtrail eventName=ConsoleLogin
| lookup vips user as userIdentity.userName output team
| stats count() as logins by team
```

```text
TEAM      LOGINS
finance   1
legal     2
platform  5
3 rows, 8 matched, 8 scanned, 1 ms
```

`lookup list` shows every table, including the ones Trailgrep ships:

```bash
trailgrep lookup list
```

```text
NAME                    ROWS  SIZE    KEY         MATCH  FORMAT  VERSION  UPDATED
attack_tactics          14    1.2 KB  tactic_id   ci     csv     1        -
aws_denied_error_codes  20    2.0 KB  error_code  exact  csv     1        -
cloud_ip_ranges         0     39 B    cidr        cidr   csv     1        -
common_ports            95    4.3 KB  port        exact  csv     1        -
country_codes           249   6.3 KB  code        ci     csv     1        -
private_ip_ranges       43    2.3 KB  cidr        cidr   csv     1        -
vips                    3     60 B    user        exact  csv     2        2026-12-24T10:00:00Z
```

`lookup rm <name>` deletes a table. When a detection rule uses the table, the command
refuses unless you pass `--force`.

```bash
trailgrep lookup rm networks
```

```text
Deleted the lookup table networks.
```

Problems you can expect:

```text
trailgrep: No such file: vips.txt.
```

```text
trailgrep: There is no lookup table named networks.
```

The first is a usage error (status 2), the second a failure (status 1).

> **Note** Uploading a `.mmdb` file is accepted by the command, but no MaxMind database
> was uploaded while writing this page.

## trailgrep feeds

A threat feed is a list of indicators that somebody else publishes: addresses, networks,
domains, URLs, file hashes or CVE ids. Trailgrep fetches each feed on a schedule and writes
it to a lookup table, so a feed's table is used like any table above.
[Threat feeds](../ingestion/threat-feeds.md) explains the feed types and where a feed
may be fetched from.

Three feeds are built in. `feeds list --presets` shows them with the licence each
publisher states:

```bash
trailgrep feeds list --presets
```

```text
PRESET          WHAT                                                        EVERY  ON  NEEDS A KEY
cisa_kev        CISA Known Exploited Vulnerabilities catalog                1d     no  no
feodo_tracker   abuse.ch Feodo Tracker: botnet command-and-control servers  1h     no  no
tor_exit_nodes  Tor Project: exit relay addresses                           1h     no  no

The licence of each feed, as its publisher stated it on the day shown:
cisa_kev        CC0 1.0 Universal
                https://www.cisa.gov/sites/default/files/licenses/kev/license.txt (read on 2026-12-24)
feodo_tracker   CC0 (abuse.ch Terms of Use, section 3.4: free for commercial and non-commercial purposes)
                https://abuse.ch/terms-of-use/ (read on 2026-12-24)
tor_exit_nodes  CC0 (Tor Metrics: data is freely available under a CC0 no copyright declaration)
                https://metrics.torproject.org/about.html (read on 2026-12-24)
```

Turn one on with `feeds add --preset`. The feed is fetched once as it is added, so its
lookup table is there when the command returns:

```bash
trailgrep feeds add --preset cisa_kev
```

```text
Added the feed cisa_kev (CISA Known Exploited Vulnerabilities catalog), fetched every 1d into the lookup table cisa_kev. The first fetch found 2 indicators (2 cve).
```

The command also writes the licence and the address of the publisher's terms to
standard error. A built-in feed takes only its schedule: `--every`, `--expire-after`
and `--max-age`.

> **Note** The outputs in this section come from runs on a data directory with a
> stand-in for the feeds' servers, so no publisher was contacted. The stand-in served two
> made-up CVE entries and a list of three indicators; the real feeds are much longer.

### A feed of your own

Test a feed before you add it. `feeds test` fetches and parses it once, shows the first
20 indicators and saves nothing:

```bash
trailgrep feeds test --url 'https://feeds.example.com/blocklist.txt?key=${TRAILGREP_SECRET_FEED_KEY}' --type plain
```

```text
The feed at https://feeds.example.com/blocklist.txt can be fetched and parsed: 3 indicators (1 cidr, 1 domain, 1 ip). Nothing was saved.
INDICATOR        TYPE    FIRST SEEN            LAST SEEN             CONFIDENCE  TAGS
198.51.100.7     ip      2026-12-24T10:00:00Z  2026-12-24T10:00:00Z  -           -
198.51.100.0/28  cidr    2026-12-24T10:00:00Z  2026-12-24T10:00:00Z  -           -
bad.example.com  domain  2026-12-24T10:00:00Z  2026-12-24T10:00:00Z  -           -
```

Then add it under a name. The lookup table gets the same name:

```bash
trailgrep feeds add blocklist --url 'https://feeds.example.com/blocklist.txt?key=${TRAILGREP_SECRET_FEED_KEY}' \
  --type plain --title 'Partner blocklist' --every 30m --token
```

```text
Added the feed blocklist (Partner blocklist), fetched every 30m into the lookup table blocklist. The first fetch found 3 indicators (1 cidr, 1 domain, 1 ip).
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the feed and of its lookup table. Letters, digits, `_` and `-` |
| `--preset NAME` | A built-in feed instead of a name |
| `--url URL` | The https address of the feed. For `taxii` the API root, for `misp` the feed's base address |
| `--type` | `plain` (one indicator on each line), `csv`, `misp`, `stix` or `taxii` |
| `--title TEXT` | Shown in lists. Default: the name |
| `--table NAME` | Another name for the lookup table |
| `--option NAME=VALUE` | A setting of the type, such as `collection=indicators` for `taxii` or `mapping='{"indicator": "ip"}'` for `csv`. A value that is JSON is sent as JSON. Repeat for more |
| `--every DURATION` | How often the feed is fetched: seconds, or `30m`, `12h`, `1d`. Default `1h` |
| `--expire-after DURATION` | Drop an indicator this long after the feed last listed it. Default `30d`. `never` keeps it for ever |
| `--max-age DURATION` | Also drop listed indicators that are older than this |
| `--header "NAME: VALUE"` | An extra request header. Repeat for more |
| `--username NAME`, `--password` | HTTP basic authentication. `--password` asks for the password |
| `--token` | Asks for a token, sent as `Authorization: Bearer` |
| `--secret-header NAME` | Asks for the value of this request header, for example `X-Api-Key`. Repeat for more |
| `--allow-http`, `--allow-private` | Fetch over plain http, or from an address on the server's own network. Both need the permission `settings:write` |

`feeds test` takes the same options. It also takes the name of a saved feed, or
`--preset NAME`, to test that feed as it is.

### Secrets

A password, a token and the value of a `--secret-header` are never written on the
command line, where the shell history and the process list would keep them. The command
asks for each without showing what you type. When standard input is not a terminal it
reads them from there, one per line, in this order: the password, the token, then each
secret header in the order given.

```bash
printf '%s\n' "$FEED_TOKEN" | trailgrep feeds add blocklist --type plain --token \
  --url 'https://feeds.example.com/blocklist.txt?key=${TRAILGREP_SECRET_FEED_KEY}'
```

A key that is part of the URL or of a plain `--header` is on the command line. Write it
as `${NAME}`, in single quotes, and the server replaces that part with its own
environment variable `NAME` each time it fetches the feed, as in the examples above.
The server reads only names that a secret reference may read, `TRAILGREP_SECRET_*`
unless `TRAILGREP_SECRET_ENV_ALLOW` lists more; another name is refused.

No command prints a secret back. `feeds show` says what is saved, not its value:

```bash
trailgrep feeds show blocklist
```

```text
name          blocklist
title         Partner blocklist
type          plain
url           https://feeds.example.com/blocklist.txt
credentials   a key or a user name in the URL, a bearer token
table         blocklist
managed by    api
fetched       every 30m
next refresh  2026-12-24T10:30:00Z
status        fresh
last refresh  2026-12-24T10:00:00Z
indicators    3 (1 cidr, 1 domain, 1 ip)
last change   3 added, 0 updated, 0 removed, 3 listed, at 2026-12-24T10:00:00Z
expires       30d after the feed last listed an indicator
```

### List, refresh and remove

```bash
trailgrep feeds list
```

```text
NAME       TYPE   EVERY  STATUS  INDICATORS  LAST REFRESH          TABLE      MANAGED BY
cisa_kev   json   1d     fresh   2           2026-12-24T10:00:00Z  cisa_kev   api
blocklist  plain  30m    fresh   3           2026-12-24T10:00:00Z  blocklist  api
```

`STATUS` is `fresh`, `failed`, `never_fetched`, or `invalid` for a definition that
cannot be used. For a feed that is failing, the reason follows the table on standard
error. `MANAGED BY` is `api` for a feed added with these commands or through the API,
and `configuration` for one named by the `threat_feeds` setting of the server. A feed
from the configuration is changed there: `feeds remove` refuses it.

`feeds refresh` fetches a feed now, whether it is due or not:

```bash
trailgrep feeds refresh blocklist
```

```text
Refreshed the feed blocklist: 4 indicators in the lookup table blocklist (4 listed, 1 added, 3 updated, 0 expired).
```

`feeds remove` stops fetching a feed and keeps its lookup table, because rules and
enrichment steps may read it:

```bash
trailgrep feeds remove blocklist
```

```text
Removed the feed blocklist. Its lookup table blocklist stays, because rules and enrichment steps may read it. `trailgrep lookup rm blocklist` deletes the table.
```

A fetch that fails is exit status 1 with the reason the server gives. What is kept
differs by command:

| Command | When the fetch fails |
|---|---|
| `feeds add` | The feed is saved all the same, and the server tries again when it is due. Remove it if the address was wrong |
| `feeds refresh` | The lookup table is as it was |
| `feeds test` | Nothing is saved in either case |

```text
trailgrep: The feed blocklist could not be fetched: https://feeds.example.com/blocklist.txt answered HTTP 404. Its lookup table is as it was.
```

Other problems you can expect:

```text
trailgrep: There is no threat feed named blocklist. `trailgrep feeds list` lists them.
```

```text
trailgrep: Feed inside: 'url' uses plain http, which anyone on the way can change; use https, or add --allow-http to the command to fetch it anyway.
```

```text
trailgrep: A built-in feed takes only its schedule (--every, --expire-after, --max-age), not --title. Add a feed of your own to change more: trailgrep feeds add <name> --url URL --type TYPE.
```

The first two are failures (status 1), the last a usage error (status 2).

Reading feeds needs the permission `lookups:read`, everything else `lookups:write`.
With `--api-url` the server fetches the feed. With `--data-dir` the command does, so
the machine it runs on must be able to reach the feed.

> **Note** There is no command to change a saved feed. Remove it and add it again, or
> send the change through the API (`PUT /v1/threat-feeds/{id}`) or the SDK
> (`client.threat_feeds.update`). The status and the last error of a feed are kept in
> the memory of the server, so on a data directory a later `feeds list` does not show a
> failure that an earlier command reported. Feeds of the types `csv`, `misp`, `stix` and
> `taxii`, basic authentication and the feeds `feodo_tracker` and `tor_exit_nodes` were
> not run from this command while writing this page; the tests check the requests the
> command sends for them.

## trailgrep users

`users create` adds a user with one or more roles. The built-in roles are `admin`,
`detection_engineer`, `analyst`, `reader`, `ingest` and `agent`.

```bash
trailgrep users create dana --role analyst --email dana@example.com --password-stdin
```

```text
Created the user dana (usr_01makqwh809add677ctn0fwe9q) with the roles analyst.
```

| Argument or option | Meaning |
|---|---|
| `<username>` | The name the user signs in with |
| `--role ROLE` | A role for the user. Repeat for more |
| `--admin` | An administrator. The same as `--role admin` |
| `--email ADDRESS` | The email address of the user |
| `--name TEXT` | The name to show |
| `--password-stdin` | Read the password from the first line of standard input |
| `--service` | A service account, not a person |

The password is never an argument, so it does not end up in your shell history or in
the process list. Pipe it in, or type it when the command waits. It is never printed
back. Without a password the user signs in through single sign-on or acts through API
keys.

### The first administrator

A new installation has no user who can sign in. The web app offers a setup page for
that. To do the same from the terminal, on the machine that holds the data directory:

```bash
trailgrep users create dana --admin --email dana@example.com --password-stdin --data-dir /srv/trailgrep/data
```

```text
Created the user dana (usr_01makqwh803ammg06bk7bmjq4b) with the roles admin.
```

```text
note: Next: start the server with `trailgrep serve --data-dir /srv/trailgrep/data`, open http://127.0.0.1:8280 and sign in as dana.
```

This works whether the data directory is empty or holds only service users, such as the
one `keys create` makes. A password the server finds too weak is refused with status 1,
and no user is created.

```bash
trailgrep users list
```

```text
ID                              USERNAME  ROLES               TYPE     STATUS  EMAIL             LAST SEEN
usr_01makqwh809add677ctn0fwe9q  dana      analyst             human    active  dana@example.com  -
usr_01makqwh80gnzhjmn3kcmgv2fn  svc-ci    detection_engineer  service  active  -                 -
```

`users set-role` replaces the roles of a user with the ones you list. Name every role
the user should hold from now on:

```bash
trailgrep users set-role dana analyst detection_engineer
```

```text
The user dana now holds: analyst, detection_engineer.
```

A name that is taken, or a role that does not exist, fails with status 1 and the
message of the API:

```text
trailgrep: a user with username 'dana' already exists
```

```text
trailgrep: role 'wizard' does not exist
```

## trailgrep keys

An API key lets a script, a CI job or an agent call the API. A key carries roles, and it
can do only what those roles allow.

`keys create` prints the key once. It is not stored in a readable form, so it cannot be
shown again. A note on standard error reminds you:

```text
note: Store the key now: it is not shown again. Send it as `Authorization: Bearer <key>`, or set TRAILGREP_API_KEY.
```

| Option | Meaning |
|---|---|
| `--name NAME` | What the key is for. Required |
| `--role ROLE` | A role the key carries. Repeat for more. Required |
| `--user USER` | The user the key acts as: a username or a user id |
| `--expires-in-days N` | The key stops working after this many days |

Every key belongs to a user. Who that is depends on how you run the command:

- With `--user`, the key belongs to that user.
- On a data directory without `--user`, the key belongs to a service user named after
  the key (`svc-ci-sync` above). The command creates that user when it is missing and
  gives it the roles of the key.
- Through a server (`--api-url`) without `--user`, the key belongs to the caller.

```bash
trailgrep keys list
```

```text
ID                              NAME         PREFIX    ROLES               OWNER             CREATED               LAST USED  EXPIRES
key_01makqwh80vpyt4a1veysj62ws  ci-sync      tgk_3cc0  detection_engineer  svc-ci-sync       2026-12-24T10:00:00Z  -          2027-03-24T10:00:00Z
key_01makqwh80fpnff3268fs57202  dana laptop  tgk_f207  analyst             dana@example.com  2026-12-24T10:00:00Z  -          -
```

The list shows the first characters of each key so that you can tell keys apart. The
keys themselves are never shown.

`keys revoke` ends a key at once:

```bash
trailgrep keys revoke key_01makqwh80vpyt4a1veysj62ws
```

```text
Revoked the API key key_01makqwh80vpyt4a1veysj62ws.
```

```text
trailgrep: no api_key with id 'key_nope'
```

## trailgrep auth

`auth` manages passwords, sessions and two-step sign-in. An administrator looks at
another user with `--user`; that works with an API key or on a data directory.

```bash
trailgrep auth mfa status --user dana
```

```text
user                       dana
two-step sign-in           on
method                     totp
required by the workspace  no
recovery codes left        10
set up                     2026-12-24T10:00:00Z
last used                  2026-12-24T10:00:00Z
```

What a person does to their own account needs that person to sign in, because an API
key is not proof that the person is there. These commands take `--username NAME`, ask
for the password (and for the sign-in code when the account has two-step sign-in), do
their work, and sign out again. In a script the values are read from standard input,
one per line, in the order the table gives.

| Command | What it does | Standard input, after the password and the sign-in code |
|---|---|---|
| `trailgrep auth password --username NAME` | Changes your own password. Your other sessions end | The new password |
| `trailgrep auth sessions --username NAME --revoke-others` | Ends your sessions on other devices | Nothing |
| `trailgrep auth mfa status --username NAME` | Shows your own two-step sign-in | Nothing |
| `trailgrep auth mfa recovery-codes --username NAME` | Replaces your recovery codes and prints the ten new ones | A second code from the authenticator |
| `trailgrep auth mfa disable --username NAME` | Turns your own two-step sign-in off | A second code, or a recovery code |

A code from the authenticator works once, which is why the last two ask for a second
one. There is no command that turns two-step sign-in on: the web app does that, because
it shows the QR code for the authenticator.

```bash
trailgrep auth password --username dana
```

```text
Changed the password of dana. 0 other sessions ended.
```

The recovery codes go to standard output, one per line, and a note on standard error
says what they are for:

```text
note: Store these 10 codes now: they are not shown again, and the old ones no longer work. Each signs you in once when the authenticator is not at hand.
```

An administrator lists the sessions of a user, and `--revoke` ends them all:

```bash
trailgrep auth sessions --user dana
```

```text
ID                              STARTED               LAST USED             EXPIRES               FROM       WITH            VIA
ses_01makqwh80gy0xszecsf9abf9c  2026-12-24T10:00:00Z  2026-12-24T10:00:00Z  2026-12-24T22:00:00Z  127.0.0.1  trailgrep-sdk/0.1  password
```

`auth mfa reset` is for someone who lost both the authenticator and the recovery codes.
It removes both and ends the sessions of that user. It asks first on a terminal and
needs `--yes` in a script:

```bash
trailgrep auth mfa reset erin --reason 'Lost phone, identity checked by video call' --yes
```

```text
Removed the authenticator of erin and ended their sessions.
```

The user sets up a new authenticator at the next sign-in when the workspace requires
one.

An administrator sets someone else's password in the web app or with
`PATCH /v1/users/{id}`.

## trailgrep usage

`usage quote` says what a steady ingest would cost under the price table of the
workspace. It reads nothing from your data.

```bash
trailgrep usage quote --gb-per-day 250
```

```text
ingest                 250.00 GB a day
profile                lean
retention              30 days
index kept by          your bucket
price basis            the hosted list price
base fee a month       20.00 USD
rate per GB            0.10 USD
month                  7,604.17 GB ingested, 7,604.17 GB billable
month usage            760.42 USD
month base fee         20.00 USD
month amount           780.42 USD
year                   91,250.00 GB ingested
year usage             9,125.04 USD
year base fee          240.00 USD
year amount            9,365.04 USD
effective rate per GB  0.1026 USD
```

```text
note: One index. A year is 365 days in 12 equal months.
note: The year is 12 times the month, so the base fee counts 12 times.
note: Only the base fee and GB ingested are charged: not queries, scanned bytes, users, rules, alerts, sources or agents.
```

The month amount is the month usage plus the month base fee, and the year is 12 times
the month. A price table of the workspace that has a free allowance adds a line
`free each month`.

| Option | Meaning |
|---|---|
| `--gb-per-day N` | The GB of logs a day. Required |
| `--profile` | `full`, `lean` (default), `compact` or `slim`. The list price is the same for every profile; a price table of the workspace may price each |
| `--retention-days N` | How long events are kept. Default 30 |
| `--hosted-index` | The hosted service keeps the index instead of your bucket |

`usage budget` is the ingest budget of a calendar month (UTC). `show` prints the budget,
what was ingested so far and the projection for the month:

```bash
trailgrep usage budget set --monthly-gb 300 --warn-at 0.5,0.8,1.0 --on-exceed pause
```

```text
Saved the ingest budget.
budget                   300.00 GB a month
month                    2026-12
ingested so far          0.00 GB
projected for the month  0.00 GB
used                     0%
state                    ok
when reached             pause every connection
told                     -
paused connections       -

WARN AT  GB         REACHED
50%      150.00 GB  no
80%      240.00 GB  no
100%     300.00 GB  no
```

| Option of `usage budget set` | Meaning |
|---|---|
| `--monthly-gb N` | The ceiling in GB for a calendar month |
| `--warn-at FRACTIONS` | Fractions of the budget to announce, for example `0.5,0.8,1.0` |
| `--on-exceed` | `notify` (default) tells people. `pause` also pauses every connection until the month ends or the budget is raised |
| `--sink ID` | The alert destination that is told. `none` tells nobody |
| `--cap CONNECTION=GB` | Pause this connection for the rest of the UTC day after this many GB. Repeat for more. `CONNECTION=none` removes a cap |

What you leave out keeps its value, so `trailgrep usage budget set --on-exceed notify`
changes only that. The command reads the budget and saves it with your change. If
someone else saves the budget between the two, the command does not write over
theirs: it prints `Someone else changed the ingest budget after this command read it,
so nothing was saved. Run the command again.` and ends with status 1. The same holds
for `clear`. `trailgrep usage budget show` prints the same record without changing
anything, and `trailgrep usage budget clear` removes the budget:

```bash
trailgrep usage budget clear
```

```text
Removed the ingest budget.
budget                   none
month                    2026-12
ingested so far          0.00 GB
projected for the month  0.00 GB
used                     -
state                    ok
when reached             -
told                     -
paused connections       -
```

The budget is per month because that is how the server keeps it. For a daily figure,
multiply by the days of the month, or cap single connections per day with `--cap`.

> **Note** No connection was paused by a budget while writing this page: the test
> directory ingested nothing in the month.

## trailgrep admin rotate-secrets

Stored secrets, such as the signing secret of a webhook, are encrypted with
`TRAILGREP_SECRET_KEY`. To change that key:

1. Set the new key as `TRAILGREP_SECRET_KEY` and the key before as `TRAILGREP_SECRET_KEY_OLD`.
2. Restart the server.
3. Run `trailgrep admin rotate-secrets`.
4. Remove `TRAILGREP_SECRET_KEY_OLD` when the command says that nothing is left under it.

`--status` shows which key each stored secret is under and changes nothing:

```bash
trailgrep admin rotate-secrets --status
```

```text
current key            7a9b6829
earlier keys           e15ec8b8
stored secrets         1
under the current key  0
under an earlier key   1
unreadable             0
kept as references     1
needs rotation         yes

KIND   NAME         ID                              FIELD               KEY ID    STATE
sinks  soc-webhook  snk_01makqwh80n80tn3hb3zddsx10  config.hmac_secret  e15ec8b8  old
```

```bash
trailgrep admin rotate-secrets
```

```text
Re-encrypted 1 stored secret with the current key (key id 7a9b6829). Once every server process runs with the new key, remove TRAILGREP_SECRET_KEY_OLD.
```

A key id is a short fingerprint. It lets you tell keys apart and does not reveal the
key. No key and no secret is sent or printed. Secrets kept as references (`env:NAME`,
`file:/path`) are not stored, so the command does not touch them. Running the command
again changes nothing:

```text
Every stored secret is already encrypted with the current key (key id 7a9b6829).
```

When a stored secret is under a key the server was not started with, the command fails
with status 1 and changes nothing:

```text
trailgrep: 1 stored secret is under a key this server was not started with (key id 7a9b6829). Nothing was changed. Put that key in TRAILGREP_SECRET_KEY_OLD, restart, and rotate again.
```

Through a server the command needs the permission `settings:write`, which only `admin`
holds among the built-in roles. The rotation is in the audit log as `secrets.rotate`.

## Related

- [Lookup tables](../transform/lookup-tables.md) and
  [lookups in queries](../query/lookups.md).
- [Threat feeds](../ingestion/threat-feeds.md) and
  [threat intelligence](../transform/threat-intelligence.md).
- [Roles and permissions](../admin/roles-and-permissions.md) and
  [API keys](../admin/api-keys.md).
- [Two-step sign-in](../admin/mfa.md), [secrets](../admin/secrets.md) and
  [usage and cost](../operations/usage-and-cost.md).
- [Data lifecycle](../admin/data-lifecycle.md) explains the ingest budget in full.
- [Command reference](reference.md) lists every option.

## trailgrep admin acknowledge-restore

After `trailgrep restore` into a data directory that did not hold the store of the
workspace, API keys, users and roles are as of the backup and nothing says what was
revoked or removed since then. So the keys and users of the backup are held: no API
key, password, single sign-on connection or SCIM token of the backup signs in, and
the status of the server is `degraded` with the reason `restore.access`. Look
(`trailgrep keys list`, `trailgrep users list`), take away what should not be there
(`trailgrep keys revoke`), then release the rest:

```bash
trailgrep admin acknowledge-restore
```

```text
Acknowledged: the keys, users and roles of the backup made 2026-12-24T07:14:21Z, restored 2026-12-24T11:00:00.000000Z, were looked at. Released, and no longer held: 3 API keys and 6 users.
```

On the server the command needs the data directory and no key. With `--api-url` it
needs a key that is not held: the administrator key of the environment
(`TRAILGREP_ADMIN_API_KEY`) or one made since the restore. What was revoked or deleted
while they were held stays so.

After a restore with `--credentials-as-of-backup` nothing is held: what was revoked or
removed since the backup is valid again, the status is `degraded` all the same, and
the command says that the keys and users were looked at.

The audit log records it as `workspace.restore_acknowledged`, with who did it and how
many keys and users were released. Running the command
again changes nothing and says that nothing waits. See
"Keys, users and sessions after a restore" in [Backup and restore](../operations/backup-and-restore.md).
