<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Building an application for the LabLynx Open Application Platform

An application is a separate program. Its server code runs as its own service, its screens run in the browser,
and both reach LabLynx OAP only through the published API. It never reads LabLynx OAP's database, settings or
files. `host/sample/` is a small working example.

## What a package holds

```
manifest.json     what the package is and what it asks for
server/           server code; server/app.py (or server/app.js for Node.js) is what the service runs
browser/          what the web server serves at the root of your application's own address
docs/             its documentation: unpacked with the package and never served
```

A package has server code, browser files, or both. A package carries its own libraries, in `server/lib/`, which is
on the Python path: nothing is downloaded at install.

```json
{"format": 1, "kind": "application", "name": "sample-app", "version": "1.0.0", "publisher": "Your Name",
 "requires": {"oap": ">=1.0,<3"}, "depends": [], "permissions": ["api:entries.read"], "health": "/healthz"}
```

These keys and no others, beside the optional ones below: a package cannot ask for more under a key nobody thought to
refuse. The sealing command adds the list of files. A name is lowercase letters, digits and single hyphens. A version is numbers separated by
dots, compared as numbers, so 1.10.0 is newer than 1.9.0.

The name is the application's permanent ID. It never changes from one version to the next, and it alone sets the application's address, its data folder, its approvals and its seal. A package with another name is another application, never an update. The name people see goes in `brand`, which is optional: text of 1 to 60 characters, every one printable, with no space at either end, such as `"brand": "Sample App"`. The Applications screen and the API's rows show the brand with the ID beside it, and the ID alone when there is no brand. An update that changes only its brand asks for nothing new, so it needs no new approval (except on an installation marked validated, where every update does), keeps the address, the data folder and every approval, and the audit log records the old and the new brand.

## Permissions

A permission is `api:<kind>.read` or `api:<kind>.write`, and nothing else is one. `read` covers GET, and `write` the
other verbs. An administrator sees the list and approves it. Your key does exactly that much, on every call. An update
that asks for more stops until someone approves it, and your key gains nothing before then. An update that drops one
loses it.

| Permission | What it opens |
|---|---|
| `api:entries.read`, `api:entries.write`, `api:items.read`, `api:items.write`, `api:templates.read`, `api:templates.write` | Records, at the LabLynx OAP API's paths such as `/api/v2/experiments` and `/api/v2/items`, for a person you act for (below), for a job, or for a site-wide key |
| `api:identity.read` | Asking who is signed in |
| `api:teams.read` | The team reads: `GET /api/v2/teams` and a team's statuses, categories and groups |
| `api:uploads.read` | A record's attachments, beside the read permission of the record's kind. Adding one needs the kind's write permission: there is no `api:uploads.write` |
| `api:events.read`, `api:events.write` | Scheduled events: `GET /api/v2/events`, `POST /api/v2/events/<item>`, and one event at `/api/v2/event/<id>` |
| `api:query.read` | The structured query, `POST /api/v2/oap/query`, beside the read permission of each kind it reads |
| `api:changes.read` | The change feed, `GET /api/v2/oap/changes` |
| `api:session.read` | `GET /api/v2/oap/session`, what the platform knows of your key |
| `api:mail.write` | Sending mail through the site's mail server, `POST /api/v2/oap/mail` |
| `api:team_purge.write` | A team's purge, `POST /api/v2/oap/teams/<id>/purge`. The site must allow purging, and the team's name is still typed as `confirm` |
| `api:users.read`, `api:users.write`, `api:teams.write` | For a person you act for. Your key alone reaches every user, a new user and a new team only when it is site-wide |

`api:mail.write` and `api:team_purge.write` stand in for the site administrator those two routes otherwise need, for your
key and those routes alone. No permission reaches the routes that upload, approve, install or report on packages, or
that make keys, whatever it is called: no application can approve or install itself.

## What else a package may ask for

A manifest may carry these keys, or leave them out. Each that it carries is shown to the administrator beside the
permissions and approved with them, and an update that asks for more of them stops for a new approval, as a permission
does. LabLynx OAP Host checks the sealed manifest against the approval again before anything runs.

```json
"key": {"site_wide": true, "act_for": "team"}
```

`site_wide` is a key not bound to the team of the administrator who approved it. Alone, with no person named, it reads
records of the kinds its permissions name in every team, as a team admin of each team reads them: a record whose read
base is 20 or above. It still writes nothing alone and is never a site administrator. Without it, your key alone reads
no record. `act_for` asks for a key that may act for a person: `team` keeps it in the team the request names, `site` lets
it follow the person. The scope is what your package asks for and an administrator approved, never what a request says.

```json
"runtime": {"language": "node", "version": ">=20", "memory_mb": 1024, "tasks": 256}
```

`language` is `python` or `node`, and is required when `runtime` is there. A Python package's server starts at
`server/app.py`, a Node.js package's at `server/app.js`. `version` is a range such as `>=3.11` or `>=20,<23`.
`memory_mb` and `tasks` raise or lower the service's limits, which are otherwise 512 MB and 128 tasks. A package with no
`runtime` is Python at those limits. The installation says which runtimes it has, at which versions, and how high a
limit may go, and the Host refuses a package it cannot run, before anything changes, saying what was asked and what
the server has. Node.js needs memory that is both writable and executable, which the Python template keeps closed, so
the approval shows `runtime:node` and `opens:MemoryDenyWriteExecute`, and a stated limit shows as `memory:<n>` or
`tasks:<n>`. An update that raises a limit waits for a new approval.

`requires.oap` is checked on every installation, including one where the Host does not run the platform itself: the
record says which version is running there. Where no version can be learned, a package that requires one is refused.

## Reaching an address outside the server

Your service is blocked from the network. It reaches LabLynx OAP's API, and an address outside the server only through
the relay LabLynx OAP Host runs, and only once an administrator of the installation has approved that address. Ask for
it in the manifest, in one of two ways:

```json
"outside": [{"address": "api.example.com:443", "reason": "It answers the assistant's questions"}],
"outside_purposes": [{"purpose": "instruments", "reason": "The laboratory's own balances and readers"}]
```

`outside` names an address: a host name and a port, lowercase, with no scheme, path or wildcard. A bare IP address and a
name of the server itself are refused, and so is an entry without a reason. `outside_purposes` declares a purpose for
which each installation chooses its own addresses, such as a laboratory's instruments, which may be on the laboratory's
own network. Either entry may say `"for": ["run", "edit"]`, the kinds of unit it may be approved for (see "Units").

The approval screen shows `outside:<address>` and `purpose:<purpose>` beside your permissions. Approving your package
the first time opens the addresses it names. An address an update adds stays closed until it is approved on its own,
and an address under a purpose opens only when an administrator approves it, on the Applications screen. An address
not approved stays closed: the relay answers with a plain sentence saying so, and your application should keep working
without it.

Your service is told where the relay is in `OAP_RELAY_URL`, `http://<your name>:<your token>@127.0.0.1:<port>`, an
ordinary HTTP proxy address. Ask it for a tunnel with `CONNECT host:port` and the user and password from that address as
`Proxy-Authorization: Basic`, and then speak your own protocol over the tunnel. The relay carries it unread, so:

* **HTTPS:** most HTTP libraries take the address as their proxy (`HTTPS_PROXY`). TLS runs from your service to the
  outside server; the relay never decrypts.
* **SFTP:** open a tunnel to `sftp.example.com:22` and hand the socket to your SSH library (for example, `sock=` in
  Paramiko or ssh2).
* **A database:** open a tunnel to the database's host and port and give the socket to the driver as its stream.
* **Email:** submit to the laboratory's mail server, such as `smtp.example.com:587`, with STARTTLS from your end.

An address is a host and a port, so approving one opens that port and no other. A name that leads to the server itself,
a link-local address (the cloud metadata address included) or the server's own container networks never opens, whatever
was approved. A private network address opens only when it was approved under a purpose. The relay answers 407 when the
name and token are not your application's, 403 with a sentence when an address is not approved, and 405 for anything but
CONNECT. A package that asks for neither key is given no `OAP_RELAY_URL`.

## Units: services your application starts

A unit is a service your application asks LabLynx OAP Host to start and stop, such as a runtime for each team. Your own
service still runs as it always has; units run beside it. Declare each kind of unit in the manifest:

```json
"units": [
  {"kind": "run", "for": "team", "runtime": {"language": "node", "version": ">=22", "memory_mb": 256, "tasks": 64},
   "entry": "server/run.js", "health": "/healthz", "ceiling": 20},
  {"kind": "edit", "for": "team", "runtime": {"language": "node", "memory_mb": 512, "tasks": 64},
   "entry": "server/edit.js", "health": "/healthz", "ceiling": 5, "key": {"act_for": "team"}}
]
```

* `kind` is a name, lowercase letters, digits and single hyphens, 24 characters at most.
* `for` is `team`: a unit serves one team, or several teams when a site administrator approves them sharing one.
* `runtime` names `python` or `node` and must give `memory_mb` and `tasks`, the limits of each unit. They stay within
  the installation's limits, as your application's do.
* `entry` is the file the unit starts at, inside your package's `server/` folder, a `.py` file for Python and a `.js`,
  `.mjs` or `.cjs` file for Node.js.
* `health` is the path the unit answers 200 on.
* `ceiling` is the number of units of this kind you suggest. The administrator approves the real number.
* `key` may say `"act_for": "team"`, so the unit's key may act for a person in its own team, and `"jobs": true`, so it
  has a job's reach. Neither is given unless the kind declares it and the administrator approves it.

The approval screen shows each kind as `unit:<kind>` with its runtime, memory and tasks, and the ceiling being approved
with the memory it takes at most. An update that adds a kind or raises a kind's limits stops for a new approval.

**Asking for a unit.** Your service asks with its own key. It never touches the service manager or Swarm.

```
GET    /api/v2/oap/units                   your units: kind, name, teams, state, and what the Host last reported
PUT    /api/v2/oap/units/<kind>/<name>     {"teams": [12], "state": "running"}  or  "stopped"
DELETE /api/v2/oap/units/<kind>/<name>     the unit is removed; its folder stays on the server
```

A unit's name is yours to choose, lowercase letters, digits and single hyphens, 32 characters at most, and unique
within your application whatever its kind. The platform refuses, with a sentence saying why: a kind your approved
package does not declare, a team that does not exist, more than one team unless a site administrator approved that
unit sharing exactly those teams, and a new unit when its kind already has as many as the ceiling allows. The request
names teams and a state and nothing else: these routes never change your version, a kind, a ceiling or an address.

The Host starts a unit within seconds of the ask. Read its state with `GET /api/v2/oap/units`: `reported.state` is
`running`, `stopped`, `removed` or `failed`, with the Host's reason, and `reported.address` is where your service reaches
the unit, `127.0.0.1:<port>`. A unit that fails restarts on its own, and the Host restarts one that fails its
health check. Deciding when a unit is idle and stopping it is your application's call.

**What a unit is given.** Each unit runs under an account of its own, the same for every version of your application,
with a data folder of its own that only that account can open. Your service cannot open a unit's folder, and a unit
cannot open your folder or another unit's. A unit reaches the API, the relay and your own service, and nothing else:
never another unit. Your service reaches each of its units.

| Variable | What it is |
|---|---|
| `OAP_API_KEY` | The unit's own key, bound to its first team |
| `OAP_UNIT_KEYS` | One key per team, as `<team>:<key>,<team>:<key>`, for a unit that serves several |
| `OAP_UNIT`, `OAP_UNIT_KIND`, `OAP_UNIT_TEAMS` | The unit's name, its kind, and its teams, separated by commas |
| `OAP_UNIT_PORT`, `OAP_UNIT_HEALTH` | The local port to listen on, on 127.0.0.1, and the health path |
| `OAP_UNIT_SECRET_FILE` | The path of a file holding the unit's secret |
| `OAP_APP_SERVICE` | Your own service, `127.0.0.1:<port>`, which the unit may reach |
| `OAP_APP_DATA` | The unit's own folder |
| `OAP_RELAY_URL` | The relay, with the unit's own name (`<app>--<unit>`) and token, when your manifest asks for an outside address |

A unit's key reads and writes only its own team's records. It is never a site-wide key, even when your application's is.
The secret is the same for every version of your application and after a rollback, so data a unit encrypts with it stays
readable. It is a file, never in the environment, so a child process the unit starts does not inherit it. Your own
service never receives a unit's secret, and no unit receives another's.

**A person reaches a unit through your address.** A unit has no address and no web route of its own. Your service learns
who the person is from a ticket (see "Who is signed in"), checks through the API that the person is in the unit's team,
and only then forwards the request or the websocket to that unit. Ask for websockets on your route (`"websockets": true`)
when a unit needs one. Inbound calls for a unit take the same path.

**A unit acting for a person.** When the unit itself must read or write as the person, as an editor does, its kind
declares `"key": {"act_for": "team"}`. Your service then does not redeem the ticket. It hands the ticket and its `state`
to that team's unit, over the reach it has to the unit, and the unit redeems them with its own key (`OAP_API_KEY`, or the
team's key in `OAP_UNIT_KEYS`), exactly as in "Who is signed in". The answer holds `app_session`, and the unit acts for
the person with its own key and that token, as "Reading and writing for a person" describes, in its own team alone. The
platform refuses the ticket, with 403, when the person is not in the unit's team, when the unit's kind does not declare
act-for, when the ticket is another application's, and when your application does not hold `api:identity.read`. A
refused try uses the ticket up, so your service picks the unit for the person's team before it hands the ticket on. The
session belongs to that unit's key: no other unit, and not your own service, can use it.

**An outside address for a unit.** An `outside` or `outside_purposes` entry may say `"for": ["run"]`, the kinds it may be
approved for. An administrator approves it for one unit at a time, and an address approved for one unit opens for no
other unit and not for your own service.

**Across updates.** On an update each unit is stopped, its folder backed up, and started again on the new version once
that version is healthy: two versions of a unit never run on one folder. When a backup fails, or a unit will not start
on the new version, the update stops, every unit folder it changed is put back, and the units run on the old version
again. A unit whose folder cannot be put back stays stopped, and the Host reports it as failed rather than starting it on
a folder it could not restore, until the server's administrator releases it (see the LabLynx OAP Host guide). Removing a unit, or your application, leaves each unit's folder on the server, listed as left behind; asking for
the unit again by name brings it back on the same folder.

**What units do not do yet.** Units run under the service driver, on LabLynx's demonstration server. Under the Swarm
driver, on a client's SciCloud server, the Host refuses a unit with the reason; that half is not built.

## Your database

LabLynx OAP gives no application a database server, a database login or a schema. Keep your database in your data
folder, such as SQLite, and it is backed up before every update, restored by a rollback and kept across versions with the
rest of the folder. For a copy that is consistent while your service runs, declare:

```json
"backup": "quiesced"
```

Before it copies your folder, the Host sends `POST /oap/quiesce` to your service on its own port and waits up to 30
seconds for a 200. Finish what you are writing, stop writing, and answer. After the copy it sends `POST /oap/resume`.
When your service does not answer 200 in time, the Host stops it for the copy and starts it again.

## What your server code is given

| Variable | What it is |
|---|---|
| `OAP_API_BASE` | The address of the API |
| `OAP_API_KEY` | This application's own key |
| `OAP_APP_PORT` | The local port to listen on, on 127.0.0.1 |
| `OAP_APP_HEALTH` | The path to answer 200 on, from your manifest |
| `OAP_APP_DATA` | The one folder you may write in, which survives updates and removal |
| `OAP_PUBLIC_BASE` | The platform's public address, where a person signs in |
| `OAP_APP_ADDRESS` | Your application's own public address, `https://` and its host |
| `OAP_RELAY_URL` | The relay, with your application's name and token, when your manifest asks for an outside address |
| `OAP_SESSION_COOKIE_HOST_PREFIX` | `1` wherever the platform names its session cookie `__Host-oap_session`: for the application a stack serves on its own site, and for every application on a server whose web settings have `shared_site` or `own_host_application`. Read that name and never a plain `oap_session`, which a neighboring host can plant. Not given anywhere else, where either name is read |

Your service sees its own code and that folder. It runs under an account of its own, the same for every version of
your application, so a file one version writes with mode 0600 the next version can read. The rest of the server is out
of sight.

## Updates and your data

An update puts the new version beside the old one and switches only once the new one is healthy. Before the new version
starts, the Host backs up your data folder as the old version left it. If the backup fails, the update stops and the old
version keeps serving.

By default the two versions run side by side for a moment on the same folder, so a new version must be able to read what
the old one wrote and must not change it in a way the old one cannot read. A change that cannot run beside the old version,
such as rewriting a file's format, is declared:

```json
"data_change": "stops_old"
```

The approval shows it as `data:stops-old`. The Host then stops the old version before it backs up the folder and starts
the new one, so the two never run on one folder, and users wait for that moment. If the new version does not become
healthy, the Host puts the backup back and starts the old version again.

Going back to an older version is done at the server, by a person, never through the API. The preview says what would be
lost, naming the version whose backup comes back. The Host stops what is running, puts back the backup taken while the
older version ran, and only then starts it. A removal leaves your data folder, and your application's account, in place.

## Your address

Your application answers at a host of its own: one label under the installation's applications domain, such as
`<name>.apps.example.com`, or a domain the server's administrator sets for it. Your browser files are at the root of
that host, and requests to `/api/` there reach your server at `/`. So call your own server by a relative address,
`api/count`, and your page works on any host.

The web server keeps every credential away from your server. A request reaches it with no Cookie and no Authorization
header, and no Set-Cookie it answers reaches the browser. The web server also sets the page's security policy: scripts,
styles and calls come from your own address and nowhere else, and no inline script runs. Nothing about the address is yours to ask
for: a manifest, a route and an API call cannot name a host or a certificate.

Every request reaches your server with `X-Forwarded-Host` and `X-Forwarded-Proto` set by the web server, never by the
browser. Your package's `docs/` folder is unpacked with it and is not served: only `browser/` is at the root of your
address. What your server needs of its route is said in the manifest:

```json
"route": {"streaming": true, "upload_mb": 200, "read_timeout_seconds": 600, "websockets": true}
```

Each part may be left out. `streaming` sends each piece of an answer to the browser as your server writes it, as an
event stream needs, and passes an upload through as it arrives. `upload_mb` is the largest request body, in whole
megabytes; it is otherwise the web server's own default, often 1. `read_timeout_seconds` is how long the web server waits
for your server to answer; it is otherwise 60. `websockets` lets a request to `/api/` become a websocket, which carries
no cookie either. A route names no host, certificate or path, and a value that is not a switch or a whole number of at
least 1 opens no route at all.

## Who is signed in

A person signs in only at LabLynx OAP, and your application never receives that session. To learn who is using your
page, with `api:identity.read` approved:

1. Your page makes a random `state`, keeps it in `sessionStorage`, and moves the whole tab to
   `<platform>/api/v2/oap/application-tickets/start?app=<name>&state=<state>`. Only the whole tab will do: a frame, a
   popup's script call or a `fetch` gets no ticket, and your page cannot read anything from the platform directly.
2. LabLynx OAP signs the person in if it needs to, and sends the tab back to your address with `#ticket=...&state=...`.
   The address comes from the server's settings, never from the request.
3. Your page checks that `state` is the one it kept, clears the fragment, and gives the ticket and `state` to your server.
4. Your server sends them to `POST <OAP_API_BASE>/oap/application-tickets/redeem` with its own key, as
   `{"ticket": "...", "state": "..."}`. The answer is `{userid, email, firstname, lastname}`. If your key may act for a
   person, it also holds `app_session`: see below. A unit whose kind acts for a person redeems the ticket instead, with
   its own key, when your server hands it on (see "A unit acting for a person" under "Units").
5. Your server makes its own session, and your page carries it in a header of your choosing. A cookie will not reach
   your server, and neither Set-Cookie nor Clear-Site-Data reaches the browser. Images, download links and event streams cannot send that header, so give those one-use addresses.

**On a lablynxone stack's own site** (LabLynx.One's `<site>-teams`), the front serves LabLynx.One's core and its notes application,
both sealed by LabLynx, and passes them the site's session cookie, `__Host-oap_session`, and nothing else of the browser's
credentials. No other application is served there. The notes application has no ticket landing of its own on that site, so its
server asks for the ticket itself: `GET <OAP_API_BASE>/oap/application-tickets/start?app=<name>&state=<state>` with that
cookie and no `Authorization`, reads the ticket from the fragment of the address it is sent to, and redeems it as in
step 4. It keeps the application session in memory, found by a hash of the cookie, and never keeps, logs or forwards the
cookie, or sends it on a read or a write. At an application's own address none of this applies: no cookie reaches it.

A ticket lasts about a minute and works once, for your application and that `state`. A wrong try uses it up, so ask for
a new one rather than trying again. A ticket is 403 for any other application's key, and the key's own 401 applies if it
was revoked. A ticket can be redeemed while the installation is read-only, so sessions keep opening during an update; redeeming
writes only the ticket's spending, the session and its audit row.

## Reading and writing for a person

A key whose package asked for `act_for`, approved, may act for a person who is signed in. Redeeming a ticket then opens an
application session, and `app_session` is its token. You get it once, so keep it on your server and never send it to the
browser. From LabLynx OAP 0.3.0 the answer also holds `teams`: the team ids the session may act in, in ascending order
(the person's active memberships, only your key's own team when its scope is `team`). From 3.0.3 it also holds `team`: the
team the person's platform session is in now, when that team is in `teams` (left out otherwise). Start in `team` when it
is there, so your header and the Platform's own screens name the same team, else in the team the person last used, if it
is listed, or else the first one listed; there is no need to ask team by team. An older platform does not send `teams`
or `team`, so treat a missing field as "not told", not as "no teams". To act for that person, send your key as usual
with three headers:

    X-OAP-Act-For: <their user id>
    X-OAP-Act-Team: <the team they act in>
    X-OAP-App-Session: <the token>

Your key alone reads and writes no record unless it is site-wide, and then it only reads. On its own it reaches the
ticket route, the team reads (with `api:teams.read`), a job's routes and the routes the table above opens to it, and
nothing else. Without a good session, a request answers exactly as a route closed to you does,
whoever you named. A request that names nobody must not send the token.

A session ends when the person signs out or their sign-in ends, when your key is revoked, when they can no longer be named,
after 30 minutes with no use, and 12 hours after it opened, however much it is used. Then send the person back through a
ticket for a new one. That costs a redirect and no sign-in while they are still signed in. Each person may hold several, one
for each ticket.

Each read you make for a person leaves a row in the audit log that they can see, naming your application.

<!-- lxnum-123: begin (Entry Numbering's record identifiers, held from a Platform release) -->
## Making something once

A create can be sent again safely. Send `X-OAP-Request-Number` with a random UUID you make for that one create. A
repeat of the same request with the same number makes nothing and answers the first answer (its address), as long as
you can still open what it made; otherwise it answers as for an item that doesn't exist. The same number with a
different route, team or content answers 409 and makes nothing, and so does a repeat while the first is still
running past a short wait. Every check (sign-in, team, permission, read-only) runs first, as for a new request. A
number belongs to the person (and the application the request comes through); the same number from someone else is a
separate number. Numbers are kept for good and never appear in an answer or a log. Every route that makes something takes one: records, copies, steps, comments, uploads and new versions, imports,
bookings, request actions, to-dos, groups, compounds, storage units, teams, users, history notes and queued mail
(each catalog entry says so). A repeated import answers how many of its records you can still open. A request
without one works as before.

## How fast you may call

Every key and session has the same limits: at most 60 requests in any one second, refilled at 20 a second, and 200
file downloads a second. A refused request answers 429 with `Retry-After` in whole seconds and uses none of your
allowance. A site-scope key has a class of its own, set only in the server's settings file by
`OAP_RATE_SITE_BURST` and `OAP_RATE_SITE_SUSTAINED` (no API route changes them); until a server sets its own numbers,
they are the same 60 and 20. Each site-scope key is counted separately, and `/metrics` counts its refusals as
`oap_rate_limited_site_key_total{key="<the key's number>"}`, never by its text.

## Record identifiers, sequences and changes with a reason

Three capabilities for an application whose records need a number a person can quote: a unique identifier that is never
given twice, numbered sequences handed out atomically, and a change to an identifier that needs a written reason. The
Platform enforces all three whichever client writes, and records every identifier given and changed in the audit log
(`record.identifier`: who, when, the old value, the new one and the reason). They are off until a site administrator sets
the identifier scope (`PUT /api/v2/oap/identifier-scope`, `team` or `site`); the default is `off`.

- **A rule per team.** A team administrator stores the team's rule (`PUT /api/v2/oap/teams/{team}/identifier-rule`): an
  ordered list of parts (`text`, `year`, `link`, exactly one `sequence`) joined by a separator, a derived suffix, and a
  first value. From then on every record the team creates, by any route, carries its identifier in the creating
  transaction, as its `custom_id`. A template carries none; a copy gets a new one. `POST .../identifier-rule/preview`
  answers what the next record would get, taking nothing.
- **Links at creation.** A create may carry `links` (`[{kind, id}]`) and `identifier_parent` (`{kind, id}`): the record is
  created already linked, a `link` part takes the number of the linked record of its category, and a record created
  under a parent takes the parent's identifier, the derived separator and a per-parent count.
- **Unique, retired for good.** No value is given twice on the installation, whatever its case. A value whose record is
  deleted stays with that record; a changed value is retired. `GET /api/v2/oap/identifiers?value=` says free, held or
  retired. Unless the scope is `site`, it answers within the caller's own teams and the records the caller may read (a value
  another team holds answers free); under the scope `site`, and to a site administrator, it covers the whole site.
- **A change needs a reason.** `POST /api/v2/oap/{kind}/{id}/identifier {value, reason}`, by an administrator of the
  record's team or a site administrator. Nobody sets `custom_id` directly on a team whose rule is on.
- **Sequences of your own.** `POST /api/v2/oap/sequences/{name}/next` takes the next value of a named sequence, for a
  site administrator or an application's key.

<!-- lxnum-123: end -->
## Making PDFs

The Platform publishes LabLynx's PDF writer as a library, `oap.pdf`: pages, text and wrapped paragraphs, tables,
lines and shapes, images, embedded TrueType faces with Unicode text, and an HTML write-up's layout (`oap.pdf.FPDF`).
Archival output is one of its modes: `FPDF(..., archival=True)` writes the same drawing as PDF/A-2b, every font
embedded and read by the writer's own TrueType reader, as the Platform's own record exports do (`oap.pdf.archival` is
their layout). In the PDF mode it imports fontTools (MIT) when a document embeds a TrueType face, and in either mode
Pillow (MIT-CMU) when it places an image, so a package that uses those carries them in `server/lib/`; the core fonts and
the archival mode's text need neither. `NOTICE` lists what the writer uses.

**The license.** The PDF writer is part of LabLynx OAP and is offered under AGPL-3.0 only. An application built by
anyone other than LabLynx that includes the PDF writer does so on AGPL-3.0 terms. LabLynx's own applications are not
affected, because LabLynx owns the writer's copyright. An application that reaches the Platform only through its API,
and does not include the writer, is a separate work (Charter 5.3).

## Sealing

```
python -m oap_host keygen --publisher "Your Name" --private key.json --public publisher.json
python -m oap_host seal --key key.json --source my-app --out my-app-1.0.0.oappkg
```

Keep the private key offline. Give `publisher.json` to whoever runs the server: adding a publisher is their decision,
made on the server. Sealing is deterministic, so the same input seals to the same bytes.

The manifest lists a fingerprint of every file, and the seal binds the manifest, so the machine that holds the key never
needs the code. Sealing in three steps keeps it that way:

```
python -m oap_host prepare --source my-app --commit <40 hex digits> --out manifest.json
python -m oap_host sign --key key.json --manifest manifest.json --review <the review on record> --build-record <the build record> --out seal.json
python -m oap_host join --source my-app --manifest manifest.json --seal seal.json --out my-app-1.0.0.oappkg
```

`prepare` runs where the package is built, with no key. It checks the package as `seal` does and writes the complete
manifest, with every file's fingerprint and `source_commit`, the commit the package was built from, and beside it the
statement that will be signed (`manifest.json.statement`, or `--statement FILE`). It prints the manifest's fingerprint.
Carry the manifest alone to the machine with the key. `sign` checks it again for itself, shows who publishes it,
everything it asks for, how many files it lists, the commit, and the review and build record the signer relies on, since
the code is not there to read, and signs. It refuses a manifest with no files or no commit, one that asks beyond what a
package may ask, and anything that is not a manifest. `join`, back where the code is, puts together the same package the
Host checks, and refuses if a file was changed, added or removed since `prepare`, or if the seal is not one the Host
checks. A package sealed in one step still installs.

### Seal formats

A seal says its format. Both are Ed25519, and the Host checks both:

- **Format 2**, which every new seal uses, signs four lines, each ending in a newline:

  ```
  lablynx-oap-seal/2
  name=<the manifest's name>
  version=<the manifest's version>
  sha256=<the SHA-256 of manifest.json's exact bytes, lowercase hex>
  ```

  The Host builds these lines itself from the manifest it read and never takes them from the package. So a seal cannot
  be moved to another manifest, name or version, and a signer that takes only a short message, such as a key in AWS
  KMS, can seal a package of any size. A format 2 `seal.json` holds `format`, `publisher`, `key_id`, `algorithm` and
  `signature`, and nothing else.
- **Format 1** signs the exact bytes of `manifest.json`. Packages sealed that way before format 2 keep installing.

Any other format is refused. A server needs the Host that checks format 2 before it is sent a format 2 package.

LabLynx's own packages are never sealed with a key file. They are sealed only when a LabLynx releaser
presses **Release** in LabLynx.One Studio, by LabLynx's sealing service, which signs with a key in AWS KMS and
is given the name, version and fingerprint alone, never the code.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
