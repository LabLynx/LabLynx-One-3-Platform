<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# Building an application for the LabLynx Open Application Platform

An application is a separate program. Its server code runs as its own service, its screens run in the browser,
and both reach LabLynx OAP only through the published API. It never reads LabLynx OAP's database, settings or
files. `host/sample/` is a small working example.

## What a package holds

```
manifest.json     what the package is and what it asks for
server/           server code; server/app.py is what the service runs
browser/          what the web server serves at the root of your application's own address
docs/             its documentation
```

A package has server code, browser files, or both. A package carries its own libraries, in `server/lib/`, which is
on the Python path: nothing is downloaded at install.

```json
{"format": 1, "kind": "application", "name": "sample-app", "version": "1.0.0", "publisher": "Your Name",
 "requires": {"oap": ">=1.0,<3"}, "depends": [], "permissions": ["api:entries.read"], "health": "/healthz"}
```

These keys and no others: a package cannot ask for more under a key nobody thought to refuse. The sealing command
adds the list of files. A name is lowercase letters, digits and single hyphens. A version is numbers separated by
dots, compared as numbers, so 1.10.0 is newer than 1.9.0.

## Permissions

A permission is `api:<kind>.read` or `api:<kind>.write`, and nothing else is one. Today the kinds are `entries` and
`items`, at the Compatibility API's paths `/api/v2/experiments` and `/api/v2/items`. `read` covers GET, and `write` the
other verbs. `api:identity.read` lets your application ask who is signed in. An administrator sees the list and approves it. Your key does exactly that much, on every call. An
update that asks for more stops until someone approves it, and your key gains nothing before then.

## What your server code is given

| Variable | What it is |
|---|---|
| `OAP_API_BASE` | The address of the API |
| `OAP_API_KEY` | This application's own key |
| `OAP_APP_PORT` | The local port to listen on, on 127.0.0.1 |
| `OAP_APP_HEALTH` | The path to answer 200 on, from your manifest |
| `OAP_APP_DATA` | The one folder you may write in, which survives updates and removal |

Your service sees its own code and that folder. It runs under an account of its own, and the rest of the server
is out of sight.

## Your address

Your application answers at a host of its own: one label under the installation's applications domain, such as
`<name>.apps.example.com`, or a domain the server's administrator sets for it. Your browser files are at the root of
that host, and requests to `/api/` there reach your server at `/`. So call your own server by a relative address,
`api/count`, and your page works on any host.

The web server keeps every credential away from your server. A request reaches it with no Cookie and no Authorization
header, and no Set-Cookie it answers reaches the browser. The web server also sets the page's security policy: scripts,
styles and calls come from your own address and nowhere else, and no inline script runs. Nothing about the address is yours to ask
for: a manifest, a route and an API call cannot name a host or a certificate.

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
   person, it also holds `app_session`: see below.
5. Your server makes its own session, and your page carries it in a header of your choosing. A cookie will not reach
   your server, and neither Set-Cookie nor Clear-Site-Data reaches the browser. Images, download links and event streams cannot send that header, so give those one-use addresses.

A ticket lasts about a minute and works once, for your application and that `state`. A wrong try uses it up, so ask for
a new one rather than trying again. A ticket is 403 for any other application's key, and the key's own 401 applies if it
was revoked. A ticket can be redeemed while the installation is read-only, so sessions keep opening during an update; redeeming
writes only the ticket's spending, the session and its audit row.

## Reading and writing for a person

A key that a site administrator gave a scope may act for a person who is signed in. Redeeming a ticket then opens an
application session, and `app_session` is its token. You get it once, so keep it on your server and never send it to the
browser. To act for that person, send your key as usual with three headers:

    X-OAP-Act-For: <their user id>
    X-OAP-Act-Team: <the team they act in>
    X-OAP-App-Session: <the token>

Your key alone reads and writes no record. On its own it reaches the ticket route, the team reads (with `api:teams.read`) and
a job's routes, and nothing else. Without a good session, a request answers exactly as a route closed to you does,
whoever you named. A request that names nobody must not send the token.

A session ends when the person signs out or their sign-in ends, when your key is revoked, when they can no longer be named,
after 30 minutes with no use, and 12 hours after it opened, however much it is used. Then send the person back through a
ticket for a new one. That costs a redirect and no sign-in while they are still signed in. Each person may hold several, one
for each ticket.

Each read you make for a person leaves a row in the audit log that they can see, naming your application.

## Sealing

```
python -m oap_host keygen --publisher "Your Name" --private key.json --public publisher.json
python -m oap_host seal --key key.json --source my-app --out my-app-1.0.0.oappkg
```

Keep the private key offline. Give `publisher.json` to whoever runs the server: adding a publisher is their decision,
made on the server. Sealing is deterministic, so the same input seals to the same bytes.
