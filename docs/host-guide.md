<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# The LabLynx Open Application Platform Host (LabLynx OAP Host): running a server

LabLynx OAP Host is a separate program on each server. LabLynx OAP keeps the record of what should be running
and decides nothing about how. The Host reads that record through the API, does the work and reports back.

## What is on the server

| Path, under the root | What it is | Who can change it |
|---|---|---|
| `etc/oap-host/host.json` | The Host's settings, including the validated mark | root |
| `etc/oap-host/publishers.json` | The publisher keys a seal is checked against | root |
| `etc/oap-host/host.key` | The Host's API key | root |
| `etc/oap-host/routes/` | What the web server should serve | the Host, then a checked step |
| `/usr/local/lib/oap/oap-web.json` | Where each application answers, named as `web_settings` in `host.json` | root |
| `etc/oap-apps/<app>/app.env` | The application's own API key | the Host |
| `var/lib/oap-host/` | The Host's state, journal and fetched packages | the Host |
| `var/lib/oap-apps/<app>/` | The application's data, left behind on removal | the application |

No API route reaches any of these. Adding a publisher needs server access. That is the point: a stolen
administrator key can upload a package and mark it wanted, and the Host still refuses it.

Each entry in the publisher file also says what that key may seal:

```
{"publishers": [
  {"name": "Example Labs", "key_id": "…", "public_key": "…"},
  {"name": "LabLynx", "key_id": "…", "public_key": "…", "kinds": ["application", "platform", "host"]},
  {"name": "One application only", "key_id": "…", "public_key": "…", "names": ["sample-app"]}
]}
```

`kinds` lists the kinds of package the key may seal: `application`, `platform`, `host`. An entry with no `kinds` may
seal applications only, so a file written before this setting existed keeps installing applications, and no key on it
can seal an update of LabLynx OAP or of the Host until root adds `platform` or `host`. `names`, when present, holds the
key to the packages it lists. An entry whose `kinds` or `names` is not a list of known values may seal nothing. The Host
refuses a package its publisher may not seal at the seal step, with the reason, before anything is unpacked.

## What an install does

Fetch, check the seal, check the permissions, unpack into a versioned folder, start, check health, open the
address, report. If any step fails, users see no change and the reason appears on the Applications screen. An
update does the same beside the old version and stops the old one only after the new one has its address. A
crash at any point is safe: the Host finishes or undoes the work on its next pass.

The Host refuses a package that is unsealed, altered, sealed by an unknown key, or asks for anything beyond API
access, and it refuses an update that asks for a permission nobody approved. It makes these checks again even
when the record says go, because a record is only a request.

The Host never chooses an address. It writes a route file saying what to serve, and the web step decides the host from
`oap-web.json` and refuses, with the reason, anything those settings do not allow. See "Where applications answer" in
the install guide. Three more refusals come from those settings. With `shared_site` on, the Host installs nothing while a
key in the publisher file is not on `own_publishers`. The one application named to answer at the platform's own host must
be sealed by a key on that list. And with `other_organizations` on, the Host installs nothing unless that list is
`lablynx_publisher` and no other. The file counts wherever it is expected, at `/usr/local/lib/oap/oap-web.json`, whether or
not `host.json` names `web_settings`. If it is named and cannot be read, nothing is installed.

If those settings stop holding, the web step closes every application. An install then fails, and a removal goes on,
because its address is closed.

## No quiet downgrade

The Host remembers the highest version it has seen of each application, across removal. It refuses anything
older, even when it is genuine and sealed, because an older version may have a known flaw. Going back is a
command on the server, so an administrator key alone cannot do it:

```
python -m oap_host rollback OLDER.oappkg --preview
python -m oap_host rollback OLDER.oappkg --confirm TOKEN --by "Your Name"
```

The preview shows both version numbers and gives a token. The seal is still checked, and the audit log records
both versions and the name you gave.

## Updating LabLynx OAP

Upload a package of kind `platform`, approve it, and choose **Update LabLynx OAP**. The Host refuses first if an
installed application does not support the new version, and nothing changes. Otherwise it sets read-only, backs
up the database, unpacks the new version beside the old, switches, restarts and checks health. A failure
restores the previous version and the backup by itself, and the record counts come back unchanged. Success
reopens writes.

The read-only switch, the backup and the restore are LabLynx OAP's own steps. They run under the platform's account,
not the Host's, so the Host holds no database credential. The Host only names a backup. The platform keeps its
backups in a folder that only its own account can open, records each backup's SHA-256 when it makes it, and restores
only a backup it made itself and that still has that digest. A file the Host wrote, a backup changed since it was
made, or a backup folder another account can write is refused, and the database is not touched.

Automatic rollback ends when writes reopen. After that a problem is fixed by a new version, or by a person
choosing to go back, who is first told exactly what would be lost:

```
python -m oap_host restore --preview
python -m oap_host restore --confirm TOKEN --by "Your Name"
```

If more work lands after the preview, its token stops working, so a person never confirms an old count.

## When LabLynx OAP is down

`python -m oap_host status` shows the state with no call to the API. `python -m oap_host resume` finishes or undoes
anything in flight, and `restore` works the same way. Reports the Host could not deliver are kept and sent when
writes reopen.

## Updating the Host

```
python -m oap_host self-update NEW.oappkg
```

The package must be of kind `host`, sealed, and newer than what runs. If the new version does not start, the Host
returns to the previous one. On a validated installation add `--by "Your Name"`.

## Validated installations

Set `validated` to `true` in `host.json`. The Host then refuses any change with no approval on record for exactly
that package, including an update that asks for nothing new. The mark is in a file only root can change, so no
API route can turn it off.

## The audit trail

Every install, update, removal and rollback is in LabLynx OAP's audit log with the package's fingerprint, who
approved it and the result. The approver comes from LabLynx OAP's own record, and a report cannot name one. The
single exception is a rollback approved on the server, which is approved nowhere else.
