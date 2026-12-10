<!-- SPDX-License-Identifier: CC-BY-4.0 -->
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
| `etc/oap-host/relay.json`, `var/lib/oap-host/relay.secret` | The relay's list and the secret its tokens come from: see "The relay for outside addresses" | the Host |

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

## LabLynx's package store

LabLynx's own packages are kept, with their build records, in LabLynx's private package store at lablynxone-api. The
Host reaches it with the key it holds for lablynxone-api, which the store takes for reading alone. `host.json`'s `store`
names it (`{"api_base": "https://…", "key_file": "…"}`); without it, the Swarm driver's `api_base` and `key_file` are
used. The address must be https, and the Host never follows a redirect, so the key goes nowhere else.

An administrator picks a version on the Applications screen in LabLynx OAP Admin; nobody needs to be at the server. On
each pass the Host reads the requests waiting on the record and answers them. **Check the store** has it list what the
store offers, with each version's release date and size where the store gives them, what this server runs, and whether
its seal verifies against `publishers.json`: the Host downloads each version it has not judged yet, newest first and at
most 12 a pass, checks it exactly as a fetch does, and keeps only the verdict, in its state. **Fetch** has it download
one version, check the store's checksum, the seal, the manifest's name and version and the build record's fingerprint,
and hand in exactly those bytes to the platform, where they wait for an administrator's approval like an uploaded
package. The checked copy stays in `var/lib/oap-host/packages/` under its SHA-256, so the install the administrator
approves uses it. A check that fails keeps nothing, and the Host answers the request with the step and the reason, which
the screen shows. Nothing here approves, wants or installs anything, and every outcome is in the journal.

The same can be done at the server, for instance with no LabLynx OAP Admin to hand:

```
python -m oap_host store list
python -m oap_host store fetch NAME VERSION [--out FILE]
```

`--out` also copies the checked package to FILE, which can then be uploaded in LabLynx OAP Admin.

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

**Test applications only: clearing the mark.** A live check that installs a test application from an older version
can run only once per server, because the mark outlives the removal. On an installation that is not validated, the
Host's own command clears the mark of one removed test application:

```
python -m oap_host forget sample-units --by "Your Name"
```

It takes the Host's lock, waiting for a pass to finish, and refuses:

- on a validated installation (`validated` is not `false` in host.json), outright;
- for any application whose name does not start `sample-`;
- while a job is running;
- while the application is installed, or a unit of it is still on the Host's record.

It clears that one application's mark and nothing else, and writes a line to the Host's journal
(`var/lib/oap-host/journal.jsonl`) naming the application, the version cleared, who and when. With no mark it says so
and changes nothing. Run it as the Host's account. Under the Swarm driver it runs once in the Host's service, with
`--root /srv/oap-host`.

**A unit held stopped after a failed restore: the way back.** When an update fails and a unit's folder cannot be put
back from its backup, the Host holds that unit stopped and keeps its backups, so the unit never runs on a folder the new
version changed or the failed restore emptied. Every report about it says so in the same words: the reason, the backup the
Host tried, and the command to run. Those words are what the Applications screen shows on the unit's row (the command set
apart so it can be typed exactly), what `python -m oap_host status` lists under `held`, and what the audit log keeps. The
unit stays stopped until a person at the server releases it, in two steps:

```
python -m oap_host release-unit sample-units t12 --preview
python -m oap_host release-unit sample-units t12 --backup sample-units--t12--1.5.0.tar.gz --confirm TOKEN --by "Your Name"
```

`--preview` changes nothing. It lists the unit's backups, newest first: each one's name, the version that was running when
it was taken, the update it was taken before, when, whether it is the one the Host tried, what restoring it would lose
(everything the unit wrote to its folder since that backup was taken), and a token for it. Choose a backup and pass its name
and its token. The release puts the folder back from that backup with the same root step the Host uses, starts the unit on
its application's installed version and checks its health. **The unit is released only when the restore succeeds and its
health check passes.** It then runs, and the Host's next pass keeps it running if the record still wants it.

If the restore fails again, or the unit does not pass its health check, the unit stays held: it is stopped, and its reports,
the status and the screen now name the new reason and the backup just tried. Choose another backup, or put the folder back by
hand and run `release-unit APP UNIT --as-is --by "Your Name"`, which restores nothing and still releases the unit only once it
passes its health check. A token is good for the state the preview showed: after another attempt, run `--preview` again.

The command takes the Host's lock, refuses while a job runs, needs `--by`, and refuses a unit that is not held stopped
this way. Every attempt and its result is written to the Host's journal (`var/lib/oap-host/journal.jsonl`: the application,
the unit, the backup, who, when, and `released` or `held` with the reason) and reported, so it is in the platform's audit log
under `package.update`, with the unit named.

**An application held stopped after a failed restore: the same way back.** Two procedures put an application's own data
folder back: an update that declares `"data_change": "stops_old"`, when the new version fails, and a rollback. Each checks
that the restore worked. When it did not, the Host holds the application stopped on its installed version, because the
folder may be empty or half put back: it does not start the previous version again, it does not start it after a boot or
restart it to take a new key, and it refuses another update or rollback of that application until it is released. The
failure's report says so in the same words as for a unit: the reason, the backup the Host tried, and the command. The
Applications screen shows them in the package's state and in the application's last report, `status` lists the
application under `held` (with `unit` empty), and the audit log keeps them. The way back is the unit's, with no unit named:

```
python -m oap_host release-app sample-app --preview
python -m oap_host release-app sample-app --backup sample-app--1.5.0.tar.gz --confirm TOKEN --by "Your Name"
python -m oap_host release-app sample-app --as-is --by "Your Name"
```

`--preview` lists the application's data-folder backups, newest first, each with what restoring it would lose and a
token. The release puts the data folder back from the backup chosen, starts the installed version and checks its health;
**the application is released only when the restore succeeds and its health check passes**, and its report then says it is
running again. A restore or a health check that fails keeps it held, with the new reason and the backup tried. `--as-is`
restores nothing and still needs the health check. The same lock, job, `--by` and token rules apply, and every attempt is
journaled (`release_app`) and reported, so it is in the audit log under `package.update`. An update refused while the
application was held is not tried again by itself: once the application is released, ask for it again on the Applications
screen.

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

## After a reboot

When the Host starts, after a reboot of the server or a restart of the Host itself, its first pass starts every installed
application and every unit the record wants running that is not running, checks each for health and reports it (step
`start`). It does this before it acts on anything new in the record, and it does it even when LabLynx OAP is not up
yet. It leaves running services alone, never starts a stopped unit or a removed application, and starts nothing while
an install, update or removal is in flight: finishing that comes first. Under the Swarm driver the provisioning service
keeps each service's replicas running, and the Host's first pass checks them the same way.

`python -m oap_host alive` reads the same list without changing anything. It prints how many services should run
and names each that is not running, and it exits 1 when one is not. Run it once after a planned reboot.

## The two sealed records

The installation's active pair of sealed records sits in the Host's records folder (`records_dir` in host.json,
`etc/oap-host/records` unless set): `oap.json` and `oap.seal.json` for LabLynx OAP's release record, `stack.json` and
`stack.seal.json` for 3's stack record. The approved setup puts the first pair there (#103 R93 (12)). On every pass the
Host checks each record's format 2 seal (the statement of the record's own name, version and SHA-256, signed by a
publisher whose entry in the publisher file says `"records": true`), that each file holds its own kind of record, and
that the stack record has exactly one complete state whose active pair is these two records, naming this OAP record's
version. It then reports the fingerprints of both records and the exact list of that state to LabLynx OAP (#111 R4, R67
(1) (c), R73 (4)), and again only when the list changes. LabLynx OAP refuses the list unless both fingerprints are approved
there. Anything that fails is reported to no one: `status` shows the reason under `sealed_records`, and the list LabLynx
OAP holds stays as it was.

A later record arrives through LabLynx OAP's one route for these records (#103 R115 (3)): a site administrator hands in
the record and its seal, and a different one approves its exact fingerprint. On every pass the Host reads each approved
record it has not reported on (`GET /api/v2/oap/sealed-records`) and checks that its bytes are exactly the approved
fingerprint and that its seal holds, as above. A checked record's two files are kept, exactly as they came, in
`records_dir/later/<fingerprint>/` (`<kind>.json` and `<kind>.seal.json`), and the Host reports it checked; anything else
is reported refused with the reason (`POST /api/v2/oap/sealed-records/{id}/check`). A kept record is not active: the pair
above changes only when an update makes it the active one (#111 R73 (3), (4)). `status` shows the last of these reports
under `sealed_records.later`.

The same records decide what installs (#111 R67 (1) (d)). A package the checked list names installs only at the listed
version, and only when the SHA-256 of its sealed manifest is the listed manifest fingerprint; anything else is refused in
the seal step, before its permissions are read or a file is unpacked. Under the Swarm driver, a runner image runs only by
a digest 3's stack record lists, its own images or an allowed state's. An application the list doesn't name isn't part of
a state and is judged by the record and its seal alone. When the records folder is there and its records don't hold,
nothing is installed, and the refusal names why.

## Installed files are checked

The Host checks every installed version's folder (`opt/lablynx/apps/<app>/<version>`) against the sealed package it was
unpacked from (`var/lib/oap-host/packages/<sha256>.oappkg`). It checks that package's SHA-256 and seal again,
then that every file the manifest lists is there with its fingerprint and that no other file is. The application's data
folder is never checked. It checks when the Host starts (before the first pass starts anything again), just before it
starts a new version, every hour (`files_check_minutes` in host.json), and when asked: `python -m oap_host check-files
[APP]` on the server, or **Check installed files** on the Applications screen, which the Host reads on its next pass.

A version that fails is stopped with its units and its address, and nothing starts it again: not a pass, a reboot, a new
key or a unit's request. `status` lists the result under `files`, `alive` names it under `files_failed` and exits 1, and
the report (step `files`) names the application, the version and each changed, missing or added file, on the
Applications screen and in the audit trail. Nothing is put back by itself. Look at the change, then:

```
python -m oap_host reinstall sample-app --by "Your Name"
```

The Host checks the stored package's seal, unpacks the version again, checks it, and starts it with its address and the
units that ran. Installing a newer version through the Applications screen also replaces the changed folder. The same
holds under the Swarm driver, where the code volume is the folder the Host unpacked.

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

## The relay for outside addresses

An application's own service is blocked from the network. The relay is the one way it reaches an address outside the
server. It is a part of LabLynx OAP Host's code that runs as an account of its own, `oap-relay`, from
`oap-relay.service`, and it is not one of the applications, so their port limit does not hold it. They reach it on the
loopback at `relay_port`, the second port that limit lets them open.

| Path, under the root | What it is | Who can change it |
|---|---|---|
| `etc/oap-host/relay.json`, or where `relay_list` says (`etc/oap-relay/relay.json` on a server installed from the deploy files) | The relay's list: each application, its token, how it is known, and its addresses | the Host |
| `var/lib/oap-host/relay.secret` | The secret every application's relay token is made from | the Host |

On every pass, whether or not a version changed, the Host writes the list from what the record approves and what the
installed package's sealed manifest asked for. An address is written only when the sealed manifest names it, or
declares the purpose it was approved under, so a stolen administrator key opens nothing a sealed package did not ask
for. Anything else is left out and reported once, as refused at the step `relay`. With `validated` on, a change with no
approval on record is left out the same way. A change reaches the list with no new version and restarts nothing. The
relay reads the list on every request, so a withdrawn address closes at the next connection. Removing an application
takes it off the list.

Each application's token is made from `relay.secret`, so it is the same for every version, and it is in no report and
not in the Host's state. The application's env file carries it in `OAP_RELAY_URL`. A token alone is not enough: the list
names the application's account, and the relay looks up which account owns each connecting socket in the kernel's own
socket table and refuses a connection from any other account, whatever token it carries.

The relay answers HTTP CONNECT and nothing else, and then carries the connection unread. Its log, in the journal, names
the caller, the address, the time and the bytes, never what was carried. It never opens an address of this machine, a
loopback, link-local, unspecified, multicast or reserved address, or a network the server names as refused: the
server's container networks, in `OAP_RELAY_REFUSE` in `/etc/oap-relay/relay.env`, separated by spaces, or with `--refuse`
on the relay's command line. A private network address opens only for an address approved under a purpose.

The settings in `host.json`:

| Setting | What it does |
|---|---|
| `relay_port` | The relay's port on the loopback. Without it, no application is given `OAP_RELAY_URL`. It must match the port in `oap-relay.service` and `define relay_port` in `oap-apps.nft`. |
| `relay_list` | Where the list is written, under the root; `etc/oap-host/relay.json` when not set |
| `relay_group` | A group the list is given to, so the relay's account can read it and no application can. Leave it out where the list's folder is the relay's group with the setgid bit, as on a server installed from the deploy files |

The relay runs the Host's own code, so a Host update reaches it at its next restart:

```
python -m oap_host relay --list <relay_list> --port <relay_port> --listen 127.0.0.1 [--refuse <network> ...]
```

Under the Swarm driver the relay is a service of the stack. The Host writes the list to a small volume the relay
mounts read-only, named by `relay_list`, because the list changes whenever an administrator approves an address and a
Swarm config cannot change. Each application reaches it through its runner image's forwarder at the same loopback
address, so a package runs unchanged (see "What the runner's forwarder is told", below). In place of an account, the
list names the subnet of the application's own network, as the provisioning service reports it, and the relay refuses
a connection from anywhere else. Until the provisioning service names that subnet, nothing opens for the application.

## Units

A unit is a service an application asks for through the API, such as one runtime per team. The application never touches
the service manager: it asks the platform, the platform puts the request on the application's wanted row, and the Host
starts, stops and removes the unit on the pass that reads it, with the same journal and reports as for an application.
The Host still listens on nothing.

The Host holds every unit to the package it sealed itself, never to the record: the kind must be one the sealed manifest
declares, with that kind's runtime, limits, start file and health path. It also holds each kind to the ceiling on the
record, and with `validated` on, only to a ceiling approved on record; a unit past it is refused and reported, once. And
it holds every unit together to the installation's total, `limits.units_memory_mb`: a unit whose memory would pass it does
not start.

| Path, under the root | What it is | Who can change it |
|---|---|---|
| `var/lib/oap-apps/<app>--<unit>` | The unit's own folder, kept across versions and after removal | the unit's account |
| `etc/oap-apps/<app>--<version>--<unit>.env` | What the unit's instance reads | the Host |
| `etc/oap-apps/<app>--<version>--<unit>.secret` | The unit's secret, handed to it as a credential file | the Host |
| `etc/oap-apps/<app>/units/<unit>.keys` | The unit's own API keys, one per team, kept after the record hands them over | the Host |
| `var/lib/oap-host/unit-master.key` | The Host's master key, from which every unit's secret is derived | the Host |
| `/var/lib/oap-reach/pairs.json` | The pairs of account and port the port limit lets through for units | root, by the root step |

**What a unit runs as.** Each unit is an instance `<app>--<version>--<unit>` of `oap-unit@.service` (Python) or
`oap-unit-node@.service` (Node.js). Each is the application's template with four differences and no others: its
description, its start file (`OAP_UNIT_ENTRY` in the env file, from the sealed manifest), and `LoadCredential=` with
`OAP_UNIT_SECRET_FILE`, which hand the unit its secret as a file. Before it starts a unit, the Host asks the root step
for the unit's account (`unit-account`: `oap-unit-<app>--<unit>`, the same for every version, which alone owns the unit's
folder, mode 0700), its limits (`unit-limits`, the kind's `memory_mb` and `tasks`) and its reach.

**Reach.** A unit is in the applications' set, so the port limit lets it open the API's port and the relay's and nothing
else, except what the reach set lets through: pairs of an account and a port. When a unit starts, the root step adds two
pairs (`reach add`): the unit's account to its application's service port, and the application's account to the unit's
port. When it stops they go (`reach remove`). The step keeps its own record of the ports it gave, so a port given as a
unit's is never given as an application's, and no pair ever joins two units. `oap-apps-firewall.service` puts the kept
pairs back after it loads the limit at boot (`reach-load`).

**The secret and the keys.** A unit's secret is HMAC-SHA-256 of the application's and the unit's names under the Host's
master key, so it is the same for every version and after a rollback, and can be derived again for a unit that comes
back. Only the master key needs keeping. A unit's keys reach the Host sealed on the wanted row, as an application's
key does, and the platform clears them once the Host reports the unit running on them.

**Health and restarts.** A unit wanted running starts on the Host's first pass after a restart of the server, because
the Host asks each running unit for its health on every pass (`unit_alive`) and restarts one that does not answer.
systemd restarts a unit that exits (`Restart=on-failure`).

**Updates, rollback and removal.** On an update the Host stops each running unit and backs up its folder
(`unit-backup`) before the new version starts, and starts each unit on the new version once that version is healthy
and before its address opens. When a unit's backup fails, the update stops and the units start again on the old
version. When a unit will not start on the new version, the new version is stopped, the folders of the units it started
are put back (`unit-restore`), and every unit starts again on the old version. A unit whose folder cannot be put back
is left stopped, and the Host reports it as failed, naming the unit; its backup is kept, and it is not started again
until its folder has been put back. A rollback's preview states, per folder,
what would be lost (`would_lose_folders`), and the rollback puts back each unit's folder from the backup taken while the
older version ran. Removing a unit stops it and takes it off the relay's list; removing the application does that for
every unit. Each unit's folder stays and is reported as left behind.

**The long-held read.** With `long_poll_seconds` set (at most 25), the Host asks the record to answer as soon as anything
it reads changes, and otherwise when the wait is over, so a unit starts within seconds of the ask. The Host still opens
every connection, and with a report waiting to go or work in flight it reads the record plainly.

The settings in `host.json`:

| Setting | What it does |
|---|---|
| `limits.units_memory_mb` | The installation's total memory for every application's units together, in MB; 4096 when not set. The platform's `OAP_UNITS_MEMORY_MB` holds the same number when ceilings are approved |
| `long_poll_seconds` | How long the record may hold the Host's read open, at most 25; 0 or absent is a plain read every `poll_seconds` |
| `job_wait_seconds` | How long an install or update waits for the provisioning service once its service has been asked for (the start, health and open steps), counted from the first wait across passes; then the new version is taken down and the failure reported. 300 when not set |
| `commands.unit_account`, `unit_limits`, `unit_backup`, `unit_restore`, `unit_reach`, `unit_alive` | The unit steps, as the deploy file names them |

Under the Swarm driver the same steps are requests to the provisioning service: see *Units under this driver* below.

## The Swarm driver: a client's container server

The Host has one installer and two drivers. `driver` in `host.json` says which one a server uses, and no API route
can change it. A row of the record that names a driver changes nothing.

- `service`, the default, starts each application as a system service from the application template, through the
  commands in `host.json`. A server without containers uses it.
- `swarm` runs each version of an application as a Docker Swarm service of its own, on a server the hosting provider
  set up as a Swarm. The Host holds no Swarm manager rights and no Docker socket. Every start, change, stop and removal
  is a request to the provider's provisioning service, which carries it out and refuses anything outside one shape.

Approval, the seal check, versions, health checks, rollback and the audit log are the same code under both. Only the
step that starts, updates and stops an application differs, and a sealed package runs unchanged under either: the
same entry point, the same paths for its code and its data folder, and the same environment names. Only the
addresses those names hold differ.

### The settings

```
"driver": "swarm",
"limits": {"memory_mb": 2048, "tasks": 512},
"swarm": {
  "server": "client-one",
  "api_base": "https://provisioning.example.test/v1",
  "key_file": "etc/oap-host/provisioner.key",
  "runners": [
    {"language": "python", "version": "3.12.7", "image": "registry.example.test/oap-runner-python@sha256:…",
     "code_path": "…", "data_path": "…"},
    {"language": "node", "version": "22.11.0", "image": "registry.example.test/oap-runner-node@sha256:…",
     "code_path": "…", "data_path": "…"}
  ],
  "code_volume": "client-one-host-code",
  "relay": "lablynxone_relay:8719",
  "cpus": 1,
  "app_user": "10001:10001"
},
"commands": {
  "web_reload": ["python", "-m", "oap_host.front", "wait", "--routes", "/srv/oap-host/etc/oap-host/routes",
                 "--status", "/srv/oap-host/var/lib/front-status/status.json"]
}
```

| Setting | What it is |
|---|---|
| `server` | This server's name at the provisioning service. The Host's credential is good for its applications alone. |
| `api_base`, `key_file` | Where the provisioning service answers, and the file holding the Host's credential for it. |
| `runners` | The runner images this release supports: language, runtime version, image by digest, and the paths the image runs the code and data from. An image named by a tag is never used. |
| `code_volume` | The volume the Host unpacks packages into. Each version mounts its own folder of it, read-only. |
| `relay` | The relay service, as its name and port on each application's network (the stack runs it on port 8719). The name is the relay's own Swarm service name, `<stack>_relay` (for the lablynxone stack, `lablynxone_relay`): a service joined to a network later answers there by that name, and the provisioning service adds no other alias. The runner image's local forwarder carries the application's relay calls there and nowhere else, so the application's relay address is the same under both drivers. |
| `cpus` | Every application's CPU limit. One CPU when left out. |
| `app_user` | The one user, never root, that every version of every application runs as. |
| `health_wait_seconds`, `dns_wait_seconds`, `poll_seconds` | How long the Host waits for a health check and an address record, and how often it asks. |
| `commands.web_reload` | Waits for the web front's answer about the route files the Host has just written (below). It exits 0 when the front loaded them and 1, with the reason, when it refused them or did not answer within 60 seconds (`--timeout`). |

Under this driver the settings reach the Host read-only from the server's provisioning. The Host installs nothing
while `host.json`, the publisher file or the web settings can be written by it, and nothing is installed while a
`swarm` setting is missing. `limits` stays the installation's ceiling for memory and tasks, as under the service
driver.

### What an install asks for

1. Seal, permissions, versions and approval are checked as always. The runtime the manifest names picks the runner
   image: the newest one of that language whose version meets the manifest's range. A package no runner image can
   run is refused with the reason, before anything is asked for.
2. The application's own volume is made if it is missing. It is the data folder, mounted by every version of that
   application and by nothing else.
3. The application's key becomes a secret, the only one its service gets. A new key is a new secret.
4. The version's service is made in the one allowed shape: the runner image by digest; one user that is not root;
   a read-only root filesystem; every capability dropped and none added; no new privileges; no published ports; the
   application's own network alone; its code read-only and its volume, and no other mount; memory and task limits from
   the manifest within the installation's ceiling, and the installation's CPU limit. The same request names the stack
   services the provisioning service joins to the application's network when it makes it: the web front, which reaches
   the application, and the platform's API and the relay, which the application reaches. Never the database, the Host
   or another application.
5. The Host waits for the provisioning service to report the runner image's health check passing.
6. The application's address record is made, and the Host waits for it to resolve.
7. Only then does the Host write the route and reload the web front. The route names the service the front reaches.

The report, and so the audit log, names the runner image and its digest for every install, update and rollback.

### What the runner's forwarder is told

The runner image starts its relay forwarder only when two names are set, and the Host sets both in the environment of
every service it asks the provisioning service for, whenever the server has a relay (`relay_port` in `host.json`):

| Name | An application's service | A unit's service |
|---|---|---|
| `OAP_RELAY_LOCAL` | `127.0.0.1:<relay_port>` | `127.0.0.1:<relay_port>` |
| `OAP_RELAY_TARGET` | the `relay` setting, the relay service on the application's network | `<server>-gw-<app>--<unit>:7002`, the unit's own gateway's relay entry |

`OAP_RELAY_LOCAL` is the address `OAP_RELAY_URL` names, the same address the service driver gives, so a package's relay
address does not change between drivers. `OAP_RELAY_TARGET` is the same value as the request's `relay`. The forwarder
listens on that loopback address and carries each connection to the target and nowhere else. A server with no relay
gets neither name. The provisioning service refuses a service whose target is anything but the relay service (for an
application) or its own gateway (for a unit), that sets one name without the other, or whose local address is off the
loopback or differs from the one `OAP_RELAY_URL` names.

An update backs the volume up first: the provisioning service runs a one-off task from the application's runner
image that reads the volume and writes the archive into the Host's backup store. The Host never mounts the volume. A backup that
fails stops the update with the old version serving. The new version then runs beside the old one and the route
moves only when it is healthy; the old version is scaled to zero and removed after. A package that declares
`"data_change": "stops_old"` has the old version scaled to zero before the new one starts, so two versions never run on
one volume; if the new one fails, the volume is restored and the old version starts again, or, when the restore fails,
the application is held stopped as on a server without Swarm (release-app). A rollback states what
would be lost, restores the volume with nothing running on it, and switches back. A removal closes the address,
removes the services, their secrets and the address record, then has the provisioning service take the front, the
API and the relay off the application's network and remove it, and lists the volume and its backups as left behind.

### The web front

Under this driver the web front is a service of its own. The Host writes each application's route file to a volume
the front mounts read-only. Under this driver a route also names `upstream`, the version's service and port,
`<server>-<app>--<version>:<port>`. The front's route loader reads the folder every two seconds and judges every file
in it as one set:

- each file is one line of JSON as the Host writes it, with only the keys a route has, values that are plain text,
  numbers, true, false or null, and the file named for its own application;
- `upstream` must be exactly that version's service on that route's port, on this server, and the port in the Host's
  range;
- a route with browser files names its own version's folder, and a route with no port names no `upstream`.

LabLynx.One, the one application the front answers for on its own paths, gets one line: the address of its version's
service. Every other application gets a server of its own at exactly one host, `<site>-<app>.<domain>`. The front
makes that host from its own site setting and the application's checked name. A route file never names a host.
The server carries the same walls the service driver's web step writes:

- the browser files come from that version's folder of the Host's code volume, which the front mounts read-only, and
  no link in them is followed;
- the application's server is at `/api/` and reaches that version's service and nothing else;
- no Cookie or Authorization header reaches the application, and nothing it answers sets a cookie, clears the site,
  sends its own page policy or HSTS, or makes nginx fetch another location;
- the host and the scheme (`https`) the application is told are the front's, never the browser's;
- the page's security policy, HSTS without `includeSubDomains`, `nosniff` and `no-referrer` are set by the front;
- the route's streaming, upload size, read timeout and websockets switches, each checked and written from the checked
  value.

The front refuses a route whose host is reserved: a name its own servers answer for, a name its settings reserve, a
name its platform server would match, and whole hosts its settings keep. It also refuses a label longer than 63
characters, and every application's own host while the site setting is missing or is not a plain name. A `<site>-`
host that no application holds gets 404 from the front, never the front's own pages. The proxy in front of the stack
sends each application's host to the front through a router for exactly that host, with that host's own certificate.
The provisioning service makes the router with the address record and removes it with the record. There is still no
wildcard address record.

A set with one bad file is refused whole. nginx keeps the last good set, and the reason goes in the front's status
file. A good set reaches nginx only as text the loader writes from the checked values. `nginx -t` judges the
whole configuration before nginx is reloaded, and a set it refuses is put back. An application with no route file has
its address closed, so the front starts, and serves everything else, before anything is installed.

The front writes what it did to a status file on a second volume, which the Host mounts read-only. The Host's
`web_reload` (above) waits until that file names the route files the Host has now. If the front refused them, or did
not answer, the Host puts the old route file back, and the old version keeps serving. So moving users between
versions is the route file alone, and it never depends on the provisioning service.

### When the provisioning service cannot be reached

Moving users between versions is a route change the Host makes on the server, so it never depends on the
provisioning service. A start, a backup or a restore that cannot be asked for waits, and the next pass carries on.
An update whose new version does not become healthy fails with the old version serving and nothing switched. Stopping
and removing are written down and retried on every pass:

```
python -m oap_host waiting
```

lists what is waiting, and `status` shows it too.

### Units under this driver

Units work as under the service driver (*Units* above): the application asks through the API, the Host holds each unit
to the package it sealed, its ceiling and the installation's total, and reports the same way. What differs is what a unit
is. Every step is a request to the provisioning service, which refuses anything outside the shape it checks.

- **A service of its own.** Each unit runs as one Swarm service, `<server>-<app>--<version>--<unit>`, from the runner image
  for its kind's language and version, by digest. Its memory and process limits are its kind's, and its CPU limit is
  `cpus`. It publishes no port, runs with a read-only root, drops every capability and gains no new privileges.
- **A volume of its own.** `<server>-data-<app>--<unit>` is the unit's data folder. It is kept for every version and after
  the unit is removed. The unit mounts its application's code for its version read-only, and that volume, and nothing
  else.
- **A user id of its own.** The Host takes the next free id from the range the server's provisioning gives it,
  `unit_users`. A unit keeps its id for every version and after it is removed, so a unit that comes back opens its kept
  volume. The provisioning service refuses an id outside the range, one another unit holds, and the applications' user.
- **A network of its own, and a gateway.** Each unit's internal network, `<server>-unit-<app>--<unit>`, is joined by the
  unit and its gateway, `<server>-gw-<app>--<unit>`, and nothing else. The gateway is also on the application's network.
  It carries four connections and no others: from the unit to the API (port 7001), to the relay (7002) and to its own
  application's current version (7003), and from the application's service to the unit at the unit's port. The
  application's service reaches the unit at `<gateway>:<unit port>`, which the Host reports as the unit's address.
  Adding a unit restarts no shared service, because the API and the relay are already on the application's network.
- **The relay, through its gateway.** A unit's `OAP_RELAY_URL` names the relay at the loopback address, as an
  application's does. The unit's runner carries that address to its gateway (its `OAP_RELAY_TARGET`, above), and the
  gateway to the relay. The relay knows which unit calls by the gateway, not by anything the unit's code can set: the
  Host derives a gateway key for each unit, hands it to that unit's gateway alone as a Swarm secret
  (`/run/secrets/oap_gateway_key`), and writes it on the relay's list beside the unit's token, network and addresses.
  The gateway opens each relay connection with one line signed with that key, naming the unit, the time and a nonce,
  before anything the unit sent. The relay opens a unit's
  addresses only for a connection whose line the unit's key signs, that names the same unit as the token, is within five
  minutes of the relay's clock and carries a nonce it has not seen. So unit A's token through unit B's gateway, unit A's
  token from the application's own service, and the application's token through a unit's gateway each open nothing. The
  line goes before the tunnel opens, and what the tunnel carries is the unit's own, unread, encrypted end to end.
- **Its secret and its keys as Swarm secrets.** The unit's secret is derived from the master key the server's
  provisioning gives the Host's service as a Swarm secret, `unit_master_key_file`. The Host never makes a master key
  of its own under this driver, so a new Host process derives the same secrets. The unit gets its secret at
  `/run/secrets/oap_unit_secret`, which `OAP_UNIT_SECRET_FILE` names, and its team-bound keys at
  `/run/secrets/oap_unit_keys` (`TEAM:KEY,TEAM:KEY`). Neither is in its environment, and neither is given to the
  application or another unit. Its gateway key is a third secret of the unit's, mounted in its gateway and never in the
  unit's own service.
- **Updates, rollback and removal.** On an update each unit's service and gateway are removed, its volume is backed up by
  a one-off task of the provisioning service's, and it starts on the new version once that version is healthy. A failed
  backup stops the update with the old version and its units serving. A unit that will not start on the new version puts
  every volume it changed back and starts the units again on the old version; a unit whose volume cannot be put back is
  left stopped and reported. A rollback lists each unit's volume in what
  it would lose. Removing a unit removes its service, gateway, secrets and network and leaves its volume, listed as left
  behind. Removing the application does that for every unit before its own network goes.

The settings for units, beside the `swarm` block above:

```
"swarm": {
  "runners": [ …, {"role": "gateway", "image": "registry.example.test/oap-gateway@sha256:…"} ],
  "unit_users": {"first": 20000, "last": 20999},
  "unit_master_key_file": "/run/secrets/oap_unit_master_key"
}
```

| Setting | What it is |
|---|---|
| The runner list's `gateway` entry | LabLynx's gateway image, by digest (`build/gateway/`). Without it no unit starts. |
| `unit_users` | The user id range the server's provisioning gives units. Without it no unit starts. |
| `unit_master_key_file` | Where the Host's service receives the unit master key, a Swarm secret made at provisioning and given to the Host's service alone. Without it no unit starts. |

A unit that cannot start for want of one of these is refused, once, with the reason; the application itself installs.

The provisioning service gives each gateway two things beside its list: its key, mounted at
`/run/secrets/oap_gateway_key`, and the unit it serves, `<app>--<unit>`, as `OAP_GATEWAY_CALLER`. A gateway with no key
or no unit refuses to start, and its health check fails.

### What this driver does not do yet

Updating LabLynx OAP itself, and updating the Host, are agreed but not built under this driver. When built,
the Host sets read-only, asks the provisioning service for a backup of the database by the stack's backup service,
then asks it to move the stack's platform services (the API, the worker, LabLynx OAP Admin and the Host) to the
release's image digests, only digests of a release the server is provisioned for, and runs the health check. A failure
moves those services back to their previous digests and restores that backup. Until that is built, both are refused
under this driver with the reason, so nothing half-works.

The exact requests, and the shape the provisioning service must refuse anything outside of, are written at the top of
`oap_host/provisioner.py`. The tests run the whole driver against a stand-in for that service,
`tests/unit/provisioner_stand_in.py`, which refuses what the real one must.

### The provisioning service's /v1 API: `"api": "v1"`

LabLynx's client servers are provisioned by a service whose /v1 API makes less than the shape above for now. With
`"api": "v1"` in the `swarm` settings the Host asks for exactly what it makes, under `/v1/apps/{app}` with the server's
own key (the requests are in `provisioner.py`, "THE /v1 API"):

* **One service per application,** `oap-app-<app>`, changed in place by each update. The Host never stops or removes
  an older version's service, because the newer one replaced it. The web front reaches `oap-app-<app>` on the stack's
  apps network, so the front runs with `ROUTE_LOADER_SERVICES=v1`.
* **A new version is healthy only once Swarm runs it.** While Swarm changes the service, the old task keeps running,
  so "running" alone says nothing about the new version. The Host waits until /v1 shows the service running with the
  new version's code mounted and no update in progress or undone, and that has held for `health_settle_seconds`
  (default 30). A version that never starts is reported failed.
* **A failed update puts the old version back** on the one service. Stopping the failed version would take the old one
  down too, because they are the same service.
* **An update keeps the address record.** The Host makes the record only when it does not already resolve.
* **The key travels in the request,** and the service makes it the service's one secret. It is never in the environment.
* **No volume backup yet.** An update runs without one, says so, and a rollback returns to the previous version
  without restoring data.
* **No units yet.** A package with units is refused before anything is asked, with the reason.
* **A resumed job does not ask twice.** A job that waited and resumes asks for its start again; when the service already
  runs that version with the same request, nothing is sent, because /v1 cannot make the same key's secret a second time.
* **A removal removes whatever /v1 holds.** The Host asks `/v1/apps/{app}` whether a service exists and removes it, even
  when its own record shows no finished install. If /v1 cannot be reached, the removal waits and is retried.
* **One shared apps network,** so the relay knows an application by its token alone.
* **Runner images built on the server** are named without a tag in `runners`; the Host adds the build's commit from
  its own `LABLYNXONE_TAG`, which the stack sets. A moving tag is refused.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
