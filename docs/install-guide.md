<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# LabLynx Open Application Platform: install guide

How to install LabLynx OAP: the platform first, then the
LabLynx OAP Admin program in front of it.

**The guides as finished volumes.** Each guide in `docs/` (this one, the admin guide, the application guide, the host guide,
the glossary, the outside connections list and the release notes) is also built as one self-contained web page with a cover,
contents on the left and search. Build them with `python3 docs/build/manual/build_guides.py`. The volumes are written to
`dist/guides/` in the repository, starting at `dist/guides/index.html`; `--out DIR` writes them elsewhere. The Markdown
files stay the source: edit them, then build again.

## The platform

Follow **Install** in the repository's `README.md`: the virtual environment, the settings, the database
migrations and the first site administrator. Then put a web server in front of it, with the platform under
a path such as `/oap/`, and set `OAP_ROOT_PATH` to that path.

Every write made with a browser session needs the session's forged-request token, on a new installation
and every other, and no setting turns that off. API keys are unaffected. A write with a session is refused
whatever token it carries when the browser shows it came from anywhere but `OAP_BASE_URL` exactly, so that address has to
be the one people use, with no slash at the end. A read with a session is refused when the browser says it came from
another address, unless the whole tab is moving there. A server calling the platform is not affected. Every answer from
the platform carries `Cross-Origin-Resource-Policy: same-origin`, so a page elsewhere cannot load it.

The platform fetches two addresses a site administrator sets: an identity provider's metadata source and the
timestamping authority. It never fetches one inside the server's own network (this machine, the cloud provider's
instance metadata, private, shared or reserved addresses), checked on the address the name resolves to and on every
redirect. An installation whose identity provider or timestamping authority is on its own private network names those
addresses or networks in `OAP_OUTBOUND_ALLOW`, comma-separated, each a single address or a whole network in CIDR form (address/prefix). The
setting is in the environment file only; no API route changes it.

**The web server in front.** `/healthz`, `/readyz` and `/metrics` answer only a caller on this machine's loopback that
came through no proxy: a request carrying `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Host` or `Via` is
refused, whatever address it names. The platform believes a forwarded caller address only from the proxies named in
`OAP_TRUSTED_PROXIES` (comma-separated addresses, networks in CIDR form, or DNS names such as `tasks.<stack>_front` under
Swarm, looked up again when the front moves). Behind a front on another address, run uvicorn with `--no-proxy-headers`
and name the front there; never `--forwarded-allow-ips "*"`. A monitor elsewhere on the network reaches `/metrics` with
`Authorization: Bearer <token>`, the token held in the file `OAP_METRICS_TOKEN_FILE` names. Without that setting
`/metrics` is loopback-only; a named file that is empty or unreadable refuses every token.

The session cookie's path is `OAP_SESSION_COOKIE_PATH`, else `OAP_ROOT_PATH`, else `/`. Name `/` when another program on
the same host reads the session.

**A cookie at path `/`.** On a host to itself, or a host shared only with the one named application, set
`OAP_SESSION_COOKIE_HOST_PREFIX=1`. The session and sign-in cookies then carry the `__Host-` names, a browser refuses one
set by any other host, and the platform reads only those names. It will not start with this on and a path other than `/`,
or with an `OAP_BASE_URL` that is not https, and it will not start with this off beside the named application. Turning it
on signs everyone out once. An install whose cookie must carry a path keeps the plain names.

**A release installation always uses the `__Host-` names.** On an installation with a setup record
(`OAP_SETUP_RECORD_FILE`), the names are on without the setting, and the platform will not start with
`OAP_SESSION_COOKIE_HOST_PREFIX` set off. Its cookie path is therefore `/` (set `OAP_SESSION_COOKIE_PATH=/` under a root
path), and its `OAP_BASE_URL` is https. The release check (`tools/release/required_settings_check.py`) refuses a shipped
file that turns the setting off. A scratch, development or test installation has no setup record and keeps the plain
names unless it asks for the others.

### What a new server sets up for itself at start

A server provisioned with only its settings and secrets has an empty database, so nobody can sign in to set it up. Three
settings let it set itself up when it starts. Each is used only while the platform lacks what it names, so an
installation set up by hand is never changed, and the environment wins over the settings file for all three.

| Setting | What happens at start |
|---|---|
| `OAP_FIRST_ADMIN_EMAIL` | While there is no site administrator, and none was ever made this way, the account with that address is made or found and becomes one, in the oldest team, or in a new team named Home. It happens once: removing that administrator later does not bring it back. That person then signs in through the provider as usual. |
| `OAP_HOST_KEY` | The Host's own key on this server, 64 lowercase hex characters, the same value the Host holds. The platform keeps only its HMAC, on a key of the Host's role, in the oldest team. A new value revokes the key an earlier value made. |
| `OAP_IDP_METADATA_URL` | While there is no identity provider, that https metadata address is added as a source and fetched. When it names exactly one identity provider, that provider is enabled, reading the `email`, `firstname` and `lastname` attributes. A federation aggregate that names several is added with every provider disabled, and a sysadmin enables the site's own one on the Sign-in providers screen. A later refresh of a source changes only the providers that source added, never one made by hand or by another source, and it never replaces a provider's certificates unless the source has a metadata signing certificate the document's signature verifies with (Administrator's Guide, *Metadata sources*). A fetch that fails is tried again at the next start; the platform still starts. **On an installation with a setup record** (#103 R93), only the one provider the record names is turned on, and only when every signing certificate the metadata gives it has the fingerprint the record's provider check confirmed (`provider.check.fingerprint`: the SHA-256 of the certificate's DER, as `openssl x509 -noout -fingerprint -sha256` prints it, without the colons). No other provider in the metadata is added. On a mismatch, or when the metadata can't be read or doesn't name that provider, nothing is turned on and the log says why; the next start tries again. Once turned on, it is named for first sign-ins, so the first administrator can sign in, and a later start never turns it on again after a site administrator turns it off. |

Every change is in the audit log, made by the system and naming the setting.

### Keeping uploaded files in S3

Set `OAP_FILES_BACKEND=s3`, `OAP_S3_ENDPOINT` (for example `https://s3.us-east-2.amazonaws.com`, path-style), `OAP_S3_BUCKET`
and `OAP_S3_REGION`. There are two ways to give the platform its credentials:

* **A key file.** `OAP_S3_CREDENTIALS_FILE` names a file of two lines (access key id, secret; mode 0600).
* **The server's AWS instance role, with no key at all.** Leave `OAP_S3_CREDENTIALS_FILE` unset, or set
  `OAP_S3_CREDENTIALS=instance`. The platform asks the EC2 instance metadata service (IMDSv2) for the role's temporary
  keys, signs each request with them and sends `X-Amz-Security-Token` as a signed header, and fetches fresh keys five
  minutes before the old ones expire. If the metadata service can't be reached or the server has no role, file storage
  stops with a message saying so (the message never holds a key). `OAP_S3_METADATA_ENDPOINT` changes the metadata address
  and exists for tests only.

Keys and tokens are never written to a log.

### The outside copy of the audit log

Whoever owns the database can change it and its own checkpoints, so every audit checkpoint is also copied, once, to
object storage outside the installation that locks each object as it arrives. An installation isn't handed over, and
can't be marked validated, until this copy is set up and its setup test passes, and the site has a timestamp
authority and its certificate (`ts_cert`).

**What the storage must do.** The same for a hosted installation and a customer's own server. A hosted installation's
storage is provided by LabLynx; on a customer's own server the customer provides it, in place before handover.

* It is separate from the installation's server, database and backups, and neither the database owner nor any account
  on that server can administer it. It is never the file store or the backup store, and uses none of their keys.
* It locks each object as it arrives, in compliance mode, for ten years. Nobody can shorten or remove the lock, or
  delete or change the object during it, including the storage's own administrators.
* It refuses a second object under a name already used (also when the request carries no condition), keeps the time
  it received each object, and shows each object's lock, versions and deletion marks. It speaks the S3 API over
  https with a certificate the server trusts; the platform never follows a redirect.
* Three keys. The **add-only key** can only add objects under this installation's place: no list, read, change,
  delete, lock change or setting, and no restore record. The **verification key** can only list (with versions and
  deletion marks) and read this installation's objects, and read their locks (`GetObjectRetention`). The **restore
  key** can only add this installation's restore records; it is never kept on the installation, and its holder is not
  the database owner or an administrator of the database or its server (for a hosted installation, LabLynx's security
  team; on a customer's own server, a person the customer names).
* Copies are kept as long as the installation's audit log is, and at least until their locks end. Nothing deletes
  them automatically, including after the installation is gone.

**The settings.** In the environment file only. They are never in the database or its backups, and no API route reads
or changes them.

| Setting | What it is |
|---|---|
| `OAP_AUDIT_COPY_ENDPOINT` | The storage's https address. |
| `OAP_AUDIT_COPY_BUCKET`, `OAP_AUDIT_COPY_REGION`, `OAP_AUDIT_COPY_PREFIX` | The bucket, its region (default `us-east-1`) and an optional prefix. |
| `OAP_AUDIT_COPY_IDENTITY` | The installation's copy identity: a random value of 16 to 64 letters, digits, `-` or `_`, used by no other installation and naming no customer. Its objects sit under `<prefix><identity>/`. |
| `OAP_AUDIT_COPY_ADD_KEY_FILE` | The add-only key: two lines, the access key id and the secret, mode 0600. Only the worker needs it. |
| `OAP_AUDIT_COPY_VERIFY_KEY_FILE` | The verification key, in the same form. |

The platform refuses a place that is plain http, the file store's bucket, or a key that is the file store's, and two
key files that hold the same key. A key can be replaced without changing the place or the identity.

**A hosted installation: through lablynxone-api.** A hosted installation holds no storage setting and no storage key
(#103 R86 (4), (5)). Its place is its own folder in LabLynx's audit-copy storage, reached only through lablynxone-api's
audit-copy service, which picks the folder from the key. Set these instead of the storage settings above:

| Setting | What it is |
|---|---|
| `OAP_AUDIT_COPY_SERVICE` | The service's https address, for example `https://lablynxone-api.limstudio.net/v1/audit-copy`. |
| `OAP_AUDIT_COPY_IDENTITY` | The folder's copy identity, as the service names it. |
| `OAP_AUDIT_COPY_ADD_KEY_FILE` | The add key: one line, a lablynxone-api key of kind add, mode 0600. Only the worker needs it. |
| `OAP_AUDIT_COPY_VERIFY_KEY_FILE` | The read key: one line, a lablynxone-api key of kind read. |

The platform refuses `OAP_AUDIT_COPY_SERVICE` beside any `OAP_AUDIT_COPY_ENDPOINT`, `_BUCKET`, `_REGION` or `_PREFIX`,
a key file of two lines (a storage key pair), and the same key in both files. Before it adds or trusts anything it asks
the service for the place, which must name this copy identity and a compliance lock of at least ten years. The restore
key is a third lablynxone-api key, of kind restore, given to `oap audit-restore-record --restore-key-file` for one use
and never kept on the installation. The setup test below runs through the service in the same way and proves the same
refusals.

**The setup test.** Run `oap audit-copy-check` before first use, after any change to the place or a key, and before
handover. It stores one marked test object, proves both keys can do what they should, that the storage refuses
everything each key is barred from, and that the object is locked for ten years. It prints the place, the time and
each check (never a key), puts the result in the audit log, and exits 0 only on a pass. Keep its output in the
installation record. An installation isn't handed over until it passes.

**Monitoring.** `/metrics` carries `oap_audit_whole_chain_result` (0 pass, 1 fail, 2 incomplete) and
`oap_audit_whole_chain_finished_seconds`, `oap_audit_checkpoints_uncopied`, `oap_audit_checkpoint_oldest_wait_seconds`,
`oap_audit_copy_newest_seconds`, `oap_audit_copy_last_try_ok` and `oap_audit_update_hold`. Monitor them from outside
the installation and raise an alarm when the result isn't 0, when any checkpoint has waited over an hour, or when a
value is missing or over 26 hours old. The newest copy's age alone isn't a fault: a night with no new audit events
makes no checkpoint. LabLynx monitors hosted installations; on a customer's own server, the customer does.

**Moving, copying and restoring.** *Moving* an installation: the place, its copies and the identity move with it.
Stop the old installation and replace its keys before the new one starts its worker; then the setup test and
`oap audit-verify` must pass before people use it. *Copying* one for a test, rehearsal or restore check: the copy never
gets the original's add-only or restore key; if it will run on its own, give it its own place and identity before its
worker starts. *Checking a backup*: `oap audit-verify --backup` on a restored copy that isn't in use, with the
verification key, answers BACKUP (never PASS), lists copies newer than the backup, and writes nothing. *Putting an
older database back*: with the worker stopped, run `oap audit-verify`. It fails, because the place still holds the
checkpoints that were lost. After the restore is approved as a controlled change, the restore key's holder runs
`oap audit-restore-record --reason ... --approved-by ... --done-by ... --restore-key-file <file>`, which names the
newest checkpoint kept and every copy it sets aside, adds the record with that key for this one use, and puts the act
in the audit log. From then on every answer shows the restore record. *Updates*: from the update's backup until the
update finishes or is undone, no checkpoint is saved or copied; verification runs when it ends.

### The setup record

A release installation has its own setup record, a JSON file on the server named by `OAP_SETUP_RECORD_FILE` (#103
R93). No application, Host key or API route can change it; the platform only reads it. For each sign-in provider it
may list, as notes, the values the provider sends for a multi-factor sign-in and where the provider's written
confirmation is kept. Nothing requires them: multi-factor is the customer's decision at its provider (#103 R95):

```
{"installation": "...", "providers": [{"entityid": "https://idp.example/...",
  "mfa_values": [{"value": "...", "meaning": "..."}], "mfa_confirmation": "..."}]}
```

With a setup record in place, no provider is turned on at start, and turning one on, or changing its certificate,
address or identifier, needs a `check` of those exact values in the same request (the API catalog's IDP-02 and IDP-04),
made by someone other than the person making the change. A
metadata refresh that would bring an enabled provider values nobody checked is refused, and the current values stay in
use. The Sign-in providers read shows each provider's `mfa_values` as listed, not listed or unknown. An installation
with no setup record (a demonstration or a test) answers unknown and keeps its present rules.

The setup record also names the people the customer chose in advance to ask for access and to approve it (#103 R93
(2), R114). Name at least one requester and at least two approvers, each approver with their own way of receiving a
one-time code; no one may be both. A way is either the installation's own outgoing mail (the mail settings of the notification emails), sent at once and
never queued, or another way the customer names (`"method": "other"` with `"via"`, what the customer calls it). For another
way, set `OAP_GRANT_CODE_SENDER` to the customer's own program: it runs once with the way's name and the contact as its two
arguments and the message on its standard input, and a failure is shown to the operator and recorded. LabLynx OAP makes no
connection of its own for it:

```
"access": {"requesters": [{"name": "...", "email": "<their sign-in address>", "contact": "<a contact on file>"}],
           "approvers": [{"name": "...", "email": "<their sign-in address>",
                          "code_to": {"method": "mail", "address": "<where their codes go>"}}, ...]}
```

Another way looks like `"code_to": {"method": "other", "via": "<its name>", "address": "<the contact it uses>"}`.

Without this part, no access grant can be requested. Before handover, test each approver's way: `oap grant-test-code
--approver <address>` sends a test code; the approver reads it to the operator, who enters it with `oap
grant-test-code --approver <address> --enter`. It makes no grant, and the result is in the audit log. The handover check names every approver whose test code hasn't
been received by the way the record now names; a changed way or contact needs a new test.

### The write-lock credential

LabLynx Core sets the installation write lock's time (#103 R115) with its own credential, and nothing else can. Make it
once, on a new installation, before the first start, with no customer records yet:

    oap setup-write-lock-credential --to <protected file> --operator <name> --approved-by <name>

`--approved-by` is the person who checks the setup record, who can't be the operator. The command writes the credential
only to `--to` (mode 600), prints only its number, and names it as the current one in the protected credential record,
`OAP_WRITE_LOCK_RECORD_FILE` (default `/etc/oap/write-lock/record.json`). Keep both outside the database, its backups and
images. Under the service driver, run it as root with `--to /etc/oap/write-lock/credential`: the file is root's, mode
600, and the application root step (`oap-app-step.py account`) hands it to Core's instance (`lablynx-one`) alone,
read-only, as the credential file named by `OAP_WRITE_LOCK_CREDENTIAL_FILE`; no other application's account can read it,
and Core needn't be installed first. Under the Swarm driver, LimStudio adds it as Core's one read-only secret. Core sends
it as `Authorization: Bearer <credential>` to `GET` and `PUT /api/v2/oap/installation-write-lock`.

Every later use (a replacement, or a lost credential) needs `--grant <number>`, an approved access grant in force whose
`access.details.command` is `setup-write-lock-credential`, approved by someone other than the operator. Making a
credential ends every earlier one and clears the time, so the installation stays locked until Core sets a new time with
the new credential. A wrong future issue time is reset with `--reset-issue-time` under a grant that names the reset
(`details.reset: "issue time"`) and records John Jones's approval (`details.approved_by_john`).

Before a manual restore changes anything, run `oap write-lock-before-restore`. It locks the running installation first
(the time writes are allowed until is cleared at once and the act is audited), then marks every credential ended in the
protected record, so the restored installation stays locked until a new credential is made under a grant and Core sets a
new time. It exits 0 only when both were done; it says which one wasn't. Don't start the restore until it has. If the
protected record is missing or unreadable, or names another credential, the installation is locked.

### Adding a provider's multi-factor values after setup

These values are notes only; no sign-in needs them. To add a sign-in provider's multi-factor values after setup, or change them, use one server command under an approved
access grant (#103 R95 (6), R114). It adds a checked entry beside the setup record; it never changes the file. Ask for
the grant as for any other, with no routes and these details, which the approver compares with the customer's own
confirmation from its named contact before approving:

```
{"scope": {"site": true}, "routes": [],
 "details": {"command": "oap provider-mfa-values", "provider": "<the provider's exact identifier>",
             "values": [{"value": "<AuthnContextClassRef>", "meaning": "<what it means>"}],
             "confirmation": "<the provider's own written confirmation>",
             "customer_confirmation": "<the customer's confirmation from its named contact>",
             "provider_entry": <the provider's number; needed while the write lock is on>}}
```

Once the grant is approved, an operator who isn't the approver runs:

```
oap provider-mfa-values --grant <number> --operator <name> --provider <identifier>
    --value <value> --meaning <text> [--value <value> --meaning <text> ...] --confirmation <text>
```

The command refuses, and adds nothing, if any detail differs from the grant, if the operator approved the grant, if
the grant isn't in force, if a value never means multi-factor, or if the provider was last added or changed with a
grant's key: this command is never part of the recovery process. While the write lock is on, the audit log must also
show that a signed-in site administrator made the provider's latest change. Entries are only added; a later entry for
the same provider replaces the earlier one. Every use, and every refused try, is in the audit log under the grant. The
command turns on no provider: a site administrator does that afterward, with the provider check above. Because it
isn't a route, it works while the installation is read-only.

**Email addresses and accounts (#103 R116).** At handover, tell the customer's named contact two things in plain words:
never give an email address that belonged to one person to a different person, and turn off a person's account in
LabLynx.One 3 when that person leaves. Write in the setup record the contact's name, the date and that they were told
(`told_email_rules`: `told`, `told_by`, `told_at`). The handover check refuses to hand over an installation whose record
doesn't say so. It checks only that the record says it, not what the customer does afterward: the practice is the
customer's own, and it doesn't remove the risk of matching accounts by email address.

**The handover check (#103 R93 (2), R95 (4), R97 (5)).** Run `oap handover-check` before you hand an installation over. It
changes nothing. It reads the setup record and the database and names each check that failed, without showing a value;
the installation is handed over only when it prints `"ready": true`. The record must hold: the installation's name, its
LabLynx.One address and its separate LabLynx OAP address, the client name, the application's own address and that LimStudio
makes its DNS record; who did the setup, who asked for and approved the choice, and who checked the record and when (never
only the person who did the setup); the customer's named contact confirming the provider and the first administrator, and
what they were told; the provider and how it was checked; the first administrator
and the customer's confirmation of that person; whether new accounts start waiting for approval; the requesters and
approvers; the customer's emergency process (name, owner, date, and that it uses access grants); and the test sign-in made
through the provider. The record holds no password and no private key. The database must show the first
administrator signed in through the record's provider, only that provider turned on, each approver's
test code received (`oap grant-test-code`), and no built-in provider or administrator. A release image doesn't start at all
without a record that passes the checks it can make before starting, and without the safer session cookie form.

**The first records (#103 R93 (12)).** The record also holds the exact manifest fingerprint of LabLynx OAP's release record
and of 3's stack record (`first_records`: `oap`, `stack`, `approved_by`, `approved_at`). The person who checks the setup
record approves both fingerprints, never the person who did the setup. The first start adds that approval to the audit log
once, and the handover check refuses to hand over an installation whose audit log doesn't hold it. LabLynx OAP's release
record is made from the release build's own records by `tools/release/oap_record.py make`, and
`tools/release/oap_record.py fingerprint FILE` prints the fingerprint to compare (#111 R67 (1) (a)).

**The write-lock credential's first use (#103 R93 (11)).** `oap setup-write-lock-credential --approved-by <name>` on a new
installation needs the approval of the person the setup record names as its checker (`checked_by`). That person can't be the
operator and can't be the person who did the setup. A later use needs an approved access grant whose approver the record
names. Each use is checked against the record and audited; the credential's value is never shown.

**Every later start, restores and updates (#103 R93 (6), (7)).** At every start of the API and the worker, a built-in
provider or administrator in the settings or the database stops the start, and the record is still required. A provider that
can't be reached never stops a restart. 1.0.0 is installed new only: an update from 0.2.0 or 0.3.x is refused, and nothing is
changed. Before a restore or an update, run `oap restore-check` or `oap update-check`. Each reads the settings, the record, every
provider and account and whether the first administrator has signed in, changes nothing, and refuses if the record is
missing, if a built-in value is set or in use, or if the first administrator's account was never used.

## Keeping records

The platform deletes no client records on a timer, and that includes temporary exports and the text of sent email. Set
your installation's retention to your own policy and apply it yourself; see *Keeping and deleting records* in the admin
guide.

## Where applications answer

Each application answers at a host of its own, never at the platform's. That comes from one file, root-owned, at
`/usr/local/lib/oap/oap-web.json`. No API route reaches it, and a package cannot name an address. With no valid file,
no application opens. Name the file in `OAP_WEB_SETTINGS_FILE` so the platform can send a sign-in back to the right place.

```json
{"apps_domain": "apps.example.org", "host_prefix": "", "platform_host": "lab.example.org",
 "reserved_hosts": ["lab.example.org"],
 "certificate": "/etc/tls/apps/fullchain.pem", "certificate_key": "/etc/tls/apps/privkey.pem",
 "shared_site": false, "own_publishers": [], "publishers_file": "/etc/oap-host/publishers.json", "sites": {}}
```

| Setting | What it says |
|---|---|
| `apps_domain`, `host_prefix` | An application's host is `<host_prefix><name>.<apps_domain>`. `OAP_APPS_DOMAIN` and `OAP_APPS_HOST_PREFIX` state the same two values for the platform, which will not start if they disagree with this file |
| `reserved_hosts` | Hosts an application name can never take |
| `platform_host` | The host in `OAP_BASE_URL`, or `other_platform_hosts` must name that host. The platform will not start otherwise |
| `platform_env` | The platform's settings file. On a shared site or beside the named application it must turn on `OAP_SESSION_COOKIE_HOST_PREFIX`, or no route opens |
| `other_platform_hosts` | Optional. Any other host that holds a person's session here, such as LabLynx OAP Admin's. Each is judged as `platform_host` is: an application cannot take it, the domain cannot be it or lie below it, and sharing its site needs `shared_site` |
| `certificate`, `certificate_key` | A wildcard for the domain. It covers one label, which is why a host is one label under it |
| `shared_site`, `own_publishers` | See below |
| `other_organizations`, `lablynx_publisher` | See below |
| `sites` | See a domain of its own, below |

If the file named in `OAP_WEB_SETTINGS_FILE` is missing, the platform will not start. If these settings stop holding, the
web step closes every open application, exits 3 and leaves `oap-apps.d` empty, because a broken publisher list must not
leave a route open. One bad route alone closes nothing else. A host that another site already answers at is refused.
The platform's own paths stay on a host it shares with the one named application, as long as the file can still be read.
If the file is unreadable or gone, that block goes too.

**To reopen after that,** read why with `journalctl -u oap-web-apply.service -n 5`, fix the settings, and run
`systemctl start oap-web-apply.service`. The Host keeps its route files, so every application comes back with no reinstall.

**A missing wildcard certificate is the one case that closes nothing.** If your catch-all uses the same certificate, the
closing step fails `nginx -t` on the catch-all, exits 1, and leaves everything as it was. nginx will not load after a
restart either, so restore the certificate first.

The domain must not be the platform's host or lie below it, and a name that would make a label over 63 characters does
not open. Include `/etc/nginx/oap-apps.d/*.conf` at the http level of nginx, not inside a server block, and add a catch-all
for the domain that answers 404, so a mistyped name reaches nothing. nginx needs
`server_names_hash_bucket_size 128` for the longest host.

**The same site as the platform.** Two hosts count as one site when their last two labels match, so `other.co.uk` and
`platform.co.uk` are refused until `shared_site` is on. A browser gives no wall between them, so with it on the
installation must meet all of this, or no route opens and the Host installs nothing: `OAP_SESSION_COOKIE_HOST_PREFIX=1`,
and every key in the publisher file on `own_publishers`. Only the installation's own code runs there.

**A domain that also carries another organization's installation.** Set `other_organizations` to `true` and
`lablynx_publisher` to LabLynx's publisher key id. `own_publishers` must then be that key and no other, or no route opens
and the Host installs nothing, the one named application included. A client's own key never goes on the list: a
client's own application goes on a domain of its own.

**A domain of its own.** An outside publisher's application, or a brand's, goes on its own domain:

```json
"sites": {"my-app": {"host": "www.brand.example", "certificate": "/etc/tls/brand/fullchain.pem", "certificate_key": "/etc/tls/brand/privkey.pem"}}
```

It answers on HTTPS, port 80 redirects there, and its HSTS header stays on that host. Two applications never share a host.

**After the file is in place,** run `openssl x509 -in <certificate> -noout -checkhost <host>` for each host. The web
step checks that a certificate exists, not that it covers the host.

**The one exception.** `own_host_application` names one application that answers at the platform's own host:

```json
"own_host_application": {"app": "lablynx-one", "server_path": "/app-api/", "platform_port": 8711}
```

Its browser files are at the root and its server at `server_path`, because `/api/` there is the platform's. The platform
keeps `/api/`, `/auth/saml/` and `/app/download.php`. Those paths cannot be framed, and the web server gives them
`Cross-Origin-Resource-Policy` itself, so its own error pages carry it too. That application can do whatever the person opening it can,
administrator's acts included, so it must be sealed by a key on `own_publishers`, and every install of it says so in the
audit log. Use it only for code you would trust with an administrator's session.

## LabLynx OAP Admin

The program is the `admin/` folder of this repository: static files with no server code. The platform does
not serve it. Your web server does, beside the platform, under the same path:

| Address | What answers it |
|---|---|
| `<root>/admin/` | the static files in `admin/` |
| `<root>/api/v2/` and `<root>/auth/saml/` | the platform |

The program finds the platform by address: it calls `../api/v2` from `<root>/admin/`. So the two must share a
site and a root path, and the address must end in the slash.

For nginx, with the platform under `/oap/`, add this beside the platform's location. The longer path wins:

```
location = /oap/admin { return 301 /oap/admin/; }
location ^~ /oap/admin/ {
    alias /path/to/this/repository/admin/;
    index index.html;
    add_header Cache-Control "no-cache";
    add_header X-Frame-Options "DENY";
    add_header Content-Security-Policy "frame-ancestors 'none'";
    add_header Cross-Origin-Resource-Policy "same-origin";
}
```

Then check three things:

1. `<root>/admin/` shows **Sign in**.
2. Single sign-on is set up on the platform, because the program has no password sign-in of its own.
3. A site administrator can sign in and **Overview** says the installation is healthy.

Nothing else needs installing. Updating the program means replacing the `admin/` folder. A person with the
program open gets the new version when the page next loads.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/

## Two administrators before handover

Before an installation is handed over, at least two people sign in as site administrators, each at least once, and at
least one of them has no end date. `oap handover-check` refuses the handover otherwise. From then on the platform refuses
any change that would leave no active site administrator without an end date, and an install or update of an installation
in use that has none stops before it changes anything. If it still happens, the Administrator's Guide has the one
procedure for helping locked-out administrators (When site administrators are locked out). It has no tested way to fix an
installation with no active administrator, and says so. On an installation with a setup record, `oap mint-key` makes a
key only with `--grant`, and `oap bootstrap` is refused: neither can make a standing key or a first administrator on the
server (#103 R92 (1), R93 (1)). The refused try is in the audit log. A demonstration or test server without a setup
record keeps both commands.
