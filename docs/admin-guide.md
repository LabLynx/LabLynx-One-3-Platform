<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
# LabLynx Open Application Platform: Admin guide

LabLynx OAP Admin runs a LabLynx OAP installation from a browser. It
is a set of static files with no server code. It reaches the platform only through the published API, so
anything it does can also be done through that API. To serve it, see `install-guide.md`.

## Signing in

Open the program's address, which ends in `/admin/`, and choose **Sign in**. Your browser goes to the
installation's identity provider and comes back. Only a site administrator can use the program. Anyone
else sees that they are not a site administrator, and no screen opens. Your session is the platform's
own, and every change carries the session's forged-request token.

Each screen has an address of its own, so another program can open it directly. Add `#providers`, `#mail`,
`#security`, `#storage`, `#jobs` or `#other` to the program's address. If you are not signed in yet, you land
on that screen after you sign in.

## Sign-in rules and session limits

Sign in once, and move from site to site. The platform does not ask the identity provider to sign the person in
again: a person already signed in at the provider (at another LabLynx site, say) is let in without entering anything.
A sign-in is still always started by the person, never silently. The platform refuses an answer that has no sign-in
time, one whose sign-in time is more than 60 seconds ahead of the server's clock, and one from a provider session that
has ended.

Multi-factor is the customer's decision, made at its identity provider. The platform does not require it: it accepts
an answer whatever `AuthnContextClassRef` it carries, and records the value the provider reported in the sign-in's audit
entry (`detail.authn_class`), so you can see how each person signed in. To require multi-factor, turn it on at the
provider. A setup record may still list a provider's multi-factor values as notes, and the Sign-in providers read still
shows whether they are listed, but nothing requires them. `OAP_SAML_MFA_CLASSES` no longer has any effect. Only if you set
`OAP_SAML_AUTHN_CONTEXT` yourself does the request name a class and the answer have to carry it.

Acts that ask a person to prove themselves again are unchanged: signing a record with the signature key's passphrase,
approving an access grant (a named approver's sign-in, or the one-time code in a lockout), and making an API key or
changing an email address, which need a sign-in in the last 15 minutes.

A session ends after the idle limit (`autologout_time`) or the total limit (`cookie_validity_time`),
whichever comes first. Both are whole minutes, set through `PATCH /api/v2/config` (no screen offers them yet).
The starting settings are 15 minutes idle and 720 minutes (12 hours) in total. Choose shorter or longer
times under your own policies; there is no maximum. The idle limit must be at least 5 minutes, the total limit
at least 30, and the idle limit no longer than the total. Anything else is refused and changes nothing. An empty
value goes back to the starting setting. A change applies to open sessions at their next request, shorter or
longer, and the audit log records who made it with the old and new values. Only the activity signal (X-46), which
LabLynx.One's pages send when the person really types, clicks, taps or scrolls, moves the idle time. A person signed in
at both LabLynx.One and the platform has one idle clock: activity at either address keeps both open, and both end
together. The pages warn the person two minutes before the session ends, and clear records from view when it does.

## Approving accounts and end dates

Only a site administrator approves an account or sets, changes or clears its end date. A team administrator can't,
and nobody can do either for their own account.

**admin_validate.** While this setting is on, every new account, whether a sign-in or a site administrator makes it,
waits until a site administrator approves it. Turning it off approves nobody, and turning it on makes no existing
account wait.

**End dates.** An end date means the end of that day in the installation's time zone (`OAP_TIMEZONE`; UTC when it is not set): the account
works through that day and is refused from the first moment of the next. Every screen and message that shows an end date
names the zone, and says UTC when none is set. Changing the zone moves no stored end date; the platform writes each change
it finds at its next start to the audit log, with the old and the new zone.

**Warnings.** The person and the site administrators are warned 30 days and 7 days before an end date, once each for that
end date (a changed end date has its own warnings). The platform makes a warning from the stored dates when a request
arrives on or after its day, so no job and no mail server has to work. The person sees a notice at their next sign-in
(`GET /api/v2/oap/notices`, then `POST /api/v2/oap/notices/seen`). You see the account in `accounts_ending` on the health
answer (`GET /api/v2/oap/health`, the Overview list) and in the audit log (`user.end_date_warning`).

**Refusing an account.** `POST /api/v2/oap/users/{user}/refuse` (a reason is optional) refuses an account: it can't sign in
until approved again (`action: validate`), and its sessions end. Nobody refuses their own account, and a team administrator
can't. The audit log holds who refused it, whose account, the old and new approval and the reason (`user.refuse`). A
request by someone who may not is a refused try. Every approval and end date change is audited with the old and new values.

The platform checks both at every sign-in and on every request, from the database. A person who is waiting for
approval or past an end date gets no session and no key works for them; a session they have open ends at its next
request and stays ended. They are told only that they can't sign in, never which reason.

## Keeping email addresses and accounts safe

The identity provider names a person by email address, and accounts are matched by it (see binding, below). Two
things are your own practice, and the product doesn't check them:

* Never give an email address that belonged to one person to a different person.
* Turn off a person's account in LabLynx.One 3 (archive it) when that person leaves.

Following them lowers the risk of matching accounts by email address. It doesn't remove it.

## A person with no account who signs in

Two site settings decide what happens when someone signs in through the identity provider with an email
address no account holds. Both are on the **Sign-in providers** screen, under **New people**.

* **saml_user_default** (Make an account for a person who signs in without one). On, the person gets an
  account at that sign-in. Off, or never set, the person is refused and nothing is created.
* **saml_team_default** (Team a new account joins). The number of the one team the new account joins.

The new account is minimal. It takes the email address the provider sent, and the first and last name when
the provider record names the attributes that carry them and the answer has them. It is a member of that one
team and no other. It is not a team admin or owner, not a site administrator, not write-exempt, and it has no
key. Anything more is given afterward by an administrator, as for any account.

The sign-in is refused, and nothing is created, when:

* saml_user_default is off. The person sees that there is no account for the address.
* saml_team_default names no team that exists, or names an archived team. The message names the setting.
* the address belongs to an archived or deleted account. An address never becomes a second account.

Read-only mode does not refuse the creation, just as it does not refuse a session. Every other saml_ setting
still has no effect, and that includes a team the provider sends.

The audit log records the creation (`user.create`) and the team (`membership.add`) with the sign-in's request
id, in the same step as the account. A refused sign-in leaves neither.

While binding is on (next section), the new account binds to the provider's identifier at that same sign-in.
While it is off, the identifier is recorded, as for any first sign-in. An identifier that another account
already holds makes no account.

## Binding sign-in to the provider's identifier

An identity provider's answer names a person by email address. Matching on the address alone makes whoever
holds that address at the provider the account's owner. Binding ties each account to the provider's stable
identifier for the person instead. It is off until you turn it on, and it is done on the server, by a site
administrator, with `oap sign-in-binding`. Every act names you with `--by` and goes in the audit log.

**With binding off**, people sign in by email address, as before. The identifier in each answer is recorded.
An identifier already recorded for one account is never moved to another: an answer that brings it with
another account's address is refused, and the refusal goes in the audit log.

**Where the identifier comes from.** `attribute --attribute NAME` names the answer's attribute that carries
it. An empty name uses the answer's NameID. Identifiers recorded before a change no longer count, and a
recorded preflight no longer applies. This cannot be changed while binding is on.

**The preflight.** After people have signed in, `preflight` reads what those sign-ins recorded. It answers
whether every answer carried the identifier, whether each person had one value, whether two people ever
presented the same value, whether the value is made from the email address or is opaque, and which site
administrators have not been seen with one. `record-preflight` keeps those answers with the date.

**Turning it on.** `on` refuses without a recorded preflight that holds. It also refuses, naming them, while
any site administrator has not been seen signing in with an identifier, so binding cannot lock every
administrator out. Once it is on:

- An identifier already bound signs in as its account, whatever address it brings. The account keeps its own
  name and email address. Signing in never changes them.
- An account that is not bound yet binds at its first sign-in.
- A different identifier bringing a bound account's address is refused.
- An answer with no identifier is refused.

`off` goes back to matching on the address. Bindings are kept.

**More than one identity provider.** An account seen at one enabled provider never signs in through another.
An account that has not signed in at any enabled provider yet (one you made ahead of its first sign-in, or one
carried over from a 2.x installation, whose providers arrive enabled) has no provider of its own. On a site with
two or more enabled providers, its first sign-in goes through the provider you name with
`first-provider --idp N`, whether binding is on or off. Every other provider is refused for it, and so is every
provider while none is named; each refusal goes in the audit log. Without this, whichever provider asserted the
address first would take the account. While two or more providers are enabled, one is always named. `first-provider` changes it to another enabled provider; it cannot be cleared while any provider is enabled, and with one enabled provider that one is named for you. `status` shows it. The
**Sign-in providers** screen shows and sets the same choice (see *The screens*), and so does the API: `first_sign_in`
on a provider (`GET /api/v2/idps`), set to 1 or 0 with `PATCH /api/v2/idps/{id}`. All three are one act with one audit
entry that records the old and new value and who made it. Turning off or removing the named provider is refused unless the
same request names another enabled provider (`first_sign_in_to` on the `PATCH`, or on the `DELETE`) or only one would
be left; two changes at the same time follow the same rule. After a restore or an update, a site with two or more enabled
providers and no valid choice does not start until you name one with `first-provider --idp N`. A site with one enabled provider is unaffected, and so is a new
account made at sign-in.

**Clearing and rejecting.** `clear --user EMAIL` removes an account's binding and ends its sessions, so the
same identifier, or a new one, can bind. Use it when the real person has a new account at the provider.
`reject --user EMAIL` (or `--identifier ID`) says this identifier is not this person. It ends the sessions and
the identifier can never sign in to any account again, whether binding is on or off.

**What binding does not close.** When the provider makes the identifier from the email address, someone who
registers or claims that address at the provider gets the same identifier. Binding stops an identifier from
moving between accounts. It does not stop a claimed or registered address. Only an opaque identifier, or the
provider's confirmation that an address cannot be claimed again, closes that.

## The screens

**Overview.** The version, whether the installation is healthy, whether it is read-only, and how many
people and teams it has. If it is not healthy, the health checks say which part failed and why. **Accounts ending
soon** lists each account warned of its end date (30 and 7 days before), soonest first, with the zone the date ends in.
The **Setup** tile says whether this installation's own sign-in setup is complete: its provider and first administrator
were set on purpose and checked. The panel below it names who checked the setup record and when, and each check that is
missing, in the platform's own words; it never shows a secret. **Sign-in providers** shows the same panel. Nothing on
either screen can skip, approve or change the setup record. If the installation still uses a built-in default provider
or administrator, both screens say so plainly: it can't be updated or marked validated, and it can't be repaired in place,
so a new installation is needed. That message stays while a built-in value is set or in use, whatever anyone dismisses.
The **Changes** tile shows the installation write lock, apart from read-only: *Allowed until* the time writes end,
*Locked since* the time they ended, or *Locked (no time set)*. A value that is missing or can't be read shows as
*Unknown*, never as allowed.

**Site settings.** Messages, how many revisions of an entry or item are kept, and whether a team's entries
and items may be purged. **Save settings** sends only what you changed, and each
change goes in the audit log. Other settings can be changed through the API.

**Mail.** The mail server, the From address, the subject prefix, and whether a person's notifications are
grouped into one email. A password can be set, replaced or cleared, and it can never be read back. **Send
test email** reports success, or the mail server's own error, so save your changes first. Onboarding emails
and the email domain are left out because the platform does not act on them. Onboarding text a team sets
for itself is the team's.

**Email everyone** sends one plain-text email to every active person on the installation: everyone who is not
archived, has been approved and is not past an end date. Type the subject and the message and choose **Email
everyone**. Nothing is sent yet: the screen first says how many people it will reach, and the email goes only when
you confirm. Each message then leaves through the mail queue, as notifications do, so a mail server must be set
up first. Only a site administrator can send it, and not on a read-only installation or while the write lock is on.
The audit log records who sent it, the subject and how many people it reached. Through the API it is
`POST /api/v2/oap/mail/everyone` with `subject` and `text`; the first answer is 409 with the number of people in
`X-OAP-Recipients`, and the same request with `confirm_recipients` set to that number sends it.

**API keys.** Every live key on the installation, whoever owns it, with its owner, team, creation date, end date and
last use. **Revoke** stops a key at once. **Add key** makes a key of your own. A new key is shown once and
never again, so copy it before you close the panel. A key's text is left out of the list, because the platform keeps only
a hash of it.

Every key a person makes through the API has an end date, shown as `valid_until`. By default a key stops working 365
days after it is made. The person may choose an earlier day (`valid_until`, YYYY-MM-DD; the key works to the end of that
day). The site setting `api_key_max_days` sets the longest a key may last, in whole days; 0 lets keys run with no end, as
before 0.3.x. A key past its end is refused like a revoked one: make a new key before it runs out. Keys that existed
before 0.3.x, the Host's key, application and unit keys, and keys made with the `oap` command line have no end date. A
key made by an earlier product is refused, and the refusal is recorded like any refused key: make a new key here instead.

**People.** List and find people, add them, and change them. **Archive** stops a person signing in and
deletes nothing, and **Restore** brings them back. **Show teams** opens a person's memberships: add one, make the
person an administrator of that team or a plain member, mark them as the team's owner or not, archive or restore
the membership, or remove it. **Team owner** is a label only: it records who owns a team and gives no rights.

**Edit** also holds the person's **Organization ID** and three rights. The Organization ID is a reference for your own
records, such as the person's ID in your organization's directory. The platform does not use it for sign-in or
access; the sign-in identifier check (see *Binding sign-in to the provider's identifier*) lists anyone whose identifier
differs from it. Only a site administrator gives or removes a right, and each change is in the audit log, with
who made it, whose right, which one, and the old and new values. A new account has none of the three.

* **Location records** (`can_manage_inventory_locations`) and **Catalog records** (`can_manage_compounds`), the rights
  to change those records, each go with the setting of the same name on **Security** (see below). A right matters only
  while its setting is on: then only people with that right can change those records. It gives no other access. Before you remove the
  last active person's right while its setting is on, the screen warns that nobody will be able to change those
  records, and asks again. It warns too when it can't read how many people hold the right.
* **Team memberships** (`can_manage_users2teams`), the right to manage team memberships. Adding a person to a team, or removing them from
  one, is a site administrator's act, or the act of an administrator of that team who holds this right. A team
  administrator without it can still change a member's role, archive a membership or mark the team's owner, but
  can't add or remove people. The right never reaches a team its holder does not administer, and a person who
  administers no team gets nothing from it. Removing it takes effect at the person's next request.

**Save usage report** saves `usage-report.csv`: one row for each person in each team, with their role, whether they
are approved or archived, their last sign-in, and how many entries, items, templates and files they have there, with
the files' total size. A team administrator saves their own team's report from the application.
People change their own first and last name only when the site setting `allow_users_change_identity` is 1.
It is 0 unless set, and it is set on **Security**. A site administrator can always change a name, and an
email address is only ever a site administrator's to change. Signing in never changes either. Two settings are left
out, because the platform never reads them: letting admins import people (`admins_import_users`) and marking account
end dates as managed elsewhere (`users_validity_is_externally_managed`).

Each person's **Status** says Active, Waiting for approval or Archived, and **End date** shows the end of that day in
the installation's time zone, named (UTC when none is set). **Approve** lets a waiting account sign in. **Refuse**
stops an account signing in and ends its open sessions; the reason you give, if any, goes in the audit log. **Edit**
sets, changes or clears another person's end date. Nobody's own row offers Approve, Refuse or an end date. **Sessions**
lists a person's open sessions: **End** ends one and **End all sessions** ends every one, each at its next request,
with an optional reason kept in the audit log. Ending sessions needs no new sign-in and works on a read-only
installation.

**Teams.** List and find teams, add and rename them, and choose whether they are visible. **Edit** also holds the
team's **Organization ID**, a reference for your own records such as the group's ID in your directory; the platform
does not use it for sign-in, team membership or access. A new team starts with four experiment statuses, as a new team
always has: Running, Success, Need to be redone and Fail, each private to the team. Its administrators rename,
recolor, reorder or remove them like any status. A team carried from an earlier installation keeps its own. **Archive**
archives a team's entries, items and memberships and hides it, and **Restore** puts back exactly what the
archive changed. Both ask you to type the team's name. **Delete** removes a team for good, and the platform
refuses while the team has people, entries or items. Purging a team for good, with everything in it, is left out,
because it cannot be undone and is not an everyday task. It stays reachable through the API.

**Sign-in providers.** Add, change and remove identity providers. The platform refuses to disable or remove
the only enabled one, and to remove one that people already sign in through. Disable that one instead. A
sign-in address and certificate cannot be read back, so leave them empty when editing to keep them. The
**First sign-ins** column marks the provider an account that has not signed in yet must use for its first sign-in
while two or more providers are enabled (see *More than one identity provider*). **Use for first sign-ins** on an
enabled provider names it, and **Stop using for first sign-ins** clears it; each asks first and is recorded in the
audit log, as the `first-provider` command is. With two or more providers enabled and none named, the screen says
that such an account is refused. Turning off or removing the named provider asks first and says who could not
sign in: with two or more providers staying enabled, you choose the one that takes first sign-ins in its place, and
both changes are made together or neither is; with one staying enabled, the screen says that one will be named. Under
**New people**, the screen holds the two settings that decide what happens when someone with no account signs
in, and says that such an account is minimal: one team, no admin, no site rights (see *A person with no account
who signs in*). Other sign-in settings are left out, because the platform signs in from these provider records
and the server's own key files.

**Metadata sources**, on the same screen, are the SAML metadata addresses the platform reads providers from.
**Add source** takes the https address and, optionally, the **metadata signing certificate**: the certificate
the metadata document itself is signed with, in PEM or base64 (a federation publishes it beside its metadata).
**Refresh** reads a source now; **Read it daily** reads it every day. A provider a source adds starts disabled.

* **With a signing certificate**, a refresh verifies the document's own XML signature with that certificate
  alone. A document that is unsigned or does not verify is refused, nothing is changed, and the refusal says why.
  A verified document may change the certificates and sign-in addresses of the providers that source added.
* **Without one**, the document cannot be verified, so a refresh never replaces the certificates or the sign-in
  and logout addresses of a provider that already has them. A changed certificate or address is logged and
  counted, not adopted. A provider that has none yet takes the document's. Give the source its certificate, or
  change the provider by hand, to take a rotated certificate or a moved address.

The Signature column says which applies, and names the certificate by the start of its SHA-256 fingerprint.
**Edit** sets, replaces or (with **Stop verifying the signature**) clears it.

**Security.** Accounts are approved at their first sign-in, so this screen has no approval switch; `admin_validate`
keeps the value the setup record gave it. **Session limits**: the idle limit and the total limit in minutes, with no maximum. **Save
session limits** first says how many open sessions the change affects; confirm to apply it. The platform's own message
explains a value it refuses. Then two settings under the heading LabLynx OAP API, because they govern that API's inventory
routes: **Location records** and **Catalog records**. When one is on, only a person with the right of the same name may
change those records; the rights are given on **People**. Before you turn one on while no active person has its right, the screen warns that nobody will be able
to change those records until someone is given the right, and asks again. It warns too when it can't read how many
people hold the right. Under
**Permissions**, six more:

* Five settings, one for each access an entry or item can be given: anyone with the link
  (`allow_permission_full`), every signed-in person (`allow_permission_organization`), the members of the
  team (`allow_permission_team`), the owner and team administrators (`allow_permission_user`), and the owner
  only (`allow_permission_useronly`). Each is on unless set to 0. With one off, the platform refuses to give
  that access to an entry or item, whether it is being created or changed. A record that already has it
  keeps it.
  **On a new installation that has a setup record, "anyone with the link" and "every signed-in person" start
  off** (the first start turns them off once, and records it). They share records across teams, so a site
  administrator turns either on deliberately, in these settings, and the change is recorded in the audit log.
  While one is off, a new entry takes the next narrower access even if a person's or a template's default
  names it. Sharing with a named person, team or group is unaffected; it is shown on the entry and recorded.
* **Teams are kept apart** (`team_isolation`). On unless set to 0. A person sees and uses nothing of a team they
  are not a member of, on any screen or route of either API: not its records (a record shared with every signed-in
  person or with anyone with the link stays inside its team, and so does one shared with a person by name), not its
  statuses or categories, storage locations, team name or counts. Compounds are the team's: a person sees the compounds
  of the team they are working in. A team keeps seeing another team's status or category that its own records already
  carry, read-only and without that team's name, so no record has to change. A storage location belongs to the team
  that made it and to the teams whose records are stored in it; one no team has used is the site's and everyone sees
  it. A site-scope key, an application approved to read across teams, and the site administration screens keep their
  reach. Set it to 0 only for an installation whose teams all belong to one organization and should share.
* **People may change their own first and last name** (`allow_users_change_identity`). Off, a person
  cannot change their own first or last name, and a site administrator still can. An email address is a site
  administrator's change either way. It is off unless set (see *People*).

People sign in through identity providers, so password, lockout and two-factor rules are the provider's and
are not here.

**File storage.** How much is stored, whether the file store is healthy, and the largest upload, in bytes. A
change to the limit takes effect on the next upload, and the web server's own cap on a request still applies.
Empty or 0 means 100 MB. Where files are kept is set on the server, so this screen does not show it.

**Background jobs.** Read-only. The installation's facts and the export queue: every export, newest first, up
to the newest 50 with the total. A failed export shows its error. Scheduled work runs on the server's own
schedule and is not shown. One person may have three exports waiting at once. A ZIP or .eln export whose
attachments pass 1024 MB is refused before it is built; the server's `OAP_EXPORT_MAX_MB` sets another limit.
A PDF export is built in memory, so it has its own, lower limits. The records' text in one PDF may not pass 16 MB, and
an export past it is refused with 413 and the message "This export is too large for one PDF"; building a PDF at that
size holds at most 320 MB. A PDF export reads attached PDFs up to 128 MB in all, or `OAP_EXPORT_MAX_MB` when that is
lower, and names any past it as not added. One .eln
import creates at most 10,000 records and refuses a larger file before it creates any; the server's
`OAP_IMPORT_MAX_RECORDS` sets another limit (0 for none).
A ZIP or .eln is written to a temporary file in the file store's spool folder and sent on from there, so a
large export takes disk space while it is made, not the server's memory.

**Request size.** A JSON request body is capped at 8 MB, set in one place (`JSON_MAX_BYTES` in `oap/bodycap.py`). A
larger one is refused with 413 before it is read, on every route that takes JSON, including one with no declared length
(it is stopped as the bytes arrive). Files and imports are not JSON: they are form uploads, capped by the upload limit
under *File storage*. The web server's own cap on a request still applies.

**Other server settings.** Timestamping: the authority's name, address, sign-in, password and certificate, and
the limit and balance. Above 0, the limit makes each timestamp count against the balance, and timestamping
stops when the balance reaches 0. The password can be set and cleared, and the screen shows only whether one
is stored. With a sign-in, the address must be https; the sign-in goes to that address only, never to an address
it redirects to, and a redirect to http is refused. With no certificate set, the Timestamping group warns: once an address is set, that every timestamp made reads "not verified", because none can be checked; with *Require trusted timestamps* on, that every new timestamp is refused until the certificate is set.
Revisions, announcements and the support address are on Site settings.

**Applications.** What runs on this server. The **Application** column shows the name people see with the application's permanent ID beside it, such as *Sample App (sample-app)*, and the ID alone when the package gives no name. Renaming an application is an update with a new name in its manifest: it keeps the address, the data and every approval. The **Address** column shows where each application answers, which is set
on the server and never here. An application at the platform's own address says so, because it can do whatever the
person opening it can.

**From LabLynx's package store.** LabLynx's own packages, LabLynx.One and its apps, are picked here. Press **Check the
store**: LabLynx OAP Host reads LabLynx's private package store with this server's own key and lists each version it
offers this installation, with its release date and size where the store gives them, what this server runs now (*1.0.0,
so this is an update*) and whether its seal verifies against this server's publisher file. The line above the table says
when the Host last read the store, or that it is waiting to. A version whose seal does not verify reads *Refused* with
the reason and cannot be fetched. Press **Fetch** on the version you want: the Host downloads it, checks the store's
checksum, the seal, that it is the package and version you picked and its build record, and adds exactly those bytes to
*Packages on this installation* below, not approved. Nothing is installed yet. Read what it asks for, **Approve** it,
then **Install** or **Update**, as for an uploaded package; an installation marked validated keeps its rules. If a check
fails, nothing is kept and the row says why. LabLynx OAP itself never reaches the store, and a person no longer needs to
run a command on the server to get a version.

**Sent by LabLynx.** The store can also list a version for this installation alone, marked with who at LabLynx sent it
and when. The Host reads the store once a day without being asked, as well as on **Check the store**, and when it finds
a sent version this server does not run, it fetches it and checks it exactly as **Fetch** does. Such a version appears
first, above the store's table, marked *Sent by LabLynx*, with the sender and date, what this server runs and what the
package asks for. The mark only says where the version came from: it is not an approval and not a license, and it
changes none of the checks. **Approve and install** (or **Approve and update**, when the application already runs here)
is one action: it approves exactly what the package asks for and makes it the version that should run. The Host then
reads the store again before it installs, and refuses, with the reason in the row, if LabLynx withdrew the version or
the store cannot be reached. **Decline** removes the fetched copy and changes nothing that runs; LabLynx is not told,
and the version waits again only if LabLynx sends it again. A version LabLynx withdraws before you decide stops being
offered at the next read. A sent version whose seal or fetch failed reads *Refused* with the reason and offers no
approval. Every step is in the audit log with the version, who sent it and when, and who approved or declined it.

**Or upload a package file.** For a package from anywhere else, choose a sealed package and press **Upload**. LabLynx OAP
reads its manifest and refuses, in plain words, a package that asks for anything beyond API access. Each package has a row
that shows what it asks for. **Approve** states what you are approving; **Install** or **Update** then asks LabLynx
OAP Host to do the work, and the row changes by itself as the Host reports back. If the Host refuses a package, a
step fails, or an update is undone, the reason appears in the row and under *What LabLynx OAP Host last did*.
**Remove** stops an application and names what was left behind. A package of kind platform has **Update LabLynx
OAP** instead. Going back to an older version is not on this screen, because an API key alone must never be able
to do it. The row of an older package shows the two versions and says it is done on the server; the LabLynx OAP Host
guide (`host-guide.md`) gives the commands. Nothing on this screen runs until the Host is installed on the server.

**Outside addresses**, on the Applications screen, is the one place an address an application may reach outside the
server is approved or withdrawn. Each application on the record that asks for one has a part of its own. Its table
lists every approved address: how it was approved (named by the package, or for a purpose it declares), the package's
reason, the approval on record, and who changed it and when. Approving a package the first time opens the addresses it
names. An address an update adds is approved here with **Approve address**; for a purpose, choose the purpose, type the
installation's own address for it, a host and a port, and press **Approve address**. **Withdraw** closes an address at
once. Leave **Record my approval** ticked on an installation marked validated: there, LabLynx OAP Host opens no address
without an approval on record. Every change is in the audit log as `application.outside_address`. The package itself
decides what can be approved: an address it does not name, or a purpose it does not declare, is refused with the
reason, and no address of the server itself ever opens.

**Units.** A package may declare unit kinds: services the application asks LabLynx OAP Host to start and stop itself,
such as one runtime per team. **Approve** lists each kind with its runtime, its memory and tasks per unit, whether each
unit may act for a person in its own team, the most units of that kind there may be (its ceiling) and the memory that
ceiling takes at most. Approving a package the first time approves the ceiling the package suggests for each kind; a
kind that already has a ceiling keeps it. The ceilings of every application together stay within the installation's
total for units (`OAP_UNITS_MEMORY_MB`, 4096 MB unless the install sets another): a ceiling that would pass it is
refused with the numbers. An update that adds a kind or raises a kind's limits waits for a new approval, as any update
asking for more does.

**Units**, on the Applications screen, has a part for each application whose package declares unit kinds. The line at
the top gives the installation's total for units and the memory every approved ceiling takes at most.

* **The kinds table** lists each kind: its runtime and limits per unit, whether it acts for a person, its ceiling beside
  the one the package suggests and how many units the application has asked for, the memory the ceiling takes at most,
  the approval on record, and who last changed the ceiling and when.
* **Change a ceiling.** Choose the kind, type the new ceiling and press **Change ceiling**. A ceiling that would take
  every application's units past the installation's total is refused with the numbers, and nothing changes. Lowering a
  ceiling stops no unit already running; it stops the application asking for more. Leave **Record my approval** ticked
  on an installation marked validated: there, LabLynx OAP Host starts no unit past the last ceiling approved on record.
* **The units table** lists every unit the application has asked for: its kind, its teams, whether it is wanted running
  or stopped (or removed, its folder left behind on the server), and what LabLynx OAP Host last reported of it. The
  application starts and stops its units itself; this screen does not. A unit the Host holds stopped because its folder
  could not be put back after a failed update reads *Stopped* or *Failed*, with the reason, the backup the Host tried and
  the command to run on the server, shown as a command (`python -m oap_host release-unit <app> <unit> --preview`). Only a
  person at the server can release it: the Host's guide, *A unit held stopped after a failed restore*, has the steps.
  An application can be held the same way, when its own data folder could not be put back after a failed update or a
  rollback: its package's state and its last report read *Failed*, with the reason, the backup tried and the command
  (`python -m oap_host release-app <app> --preview`). It stays stopped, and takes no update, until a person at the server
  releases it; ask for the update again afterwards.
* **Sharing between teams.** A unit serves one team unless you approve it serving several. Type the unit's name, tick
  two teams or more and press **Approve sharing**. The application may then ask for that unit with exactly those teams,
  and its key reaches only those teams. **Withdraw sharing** takes the approval back; the application can then no longer
  ask for that unit with those teams together. The table shows who approved each sharing and when.

**An outside address for one unit.** Where the package allows an address for some of its unit kinds (an entry's
`for`), the application's *Outside addresses* part also has **For one unit of** the application. Its table lists every
address approved for a unit, each with the unit and kind it opens for (*The run unit team-12-run*), how it was approved,
the reason, the approval on record, and who changed it and when. To approve one, choose the **Unit**: the screen then
offers only the addresses the package names for that unit's kind and not yet approved for it, and only the purposes it
declares for that kind. Press **Approve for the unit**, or choose the purpose, type the installation's own address for
it and press **Approve for the unit**. The address opens for that unit alone: not for the application's own service,
and not for another unit of the same team or of another. **Withdraw** on a unit's row closes it for that unit at once.
Removing a unit withdraws its addresses. **Record my approval** applies here as for the application's own addresses.
The same change can be made through `PUT /api/v2/oap/outside-addresses/<app>` with `"unit": "<name>"`, and an entry
whose `for` does not name the unit's kind is refused there with the reason.

Every change is in the audit log: `application.unit` (start, stop, teams, removed), `application.unit_ceiling`,
`application.unit_sharing`, and `application.outside_address`, which names the unit when the address is a unit's.

**Audit log.** Every change, newest first. Filter by category and date. Nothing is left out: every change the
platform records is here. **Verify the log** recomputes the log's hash chain and compares it, and every checkpoint,
with the copy kept outside the database. It answers one of three things:

* **Passed**: every comparison was made and matched. It says how far a timestamped checkpoint anchors the chain, or
  that nothing anchors it when the site has no timestamp certificate.
* **Failed**: something was changed, is missing or isn't valid, in the log, its checkpoints or the outside copy.
* **Incomplete**: nothing failed, but a comparison couldn't be made (the copy isn't set up or can't be reached, a
  checkpoint has no copy yet, or a lock can't be confirmed). Incomplete proves nothing either way.

When an older database was put back, the answer names each restore record and how many copies it set aside, so the
history never looks unbroken.

**Overview** shows an **Audit log** tile: *Protected* only after a passing whole-chain verification with every
checkpoint copied. Otherwise it shows the last result, why, the checkpoints with no copy, the newest copy, any update
in progress and any restore record. This never changes **Health**. Every active site administrator is also emailed
when a copy can't be made or a verification fails or is incomplete: at the first finding, daily until it's fixed, and
once when it's fixed.

## Sessions

A session ends after its idle limit or its total limit, whichever comes first (15 minutes and 12 hours to start;
each installation sets its own). Only the activity signal moves the idle clock: these screens send it when you really
type, click, tap or scroll, at most once a minute, and warn you if it can't get through. Reading, saving and polling
never keep a session open, and nothing moves the total limit. A request whose session has ended gets the answer
"Session ended." and is never carried out, so copy anything unsaved before signing in again. Changing either limit
takes two steps: the first says how many open sessions it will affect and changes nothing; send the change again with
that number (confirm_open_sessions) to apply it.

## Calculated fields

Calculated Fields is on for every team to start. A site administrator turns it off everywhere with the site setting
`calculated_fields` (1 on, 0 off), or for chosen teams with `calculated_fields_off_teams` (team ids separated by
commas), through `PATCH /api/v2/config`. Where it is off, the platform works nothing out.

The platform works results out itself in one case: a person who can't open a record that a calculated field copies a
value from changes an input. Then every result that the change reaches is worked out in the same save from the copies
the record already holds (its `[fx-used: ...]` notes), and that person still sees only "unavailable". A result that
needs a copy the record doesn't hold, or whose formula can't be worked out, stays as it was saved. In every other case
the application works the results out as people type, and the platform stores what it saves.

A calculated field with no number is stored and answered with `value` null and a `state`: `not started` (nothing has
been entered in the record yet), `missing` (with `inputs`, the fields that have no value), `no numbers` (every entry of a
total, minimum or maximum was text that isn't a number, with `left_out` and `entries`) or `unavailable`. A save that puts
a number beside one of these states is refused. Exports and PDFs show "Missing value: " and the inputs, or "No numbers
to use", in those words. A blank is never counted as zero; a zero someone typed is a zero.

## Keeping and deleting records

LabLynx OAP sets no fixed deletion time for your records. How long you keep them is your own policy, and you apply it.
The platform does not delete temporary exports or the text of sent email by itself, no scheduled job and no setting does,
and the rules for who may open them, how they are stored and how each use is recorded (access grants, the access
recording and refused tries) apply to them for as long as they exist. A person deletes their own export with
`DELETE /api/v2/exports/{id}`, and that is recorded. Whether they should be deleted sooner is a policy question that
is left open for after the release.

## When someone leaves a team

Access to a team's records ends with membership of the team. A person who has left a team no longer reaches the
records they own there, and no longer reads the contents of what they did there in the audit log. A record shared
with them by name stays shared. The team's administrators reach the leaver's records as the record's own access allows.

A team administrator may give a leaver's records to a current member of the team. For one record, send
`{"action": "updateowner", "userid": <member>}` to the record. For all of them at once, use the batch with
`{"action": "updateowner", "users": [<leaver>], "userid": <member>}`. This works even for a record only its owner could
read; the answer names the record, its team and its new owner, never its contents. Each reassignment is in the audit
log: who did it, from whom, to whom and which record. It is refused for anyone who does not administer the record's team,
for a record whose owner is still a member, for a new owner who is not a member, and for a move to another team. A
locked record is reassigned too and stays locked: the administrator cannot read it, so cannot unlock it, and only its owner
changes. A deleted record keeps its own rule and isn't reassigned this way.

## When the installation is read-only

Every control that would change something stays on the screen, turned off, and says why. The program does
not turn read-only off. A site administrator does that through the API, with
`PATCH /api/v2/oap/write-policy`.

## Access grants

A person who has no access by right gets it only through an access grant (#103 R114): one record that holds who
asked, who approved (never the same person) and the proof, the reason, the exact access (the routes, the site or one
team, and the key's number) and an end time. There is no default and no open-ended grant. The first release has no
screen for grants; they are read through the API.

- **Ask.** A requester named in the setup record, signed in, sends `POST /api/v2/oap/access-grants` with the reason,
  the access and `ends_at`.
- **Approve.** A named approver who isn't the requester, signed in, sends `POST /api/v2/oap/access-grants/{id}/approval`.
  The platform writes the proof of approval itself, with the sign-in class the provider reported for the approver's
  sign-in (`approval.authn_class`), or that none is on record for that session. It never records a class the provider
  didn't report.
- **End.** A grant ends by itself at its end time: every request made with its key is decided from the stored grant,
  so nothing has to run for that. A site administrator can end it sooner with `POST
  /api/v2/oap/access-grants/{id}/end`. Ending needs no approval and also ends the key.
- **Read.** Site administrators read every grant with `GET /api/v2/oap/access-grants`, and one grant with its uses and
  its end with `GET /api/v2/oap/access-grants/{id}`.

**In a lockout**, when no site administrator can sign in, the same steps are commands on the server. The operator
checks the requester's identity through a contact on file, then runs `oap grant-request --requester <address>
--operator <name> --identity-check <how> --reason <why> --access <JSON> --ends-at <time>`. The platform sends a
one-time code to each named approver's contact on file and shows the operator only whether it was delivered. The
approver who agrees reads the code to the operator, who enters it with `oap grant-approve --grant <number> --approver
<address> --operator <name>` (the code is typed or piped in, never put on the command line). A code works once, for
that grant only, and expires 24 hours after it is sent; five wrong codes end it, and `oap grant-resend` sends a new one
to the same contact. The operator can't approve: the command refuses an approver who is the requester or the operator.
Once approved, `oap mint-key --grant <number> --expect-email <address> --key-file <file>` makes the grant's one key, for
the account the grant names, working only on the grant's routes and ending at its end time. A site-wide grant's key
belongs to the account's lowest-numbered team unless the grant names another with `"key_team_id": <team number>`, a team
the account is an active member of; the approver approves it with the rest, and the request and the key's audit entries
name it. Revoke it as soon as the
work is done with `oap grant-end --grant <number> --operator <name>`. `oap grant-list` shows the grants on the server,
read-only and with no key text.

On an installation with a setup record, and on a release image even before its setup record is written, `oap mint-key`
makes a key only with `--grant`: the plain form
`oap mint-key --user <id> --team <id> --name <name>`, site-wide or not, and `oap bootstrap` are refused, and the refused try
is in the audit log. On a demonstration or test server without a setup record the plain form still works; its audit entry
names the operator (`--operator <name>`, or the server account that ran the command), the account, the team and whether
the key is site-wide. A made key and a refused try are recorded in the same shape.

Every use of a grant's key, and every refused try, is in the audit log under the grant, and so are the request, each
code sent, the approval and the end. Each record a grant's key reads is recorded like any other access (below), and
the entry names the grant.

**What the proof can't show.** The approval records the approver's name, the contact the code was sent to, when it was
sent and when it came back, that it matched and, for the command, the operator's name as entered. Someone who controls
the server or its mail can read the code, and the operator's name is as entered. So the record shows that a code the
platform sent to the approver's contact on file came back once, in time, and not that the named approver entered it
themselves.

## When site administrators are locked out

This is the one procedure for helping locked-out site administrators (#103 R92). It uses only what 1.0.0 already has:
the sign-in provider, the server's settings, `oap sign-in-binding`, `oap mint-key`, `oap provider-mfa-values`, access
grants and the published API. It adds no recovery command, password, hidden account or sign-in bypass, and it never
changes the database directly. On an installation with a setup record, a key is made only under an approved access
grant: making one without a grant, or making a first administrator on the server, is refused and recorded as a refused
try. Anyone with control of the server can already use these commands, so only authorized people may have that access.
This procedure doesn't remove that risk.

The one thing that can be used without the provider is the emergency sign-in link, described in the next section; it is
not a step of this procedure.

**Before anyone is locked out.** At handover, at least two people can sign in as site administrators and each has signed
in; `oap handover-check` says so. After that, each change to the sign-in settings checks that at least two are still
active and at least one has no end date, and records the result in the audit log. If fewer than two are, Overview
says so. An administrator with an end date counts as active until it passes, and never as the one that must remain.
The platform refuses any change that would leave no active site administrator without an end date: removing the right,
archiving or deleting the account, removing or archiving its last active membership or archiving its team, setting or
changing an end date, or changing an approval. It checks in the same transaction as the change, so two such changes at
once can't both go through. Installing or updating stops before it changes anything if an installation in use has no
active site administrator.

**Who may do it.** A person the customer named in advance asks for help, and their identity is checked through a contact
already on file. A different person, also named in advance, approves it with a one-time code the platform sends to
their contact on file. A server operator does the work. The operator can't approve it alone, can't supply the result of
the code and can't choose the contact. The access grant is the record: it holds who asked, how the identity was checked,
who approved and the proof, the operator, the reason, the dates and the result, and the audit log holds each step.
On a validated installation this is a controlled change.

**The steps.**

1. Find which case applies (below). If the fault is at the provider, fix it there.
2. Ask for a grant: `oap grant-request` (see Access grants). Name the account that will be given the key (its number, or its address as `"account": "<address>"`), the routes the
   case needs and an end time. The approver reads the code to the operator, who enters it with `oap grant-approve`.
3. Make the key: `oap mint-key --grant <number> --expect-email <address> --key-file <file>`. It refuses a grant that
   isn't approved and in force, and makes one site-scope key for the active site administrator the grant names. The key
   ends at the grant's own end time and works only on the grant's routes. It goes only into the file, which only that
   account can read. It never appears on screen, in a message or in the record.
4. Use the key over HTTPS, for the approved routes only.
5. End the grant with `oap grant-end --grant <number> --operator <name>` as soon as the work is done, even if a step
   failed; this also revokes the key. If the operator's connection drops, the grant's end time still ends the key.
6. Check that the key is now refused, then delete the key file.
7. Afterward, two site administrators sign in normally, and the operator runs `oap audit-verify` and records the
   result. If it fails or is incomplete, the audit chain's own rules apply.

The work isn't finished until both people have signed in and the key is refused. The audit log shows the key and the
account it was made for, not the person who used it, so the operator keeps a record that names that person; keep it with
the audit events.

**The cases.**

- **The identity provider is down or its settings are wrong.** Fix it at the provider if the fault is there. Otherwise
  fix the settings with a key under a grant. To replace a provider, set up the new one and test it. While the write lock
  is on, a grant's key can change a provider only to replace a failed one: no site administrator can sign in, the customer
  confirms the new provider, and someone other than the person making the change does the provider check. Then turn it on with the provider check in the same request, name it for first
  sign-ins, and turn the old one off.
- **The provider's identifier for an active administrator changed.** Confirm the person at the provider, then clear only
  that account's binding with `oap sign-in-binding clear --user <address>`. Don't turn binding off for everyone.
  `oap sign-in-binding` is refused while the write lock is on; then use only the steps for the lock, or unlock first.
- **An active administrator's address is wrong.** Correct it with a key under a grant that names that account.
- **The site administrators have left, but at least one account is still active.** Give a replacement the site
  administrator right with a key under a grant, have them sign in, then remove the right from the people who left. If the
  replacement has no account, make one the normal way.
- **There is no active site administrator.** The platform prevents this from 1.0.0 on. If it still happens, stop, keep
  the evidence and report it as a product fault. 1.0.0 has no tested way to fix this case. This procedure doesn't promise
  a fix and gives no steps to change the database.

## The emergency sign-in link

A wrong sign-in provider registration, such as moving the installation from one provider address to another before the
provider knows the new one, can leave no site administrator able to sign in, and so nobody able to correct it. The
emergency sign-in link is the way back in. A person at the server console runs:

    oap emergency-signin --email <site administrator's address> [--minutes N] [--next /path]

It prints one address. Opening it in a browser shows a page with one **Sign in** button (opening the address alone
signs nobody in and uses none of the link). Pressing the button signs that site administrator in, once, without the
sign-in provider, and sends the browser to the path given by `--next` (the installation's home page when none is given). Then change the
provider settings as usual and sign in normally.

- It is made only for an active site administrator: approved, not archived or deleted, not past an end date. The
  command refuses any other address and prints no link.
- The link works once and for a short time: 10 minutes unless `--minutes` says otherwise, never more than 30. A second
  try, a late try or an address this server did not make shows a plain refusal page and signs nobody in.
- It does not read the provider settings, so a wrong provider registration cannot stop it. It still follows the site's
  session limits (idle time and total time), and the account must still be an active site administrator when the link is
  opened.
- Nothing is kept of the link itself: the server stores only a one-way hash of its random number, to know it was used.
- The audit log records each step: `auth.emergency_issued` (who ran the command at the console, for which account, for how
  long), `auth.emergency_signin` (the sign-in, with who made the link, when, and which session), and
  `auth.emergency_refused` (a link that ended, or was used already, or whose account is no longer a site administrator). A
  session opened this way shows `[emergency sign-in]` at the start of its browser description in the person's session list.
- It is not a route anyone can ask for: only a person who can run commands on the server, as the platform's account, can
  make a link. Anyone who holds a link can sign in as that administrator until it ends, so send it only to that
  administrator, over a channel you trust, and use it at once. It is not covered by the installation write lock.

## The installation write lock

LabLynx OAP keeps one time, **writes allowed until** (#103 R115). With no time set, or once that time has passed, the
installation is locked against changes: every request that would create, change, delete, sign, lock or unlock a record,
or change teams, roles, permissions, categories, statuses, templates, retention or any other setting, answers 403 with
"This installation is locked against changes." and changes nothing. It binds every way in: a person's session or key, a
site-scope key, an application's key, the Host's key, a write_exempt account, a site administrator and background jobs.
LabLynx OAP holds no license. LabLynx Core sets the time from its license check-in, and LabLynx OAP only compares that
time with the clock. A new installation starts locked until Core sets a time.

**What still works while locked:** every read, download and export; signing in and out, switching team and ending
sessions; the access-grant routes; recording an application's access (`POST /api/v2/oap/access-records`, see
*Who saw a record*); Core's own route for the time; and the Host's reports. A site administrator, in their
own signed-in session, can still approve an account (`action: validate`), refuse one (`POST /api/v2/oap/users/{user}/refuse`) and change its end date (`valid_until`),
change the idle and total sign-in limits (`autologout_time`, `cookie_validity_time`), manage the sign-in providers and
revoke any API key, their own included. Each of these is checked as a whole request: one that also changes anything else
is refused and changes nothing. No account is made at sign-in while locked. In a lockout, a key made under an approved
access grant can give or remove the site administrator right, correct an active administrator's address, or make a
replacement account, or replace a failed sign-in provider (add the new provider, turn it on, name it for first sign-ins and
turn the failed one off), each exactly as the grant names it (its `access.details.lockout`). For a provider, the grant names
the failed provider, the new provider's identifier, address and certificate fingerprint, and the customer's confirmation.
These changes work only while read-only is off.

**Read-only is separate.** A write needs both the lock and read-only to allow it. Turning read-only off never opens the
lock, and setting a time never changes read-only. A request to turn read-only on that is refused only because the lock
is on is kept, and read-only is turned on the moment the lock ends, before any save.

**The end time.** `GET /api/v2/oap/health` (site administrators) says whether the lock is on and the time writes end or
ended, that no time is set, or that it can't be read, and nothing else about it.

**The warning.** From 48 hours before the time, Overview shows when writes end and that the time hasn't been renewed,
naming no application. Each site administrator gets one notice for each lock time, at their next sign-in in its last 48
hours: LabLynx OAP Admin shows it at the top of the screen when you sign in, and it goes in the audit log. A renewal that
sets a later time brings one new notice in that time's own 48 hours.

**The clock.** LabLynx OAP compares the time with the later of the server's clock and the latest time it has seen, which
it moves forward by a counter a clock change can't affect. So setting the clock back doesn't reopen writes. After a
server restart with the clock more than a minute behind, the installation stays locked, keeping its time, until the
clock is right again or Core sets the time again.

**A later sealed record.** A later 3 stack record or LabLynx OAP release record arrives only one way (#103 R115 (3),
#111 R67 (1) (c)), with the lock on or off and with read-only on or off. A site administrator, in their own signed-in
session, hands it in with `POST /api/v2/oap/sealed-records` (`kind` is `stack` or `oap`, `record` is its exact bytes in
base64, `seal` is its seal file's exact bytes in base64; a record without its seal is refused). A different site administrator, in their own signed-in session, compares its fingerprint (the SHA-256 of those
bytes) and approves exactly that fingerprint with `POST /api/v2/oap/sealed-records/{id}/approval`. The Host then checks
its seal, its approval and its fingerprint and reports what it found; only then is the record accepted. No API key of any
kind, application or Host can hand a record in or approve one. Each step is in the audit log with the record's
fingerprint, who did it and the result. Accepting a record changes no customer record and gives no package any
permission.

**The checked list of the two sealed records.** LabLynx OAP Host checks the installation's two sealed records (LabLynx
OAP's release record and 3's stack record) on every pass and reports their fingerprints and the exact list of the active
state they give with `PUT /api/v2/oap/sealed-records/checked-list` (#111 R67 (1) (c), R73 (4)): Core and Entries each by
name, version, manifest fingerprint and the permissions 3's stack record allows it, and LabLynx OAP by its version. Only
the Host's key can report it, and only when both fingerprints are approved here: the first records by the person who
checked the setup record (#103 R93 (12)), a later record through the route above. The report is in the audit log as
`sealed_record.checked_list`. LabLynx OAP uses only that list, and never a license, for what the lock allows:

* **Repairing Core's or Entries' key while locked or read-only.** `POST /api/v2/oap/application-keys` replaces the key
  only for an application approved at a version the list names, with no approved permission the list doesn't allow,
  after the Host's latest report says the key is missing or refused (#103 R115 (3)). With read-only on and the lock off,
  every other use answers the read-only message (#103 R44); a write_exempt account isn't refused by read-only.
* **Installing or repairing packages while locked or read-only.** Uploading, approving and choosing a package, and
  approving its outside address, go on only for a package and version the list names, asking only for permissions the
  list allows it. While the lock is on, every other use answers the lock's message and is a refused try; with read-only
  on and the lock off, every other use answers the read-only message (#103 R44). So Core can be installed on a new
  installation that is locked and read-only.
* **The Host's reports while read-only.** With read-only on, a Host report is taken only when it is about a package and
  version the list names, so Core's install report reaches a new installation that is locked and read-only. Every other
  report answers the read-only message, and the Host keeps it and sends it again once writes reopen (#103 R44).
* **No sealed package gets a permission its record doesn't list, lock or no lock.** Approving a package the list names
  is refused when it asks for a permission 3's stack record doesn't allow it, and nothing is approved (#103 R115 (3)).

Until the Host has reported a list, both stay refused while the lock is on.

**What the lock can't do.** It doesn't stop someone who controls the server or the database.

## Who saw a record

Every view, search, download, export and printable copy of records is recorded before the answer leaves the server
(#103 R107), whoever asks and however they sign in: a session, a person's own key, a site-wide key, a grant's key, an
application acting for a person, or a background job. Each answer is one audit entry (a long list or export takes
several, all saved before anything is sent) that names the person or the key's number, the time, the kind of access,
the team and every record shown. Search words and record contents are never recorded. If the entry can't be saved,
the request is refused with "This can't be shown: the access could not be recorded." and nothing is sent, even in
read-only mode.

- **Who saw this record.** `GET /api/v2/oap/audit?accessed=<kind>:<record number>` (for example
  `accessed=entries:42`) lists every entry that disclosed that record, newest first. The usual audit-log reading rules
  apply.
- **The access report on the Audit log screen.** A site administrator opens **Audit log** in Platform Admin and uses
  **Access report**: choose a record (its kind and number) to see who saw it and when, choose a person to see which
  records that person saw, or both, with a date range. **Save as CSV** saves the same rows as a file (at most 50,000;
  narrow the dates for more). The call behind it is `GET /api/v2/oap/audit/access-report?record=<kind>:<number>` or
  `person=<user id>`, with `since`, `until`, `limit`, `cursor` and `format=csv`. Only a site administrator can read it.
  The report names who, when, how and which record, never a record's contents. A cell of the file that starts with
  `=`, `+`, `-` or `@` gets a leading apostrophe, so a spreadsheet never runs it as a formula.
- **Searching the audit log is recorded too.** Each search of the access report, each CSV file, and each filtered search
  of the audit log by a site administrator, a site-wide key or a team administrator is one entry of its own (category
  `audit.search` or `audit.export`) that names who asked, the filters used and how many rows came back. Opening the
  screen with no filter, and the next page of a search, are not searches and add nothing. If the entry can't be saved,
  nothing is shown.
- **Reports and printable copies made by an application's own server** are recorded the same way, through
  `POST /api/v2/oap/access-records`, before the server hands over the file. If that call fails, the server shows
  nothing. The call works in read-only mode and while the installation write lock is on.
- **The index is checked against the log.** The entries are the proof; the index behind "who saw this record" is built
  from them. `oap access-index` compares the two (exit 1 names what differs) and `oap access-index --rebuild` makes
  the index again from the entries alone.
- **The load on the log** is published on `/metrics` as `oap_audit_lock_wait_seconds`: how long requests waited for
  the audit log's one lock.

Printing a page that is already on the screen happens in the browser and can't be recorded; only a printable copy the
server makes is.

## Refused tries

Every refused try is kept, apart from the audit log (#103 R108): an unknown key or ended session, a closed route, a
record the person can't open (a record that does not exist is kept the same, so the store never shows which), a read
refused because its access couldn't be recorded, a request the write lock refuses, and a refused sign-in. A refused try
adds nothing to the audit log or to the access entries. Each one is saved before the refusal is sent.

- **What is kept.** The key's number (or the person's number for a session, or the address the try came from when the
  credential is unknown), the route as its pattern, the kind of refusal, the minute, a count and the first and last
  times. Never a key, a value that was presented, search words or record contents.
- **Reading them.** `oap refused-tries [--since TIME]` lists the groups, with the counts of one group saved at different
  times added together.
- **A flood can't hide the rest.** Only `OAP_REFUSED_GROUPS_PER_MINUTE` (200) new groups are kept each minute; later
  tries that minute are added to one counted overflow group, so none is lost without a count. `/metrics` publishes
  `oap_refused_tries_total` and `oap_refused_overflow_total`.
- **If a try can't be saved**, the request is still refused, an error line "refused try not saved" is logged, and
  `oap_refused_not_saved_total` on `/metrics` rises; the entry is saved with the next batch that can be.
- **Adds only.** The platform's own account can add and read refused tries and can't change or remove one. The
  installation makes the protected role `oap_refused_remover`; `oap refused-remove` connects as it
  (`OAP_REFUSED_REMOVER_URL`) and removes tries older than `OAP_REFUSED_HOLD_DAYS`. The default, 0, is no end: nothing is
  ever removed until the client chooses a time.

## Database connections

The questions one request asks share one database connection. If a connection is lost, the platform takes a new one and
the person sees no error, as long as nothing would be repeated: a read, or a change that has not yet written anything.
A change that might be repeated is never run again by itself; the request answers 503 and says it isn't known whether the
change was saved, and the person checks before trying it again. A read that is not part of a transaction ends where it
begins, so a later request never uses an older view of the data; a read inside a transaction keeps that transaction's own
view, and a transaction that must keep its view and loses its connection answers 503 instead of pretending to. The count of
connections replaced is `oap_db_reconnects_total` in `/metrics`. Deciding whether a person's Dashboard tab shows costs the
same however many teams and labs they have: one pass over the platform's own settings and one conversation with its
database. LabLynx Core opens no connection to the platform's database.

Nothing outside the platform needs to open its database to check what it stores. A site administrator, in their own
signed-in session or with a site-scope key, reads the platform's storage facts at `GET /api/v2/oap/storage-facts`: the
schema and how many tables it holds, any column whose name suggests a password or an address, which settings are stored
sealed and that none of them keeps a plain value beside it, the triggers that protect the audit trail, how many queued jobs
share one key, how many people hold more than one identifier from one provider, whether the Host's key appears in any
stored key, and the newest application session's shape. With `?experiment=<id>` it also gives that experiment's UUID and
the UUID's version. It answers names, counts and yes or no, never a stored value, hash or secret, and it changes nothing.
Anyone else, an application acting for a person, and the Host's key are refused.

## The API reference

LabLynx OAP gives its own API reference as a Swagger page, at `/api/v2/oap/api-docs` on the installation's address. Only a
signed-in person can open it. The page, Swagger UI and the description it reads are all served by LabLynx OAP itself:
nothing is loaded from outside, so it works on an installation with no outside connection.

Each route on the page says what it is for, who may call it, whether the installation write lock stops it, and what it
records (an access to records, or an audit entry). The page only reads: it makes no change and returns no record. The
product's "?" menu links to this address; it is the same page for every signed-in person.

Three routes serve it: the page (`/api/v2/oap/api-docs`), the description (`/api/v2/oap/api-docs/openapi.json`) and the
page's own files (`/api/v2/oap/api-docs/assets/{name}`, which include the Swagger UI license notice). A build check
(`tools/oap_api_reference.py --check`) fails if the routes the installation serves, the endpoint catalog and this
description ever disagree. Swagger UI is Apache-2.0 licensed and is listed in `docs/dependencies.json`.

## Secrets

Passwords and private keys can be set and never read back. The API answers an empty value and whether one
is stored, and no screen shows one.

---

Copyright © 2026 LabLynx, Inc. Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). https://creativecommons.org/licenses/by/4.0/
