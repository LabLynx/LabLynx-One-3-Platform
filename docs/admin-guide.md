<!-- SPDX-License-Identifier: AGPL-3.0-only -->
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
people and teams it has. If it is not healthy, the health checks say which part failed and why.

**Site settings.** Messages, how many revisions of an entry or item are kept, and whether a team's entries
and items may be purged. **Save settings** sends only what you changed, and each
change goes in the audit log. Other settings can be changed through the API.

**Mail.** The mail server, the From address, the subject prefix, and whether a person's notifications are
grouped into one email. A password can be set, replaced or cleared, and it can never be read back. **Send
test email** reports success, or the mail server's own error, so save your changes first. Onboarding emails
and the email domain are left out because the platform does not act on them. Onboarding text a team sets
for itself is the team's.

**API keys.** Every live key on the installation, whoever owns it, with its owner, team, creation date and
last use. **Revoke** stops a key at once. **Add key** makes a key of your own. A new key is shown once and
never again, so copy it before you close the panel.

**People.** List and find people, add them, and change them. **Archive** stops a person signing in and
deletes nothing, and **Restore** brings them back. **Teams** opens a person's memberships: add one, make the
person an administrator of that team or a plain member, archive or restore the membership, or remove it.
People change their own first and last name only when the site setting `allow_users_change_identity` is 1.
It is 0 unless set, and it is set on **Security**. A site administrator can always change a name, and an
email address is only ever a site administrator's to change. Signing in never changes either.

**Teams.** List and find teams, add and rename them, and choose whether they are visible. **Archive**
archives a team's entries, items and memberships and hides it, and **Restore** puts back exactly what the
archive changed. Both ask you to type the team's name. **Delete** removes a team for good, and the platform
refuses while the team has people, entries or items.

**Sign-in providers.** Add, change and remove identity providers. The platform refuses to disable or remove
the only enabled one, and to remove one that people already sign in through. Disable that one instead. A
sign-in address and certificate cannot be read back, so leave them empty when editing to keep them. Under
**New people**, the screen holds the two settings that decide what happens when someone with no account signs
in, and says that such an account is minimal: one team, no admin, no site rights (see *A person with no account
who signs in*). Other sign-in settings are left out, because the platform signs in from these provider records
and the server's own key files.

**Security.** Two settings under the heading Compatibility API, because they govern that API's inventory
routes. When one is on, only a person with the matching right may change those records. Under
**Permissions**, six more:

* Five settings, one for each access an entry or item can be given: anyone with the link
  (`allow_permission_full`), every signed-in person (`allow_permission_organization`), the members of the
  team (`allow_permission_team`), the owner and team administrators (`allow_permission_user`), and the owner
  only (`allow_permission_useronly`). Each is on unless set to 0. With one off, the platform refuses to give
  that access to an entry or item, whether it is being created or changed. A record that already has it
  keeps it.
* **People may change their own name and email address** (`allow_users_change_identity`). Off, a person
  cannot change their own first name, last name or email address, and a site administrator still can. It is
  off unless set (see *People*).

People sign in through identity providers, so password, lockout and two-factor rules are the provider's and
are not here.

**File storage.** How much is stored, whether the file store is healthy, and the largest upload, in bytes. A
change to the limit takes effect on the next upload, and the web server's own cap on a request still applies.
Empty or 0 means 100 MB. Where files are kept is set on the server, so this screen does not show it.

**Background jobs.** Read-only. The installation's facts and the export queue: every export, newest first, up
to the newest 50 with the total. A failed export shows its error. Scheduled work runs on the server's own
schedule and is not shown.

**Other server settings.** Timestamping: the authority's name, address, sign-in, password and certificate, and
the limit and balance. Above 0, the limit makes each timestamp count against the balance, and timestamping
stops when the balance reaches 0. The password can be set and cleared, and the screen shows only whether one
is stored. Revisions, announcements and the support address are on Site settings.

**Applications.** What runs on this server. The **Address** column shows where each application answers, which is set
on the server and never here. An application at the platform's own address says so, because it can do whatever the
person opening it can. Choose a sealed package and press **Upload**. LabLynx OAP reads its
manifest and refuses, in plain words, a package that asks for anything beyond API access. Each package has a row
that shows what it asks for. **Approve** states what you are approving; **Install** or **Update** then asks LabLynx
OAP Host to do the work, and the row changes by itself as the Host reports back. If the Host refuses a package, a
step fails, or an update is undone, the reason appears in the row and under *What LabLynx OAP Host last did*.
**Remove** stops an application and names what was left behind. A package of kind platform has **Update LabLynx
OAP** instead. Going back to an older version is not on this screen, because an API key alone must never be able
to do it. The row of an older package shows the two versions and says it is done on the server; the LabLynx OAP Host
guide (`host-guide.md`) gives the commands. Nothing on this screen runs until the Host is installed on the server.

**Audit log.** Every change, newest first. Filter by category and date. **Verify the log** recomputes the
log's hash chain and says either that it has not been altered or which entry is the first bad one.

## When the installation is read-only

Every control that would change something stays on the screen, turned off, and says why. The program does
not turn read-only off. A site administrator does that through the API, with
`PATCH /api/v2/oap/write-policy`.

## Secrets

Passwords and private keys can be set and never read back. The API answers an empty value and whether one
is stored, and no screen shows one.
