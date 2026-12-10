# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The setup record's contents and the handover check (#103 R93 (2), (4), (5), (5a); R95 (4); R97 (5); R116 (2)).

Two kinds of check, so a failure always names WHICH check failed and never shows a value:

  record_problems(record, settings)   offline, no database: is the record complete, does it hold no secret, are the
                                      people distinct. start_check() runs it before anything starts (R93 (5)) and refuses
                                      the start (HandoverRefused) when the installation is a release one.
  database_problems(tx, record)       the same installation's database against the record: the first administrator, the
                                      one provider, each approver's test code received, a test sign-in made through
                                      each enabled provider, no built-in value. Multi-factor values are never required
                                      (#103 R95 v41, D.4712).
  handover_check(pool, cfg)           both, for `oap handover-check`: a release installation is handed over only when
                                      the list of problems is empty. The check changes nothing.

A RELEASE INSTALLATION is one whose image holds the word "release" in oap/release_flag.txt (tools/release/image_context.py
writes it when it stages a release context, and it is never read from an environment setting, so nothing a server sets can turn the rule off), or one that names a setup
record. A release installation with no record, or a record that fails, does not start.

THE RECORD (a JSON file, OAP_SETUP_RECORD_FILE; it holds no password and no private key):

  installation, client_name, addresses {one, oap}, app_address, dns_by ("LimStudio")
  setup_by                      who ran the setup; never the only person to check it
  asked_by, approved_by         who asked for and approved the provider and first-administrator choice
  checked_by, checked_at        who compared the record with the customer's confirmation (a different person from setup_by)
  customer_contact {name, email, contact, confirmed_at, confirmed: ["provider", "first_admin"]}
                                the customer's named contact, with contact details already on file, confirming both choices
  contact_told [..]             what the contact was told (R93 (2))
  told_email_rules {told: true, told_by, told_at}   the customer was told the two email-address rules (never reuse a
                                person's address for someone else; turn off the account when the person leaves; #103 C37)
  provider {entityid, check {way, confirmed_by, confirmed_at, fingerprint[, certificate_route]}}
                                the one provider turned on and how it was checked (R93 (3))
  providers [{entityid, mfa_values, mfa_confirmation}]              optional notes; nothing requires them (R95 v41)
  first_admin {email, identity_confirmed_by, identity_confirmed_at}  (R93 (4))
  approval_default {admin_validate: true|false}                     (R93 (4a))
  access {requesters, approvers}                                    (R114 (8), people() in auth/grants.py)
  emergency_process {name, owner, date, uses_grants: true}          (R97 (5))
  first_records {oap: {fingerprint}, stack: {fingerprint}, approved_by, approved_at}
                                the exact manifest fingerprints of LabLynx OAP's release record and 3's stack record, approved
                                by the person who checks the record, never the operator (R93 (12)); kept here until the start
                                adds them to the audit log once (first_records_audit)
  test_sign_ins [{entityid, with_proof {account, at, result: "signed_in", value}}]
                                the test sign-in made at handover through each enabled provider; value is the class the
                                provider reported, as a note (R95 (4) v41). A without_proof entry may stay; it is not read.
"""
import datetime as dt
import os
import re

from . import setup_record as SR

RELEASE_FLAG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "release_flag.txt")
BUILTIN_PROVIDER_IDS = ("urn:lablynx:demo", "https://idp.example.com/", "http://localhost")
BUILTIN_ADMIN_EMAILS = ("admin@example.com", "admin@localhost", "host@oap-service.invalid", "demo@lablynx.com")
_SECRET_KEYS = re.compile(r"(passw|secret|private|api_?key|token)", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class HandoverRefused(Exception):
    """The installation can't start, or can't be handed over; the words name each failed check and show no value."""


def is_release(cfg):
    """True on a release image (the flag file says release) or when a setup record is named."""
    try:
        with open(RELEASE_FLAG, encoding="utf-8") as fh:
            flagged = [x.strip() for x in fh if x.strip() and not x.startswith("#")][-1:] == ["release"]
    except OSError:
        flagged = False
    return flagged or bool(((getattr(cfg, "extra", None) or {}).get("OAP_SETUP_RECORD_FILE") or "").strip())


def _s(x):
    return str(x or "").strip()


def _e(x):
    return _s(x).lower()


def _blank(rec, *path):
    cur = rec
    for p in path:
        cur = cur.get(p) if isinstance(cur, dict) else None
    return cur is None or (isinstance(cur, (str, list, dict)) and not cur)


def _time(x):
    try:
        t = dt.datetime.fromisoformat(_s(x).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _walk(node, prefix=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield prefix + str(k), v
            yield from _walk(v, prefix + str(k) + ".")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, prefix + "%d." % i)


def record_problems(record, now=None):
    """Offline checks of the record itself. Returns a list of (check, words); [] means complete. No value is shown."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    if not isinstance(record, dict):
        return [("record", "The setup record is missing or isn't an object.")]

    def need(check, words, *path):
        if _blank(record, *path):
            out.append((check, words))
            return False
        return True

    need("installation", "The record doesn't name this installation.", "installation")
    need("addresses", "The record doesn't give this installation's LabLynx.One address.", "addresses", "one")
    need("addresses", "The record doesn't give LabLynx OAP's own separate address.", "addresses", "oap")
    if _s((record.get("addresses") or {}).get("one")) and _s((record.get("addresses") or {}).get("one")) == _s(
            (record.get("addresses") or {}).get("oap")):
        out.append(("addresses", "LabLynx.One and LabLynx OAP must have separate addresses."))
    need("client_name", "The record doesn't give the client name used in the addresses of LabLynx's applications.", "client_name")
    need("app_address", "The record doesn't give the application's own address.", "app_address")
    if _e(record.get("dns_by")) != "limstudio":
        out.append(("dns_by", "The record doesn't say that LimStudio makes that address's DNS record."))
    for f, label in (("setup_by", "who did the setup"), ("asked_by", "who asked for the choice"),
                     ("approved_by", "who approved the choice"), ("checked_by", "who checked the record")):
        need(f, "The record doesn't name %s." % label, f)
    if not _time(record.get("checked_at")):
        out.append(("checked_at", "The record doesn't say when it was checked."))
    elif _time(record.get("checked_at")) > now + dt.timedelta(minutes=5):
        out.append(("checked_at", "The record's check is dated in the future."))
    if _e(record.get("setup_by")) and _e(record.get("setup_by")) == _e(record.get("checked_by")):
        out.append(("checked_by", "Whoever did the setup can't be the only person to check it."))
    # the customer's named contact confirms both choices (R93 (2))
    cc = record.get("customer_contact")
    if not isinstance(cc, dict) or not all(_s(cc.get(k)) for k in ("name", "email", "contact")) or not _time(
            (cc or {}).get("confirmed_at")):
        out.append(("customer_contact", "The record doesn't show the customer's named contact, with contact details on "
                                         "file, confirming the choices."))
    elif not {"provider", "first_admin"} <= set(cc.get("confirmed") or []):
        out.append(("customer_contact", "The customer's contact hasn't confirmed both the provider and the first administrator."))
    need("contact_told", "The record doesn't say what the customer's contact was told.", "contact_told")
    # the two email-address rules (C37)
    t = record.get("told_email_rules")
    if not (isinstance(t, dict) and t.get("told") is True and _s(t.get("told_by")) and _time(t.get("told_at"))):
        out.append(("told_email_rules", "The record doesn't show that the customer was told the two email-address rules "
                                         "(never reuse a person's address for someone else; turn off the account when the "
                                         "person leaves)."))
    # the provider and how it was checked (R93 (2), (3))
    pr = record.get("provider")
    if not isinstance(pr, dict) or not _s(pr.get("entityid")):
        out.append(("provider", "The record doesn't name the customer's provider and its exact identifier."))
    else:
        if any(pr["entityid"].startswith(b) or pr["entityid"] == b for b in BUILTIN_PROVIDER_IDS):
            out.append(("provider", "The record names a built-in provider."))
        ck = pr.get("check")
        if not isinstance(ck, dict) or ck.get("way") not in SR.WAYS or not _s(ck.get("confirmed_by")) or not _time(
                ck.get("confirmed_at")) or not _s(ck.get("fingerprint")):
            out.append(("provider_check", "The record doesn't show how the provider was checked (a signed metadata file, or a "
                                          "fingerprint confirmed by a second person) and by whom."))
        else:
            if _e(ck["confirmed_by"]) == _e(record.get("setup_by")):
                out.append(("provider_check", "The person who confirmed the provider can't be the person who did the setup."))
            if ck["way"] == "signed_metadata" and not _s(ck.get("certificate_route")):
                out.append(("provider_check", "The record doesn't say by what route the customer's certificate came."))
    fa = record.get("first_admin")
    if not isinstance(fa, dict) or not _EMAIL.match(_s(fa.get("email"))):
        out.append(("first_admin", "The record doesn't name the first administrator."))
    else:
        if _e(fa["email"]) in BUILTIN_ADMIN_EMAILS:
            out.append(("first_admin", "The record names a built-in first administrator."))
        if not _s(fa.get("identity_confirmed_by")) or not _time(fa.get("identity_confirmed_at")):
            out.append(("first_admin", "The record doesn't show the customer confirming the first administrator's identity "
                                       "and right to be the administrator."))
    ad = record.get("approval_default")
    if not isinstance(ad, dict) or not isinstance(ad.get("admin_validate"), bool):
        out.append(("approval_default", "The record doesn't say whether new accounts start waiting for approval."))
    # who may ask for access and who approves it (R92 (3), R114 (8))
    try:
        from ..auth import grants
        grants.people(record)
    except Exception as ex:  # noqa: BLE001 - the reason names the rule, never a value
        out.append(("access", getattr(ex, "message", None) or "The record's requesters and approvers can't be used."))
    problems_first = first_records_problems(record)
    out.extend(problems_first)
    ep = record.get("emergency_process")
    if not (isinstance(ep, dict) and all(_s(ep.get(k)) for k in ("name", "owner")) and _time(ep.get("date"))
            and ep.get("uses_grants") is True):
        out.append(("emergency_process", "The record doesn't hold the customer's emergency process (name, owner, date, and "
                                         "that it uses access grants) (R97 (5))."))
    for path, v in _walk(record):
        leaf = path.rsplit(".", 1)[-1]
        if (_SECRET_KEYS.search(leaf) and not leaf.startswith("mfa_") and isinstance(v, str) and v
                and leaf not in ("mfa_confirmation",)) or (isinstance(v, str) and "-----BEGIN" in v):
            out.append(("no_secret", "The record holds something that looks like a password, key or token. It holds none."))
            break
    return out


_HEX64 = re.compile(r"^[0-9a-f]{64}$")
FIRST_RECORDS = ("oap", "stack")


def first_records_problems(record):
    """R93 (12): the setup record holds the exact manifest fingerprint of each first record (LabLynx OAP's release record and
    3's stack record) and the approval of both by the person who checks the setup record, never the one who did the setup.
    No fingerprint is shown in the words."""
    fr = (record or {}).get("first_records")
    if not isinstance(fr, dict):
        return [("first_records", "The record doesn't hold the approval of the first records' manifest fingerprints (R93 (12)).")]
    out = []
    for kind in FIRST_RECORDS:
        one = fr.get(kind)
        if not (isinstance(one, dict) and _HEX64.match(_e(one.get("fingerprint")))):
            out.append(("first_records", "The record lacks the exact manifest fingerprint of the first %s record." % kind))
    if len(out) == 0 and _e(fr["oap"]["fingerprint"]) == _e(fr["stack"]["fingerprint"]):
        out.append(("first_records", "The two first records can't have the same manifest fingerprint."))
    who = _e(fr.get("approved_by"))
    if not who or who != _e((record or {}).get("checked_by")):
        out.append(("first_records", "The first records must be approved by the person who checks the setup record "
                                     "(checked_by)."))
    elif who == _e((record or {}).get("setup_by")):
        out.append(("first_records", "The person who did the setup can't approve the first records."))
    if not _time(fr.get("approved_at")):
        out.append(("first_records", "The record doesn't say when the first records were approved."))
    return out


def first_records_audit(pool, record, actor=None):
    """R93 (12): the approval kept in the setup record is added to the audit log ONCE, as soon as the database can take it
    (the first start). Names both fingerprints, the approver and when. A second call adds nothing. Returns True when it
    wrote the entry."""
    from ..audit import writer as audit
    if first_records_problems(record):
        return False
    fr = record["first_records"]
    actor = actor or audit.Actor(kind="system")
    with pool.tx() as tx:
        tx.val("SELECT pg_advisory_xact_lock(:k)", k=0x6F617073 + 4)
        if tx.val("SELECT 1 FROM oap.audit_events WHERE category = 'setup.first_records_approved' LIMIT 1"):
            return False
        audit.write(tx, actor, "setup.first_records_approved", target="setup_record",
                    detail={"oap_fingerprint": _e(fr["oap"]["fingerprint"]), "stack_fingerprint": _e(fr["stack"]["fingerprint"]),
                            "approved_by": _s(fr.get("approved_by")), "approved_at": _s(fr.get("approved_at"))})
        return True


def first_records_match(record, kind, fingerprint):
    """True when a first record about to be installed (kind 'oap' or 'stack') is exactly the one the approval names."""
    one = ((record or {}).get("first_records") or {}).get(kind)
    return bool(isinstance(one, dict) and _HEX64.match(_e(fingerprint)) and _e(one.get("fingerprint")) == _e(fingerprint)
                and not first_records_problems(record))


def settings_problems(cfg):
    """R93 (5a): a release installation uses the safer session cookie form of R42 (the __Host- names, an https address,
    the path /)."""
    out = []
    if not getattr(cfg, "session_cookie_host_prefix", False):
        out.append(("session_cookie", "The safer session cookie form (OAP_SESSION_COOKIE_HOST_PREFIX) isn't set."))
    if not str(getattr(cfg, "base_url", "")).startswith("https://"):
        out.append(("session_cookie", "The safer session cookie form needs an https address."))
    if (getattr(cfg, "session_cookie_path", "") or getattr(cfg, "root_path", "") or "/") != "/":
        out.append(("session_cookie", "The safer session cookie form needs the cookie's path to be /."))
    return out


def builtin_setting_problems(cfg):
    """R93 (6): a built-in value is never accepted in a setting, on any start, first or later. Offline, no value shown."""
    out = []
    if _e(getattr(cfg, "first_admin_email", "")) in BUILTIN_ADMIN_EMAILS:
        out.append(("builtin", "A setting names a built-in first administrator (OAP_FIRST_ADMIN_EMAIL)."))
    url = _e(getattr(cfg, "idp_metadata_url", ""))
    if url and any(url.startswith(b.lower()) or ("//" + b.split("//")[-1].strip("/").lower()) in url
                   for b in BUILTIN_PROVIDER_IDS if b.startswith("http")):
        out.append(("builtin", "A setting names a built-in sign-in provider (OAP_IDP_METADATA_URL)."))
    return out


def _say(problems):
    return "; ".join("%s: %s" % (c, w) for c, w in problems)


def start_check(cfg):
    """R93 (5): before anything starts, with no database change. Raises HandoverRefused on a release installation
    whose record is missing, unreadable, incomplete or fails a check it can make here."""
    if not is_release(cfg):
        return None
    try:
        record = SR.load(cfg)
    except Exception:  # noqa: BLE001
        raise HandoverRefused("The installation's setup record can't be read, so it doesn't start.") from None
    if record is None:
        raise HandoverRefused("This is a release installation and it has no setup record (OAP_SETUP_RECORD_FILE), so it "
                              "doesn't start (#103 R93 (5)).")
    problems = record_problems(record) + settings_problems(cfg) + builtin_setting_problems(cfg) + old_import_problems(cfg)
    if problems:
        raise HandoverRefused("The setup record failed a check, so the installation doesn't start. " + _say(problems))
    return record


# ------------------------------------------------------------------------------------------------------ the database
def builtin_database_problems(tx):
    """R93 (6), (7): a built-in value is never accepted in the database either: a built-in sign-in provider that is set up
    (turned on or not: 'still set or still active') or a built-in site administrator. Reads only. A database that doesn't
    have the tables yet (a first start) has none."""
    if not tx.val("SELECT to_regclass('oap.idps') IS NOT NULL AND to_regclass('oap.users') IS NOT NULL"):
        return []
    out = []
    ids = tx.all("SELECT id, entityid, enabled FROM oap.idps")
    if any(any(r["entityid"].startswith(b) for b in BUILTIN_PROVIDER_IDS) for r in ids):
        out.append(("builtin", "A built-in sign-in provider is set up."))
    for a in tx.all("SELECT lower(email) AS email FROM oap.users WHERE is_sysadmin AND archived_at IS NULL "
                    "AND deleted_at IS NULL"):
        if a["email"] in BUILTIN_ADMIN_EMAILS:
            out.append(("builtin", "A built-in administrator account exists."))
            break
    return out


def later_start_check(pool, cfg):
    """R93 (6): at EVERY start of the API and the worker after setup (not only in `oap handover-check`), a built-in value in
    a setting, the record or the database is refused. The record is required but need not match later administrators or
    providers changed the normal way, and a provider that is unavailable never stops a restart: this reads the database
    only, never a provider. Reads only. Returns None on an installation that is not a release one."""
    if not is_release(cfg):
        return None
    problems = builtin_setting_problems(cfg)
    with pool.tx(readonly=True) as tx:
        problems += builtin_database_problems(tx)
    if problems:
        raise HandoverRefused("A built-in value is set or in use, so the installation doesn't start (#103 R93 (6)). "
                              + _say(problems))
    return True


def database_problems(tx, record):
    """The installation's database against its record (R93 (4), (6); R95 (4)). Reads only."""
    out = []
    fa = _e((record.get("first_admin") or {}).get("email"))
    want = _s((record.get("provider") or {}).get("entityid"))
    enabled = tx.all("SELECT id, entityid FROM oap.idps WHERE enabled ORDER BY id")
    if not enabled:
        out.append(("provider_on", "No sign-in provider is turned on."))
    for r in enabled:
        if r["entityid"] != want:
            out.append(("provider_on", "A provider other than the record's is turned on."))
            break
    if any(any(r["entityid"].startswith(b) for b in BUILTIN_PROVIDER_IDS) for r in enabled):
        out.append(("builtin", "A built-in provider is set up."))
    u = tx.one("SELECT id, is_sysadmin, validated, archived_at, deleted_at FROM oap.users WHERE lower(email) = :e", e=fa) if fa else None
    if u is None or not u["is_sysadmin"] or u["archived_at"] or u["deleted_at"]:
        out.append(("first_admin", "The first administrator named in the record isn't an active site administrator."))
    else:
        ids = tx.all("SELECT i.idp_id, p.entityid FROM oap.user_identities i JOIN oap.idps p ON p.id = i.idp_id "
                     "WHERE i.user_id = :u", u=u["id"])
        if not ids:
            out.append(("first_admin", "The first administrator hasn't signed in yet (the first sign-in must use the "
                                       "record's provider)."))
        elif any(i["entityid"] != want for i in ids):
            out.append(("first_admin", "The first administrator signed in through a provider other than the record's."))
    # R92 (2): at handover at least two people can sign in as site administrators, each has signed in, and at least one of
    # them has no end date
    from . import lastadmin
    active, permanent = lastadmin.counts(tx)
    signed = tx.val("SELECT count(*) FROM oap.users u WHERE u.is_sysadmin AND u.archived_at IS NULL AND u.deleted_at IS NULL "
                    "AND u.validated AND EXISTS (SELECT 1 FROM oap.user_identities i WHERE i.user_id = u.id)")
    if active < 2 or int(signed) < 2:
        out.append(("administrators", "Fewer than two people have signed in as active site administrators (R92 (2))."))
    elif permanent < 1:
        out.append(("administrators", "No active site administrator is without an end date (R92 (2))."))
    for a in tx.all("SELECT lower(email) AS email FROM oap.users WHERE is_sysadmin AND archived_at IS NULL AND deleted_at IS NULL"):
        if a["email"] in BUILTIN_ADMIN_EMAILS:
            out.append(("builtin", "A built-in administrator account exists."))
            break
    try:
        from ..auth import grants
        _req, approvers = grants.people(record)
    except Exception:  # noqa: BLE001 - already named by record_problems
        approvers = []
    # R114 (8) (b), R93 (2): each approver's test code reached the way the record now names for them (the same way and
    # contact), and was entered correctly. A changed way needs a new test. Each approver who lacks one is named.
    for ap in approvers:
        to = ap.get("code_to") if isinstance(ap.get("code_to"), dict) else {}
        got = tx.val("SELECT 1 FROM oap.audit_events WHERE category = 'access_grant.code_test' AND "
                     "detail->>'approver' = :a AND (detail->>'matched')::boolean AND "
                     "lower(detail->>'sent_to') = :to AND coalesce(detail->>'method', 'mail') = :m LIMIT 1",
                     a=_e(ap.get("email")), to=_e(to.get("address")), m=_s(to.get("method")) or "mail")
        if not got:
            out.append(("approver_test_code", "The test code for %s hasn't been received by the way the record names "
                                              "(`oap grant-test-code`)." % (_s(ap.get("name")) or _s(ap.get("email")))))
    fr = record.get("first_records") if isinstance(record.get("first_records"), dict) else {}
    done = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'setup.first_records_approved' ORDER BY id LIMIT 1")
    d = (done or {}).get("detail") or {}
    if not done or d.get("oap_fingerprint") != _e((fr.get("oap") or {}).get("fingerprint")) or d.get(
            "stack_fingerprint") != _e((fr.get("stack") or {}).get("fingerprint")):
        out.append(("first_records", "The approval of the first records' fingerprints isn't in the audit log, or differs "
                                     "from the record (R93 (12))."))
    ts = {s.get("entityid"): s for s in record.get("test_sign_ins") or [] if isinstance(s, dict)}
    for r in enabled:
        s = ts.get(r["entityid"])
        wp = (s or {}).get("with_proof") or {}
        if not s or wp.get("result") != "signed_in" or not _time(wp.get("at")):
            out.append(("test_sign_ins", "The record lacks the test sign-in made through an enabled provider (R95 (4))."))
            break
    return out


# ---------------------------------------------------------------------------------- restores and later updates (R93 (7))
INSTALLED_NEW = "installed_new_with"          # site_config: the version that made this installation new (migrate writes it)
OLD_LINES = re.compile(r"^(0\.2\.0|0\.3\.)")
OLD_WORDS = ("1.0.0 is installed new only. An update from 0.2.0 or 0.3.x to 1.0.0 is refused, and nothing was changed; "
             "make a new installation instead (#103 R93 (7)).")


def _schema(tx):
    for s in ("oap", "occ"):
        if tx.val("SELECT to_regclass(:r) IS NOT NULL", r="%s.site_config" % s) and tx.val(
                "SELECT to_regclass(:r) IS NOT NULL", r="%s.users" % s):
            return s
    return None


def old_line_problems(tx, from_version=None):
    """R93 (7): 1.0.0 is installed new only. An installation in use that was not made new by this line, or that is said to
    come from 0.2.0 or 0.3.x, can't be updated to it. An empty database (a first install) is let through. Reads only."""
    if from_version is not None and OLD_LINES.match(_s(from_version)):
        return [("update_from", OLD_WORDS)]
    s = _schema(tx)
    if s is None:
        return []
    if s == "oap":
        used = tx.val("SELECT 1 FROM oap.users WHERE lower(email) <> :h LIMIT 1", h="host@oap-service.invalid")
    else:
        used = tx.val("SELECT 1 FROM occ.users WHERE lower(email) <> :h LIMIT 1", h="host@oap-service.invalid")
    if not used:
        return []
    if s == "oap":
        mark = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=INSTALLED_NEW)
    else:
        mark = tx.val("SELECT value FROM occ.site_config WHERE name = :n", n=INSTALLED_NEW)
    if not mark or OLD_LINES.match(_s(mark)):
        return [("update_from", OLD_WORDS)]
    return []


# #137 R21, R23 and A22: LabLynx OAP 1.0.0 has no import from the earlier product. Its code, the settings it read and the
# database drivers it used are retired. One of them found on a release installation is a planted import: it doesn't
# start, update or restore until it is removed. The names are the retired ones exactly; no value is ever shown.
OLD_IMPORT_PREFIX = "OAP_SOURCE_"                  # OAP_SOURCE_DB_ENV, _UPLOADS_DIR, _FILES_SOCKET, _API_BASE, ...
OLD_IMPORT_MODULES = ("oap.sync",)
OLD_IMPORT_DRIVERS = ("py" "my" "sql", "My" "SQLdb", "maria" "db", "my" "sql.connector")


def _importable(name):
    import importlib.util
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def old_import_problems(cfg, tx=None, environ=None):
    """(check, words) for every trace of the retired import: a setting it read (in the settings file or the process's
    environment), its code, a database driver it used, and, with tx, its switch still on in the database. Reads only."""
    out = []
    env = os.environ if environ is None else environ
    named = sorted({k for k in list((getattr(cfg, "extra", None) or {})) + list(env) if k.startswith(OLD_IMPORT_PREFIX)})
    if named:
        out.append(("old_import", "A setting of the retired import is set (%s). Remove it." % ", ".join(named)))
    if any(_importable(m) for m in OLD_IMPORT_MODULES):
        out.append(("old_import", "The retired import's code is installed."))
    found = [d for d in OLD_IMPORT_DRIVERS if _importable(d)]
    if found:
        out.append(("old_import", "A database driver the retired import used is installed (%s)." % ", ".join(found)))
    if tx is not None and tx.val("SELECT to_regclass('oap.sync_settings') IS NOT NULL"):
        if tx.val("SELECT 1 FROM oap.sync_settings WHERE enabled OR direction <> 'off' LIMIT 1"):
            out.append(("old_import", "The retired import is still switched on in the database."))
    return out


def never_used_problems(tx, record):
    """The record's first administrator account, when it exists and is an active site administrator, has signed in (an
    account that was never used is a value that was set and never proved). Reads only."""
    fa = _e(((record or {}).get("first_admin") or {}).get("email"))
    if not fa or _schema(tx) != "oap":
        return []
    u = tx.one("SELECT id, is_sysadmin, archived_at, deleted_at FROM oap.users WHERE lower(email) = :e", e=fa)
    if u and u["is_sysadmin"] and not u["archived_at"] and not u["deleted_at"] and not tx.val(
            "SELECT 1 FROM oap.user_identities WHERE user_id = :u LIMIT 1", u=u["id"]):
        return [("first_admin", "A first administrator account was set and has never been used.")]
    return []


def restore_or_update_problems(pool, cfg, update=False, from_version=None):
    """`oap restore-check` and `oap update-check` (#103 R93 (7)): before a restore or an update changes anything, (5) is
    checked against the settings, the record, every provider and every account, and whether each account has signed in.
    Refused (a non-empty list, each check named, no value shown) if the record is missing, unreadable or fails, or if a
    built-in value is still set or still active, including a first administrator account that was never used. An
    update also refuses an installation that is not new to this line (0.2.0, 0.3.x). Reads only."""
    try:
        record = SR.load(cfg)
    except Exception:  # noqa: BLE001
        return [("record", "The installation's setup record can't be read.")]
    if record is None:
        return [("record", "This installation has no setup record, so it can't be restored or updated (#103 R93 (7)).")]
    out = record_problems(record) + settings_problems(cfg) + builtin_setting_problems(cfg)
    with pool.tx(readonly=True) as tx:
        if update:
            out += old_line_problems(tx, from_version)
        out += builtin_database_problems(tx)
        out += never_used_problems(tx, record)
        out += old_import_problems(cfg, tx)
    return out


def handover_check(pool, cfg):
    """`oap handover-check`: returns the list of (check, words). An installation is handed over only when it is empty."""
    try:
        record = SR.load(cfg)
    except Exception:  # noqa: BLE001
        return [("record", "The installation's setup record can't be read.")]
    if record is None:
        return [("record", "This installation has no setup record.")]
    out = record_problems(record) + settings_problems(cfg)
    with pool.tx(readonly=True) as tx:
        out += database_problems(tx, record)
        out += old_import_problems(cfg, tx)
    return out


# ------------------------------------------------------------------------- what Overview shows (#110 R26, D.4810)
BUILTIN_WORDS = ("This installation uses a built-in sign-in provider or administrator. It can't be updated or marked "
                 "validated, and it can't be repaired in place: a new installation is needed.")


def setup_state(pool, cfg, now=None):
    """#110 R26: whether this installation's setup is complete, for the administrators' health answer (Overview and Sign-in
    providers show it). Reads only; nothing here changes, skips or approves the record. It shows who checked the record and
    when, and the words of each missing check; never a secret and never a value from the record other than those two.
    A built-in value (R93 (6), (7)) is said plainly and is never cleared by anything a person does on a screen."""
    builtin = list(builtin_setting_problems(cfg))
    try:
        with pool.tx(readonly=True) as tx:
            builtin += builtin_database_problems(tx)
    except Exception:  # noqa: BLE001 - an unreadable database is said as unknown below
        return {"state": "unknown", "complete": False, "missing": ["The installation's database can't be read."],
                "builtin": bool(builtin), "builtin_words": BUILTIN_WORDS if builtin else None}
    out = {"release": bool(is_release(cfg)), "builtin": bool(builtin), "builtin_words": BUILTIN_WORDS if builtin else None,
           "checked_at": None, "checked_by": None}
    try:
        record = SR.load(cfg)
    except Exception:  # noqa: BLE001
        return dict(out, state="unreadable", complete=False, missing=["The installation's setup record can't be read."])
    if record is None:
        return dict(out, state="none", complete=False, missing=["This installation has no setup record."])
    problems = record_problems(record, now) + settings_problems(cfg)
    with pool.tx(readonly=True) as tx:
        problems += database_problems(tx, record)
    seen, missing = set(), []
    for _check, words in problems + builtin:
        if words not in seen:
            seen.add(words)
            missing.append(words)
    out.update(checked_at=_s(record.get("checked_at")) or None, checked_by=_s(record.get("checked_by")) or None)
    complete = not missing and not builtin
    return dict(out, state="complete" if complete else "incomplete", complete=complete, missing=missing)
