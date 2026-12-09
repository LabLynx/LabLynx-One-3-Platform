# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An installation's setup record (its contents and the handover check are in handover.py), and what the sign-in provider routes take from it (#103 R93 (2), (3); R95 (2), (7)).

The setup record is a JSON file on the server, named by the process setting OAP_SETUP_RECORD_FILE. No application, Host
key or API route can change it; the platform only reads it. A release installation always has one (R93 (2)); an
installation without one (a demonstration or a test) is answered as 'unknown' and keeps its present rules.

    {"installation": "...", "providers": [{"entityid": "...", "mfa_values": [{"value": "...", "meaning": "..."}],
                                           "mfa_confirmation": "<where the provider's written confirmation is kept>"}]}

R95 (7): a site administrator's read shows, for each provider, whether its multi-factor values are listed, not listed
or unknown, and never the confirmation itself.

R95 (6): after setup, `oap provider-mfa-values` adds a checked entry beside the record (oap.provider_mfa_entries,
auth/provider_mfa.py). with_entries() gives the record as the platform uses it: for each provider, the newest entry's
values and confirmation replace what the file lists, and a provider the file doesn't name is added. The file itself is
never changed. Every reader that decides on multi-factor values (the sign-in, the R93 (3) check, the R95 (7) read) reads
the record through with_entries().

R95 (1), (2): on an installation with a setup record, a sign-in counts only with one of the values listed for its own
provider (listed_values). The process setting saml_mfa_classes never counts there, and a value that is known not to mean
multi-factor (NOT_MFA) never counts, even if listed.

R93 (3), AFTER SETUP: on an installation with a setup record, a provider is turned on, or a change to its certificate,
address or identifier is used, only if the same request carries a check for those exact values:

    "check": {"way": "signed_metadata" | "fingerprint", "confirmed_by": "<email>", "confirmed_at": "<ISO time>",
              "fingerprint": "<SHA-256 of the DER of the certificate that will be used>", "certificate_route": "<for signed_metadata>"}

(a) signed_metadata: a different person from the one making the change recorded the customer's certificate and the
route it came by. (b) fingerprint: a different person from the one making the change confirmed the certificate's
fingerprint. The provider's multi-factor values must already be listed. A check that is missing, wrong, older than
CHECK_MAX_AGE or for other values refuses the whole request, and the current values stay in use. The check is audited.
"""
import datetime as dt
import json

from .. import errors

CHECK_MAX_AGE = dt.timedelta(days=30)
WAYS = ("signed_metadata", "fingerprint")


class Unreadable(Exception):
    pass


def load(settings):
    """The setup record, or None when this installation has none. A record that is named and can't be read refuses."""
    path = ((getattr(settings, "extra", None) or {}).get("OAP_SETUP_RECORD_FILE") or "").strip()
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        raise errors.OAPError(503, "The installation's setup record can't be read.")
    if not isinstance(rec, dict):
        raise errors.OAPError(503, "The installation's setup record can't be read.")
    return rec


# AuthnContextClassRef values that never mean more than one factor: a password, over any transport, an earlier session or
# nothing said. A provider that sends one of these without MFA (LabLynx OpenSocial sends PasswordProtectedTransport for a
# sign-in without it, task 1177) is never counted as proving multi-factor, whatever a list says (#103 R95 (1)).
NOT_MFA = frozenset((
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocolPassword",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:SecureRemotePassword",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PGP",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:SPKI",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:XMLDSig",
))


def with_entries(tx, record):
    """The setup record as the platform uses it: each provider's newest checked entry (R95 (6)) in place of what the
    file lists for it, and providers only an entry names added. None stays None. The file is never changed."""
    if record is None:
        return None
    rows = tx.all("SELECT DISTINCT ON (provider) id, provider, mfa_values, confirmation FROM oap.provider_mfa_entries "
                  "ORDER BY provider, id DESC")
    if not rows:
        return record
    out = dict(record)
    providers = [dict(pr) for pr in record.get("providers") or [] if isinstance(pr, dict)]
    for r in rows:
        pr = next((x for x in providers if x.get("entityid") == r["provider"]), None)
        if pr is None:
            pr = {"entityid": r["provider"]}
            providers.append(pr)
        pr["mfa_values"] = list(r["mfa_values"])
        pr["mfa_confirmation"] = r["confirmation"]
        pr["mfa_entry"] = r["id"]
    out["providers"] = providers
    return out


def listed_values(record, entityid):
    """The values that prove multi-factor for this provider (R95 (2), (6)): those listed, less any in NOT_MFA."""
    pr = _provider(record or {}, entityid)
    values = (pr or {}).get("mfa_values")
    if not isinstance(values, list):
        return ()
    return tuple(str(v["value"]) for v in values
                 if isinstance(v, dict) and v.get("value") and str(v["value"]) not in NOT_MFA)


def _provider(record, entityid):
    for pr in record.get("providers") or []:
        if isinstance(pr, dict) and pr.get("entityid") == entityid:
            return pr
    return None


def mfa_state(record, entityid):
    """'listed', 'not_listed' or 'unknown' (R95 (7))."""
    if record is None:
        return "unknown"
    return "listed" if listed_values(record, entityid) else "not_listed"


def _fp(cert):
    """A certificate's fingerprint in the platform's one form: the SHA-256 of its DER (idp_refresh.fingerprint, D.4601)."""
    from .idp_refresh import fingerprint
    return fingerprint(cert)


def require_check(record, p, body, entityid, certs_in_use, now=None, changer_email=""):
    """Refuse unless body carries a good check for these exact values (R93 (3)). Returns the check to audit."""
    now = now or dt.datetime.now(dt.timezone.utc)
    c = body.get("check")
    if not isinstance(c, dict):
        raise errors.forbidden("Turning on a sign-in provider, or changing its certificate, address or identifier, needs "
                               "a check of those exact values in the same request (#103 R93 (3)).")
    way = c.get("way")
    if way not in WAYS:
        raise errors.bad("Incorrect value for check.way: %s" % " or ".join(WAYS))
    by = str(c.get("confirmed_by") or "").strip().lower()
    if not by:
        raise errors.bad("Incorrect value for check.confirmed_by")
    if by == str(changer_email or "").strip().lower():
        raise errors.forbidden("The person who confirms the provider can't be the one making the change.")
    try:
        at = dt.datetime.fromisoformat(str(c.get("confirmed_at") or "").replace("Z", "+00:00"))
    except ValueError:
        raise errors.bad("Incorrect value for check.confirmed_at")
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    if at > now + dt.timedelta(minutes=5) or now - at > CHECK_MAX_AGE:
        raise errors.forbidden("The provider check is too old or in the future: check it again.")
    if way == "signed_metadata" and not str(c.get("certificate_route") or "").strip():
        raise errors.bad("Incorrect value for check.certificate_route: how the customer's certificate came")
    fp = str(c.get("fingerprint") or "").strip().lower().replace(":", "")
    if not certs_in_use or fp not in {_fp(x) for x in certs_in_use}:
        raise errors.forbidden("The provider check is for other values: its fingerprint is not the certificate that "
                               "would be used.")
    if mfa_state(record, entityid) != "listed":
        raise errors.forbidden("This provider's multi-factor values aren't listed in the setup record (#103 R95), so it "
                               "can't be turned on or changed.")
    return {"way": way, "confirmed_by": by, "confirmed_at": at.isoformat(), "fingerprint": fp}
