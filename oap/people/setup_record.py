# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An installation's setup record, and what the sign-in provider routes take from it (#103 R93 (2), (3); R95 (2), (7)).

The setup record is a JSON file on the server, named by the process setting OAP_SETUP_RECORD_FILE. No application, Host
key or API route can change it; the platform only reads it. A release installation always has one (R93 (2)); an
installation without one (a demonstration or a test) is answered as 'unknown' and keeps its present rules.

    {"installation": "...", "providers": [{"entityid": "...", "mfa_values": [{"value": "...", "meaning": "..."}],
                                           "mfa_confirmation": "<where the provider's written confirmation is kept>"}]}

R95 (7): a site administrator's read shows, for each provider, whether its multi-factor values are listed, not listed
or unknown, and never the confirmation itself.

R93 (3), AFTER SETUP: on an installation with a setup record, a provider is turned on, or a change to its certificate,
address or identifier is used, only if the same request carries a check for those exact values:

    "check": {"way": "signed_metadata" | "fingerprint", "confirmed_by": "<email>", "confirmed_at": "<ISO time>",
              "fingerprint": "<SHA-256 of the certificate that will be used>", "certificate_route": "<for signed_metadata>"}

(a) signed_metadata: a different person from the one making the change recorded the customer's certificate and the
route it came by. (b) fingerprint: a different person from the one making the change confirmed the certificate's
fingerprint. The provider's multi-factor values must already be listed. A check that is missing, wrong, older than
CHECK_MAX_AGE or for other values refuses the whole request, and the current values stay in use. The check is audited.
"""
import datetime as dt
import hashlib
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


def _provider(record, entityid):
    for pr in record.get("providers") or []:
        if isinstance(pr, dict) and pr.get("entityid") == entityid:
            return pr
    return None


def mfa_state(record, entityid):
    """'listed', 'not_listed' or 'unknown' (R95 (7))."""
    if record is None:
        return "unknown"
    pr = _provider(record, entityid)
    values = (pr or {}).get("mfa_values")
    return "listed" if isinstance(values, list) and any(isinstance(v, dict) and v.get("value") for v in values) \
        else "not_listed"


def _fp(pem):
    return hashlib.sha256("".join(str(pem).split()).encode()).hexdigest()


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
