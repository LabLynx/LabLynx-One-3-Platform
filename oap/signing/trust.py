# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""When a timestamp may be called trusted (#103 R100 (1), (2), (3)).

A timestamp is called trusted only when its token verifies against the site's approved certificate (ts_cert): the
token is over the stored hash and signed by that authority. With no certificate, or one the token doesn't verify
against, the label is "not verified". The label is worked out when it is read from the stored token; nothing stored
is ever changed, so a timestamp made before this rule reads as the same bytes and gets the same honest label.
The site rule ts_require_trusted (off by default) refuses a new timestamp while no certificate is set.
"""
from ..people import config as C
from . import tsa

TRUSTED = "trusted"
NOT_VERIFIED = "not verified"
NO_CERT = "not verified: the site has no approved timestamp certificate (ts_cert)"
REQUIRE = "ts_require_trusted"
REFUSAL = ("This site requires trusted timestamps, and no approved timestamp certificate (ts_cert) is set: "
           "no new timestamp is accepted.")


def required(tx):
    return str(C.value(tx, REQUIRE, "0") or "0").strip() in ("1", "true", "on")


def label(token, digest, ca_pem):
    """TRUSTED only when the token verifies against ca_pem for this hash; otherwise a label that says why not."""
    if not (ca_pem or "").strip():
        return NO_CERT
    try:
        tsa.check(bytes(token), bytes(digest), ca_pem=ca_pem)
    except tsa.TSAError:
        return NOT_VERIFIED
    return TRUSTED


def record_label(tx, rid):
    """The label for a record's latest timestamp, against the site's certificate now."""
    row = tx.one("SELECT token, data_sha256 FROM oap.timestamps WHERE rid = :r ORDER BY id DESC LIMIT 1", r=rid)
    if row is None:
        return None
    return label(row["token"], row["data_sha256"], (C.value(tx, "ts_cert") or "").strip())
