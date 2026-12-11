# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Every connection the platform makes to something outside itself, and the rule for each (#103 R110).

R110 (1): a connection that can carry health information, other than the database connections of R99 (1), is declared,
encrypted and checked (the client verifies the server's certificate and name). The declared ones are CONNECTIONS below:
email, file storage, the timestamp authority, the sign-in provider's metadata source and the outside audit copy.
R110 (2): on a release installation a connection that cannot meet that is refused, unless it is a listed exception with
its own written rule, its own proof by test and John's approval (oap/connection_exceptions.json, empty as shipped; an
entry missing any of the four is not an exception). An exception never covers a database connection.
R110 (3): nothing here touches the database rule of R99 (1); the database is listed for completeness and takes no
exception.
R110 (4): the list with each status is kept with the release as docs/outside-connections.md, made from this file by
tools/outside_connections.py; a test fails when the file differs from what the code says or when a module that opens
a network connection is not in the list.

A release installation is the one handover.is_release says (a release image, or a named setup record). The process
settings are given once, by configure(), when the application or a command starts.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
EXCEPTIONS_FILE = os.path.join(HERE, "connection_exceptions.json")
_release = False

# id, what it is, the code that opens it, how it is checked on a release installation.
CONNECTIONS = (
    {"id": "database", "name": "Database", "modules": ("oap/db/__init__.py",),
     "rule": "R99 (1): encrypted, certificate and name checked, no exception.", "exception_allowed": False},
    {"id": "email", "name": "Email (SMTP)", "modules": ("oap/mail.py",),
     "rule": "Implicit TLS or STARTTLS, with the server's certificate and name checked.", "exception_allowed": True},
    {"id": "file-storage", "name": "File storage (S3 compatible)", "modules": ("oap/files/s3.py",),
     "rule": "https only, with the server's certificate and name checked.", "exception_allowed": True},
    {"id": "timestamp-authority", "name": "Timestamp authority", "modules": ("oap/signing/tsa.py",),
     "rule": "https only; the address is also checked against the server's own network (oap/outbound.py).",
     "exception_allowed": True},
    {"id": "sign-in-metadata", "name": "Sign-in provider metadata source", "modules": ("oap/people/idp_refresh.py",),
     "rule": "https only; the address is also checked against the server's own network (oap/outbound.py).",
     "exception_allowed": True},
    {"id": "outside-audit-copy", "name": "Outside audit copy (S3 compatible storage, or lablynxone-api's audit-copy "
     "service for a hosted installation)", "modules": ("oap/audit/outside.py",),
     "rule": "https only, certificate and name always checked; no redirect followed.", "exception_allowed": True},
    {"id": "grant-code-sender", "name": "Access grant codes by another way the customer names",
     "modules": ("oap/auth/grants.py",),
     "rule": "No connection of its own: runs the customer's program (OAP_GRANT_CODE_SENDER) with the message on its input; "
             "what that program connects to is the customer's own, and a failure is shown and recorded.",
     "exception_allowed": False},
    {"id": "address-check", "name": "Checked outbound requests (shared code)", "modules": ("oap/outbound.py",),
     "rule": "Carries the requests of the two lines above it; refuses the server's own network.",
     "exception_allowed": False},
)
BY_ID = {c["id"]: c for c in CONNECTIONS}


class ConnectionRefused(Exception):
    """A connection that does not meet R110 on a release installation; the words name the connection, never a value."""


def configure(cfg):
    """Set once from the process settings, when the application or a command starts."""
    global _release
    from .people import handover
    _release = bool(handover.is_release(cfg))
    return _release


def is_release(cfg=None):
    if cfg is not None:
        from .people import handover
        return bool(handover.is_release(cfg))
    return _release


def exceptions():
    """The listed exceptions that are complete: a connection that can have one, a written rule, a proof (a test) and
    an approval with a name and a date. An incomplete entry, or one for the database, is not an exception."""
    try:
        with open(EXCEPTIONS_FILE, encoding="utf-8") as fh:
            rows = json.load(fh).get("exceptions") or []
    except (OSError, ValueError):
        return []
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        c = BY_ID.get(r.get("connection"))
        if c is None or not c["exception_allowed"]:
            continue
        if all(str(r.get(k) or "").strip() for k in ("rule", "proof", "approved_by", "approved_on")):
            out.append(r)
    return out


def has_exception(conn_id):
    return any(r["connection"] == conn_id for r in exceptions())


def require(conn_id, ok, why, release=None):
    """On a release installation, refuse unless ok (encrypted and checked) or the connection has a listed exception."""
    if not (_release if release is None else release):
        return
    if ok or has_exception(conn_id):
        return
    raise ConnectionRefused("%s: %s This release installation refuses it (#103 R110); only a listed exception with its "
                            "own rule, proof and approval allows it." % (BY_ID[conn_id]["name"], why))


def listing():
    """The kept list, as text (docs/outside-connections.md)."""
    lines = ["<!-- SPDX-License-Identifier: AGPL-3.0-only -->", "<!-- Copyright (c) 2026 LabLynx, Inc. -->",
             "# Outside connections of LabLynx OAP", "",
             "Made from `oap/connections.py` by `tools/outside_connections.py`; a test fails when this file differs "
             "from the code (#103 R110 (4)).", "",
             "| Connection | Code | On a release installation | Exceptions |", "|---|---|---|---|"]
    ex = exceptions()
    for c in CONNECTIONS:
        n = sum(1 for r in ex if r["connection"] == c["id"])
        status = "none allowed" if not c["exception_allowed"] else ("%d listed" % n if n else "none listed")
        lines.append("| %s | %s | %s | %s |" % (c["name"], ", ".join("`%s`" % m for m in c["modules"]), c["rule"], status))
    lines += ["", "A connection that cannot meet its rule is allowed only as a listed exception with its own written "
              "rule, its own proof by test and John's approval (`oap/connection_exceptions.json`). None is listed "
              "at release unless the table says so. The database takes no exception.", ""]
    return "\n".join(lines)
