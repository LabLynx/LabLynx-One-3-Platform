# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""One-use request numbers (#103 R37).

A route that makes something takes one optional request number, the X-OAP-Request-Number header: a random UUID made
for that one create. A request without one works as before.

WHOSE IT IS. A number belongs to the person, and to the application if the request comes through one (u:<id>/a:<app>);
a new session, a new key for the same application or another team doesn't change that. With no person, it belongs to
the application (a:<app>), or to the key (k:<id>). The same number from anyone else is a separate number.

WHAT'S SAVED, in the same transaction as what the request makes: the number, a fingerprint of the whole request (its
route, team and content) and its result (the answer's status and the numbers of what was made, never record contents).
The fingerprint is HMAC-SHA256 under a key derived from the server's secret-sealing key, so nobody can guess the content
from it. A failed or refused create leaves neither the item nor its number.

A REPEAT. Every check runs first, as for a new request: the create itself runs inside a savepoint and is rolled back,
so sign-in, team, permission, read_only and every other rule answers exactly as it would. Only then is the number
looked at. A badly formed one is refused. A different route, team or content is refused and changes nothing; so is a
request whose fingerprint was made under another secret (it can't be compared). The same request makes nothing new
and returns the first result, but only if the person can still open what was made; otherwise the answer is the usual
one for an item that doesn't exist. Two at once: only one can make the item; the other waits WAIT_S seconds for it,
then gets its result, or 409 saying the first hasn't finished, which makes nothing.

Numbers and fingerprints are never in an answer or a log line.
"""
import hashlib
import hmac
import json
import uuid

from .. import errors
from ..audit import writer as audit

HEADER = "x-oap-request-number"
WAIT_S = 10
_DERIVE = b"LabLynx OAP request numbers, v1"


def owner_of(p):
    app = audit.application_of(p)
    if p.user_id and not p.job:
        return "u:%d" % p.user_id + ("/a:%s" % app if app else "")
    if app:
        return "a:%s" % app
    return "k:%d" % int(p.api_key_id or 0)


def _key(settings):
    """(derived key, its id), or None when the server has no secret-sealing key."""
    try:
        with open(settings.secret_key_file, "rb") as fh:
            secret = fh.read()
    except OSError:
        return None
    if len(secret) != 32:
        return None
    k = hmac.new(secret, _DERIVE, hashlib.sha256).digest()
    return k, hashlib.sha256(k).hexdigest()[:16]


def fingerprint(key, route, team_id, content):
    body = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    msg = b"\x00".join([route.encode("utf-8"), str(team_id).encode("ascii"), hashlib.sha256(body).digest()])
    return hmac.new(key, msg, hashlib.sha256).digest()


def _parse(text):
    try:
        return str(uuid.UUID(text.strip()))
    except (ValueError, AttributeError):
        return None


def run(tx, p, settings, header_value, route, team_id, content, make, still_opens):
    """Make what the request makes, once per number. make() does the whole create (every check included) and returns
    the result dict {status, kind, id}; still_opens(result) says whether the person can still open what it made.
    Returns (result, repeated)."""
    if header_value is None:
        return make(), False
    # Every check first, as for a new request: run the create, then undo it.
    tx.run("SAVEPOINT request_number_checks")
    queued = list(tx._audit) if tx._audit is not None else None
    try:
        make()
    except errors.OAPError as ex:
        tx.run("ROLLBACK TO SAVEPOINT request_number_checks")
        if queued is not None:
            tx._audit = queued
        # Sign-in, team, permission, read_only, locks and the rest (401, 403, 423, 429, 503) answer as for a new
        # request. A 400, 404 or 409 is what the first request's own item causes (a name already used, a file version
        # already replaced), so it doesn't stop a repeat: the comparison below still refuses any request that isn't
        # the same, and the first result is answered only while the person can still open it.
        if ex.status not in (400, 404, 409) or header_value is None or _parse(header_value) is None:
            raise
    except BaseException:
        tx.run("ROLLBACK TO SAVEPOINT request_number_checks")
        if queued is not None:
            tx._audit = queued
        raise
    else:
        tx.run("ROLLBACK TO SAVEPOINT request_number_checks")
        if queued is not None:
            tx._audit = queued
    number = _parse(header_value)
    if number is None:
        raise errors.bad("Incorrect value for X-OAP-Request-Number: a UUID")
    k = _key(settings)
    if k is None:
        raise errors.OAPError(503, "Request numbers can't be checked: the server's secret-sealing key is missing.")
    key, key_id = k
    owner = owner_of(p)
    fp = fingerprint(key, route, team_id, content)
    tx.run("SET LOCAL lock_timeout = '%ds'" % WAIT_S)
    try:
        claimed = tx.val("INSERT INTO oap.request_numbers (owner, number, route, team_id, fingerprint, key_id) "
                         "VALUES (:o, CAST(:n AS uuid), :r, :t, :f, :k) ON CONFLICT (owner, number) DO NOTHING RETURNING 1",
                         o=owner, n=number, r=route, t=team_id, f=fp, k=key_id)
    except Exception as ex:                                     # noqa: BLE001
        if "lock timeout" in str(ex).lower() or "55P03" in str(ex):
            raise errors.OAPError(409, "The first request with this request number hasn't finished. Nothing was made.")
        raise
    tx.run("SET LOCAL lock_timeout = 0")
    if claimed:
        result = make()
        tx.run("UPDATE oap.request_numbers SET result = CAST(:r AS jsonb) WHERE owner = :o AND number = CAST(:n AS uuid)",
               r=json.dumps(result), o=owner, n=number)
        return result, False
    row = tx.one("SELECT route, team_id, fingerprint, key_id, result FROM oap.request_numbers "
                 "WHERE owner = :o AND number = CAST(:n AS uuid)", o=owner, n=number)
    if row["key_id"] != key_id:
        raise errors.OAPError(409, "This request number was saved under another server secret, so the request can't be "
                                   "compared. Nothing was made.")
    if row["route"] != route or row["team_id"] != team_id or not hmac.compare_digest(bytes(row["fingerprint"]), fp):
        raise errors.OAPError(409, "This request number was used for a different request. Nothing was made.")
    result = row["result"]
    if result is None or not still_opens(result):
        raise errors.not_found()
    return result, True


def create_once(c, tx, route, team_id, body, make_id, read_one):
    """A route that makes one item with an id: make_id() makes it; read_one(id) reads it as the person may (raising when
    they can't). Returns the id of the item, made now or by the first request with this number."""
    def still_opens(result):
        try:
            read_one(int(result["id"]))
        except errors.OAPError:
            return False
        return True
    result, _again = run(tx, c.principal, c.settings, c.request.headers.get(HEADER), route, team_id, body,
                         lambda: {"status": 201, "id": make_id()}, still_opens)
    return int(result["id"])
