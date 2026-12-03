# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The audit writer: every accepted write leaves a hash-chained audit row.

Every accepted write calls write() inside the same transaction as the change, so the change and
its audit rows commit or roll back together. Rows enter oap.audit_events only through
oap.audit_append, which hash-chains them; triggers refuse UPDATE, DELETE and TRUNCATE.
A value written here is a field's content, never a passphrase, key or cookie: secrets are never logged.
"""
from dataclasses import dataclass

from ..db import jsonb


@dataclass
class Actor:
    kind: str                 # user | apikey | system | sync | migration
    user_id: int = None
    api_key_id: int = None
    team_id: int = None
    request_id: str = None
    application: str = None   # only from a key limited to an application: see application_of
    app_session: int = None   # the application session of a request made for a person, by its id and never its token


def application_of(principal):
    """The application a row names: the one the credential is limited to, read when the key was resolved,
    and nothing that came with the request. A session, a person's own key and a Host key name none."""
    limit = principal.limit
    return limit["app"] if limit and limit["role"] in ("application", "unit") else None


def actor_for(principal, request_id=None):
    return Actor(kind="apikey" if principal.api_key_id else "user", user_id=principal.user_id,
                 api_key_id=principal.api_key_id, team_id=principal.team_id, request_id=request_id,
                 application=application_of(principal), app_session=principal.app_session)


def _text(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v)


def payload_of(actor, category, *, kind_id=None, record_id=None, rid=None, team_id=None, target=None,
               old=None, new=None, detail=None):
    """The JSON text of one audit row, exactly as write() would append it. A caller that has to keep an entry until it can
    be entered (R115 (5)) holds this and enters it later (refused.enter_held)."""
    if actor.app_session is not None:
        detail = dict(detail or {}, app_session=actor.app_session)
    payload = {
        "actor_kind": actor.kind, "actor_user_id": actor.user_id, "api_key_id": actor.api_key_id,
        "team_id": team_id if team_id is not None else actor.team_id, "category": category,
        "kind_id": kind_id, "record_id": record_id, "rid": rid, "target": target,
        "old_value": _text(old), "new_value": _text(new), "detail": detail, "request_id": actor.request_id,
        "application": actor.application,
    }
    return jsonb({k: v for k, v in payload.items() if v is not None})


def write(tx, actor, category, *, kind_id=None, record_id=None, rid=None, team_id=None, target=None,
          old=None, new=None, detail=None, at_once=False):
    """One audit row in this transaction. In a transaction of Pool.tx the row is queued and appended just before COMMIT
    (db.Tx) and this returns None; `at_once=True` appends it now and returns its id, for a caller that
    needs the id (and the chain's site-wide lock from here to COMMIT, so only where the id is needed)."""
    payload = payload_of(actor, category, kind_id=kind_id, record_id=record_id, rid=rid, team_id=team_id,
                         target=target, old=old, new=new, detail=detail)
    queue = getattr(tx, "queue_audit", None)
    if not at_once and queue is not None and queue(payload):
        return None
    if getattr(tx, "flush_audit", None) is not None:
        tx.flush_audit()                 # anything queued before this row goes first, so the order holds
    return tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=payload)
