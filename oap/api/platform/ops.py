# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Operations: mail (queue a message, and the synchronous test email)."""
import logging
from typing import Any

from fastapi import APIRouter, Body, Depends, Response
from fastapi.responses import JSONResponse

from ... import errors, mail
from ...audit import writer as audit
from ...records import request_numbers as RN
from ..deps import Ctx, ctx

router = APIRouter(tags=["ops"])
log = logging.getLogger("oap.mail")
MAX_SUBJECT = 300
MAX_TEXT = 1024 * 1024


def _clean_line(v, name, limit):
    s = str(v or "").strip()
    if not s or "\r" in s or "\n" in s or len(s) > limit:
        raise errors.bad("Incorrect value for %s" % name)
    return s


@router.post("/api/v2/oap/mail", status_code=202, summary="Send an email through the site's mail server (queued)")
def queue_mail(c: Ctx = Depends(ctx), body: Any = Body(None)):
    p = c.principal
    if not (p.is_sysadmin or p.stands_in_for("api:mail.write")) or not (p.site_scope or p.can_write):
        raise errors.forbidden("Only a sysadmin or a site-scope key can send mail through LabLynx OAP.")
    body = body if isinstance(body, dict) else {}
    to = str(body.get("to") or "").strip()
    if not mail.valid_address(to):
        raise errors.bad("Incorrect value for to")
    subject = _clean_line(body.get("subject"), "subject", MAX_SUBJECT)
    text = body.get("text")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
        raise errors.bad("Incorrect value for text")
    html = body.get("html")
    if html is not None and (not isinstance(html, str) or len(html) > MAX_TEXT):
        raise errors.bad("Incorrect value for html")
    with c.pool.tx() as tx:
        def make():
            oid = mail.queue(tx, to, subject, text, html or None)
            audit.write(tx, c.actor, "mail.queue", target="email_outbox", detail={"outbox_id": oid})
            return oid

        def still(oid):
            if not tx.val("SELECT 1 FROM oap.email_outbox WHERE id = :i", i=oid):
                raise errors.not_found()
        # A repeat under the same request number sends nothing again (#103 R37).
        oid = RN.create_once(c, tx, "POST /api/v2/oap/mail", p.team_id, {"to": to, "subject": subject, "text": text,
                                                                          "html": html}, make, still)
    return JSONResponse({"id": oid}, status_code=202)


@router.post("/api/v2/instance", summary="Send a test email through the site's mail server")
def instance_action(c: Ctx = Depends(ctx), body: Any = Body(None)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    body = body if isinstance(body, dict) else {}
    if body.get("action") != "test":
        raise errors.bad("Incorrect value for action")
    to = str(body.get("email") or "").strip()
    if not mail.valid_address(to):
        raise errors.bad("Incorrect value for email")
    try:
        with c.pool.tx(readonly=True) as tx:
            cfg = mail.settings(tx, c.settings)
        mail.send(cfg, mail.build(cfg, to, "Test email", "This is a test email sent through the site's mail server."))
    except Exception as exc:  # noqa: BLE001 - every failure is answered in words; only its type is logged
        log.error("test email failed", extra={"oap": {"event": "test email failed",
                                                      "detail": {"error": type(exc).__name__}}})
        # With no mail server there is no server's error to give, so the fixed message stays. A stored password that
        # cannot be unsealed names its cause.
        if isinstance(exc, mail.MailPasswordUnreadable):
            raise errors.bad(str(exc))
        raise errors.bad(mail.TEST_FAILED if isinstance(exc, mail.MailNotConfigured) else mail.reason(exc))
    return Response(status_code=200)
