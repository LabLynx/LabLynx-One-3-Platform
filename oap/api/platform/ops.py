# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Operations: mail (queue a message, email every active person, and the synchronous test email)."""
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


# #103 R124 (John Jones, Home 1380 q741, 2026-12-10): a site administrator emails every active person, as 2.x's Sysadmin
# panel does. Two steps, as a session-limit change takes (R42): without confirm_recipients, or with a number that is no
# longer right, nothing is sent and the answer is 409 with the number it would reach; sent again with that number, one
# message per person is queued for the worker to send. One audit entry: who, the subject and how many.
ACTIVE_PEOPLE = ("SELECT u.email FROM oap.users u WHERE u.deleted_at IS NULL AND u.archived_at IS NULL AND u.validated "
                 "AND (u.valid_until IS NULL OR u.valid_until >= :today) ORDER BY u.id")


def active_addresses(tx):
    """Every active person's address the mail queue can take: not deleted, not archived, approved, not past an end date."""
    from ... import timefmt
    return [r["email"] for r in tx.all(ACTIVE_PEOPLE, today=timefmt.today()) if mail.valid_address(r["email"])]


@router.post("/api/v2/oap/mail/everyone", status_code=202, summary="Email every active person (site administrator)")
def mail_everyone(c: Ctx = Depends(ctx), body: Any = Body(None)):
    p = c.principal
    if not p.is_sysadmin or p.acting or p.job or p.site_scope or not p.can_write:
        raise errors.forbidden("Only a site administrator can email everyone.")
    body = body if isinstance(body, dict) else {}
    subject = _clean_line(body.get("subject"), "subject", MAX_SUBJECT)
    text = body.get("text")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
        raise errors.bad("Incorrect value for text")
    confirm = body.get("confirm_recipients")
    if confirm is not None and (isinstance(confirm, bool) or not str(confirm).strip().isdigit()):
        raise errors.bad("Incorrect value for confirm_recipients: the number of people the first answer gave")
    with c.pool.tx() as tx:
        try:
            mail.settings(tx, c.settings)
        except mail.MailPasswordUnreadable as exc:
            raise errors.bad(str(exc))
        except mail.MailNotConfigured:
            raise errors.bad("No mail server is set up, so nothing can be sent. Set it up on Mail first.")

        def make():
            to = active_addresses(tx)
            if confirm is None or int(str(confirm).strip()) != len(to):
                raise errors.OAPError(409, "This email goes to %d %s. Send it again with confirm_recipients %d to send it."
                                      % (len(to), "person" if len(to) == 1 else "people", len(to)),
                                      headers={"X-OAP-Recipients": str(len(to))})
            ids = [mail.queue(tx, addr, subject, text) for addr in to]
            audit.write(tx, c.actor, "mail.everyone", target="email_outbox", new=subject,
                        detail={"subject": subject, "recipients": len(ids), "characters": len(text),
                                "outbox_ids": [min(ids), max(ids)] if ids else []})
            return {"status": 202, "recipients": len(ids)}

        result, _again = RN.run(tx, p, c.settings, c.request.headers.get(RN.HEADER), "POST /api/v2/oap/mail/everyone",
                                p.team_id, {"subject": subject, "text": text, "confirm": confirm}, make, lambda _r: True)
    return JSONResponse({"recipients": result["recipients"]}, status_code=202)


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
