# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Three stable addresses for LabLynx's marketing site (#152 R20 and R10, plan line T7): Sign up, Sign in and Contact
sales. The marketing site links to them and never needs to change its links: what each leads to is decided here, from
the site's own settings, at the moment it is opened.

  /signup         Free sign-up off: the closed message (signup.CLOSED_HINT), nothing made. Test only or on: the sign-in
                  page, where the sign-in itself decides (test only admits only the marked test list, auth/signup.py).
  /signin         the sign-in page.
  /contact-sales  the address in the site setting contact_sales_url (people/config.py): an https page, or a mailto:
                  address that opens the visitor's email program. Empty as shipped: then a plain
                  page says no sales contact is set, so a link never leads somewhere the site did not choose.

The full addresses are made in auth/address.py from the one address setting (T1). After signing in a person lands on
the site's root, as the invitation page's "Open LabLynx.One" does. Nothing here needs a session or an API key, and
nothing here writes.
"""
from html import escape
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..auth import address, handoff, signup

router = APIRouter(tags=["marketing site links"])

CLOSED_TITLE = "Sign-up is closed"
CLOSED_WORDS = "New accounts cannot be made on this site right now. " + signup.CLOSED_HINT

PAGE = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width,initial-scale=1"><title>%(title)s</title></head>'
        '<body style="font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:14vh auto;padding:0 1.5rem">'
        '<h1 style="font-size:1.25rem">%(title)s</h1><p>%(words)s</p>%(action)s</body></html>')


def _headers(resp):
    resp.headers["Cache-Control"] = "no-store"          # the switch can move at any moment: never a cached answer
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def signin_target(cfg):
    """The sign-in page, returning to the site's root. With the stack's hand-over on, the sign-in starts on the site."""
    if handoff.site(cfg):
        return handoff.site_url(cfg, handoff.SITE_PREFIX + "/auth/saml/login") + "?" + urlencode({"next": "/"})
    return address.url(cfg, "/auth/saml/login") + "?" + urlencode({"next": "/"})


NO_CONTACT_TITLE = "No sales contact is set"
NO_CONTACT_WORDS = "This site has no Contact sales address yet. Ask a site administrator to set one."


def contact_sales_url(tx):
    """The contact_sales_url setting, or '' when it is not set."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = 'contact_sales_url' AND NOT is_secret")
    return (v or "").strip()


def _page(status, title, words, action=""):
    resp = HTMLResponse(PAGE % {"title": escape(title), "words": escape(words), "action": action}, status_code=status)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return _headers(resp)


def closed_page(cfg, contact):
    action = '<p><a href="%s" style="font-weight:600">Sign in</a> if you already have an account.</p>' % escape(
        address.signin_link(cfg), quote=True)
    if contact:
        action += '<p><a href="%s">Contact sales</a></p>' % escape(contact, quote=True)
    return _page(403, CLOSED_TITLE, CLOSED_WORDS, action)


@router.get(address.SIGNUP_PATH, summary="Sign up (marketing site link): sign-in while Free sign-up is open, else closed",
            response_class=HTMLResponse)
def sign_up(request: Request):
    cfg = request.app.state.settings
    with request.app.state.pool.tx(readonly=True) as tx:
        mode = signup.free_mode(tx)
        contact = contact_sales_url(tx)
    if mode == "off":
        return closed_page(cfg, contact)
    return _headers(RedirectResponse(signin_target(cfg), status_code=302))


@router.get(address.SIGNIN_PATH, summary="Sign in (marketing site link)", response_class=RedirectResponse)
def sign_in(request: Request):
    return _headers(RedirectResponse(signin_target(request.app.state.settings), status_code=302))


@router.get(address.CONTACT_SALES_PATH, summary="Contact sales (marketing site link)", response_class=RedirectResponse)
def contact_sales(request: Request):
    with request.app.state.pool.tx(readonly=True) as tx:
        contact = contact_sales_url(tx)
    if not contact:
        return _page(404, NO_CONTACT_TITLE, NO_CONTACT_WORDS)
    return _headers(RedirectResponse(contact, status_code=302))
