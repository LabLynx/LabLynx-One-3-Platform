# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The team name page shown right after a Free sign-up (#152 R3, plan line T6b).

John Jones 2026-12-23 3:34 PM CST: "instead of taking the name from the email just give them the name you have already
designed for and let them change on the spot or later as they see fit. this avoids problems with gmail addresses".

  GET /welcome/team-name?next=<page>   the new team's name in an editable box, with Save name and Keep this name.

A sign-in that has just made a Free sign-up team (api/sso.py acs) goes here first, then to the page it was going to.
Keep this name goes on with the name sign-up gave (auth/signup.py _new_team). Save name renames the team through the
Platform API, exactly as team admin does later: the page's script reads the session's CSRF token from
GET /api/v2/oap/session and sends PATCH /api/v2/teams/{id} {"name": ...} (people/admin.py patch_team: trimmed, 1 to 120
characters, unique ignoring case, one team.rename audit row). A refusal is shown on the page in the API's own words.

The page itself writes nothing. Without a session, or for a person who may not rename the session's team, it simply
goes on to the page. It is served on the Platform's own address and, on a stack, under the site's /oap prefix; the
script's API calls are relative to the page, so both work.
"""
import secrets
from html import escape
from urllib.parse import urlencode

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..auth import address, handoff, principal, saml, sessions
from ..people import admin

router = APIRouter(tags=["free sign-up"])

PATH = "/welcome/team-name"
TITLE = "Name your team"
WORDS = ("Your team is ready. This is its name for now; change it here, or keep it and change it any time later "
         "from team admin. Names are 1 to %d characters, and no two teams share one." % admin.TEAM_NAME_MAX)

PAGE = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width,initial-scale=1"><title>%(title)s</title></head>
<body style="font:15px/1.6 system-ui,sans-serif;max-width:34rem;margin:14vh auto;padding:0 1.5rem">
<h1 style="font-size:1.25rem">%(title)s</h1><p>%(words)s</p>
<form id="tn" data-team="%(team)s" data-next="%(next)s" novalidate>
<label for="tn-name" style="display:block;font-weight:600;margin-bottom:.25rem">Team name</label>
<input id="tn-name" name="name" value="%(name)s" maxlength="%(max)d" required autocomplete="organization"
 style="font:inherit;width:100%%;box-sizing:border-box;padding:.45rem .6rem;border:1px solid #888;border-radius:6px">
<p id="tn-msg" role="alert" style="color:#b00020;min-height:1.6em;margin:.4rem 0"></p>
<p><button type="submit" id="tn-save" style="font:inherit;font-weight:600;padding:.45rem 1rem">Save name</button>
<a id="tn-keep" href="%(next)s" style="margin-left:1rem">Keep this name</a></p>
</form>
<script nonce="%(nonce)s">
(function () {
  var f = document.getElementById('tn'), box = document.getElementById('tn-name'), msg = document.getElementById('tn-msg');
  var team = f.getAttribute('data-team'), next = f.getAttribute('data-next');
  function call(method, path, body, token) {
    var h = { 'Accept': 'application/json' };
    if (body) h['Content-Type'] = 'application/json';
    if (token) h['X-CSRF-Token'] = token;
    return fetch('../api/v2/' + path, { method: method, credentials: 'same-origin', headers: h,
      body: body ? JSON.stringify(body) : undefined }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error((j && j.message) || ('The name was not saved (' + r.status + ').'));
        return j;
      });
    });
  }
  f.addEventListener('submit', function (e) {
    e.preventDefault();
    var name = box.value.trim();
    msg.textContent = '';
    if (!name) { msg.textContent = %(blank)s; return; }
    if (name.length > %(max)d) { msg.textContent = %(long)s.replace('%%d', String(name.length)); return; }
    call('GET', 'oap/session').then(function (s) {
      return call('PATCH', 'teams/' + encodeURIComponent(team), { name: name }, s && s.csrf_token);
    }).then(function () { location.href = next; }, function (err) { msg.textContent = err.message; });
  });
})();
</script></body></html>'''


def _js(s):
    import json
    return json.dumps(s).replace("<", "\\u003c")


def page_url(cfg, nxt, on_site=False):
    """Where a sign-in that just made a Free team goes first. On a stack's site the Platform answers under /oap."""
    q = "?" + urlencode({"next": nxt or "/"})
    if on_site:
        return handoff.site_url(cfg, handoff.SITE_PREFIX + PATH) + q
    return address.url(cfg, PATH) + q


def _next(cfg, value):
    try:
        return saml.safe_next(value, address.site_address(cfg) or cfg.base_url or "")
    except saml.SamlError:
        return "/"


def _session(tx, cookie):
    """The person and team of a live session, read only: the same conditions as sessions.resolve, without moving the
    session's idle expiry (the page's own API calls do that)."""
    if not cookie or len(cookie) > 200:
        return None
    _idle, life = sessions.limits(tx)
    row = tx.one("SELECT user_id, team_id FROM oap.sessions WHERE id_hash = :h AND revoked_at IS NULL "
                 "AND expires_at > now() AND created_at > now() - make_interval(mins => :life)",
                 h=sessions.hash_cookie(cookie), life=life)
    return None if row is None else principal.load(tx, row["user_id"], row["team_id"], via="session")


def _go(to):
    resp = RedirectResponse(to, status_code=302)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get(PATH, summary="Right after a Free sign-up: the new team's name, to keep or change (#152 T6b)",
            response_class=HTMLResponse)
def team_name_page(request: Request, next: str = Query("/")):
    cfg = request.app.state.settings
    nxt = _next(cfg, next)
    cookie = request.cookies.get(sessions.cookie_name(cfg))
    with request.app.state.pool.tx(readonly=True) as tx:      # a GET never writes, not even the session's idle time
        p = _session(tx, cookie)
        if p is None or p.team_id is None or not admin.may_rename(tx, p, p.team_id):
            return _go(nxt)
        name = tx.val("SELECT name FROM oap.teams WHERE id = :t", t=p.team_id)
    if name is None:
        return _go(nxt)
    nonce = secrets.token_urlsafe(16)
    html = PAGE % {"title": escape(TITLE), "words": escape(WORDS), "team": int(p.team_id), "next": escape(nxt, quote=True),
                   "name": escape(name, quote=True), "max": admin.TEAM_NAME_MAX, "nonce": nonce,
                   "blank": _js(admin.NAME_BLANK), "long": _js(admin.NAME_LONG)}
    resp = HTMLResponse(html)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; "
                                               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'" % nonce)
    return resp
