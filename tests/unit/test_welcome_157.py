# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A lab's public Welcome page (#157 step 4, R14 to R16, R18), through the API and the public routes against the scratch database.

R14  the owner builds a page from blocks (text, pictures, links, documents, a Sign in button), previews the draft and publishes; the
     public page opens with no sign-in; what the editor takes is escaped, never run.
R15  the page's Sign in leads to the lab's own branded sign-in, which leads on to the site's normal sign-in and back to /one, where a
     client of one team and one app opens straight into LabPortal.
R16  the purchase gate: no license, a trial, a lapsed license, nothing published and an unknown name all answer the SAME not found;
     a license lights the page; a lapse darkens it and the address stays held; a name close to a well-known laboratory's waits for a
     site administrator.
R18  the lab is looked up by the address asked for, a path segment or a host name.
"""
import base64
import itertools
import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.people import welcome as W  # noqa: E402
from test_invitations_db import (closed_site, deliver, follow, links_by_address, membership)  # noqa: E402,F401
from test_labportal_157 import (FREE_APP, Person, _free_apps_named, api, client_team, make, make_lab, session, sysadmin)  # noqa: E402,F401
from test_signup import open_site, put, sign_in  # noqa: E402,F401
from test_sso import ACS, SP_ENTITY, app, browser, cfg, idp, start  # noqa: E402,F401
from test_worker import no_smtp_password, smtp, wctx  # noqa: E402,F401

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


def _pw():
    """The browser library: LABLYNX_PLAYWRIGHT names an index.mjs, or the playwright-core folder the Products run_all.py names."""
    p = os.environ["LABLYNX_PLAYWRIGHT"]
    return os.path.join(p, "index.mjs") if os.path.isdir(p) else p


def _big_png(w=640, h=260):
    """A real picture (a gradient), so a browser has something to draw."""
    import struct
    import zlib
    rows = b""
    for y in range(h):
        rows += b"\x00" + b"".join(bytes((40 + (x * 180) // w, 90 + (y * 120) // h, 170)) for x in range(w))

    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


LOGO = "data:image/png;base64," + base64.b64encode(_big_png(150, 50)).decode()
NOT_FOUND = None


def pub(client, path, **kw):
    return client.get(path, **kw)


def lab_web(client, owner, lab_id):
    return api(client, "get", "/labs/%d" % lab_id, owner).json()["web_name"]


def build(client, owner, lab_id, **extra):
    """A saved and published page with every kind of block; returns (web name, picture id, document id)."""
    pic = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("logo.png", PNG, "image/png")})
    assert pic.status_code == 201, pic.text
    doc = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("guide.pdf", PDF, "application/pdf")})
    assert doc.status_code == 201, doc.text
    body = {"title": "Welcome to Atlas", "tagline": "Testing you can trust", "blocks": [
        {"type": "heading", "text": "What we test"},
        {"type": "text", "text": "Stability studies.\n\nMethod transfer."},
        {"type": "picture", "file": pic.json()["id"], "alt": "Our lab", "caption": "The lab floor"},
        {"type": "link", "text": "Our standards", "url": "https://example.org/standards"},
        {"type": "document", "file": doc.json()["id"], "text": "Sample submission guide"},
        {"type": "signin", "text": "Client sign in"}]}
    body.update(extra)
    r = api(client, "put", "/labs/%d/welcome" % lab_id, owner, json=body)
    assert r.status_code == 200, r.text
    r = api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner)
    assert r.status_code == 200, r.text
    return lab_web(client, owner, lab_id), pic.json()["id"], doc.json()["id"]


def brand(client, owner, lab_id):
    r = api(client, "patch", "/labs/%d" % lab_id, owner, json={"branding": {"logo": LOGO, "primary": "#7a1f5c", "accent": "#f6e8f0", "text": "#222222"}})
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------------------------------------------------ R14, R16: licensed
def test_licensed_lab_page_is_served_with_branding_and_no_sign_in(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "wel", grant=True, source="sales")
    brand(client, owner, lab_id)
    web, pic, doc = build(client, owner, lab_id)
    r = client.get("/lab/" + web)                         # no key, no cookie
    assert r.status_code == 200, r.text
    t = r.text
    assert "Welcome to Atlas" in t and "Testing you can trust" in t and "Stability studies." in t and "Method transfer." in t
    assert "#7a1f5c" in t and "#f6e8f0" in t and LOGO in t            # the lab's colors and logo (R13)
    assert "wel Labs" in t                                            # the lab's name
    assert 'href="/lab/%s/sign-in"' % web in t and "Client sign in" in t
    assert 'src="/lab/%s/file/%d"' % (web, pic) in t and 'href="/lab/%s/file/%d"' % (web, doc) in t
    assert "https://example.org/standards" in t
    csp = r.headers["content-security-policy"]
    assert "script-src" not in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    # the web server names the address the visitor used; the page's own links follow it
    r2 = client.get("/lab/" + web, headers={"X-Lab-Base": "/" + web})
    assert 'href="/%s/sign-in"' % web in r2.text and 'src="/%s/file/%d"' % (web, pic) in r2.text
    # the file route: the picture shows in place, the document is only a download
    p = client.get("/lab/%s/file/%d" % (web, pic))
    assert p.status_code == 200 and p.headers["content-type"] == "image/png" and p.content == PNG
    assert p.headers["x-content-type-options"] == "nosniff"
    d = client.get("/lab/%s/file/%d" % (web, doc))
    assert d.status_code == 200 and d.content == PDF and d.headers["content-disposition"].startswith("attachment")


def test_a_lab_with_no_branding_shows_lablynxs_colors(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "plain", grant=True, source="site_admin")
    web, _p, _d = build(client, owner, lab_id)
    t = client.get("/lab/" + web).text
    assert "#1a5fb4" in t and "data:image" not in t


# ------------------------------------------------------------------------------------------------------------ R16: the gate
def test_unlicensed_trial_unpublished_and_unknown_answer_one_and_the_same(client, make, sysadmin):
    none_owner, _s, none_lab = make_lab(client, make, sysadmin, "nolic", grant=False)
    trial_owner, _s2, trial_lab = make_lab(client, make, sysadmin, "trial", grant=True, source="sales", trial=True)
    unpub_owner, _s3, unpub_lab = make_lab(client, make, sysadmin, "unpub", grant=True, source="sales")
    live_owner, _s4, live_lab = make_lab(client, make, sysadmin, "live", grant=True, source="sales")
    web_live, _p, _d = build(client, live_owner, live_lab)
    assert client.get("/lab/" + web_live).status_code == 200
    # the editor refuses without a purchase, and for a trial
    r = api(client, "put", "/labs/%d/welcome" % none_lab, none_owner, json={"title": "x", "blocks": []})
    assert r.status_code == 403 and "LabPortal" in r.json()["message"]
    r = api(client, "put", "/labs/%d/welcome" % trial_lab, trial_owner, json={"title": "x", "blocks": []})
    assert r.status_code == 403 and "trial" in r.json()["message"].lower()
    # the trial lab cannot have published before it was a trial: make one that did, then turn it into a trial
    other_owner, _s5, other_lab = make_lab(client, make, sysadmin, "flip", grant=True, source="sales")
    web_flip, _p, _d = build(client, other_owner, other_lab)
    assert client.get("/lab/" + web_flip).status_code == 200
    assert api(client, "put", "/labs/%d/labportal" % other_lab, sysadmin, json={"source": "sales", "trial": True}).status_code == 200
    names = [lab_web(client, none_owner, none_lab), lab_web(client, trial_owner, trial_lab), lab_web(client, unpub_owner, unpub_lab),
             web_flip, "no-such-lab-" + RUN]
    answers = [client.get("/lab/" + n) for n in names]
    assert {a.status_code for a in answers} == {404}
    assert len({a.content for a in answers}) == 1, "every refusal must be the same body"
    assert len({a.headers["content-security-policy"] for a in answers}) == 1
    # and the same for the sign-in screen and a file
    for n in names:
        assert client.get("/lab/%s/sign-in" % n).content == answers[0].content
        assert client.get("/lab/%s/file/1" % n).content == answers[0].content
    assert answers[0].content == W.NOT_FOUND_BODY.encode()


def test_a_grant_or_lapse_from_outside_the_screens_flips_the_page(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "flip2", grant=True, source="sales")
    web, _p, _d = build(client, owner, lab_id)
    assert client.get("/lab/" + web).status_code == 200
    with pool.tx() as tx:                                   # the App Store's way: write the one row, no screen involved
        tx.run("UPDATE oap.lab_entitlements SET source = 'app_store', until = clock_timestamp() - interval '1 hour' WHERE lab_id = :l", l=lab_id)
    assert client.get("/lab/" + web).status_code == 404
    with pool.tx() as tx:
        tx.run("UPDATE oap.lab_entitlements SET until = NULL WHERE lab_id = :l", l=lab_id)
    assert client.get("/lab/" + web).status_code == 200


def test_lapse_darkens_the_page_and_the_address_stays_held_for_90_days(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "lapse", grant=True, source="sales")
    web, _p, _d = build(client, owner, lab_id)
    assert client.get("/lab/" + web).status_code == 200
    assert api(client, "delete", "/labs/%d/labportal" % lab_id, sysadmin).status_code == 200
    gone = client.get("/lab/" + web)
    assert gone.status_code == 404 and gone.content == client.get("/lab/never-" + RUN).content
    v = api(client, "get", "/labs/%d/welcome" % lab_id, owner).json()
    assert v["state"] == "lapsed" and v["live"] is False and v["held_until"] is not None
    import datetime as dt
    assert 89 <= (dt.date.fromisoformat(v["held_until"]) - dt.date.today()).days <= 90
    # another owner cannot take the held address, however they ask
    rival = make("rival", teams=1)
    for body in ({"name": "Rival Labs " + RUN, "web_name": web}, {"name": "Rival Labs " + RUN, "web_name": web.upper()}):
        r = api(client, "post", "/labs", rival, json=body)
        assert r.status_code == 409, r.text
        assert "not available" in r.json()["message"]
    # the owner can still see and keep the draft, but not change it without the license
    assert api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "x", "blocks": []}).status_code == 403
    # buying again lights the page, unchanged
    assert api(client, "put", "/labs/%d/labportal" % lab_id, sysadmin, json={"source": "sales"}).status_code == 200
    again = client.get("/lab/" + web)
    assert again.status_code == 200 and "Welcome to Atlas" in again.text


def test_a_renamed_web_name_forwards_and_the_old_one_cannot_be_taken(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "ren", grant=True, source="sales")
    old, _p, _d = build(client, owner, lab_id)
    new = "ren-new-" + RUN
    assert api(client, "patch", "/labs/%d" % lab_id, owner, json={"web_name": new}).status_code == 200
    r = client.get("/lab/" + old, follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/lab/" + new
    r = client.get("/lab/" + old, headers={"X-Lab-Base": "/" + old}, follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/" + new
    assert client.get("/lab/" + new).status_code == 200
    rival = make("rival2", teams=1)
    assert api(client, "post", "/labs", rival, json={"name": "Rival Two " + RUN, "web_name": old}).status_code == 409
    # a former name of an unlicensed lab forwards nowhere: it is the same not found as any other
    assert api(client, "delete", "/labs/%d/labportal" % lab_id, sysadmin).status_code == 200
    assert client.get("/lab/" + old, follow_redirects=False).status_code == 404


def test_reserved_names_are_refused_for_a_welcome_address(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "resv", grant=True, source="sales")
    for name in ("one", "sign-in", "admin", "api", "eln-x", "static", "login", "platform", "oap", "app-api", "fonts", "front-healthz", "lablynxone-maintenance"):
        r = api(client, "patch", "/labs/%d" % lab_id, owner, json={"web_name": name})
        assert r.status_code == 409 and "reserved" in r.json()["message"], (name, r.text)
        assert client.get("/lab/" + name).status_code == 404


def test_a_name_close_to_a_well_known_laboratory_waits_for_a_site_administrator(client, make, sysadmin):
    assert W.close_to_well_known("quest-diagnostic") and W.close_to_well_known("labcorp") and W.close_to_well_known("Mayo-Clinic")
    assert W.close_to_well_known("labcorp-labs") and W.close_to_well_known("lab-corp")
    assert not W.close_to_well_known("atlas-testing") and not W.close_to_well_known("kim") and not W.close_to_well_known("acme-labs")
    owner, _s, lab_id = make_lab(client, make, sysadmin, "wk", grant=True, source="sales")
    web = "questdiagnostic"
    r = api(client, "patch", "/labs/%d" % lab_id, owner, json={"web_name": web})
    assert r.status_code == 200, r.text
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "Quest", "blocks": []})
    v = api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner).json()
    assert v["state"] == "review" and v["live"] is False and v["close_to"] == "questdiagnostics"
    dark = client.get("/lab/" + web)
    assert dark.status_code == 404 and dark.content == client.get("/lab/zz-" + RUN).content      # dark: the same not found
    assert any(x["lab"] == lab_id for x in api(client, "get", "/welcome-reviews", sysadmin).json())
    assert api(client, "get", "/welcome-reviews", owner).status_code == 403
    assert api(client, "post", "/labs/%d/welcome/approve" % lab_id, owner).status_code == 403
    assert api(client, "post", "/labs/%d/welcome/approve" % lab_id, sysadmin).status_code == 200
    assert client.get("/lab/" + web).status_code == 200
    assert not any(x["lab"] == lab_id for x in api(client, "get", "/welcome-reviews", sysadmin).json())
    # a rename after approval is a new name, and it is checked again: the page is dark until a site administrator approves that one
    assert api(client, "patch", "/labs/%d" % lab_id, owner, json={"web_name": "mayo-clinic"}).status_code == 200
    assert client.get("/lab/mayo-clinic").status_code == 404
    assert client.get("/lab/" + web, follow_redirects=False).status_code == 404


# ------------------------------------------------------------------------------------------------------------ R14: the editor
def test_the_editor_saves_previews_and_publishes_and_the_public_page_shows_it(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "ed", grant=True, source="sales")
    v = api(client, "get", "/labs/%d/welcome" % lab_id, owner).json()
    assert v["state"] == "unpublished" and v["draft"] == {} and v["files"] == []
    pic = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("a.png", PNG, "image/png")}).json()
    r = api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "Draft only", "blocks": [
        {"type": "picture", "file": pic["id"], "alt": "x"}, {"type": "signin"}]})
    assert r.status_code == 200 and r.json()["draft"]["title"] == "Draft only"
    web = lab_web(client, owner, lab_id)
    assert client.get("/lab/" + web).status_code == 404                      # a draft is not public
    pv = api(client, "get", "/labs/%d/welcome/preview" % lab_id, owner)       # but the owner previews it
    assert pv.status_code == 200 and "Draft only" in pv.text and 'src="files/%d"' % pic["id"] in pv.text
    assert pv.headers["cache-control"] == "no-store"
    assert api(client, "get", "/labs/%d/welcome/files/%d" % (lab_id, pic["id"]), owner).content == PNG
    other = make("other-ed", teams=1)
    for path in ("/welcome", "/welcome/preview", "/welcome/files/%d" % pic["id"]):
        assert api(client, "get", "/labs/%d%s" % (lab_id, path), other).status_code == 404
    assert api(client, "put", "/labs/%d/welcome" % lab_id, other, json={"title": "Mine", "blocks": []}).status_code == 404
    assert api(client, "put", "/labs/%d/welcome" % lab_id, staff, json={"title": "Mine", "blocks": []}).status_code in (403, 404)
    assert api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner).status_code == 200
    live = client.get("/lab/" + web)
    assert live.status_code == 200 and "Draft only" in live.text
    # change the draft: the public page does not move until it is published again
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "Second", "blocks": []})
    assert "Draft only" in client.get("/lab/" + web).text and "Second" not in client.get("/lab/" + web).text
    api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner)
    assert "Second" in client.get("/lab/" + web).text
    # a file the published page no longer names is not public
    assert client.get("/lab/%s/file/%d" % (web, pic["id"])).status_code == 404
    assert api(client, "delete", "/labs/%d/welcome/published" % lab_id, owner).status_code == 200
    assert client.get("/lab/" + web).status_code == 404
    assert api(client, "post", "/labs/%d/welcome/publish" % lab_id, make("nobody", teams=1)).status_code == 404


def test_a_page_needs_a_title_and_obeys_its_limits(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "lim", grant=True, source="sales")
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "", "blocks": []})
    assert api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner).status_code == 400
    for body in ({"title": "x", "blocks": [{"type": "script", "text": "x"}]}, {"title": "x", "blocks": [{"type": "text", "text": ""}]},
                 {"title": "x" * 500, "blocks": []}, {"title": "x", "blocks": [{"type": "text", "text": "a" * 5001}]},
                 {"title": "x", "blocks": [{"type": "picture", "file": 999999999}]}, {"title": "x", "blocks": "no"},
                 {"title": "x", "blocks": [{"type": "text", "text": "a"}] * 61}):
        assert api(client, "put", "/labs/%d/welcome" % lab_id, owner, json=body).status_code == 400, body


# ------------------------------------------------------------------------------------------------------------ R14: nothing injected runs
def test_injected_script_is_neutralized(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "xss", grant=True, source="sales")
    evil = "<script>alert(1)</script><img src=x onerror=alert(2)>\"'><svg onload=alert(3)>"
    r = api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": evil, "tagline": evil, "blocks": [
        {"type": "heading", "text": evil}, {"type": "text", "text": evil}, {"type": "link", "text": evil, "url": "https://example.org/a"},
        {"type": "signin", "text": evil[:38]}]})
    assert r.status_code == 200, r.text
    pic = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("p.png", PNG, "image/png")}).json()
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": evil, "tagline": evil, "blocks": [
        {"type": "heading", "text": evil}, {"type": "text", "text": evil}, {"type": "picture", "file": pic["id"], "alt": evil, "caption": evil},
        {"type": "signin", "text": evil[:38]}]})
    api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner)
    web = lab_web(client, owner, lab_id)
    for page in (client.get("/lab/" + web).text, api(client, "get", "/labs/%d/welcome/preview" % lab_id, owner).text):
        assert "<script" not in page.lower() and "<img src=x" not in page and "<svg" not in page.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x onerror=alert(2)&gt;" in page      # shown as text
        assert page.lower().count("<img") == 1                          # only the page's own picture
    # an address that is not https (or a mailto) is refused whole, and an attribute break out is refused
    for bad in ("javascript:alert(1)", "data:text/html,<script>1</script>", "http://example.org", "https://x.org/\" onmouseover=\"alert(1)",
                "//evil.example", " vbscript:x", "https://x.org/a b", "https://x.org/<b>"):
        r = api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "t", "blocks": [{"type": "link", "text": "go", "url": bad}]})
        assert r.status_code == 400, bad
    assert api(client, "put", "/labs/%d/welcome" % lab_id, owner,
               json={"title": "t", "blocks": [{"type": "link", "text": "mail", "url": "mailto:lab@example.org"}]}).status_code == 200
    # no page, no drawing and no script can be uploaded to be served from the lab's address
    for name, data in (("x.html", b"<html><script>1</script>"), ("x.svg", b"<svg xmlns='http://www.w3.org/2000/svg' onload='1'/>"),
                       ("x.js", b"alert(1)"), ("x.png", b"<html><script>alert(1)</script>")):
        r = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": (name, data, "text/html")})
        assert r.status_code in (415,), (name, r.status_code, r.text)
    # a document is always a download, never rendered
    doc = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("notes.txt", b"<script>1</script>", "text/html")}).json()
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "t", "blocks": [{"type": "document", "file": doc["id"], "text": "n"}]})
    api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner)
    d = client.get("/lab/%s/file/%d" % (web, doc["id"]))
    assert d.headers["content-disposition"].startswith("attachment") and d.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in d.headers["content-security-policy"]


# ------------------------------------------------------------------------------------------------------------ R15: Sign in and landing
def test_sign_in_is_the_labs_own_screen_then_the_sites_and_a_client_lands_in_labportal(client, make, sysadmin, cfg, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "land", grant=True, source="sales")
    brand(client, owner, lab_id)
    web, _p, _d = build(client, owner, lab_id)
    s = client.get("/lab/%s/sign-in" % web)
    assert s.status_code == 200 and "land Labs" in s.text and "#7a1f5c" in s.text and LOGO in s.text
    import re
    go = re.search(r"<a class='big' href='([^']+)'", s.text).group(1).replace("&amp;", "&")
    assert "/auth/saml/login" in go and "next=%2Fone" in go          # the site's normal sign-in, back to /one
    assert client.get("/lab/%s/sign-in" % ("zz-" + RUN)).status_code == 404
    # the lab's client, a member of the client team the lab set up, opens in LabPortal and nothing else (R6, R15)
    team, members = client_team(client, make, owner, lab_id, "Acme Client", people=1)
    me = members[0]
    ses = session(client, me)
    assert ses["labportal"]["role"] == "client" and ses["labportal"]["lab"]["web_name"] == web
    assert ses["lab"]["branding"]["primary"] == "#7a1f5c"                 # the top bar carries the lab's branding after sign-in
    apps = client.get("/api/v2/oap/team-apps", headers=me.h).json()
    assert "labportal" in str(apps)


# ------------------------------------------------------------------------------------------------------------ R18: the address asked for
def test_the_lab_is_found_by_a_path_segment_or_a_host_name_alike(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "host", grant=True, source="sales")
    web, _p, _d = build(client, owner, lab_id)
    assert W.address_of(path_segment="/" + web.upper() + "/") == web
    assert W.address_of(host="%s.teams.example.org" % web, site_host="teams.example.org") == web
    assert W.address_of(host="teams.example.org", site_host="teams.example.org", path_segment=web) == web
    with pool.tx(readonly=True) as tx:
        by_path = W.public_lab(tx, W.address_of(path_segment=web))
        by_host = W.public_lab(tx, W.address_of(host="%s.teams.example.org" % web, site_host="teams.example.org"))
        none = W.public_lab(tx, W.address_of(host="elsewhere.example.org", site_host="teams.example.org"))
    assert by_path and by_host and by_path["lab"]["id"] == by_host["lab"]["id"] == lab_id and none is None


def test_the_file_store_holds_the_pictures_and_removal_keeps_a_shared_blob(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "fs", grant=True, source="sales")
    a = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("a.png", PNG, "image/png")}).json()
    b = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("b.png", PNG, "image/png")}).json()
    assert a["id"] != b["id"]
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = (SELECT sha256 FROM oap.lab_welcome_files WHERE id = :i)", i=a["id"]) == 1
    assert api(client, "delete", "/labs/%d/welcome/files/%d" % (lab_id, a["id"]), owner).status_code == 200
    assert api(client, "get", "/labs/%d/welcome/files/%d" % (lab_id, b["id"]), owner).content == PNG      # the same bytes still there
    assert api(client, "delete", "/labs/%d/welcome/files/%d" % (lab_id, a["id"]), owner).status_code == 404
    assert api(client, "delete", "/labs/%d/welcome/files/%d" % (lab_id, b["id"]), make("not-owner", teams=1)).status_code == 404


def test_every_change_leaves_an_audit_row(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "aud", grant=True, source="sales")
    build(client, owner, lab_id)
    api(client, "delete", "/labs/%d/welcome/published" % lab_id, owner)
    with pool.tx(readonly=True) as tx:
        seen = {r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE category LIKE 'welcome.%' AND (detail->>'lab')::int = :l", l=lab_id)}
    assert {"welcome.save", "welcome.publish", "welcome.unpublish", "welcome.file_add"} <= seen


# ------------------------------------------------------------------------------------------------------------ R13, R14: seen in a browser
@pytest.mark.skipif(not (os.environ.get("LABLYNX_PLAYWRIGHT") and __import__("shutil").which("node")), reason="LABLYNX_PLAYWRIGHT (the browser library) and node are needed")
def test_the_real_page_and_sign_in_screen_are_drawn_in_a_browser_desktop_and_phone(client, make, sysadmin, tmp_path):
    import json
    import subprocess
    owner, _s, lab_id = make_lab(client, make, sysadmin, "shot", grant=True, source="sales")
    brand(client, owner, lab_id)
    big = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("floor.png", _big_png(), "image/png")}).json()
    doc = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("guide.pdf", PDF, "application/pdf")}).json()
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": "Stability testing you can trust", "tagline": "ICH-compliant studies for pharma, foods and oils",
        "blocks": [{"type": "heading", "text": "What we do"}, {"type": "text", "text": "We run long-term, accelerated and intermediate stability studies.\n\nSamples are logged on arrival and every pull is scheduled for you."},
                   {"type": "picture", "file": big["id"], "alt": "The stability chamber room", "caption": "Our chamber room"},
                   {"type": "link", "text": "Read our quality policy", "url": "https://example.org/quality"},
                   {"type": "document", "file": doc["id"], "text": "Sample submission guide (PDF)"},
                   {"type": "signin", "text": "Client sign in"}]})
    assert api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner).status_code == 200
    web = lab_web(client, owner, lab_id)
    dump = tmp_path / "dump"
    (dump / "files").mkdir(parents=True)
    base = {"X-Lab-Base": "/" + web}
    (dump / "page.html").write_bytes(client.get("/lab/" + web, headers=base).content)
    (dump / "signin.html").write_bytes(client.get("/lab/%s/sign-in" % web, headers=base).content)
    (dump / "notfound.html").write_bytes(client.get("/lab/nothing-here").content)
    types = {}
    for f in (big, doc):
        r = client.get("/lab/%s/file/%d" % (web, f["id"]))
        (dump / "files" / str(f["id"])).write_bytes(r.content)
        types[str(f["id"])] = r.headers["content-type"]
    (dump / "meta.json").write_text(json.dumps({"web": web, "types": types}))
    shots = os.environ.get("LABLYNX_SHOTS") or str(tmp_path / "shots")
    os.makedirs(shots, exist_ok=True)
    with open(os.path.join(shots, "owner-preview.html"), "wb") as fh:      # the owner's preview of the draft, for the front end's picture of its editor
        fh.write(api(client, "get", "/labs/%d/welcome/preview" % lab_id, owner).content)
    probe = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "welcome_probe.mjs")
    r = subprocess.run(["node", probe, _pw(), str(dump), shots], capture_output=True, text=True, timeout=300)
    d = json.loads(r.stdout.strip().splitlines()[-1])
    assert d["errors"] == []
    v = d["views"]
    for name in ("desktop", "phone"):
        x = v[name]
        assert x["status"] == 200 and x["h1"] == "Stability testing you can trust" and x["barBg"] == "rgb(122, 31, 92)" and x["bigBg"] == "rgb(122, 31, 92)"
        assert x["signinShown"] and not x["scrollX"] and x["scripts"] == 0
        assert any(i["w"] == 640 for i in x["imgs"]), x["imgs"]                  # the chamber picture loaded, the logo too
        assert any(i["src"].startswith("data:image/png") for i in x["imgs"])
        assert {"text": "Client sign in", "href": "/%s/sign-in" % web} in x["links"]
    assert v["phone"]["width"] == 390 and all(i["shown"] <= 390 for i in v["phone"]["imgs"])
    assert v["signin"]["status"] == 200 and "shot Labs" in v["signin"]["text"] and v["signin"]["signinShown"] is False and not v["signinPhone"]["scrollX"]
    assert v["notfound"]["status"] == 404 and "Not found" in v["notfound"]["text"] and "LabPortal" not in v["notfound"]["text"]
    print("pictures: " + shots)


def test_a_public_page_is_never_framed_and_the_preview_only_by_its_own_site(client, make, sysadmin):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "hd", grant=True, source="sales")
    web, _p, _d = build(client, owner, lab_id)
    live = client.get("/lab/" + web)
    assert "frame-ancestors 'none'" in live.headers["content-security-policy"] and live.headers["x-frame-options"] == "DENY"      # nobody frames a public page
    pv = api(client, "get", "/labs/%d/welcome/preview" % lab_id, owner)
    assert "frame-ancestors 'self'" in pv.headers["content-security-policy"] and "script-src" not in pv.headers["content-security-policy"]


def test_the_session_names_a_lab_owner_so_the_screen_can_offer_my_labs_and_a_member_never_edits(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "own", grant=True, source="sales")
    assert any(t["is_owner"] for t in session(client, owner)["teams"])
    assert not any(t["is_owner"] for t in session(client, staff)["teams"] if t["id"] == owner.teams[0])
    for who in (staff,):
        assert api(client, "put", "/labs/%d/welcome" % lab_id, who, json={"title": "x", "blocks": []}).status_code in (403, 404)
        assert api(client, "post", "/labs/%d/welcome/files" % lab_id, who, files={"file": ("a.png", PNG, "image/png")}).status_code in (403, 404)
