# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Signing in on a stack server. The Platform's own address (OAP_BASE_URL, <site>-platform) is where the
identity provider answers; LabLynx.One's site (OAP_SITE_ADDRESS, <site>-teams) publishes the Platform at /oap/. A sign-in
started on the site goes to the Platform's own address and is handed back with a signed, 60-second, one-use code, bound to
the browser by a cookie on the site and carried in a posted form.

The settings are the stack's own: build/stack/provision/oap.env.template rendered for one site (OAP_BASE_URL,
OAP_ROOT_PATH, OAP_SESSION_COOKIE_PATH, OAP_SESSION_COOKIE_HOST_PREFIX), and OAP_SITE_APP and OAP_SITE_ADDRESS as the
stack file's api service gives them (build/stack/lablynxone-stack.yml). The identity provider is the local test one
(tests/saml_idp_local.py). One test client is one browser: its cookie jar keeps each host's cookies apart. The front
strips /oap from the site's paths before the Platform sees them, so the site's routes are asked for here without it.

Each refusal is its own test and sets no session. Every guard was removed in turn and its test failed (the bite record
is docs/evidence/2026-11-18/r45-a43-bites.txt)."""
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import settings as settings_mod  # noqa: E402
from oap.auth import apikeys, handoff, saml, sessions, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SITE_NAME, DOMAIN = "site", "example.org"


# The stack's values for a site named "site" under example.org, used where the stack's own files are not beside oap/ (the Platform's release
# copy and its public repository carry oap/ alone). test_the_settings_are_the_stacks proves these are
# what the workspace's stack files render, wherever they are present.
STAND_IN = {"base_url": "https://site-platform.example.org", "root_path": "", "cookie_path": "/",
            "host_prefix": True, "site_app": "lablynx-one", "site_address": "https://site-teams.example.org"}
STACK_FILES = (os.path.join(REPO, "build", "stack", "provision", "oap.env.template"),
               os.path.join(REPO, "build", "stack", "lablynxone-stack.yml"))
HAVE_STACK = all(os.path.exists(f) for f in STACK_FILES)


def _stack_settings():
    """The stack's own values: provisioning's oap.env rendered for that site, and the api service's environment.
    Without the stack's files (a copy of oap/ alone), the stand-in of the same values."""
    if not HAVE_STACK:
        return dict(STAND_IN)
    text = open(os.path.join(REPO, "build", "stack", "provision", "oap.env.template"), encoding="utf-8").read()
    text = text.replace("{{SITE}}", SITE_NAME).replace("{{setting:DOMAIN}}", DOMAIN)
    env = dict(line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#") and "=" in line)
    stack = open(os.path.join(REPO, "build", "stack", "lablynxone-stack.yml"), encoding="utf-8").read()
    app = re.search(r'OAP_SITE_APP: "([^"]+)"', stack).group(1)
    address = re.search(r'OAP_SITE_ADDRESS: "([^"]+)"', stack).group(1)
    address = re.sub(r"\$\{SITE:\?[^}]*\}", SITE_NAME, address)
    address = re.sub(r"\$\{LABLYNXONE_TEAMS_SUFFIX-([^}]*)\}", r"\1", address)
    address = re.sub(r"\$\{LABLYNXONE_DOMAIN:-([^}]*)\}", DOMAIN, address)       # one domain for every address
    return {"base_url": env["OAP_BASE_URL"], "root_path": env["OAP_ROOT_PATH"], "cookie_path": env["OAP_SESSION_COOKIE_PATH"],
            "host_prefix": env["OAP_SESSION_COOKIE_HOST_PREFIX"] == "1", "site_app": app, "site_address": address}


STACK = _stack_settings()
PLATFORM = STACK["base_url"]                    # https://site-platform.example.org
SITE = STACK["site_address"]                    # https://site-teams.example.org
SITE_HOST = urlparse(SITE).hostname
SP_ENTITY = PLATFORM + "/auth/saml/metadata"
ACS = PLATFORM + "/auth/saml/acs"
SESSION = "__Host-oap_session"
BIND = "__Host-oap_signin_bind"


@pytest.mark.skipif(not HAVE_STACK, reason="a copy of oap/ alone: the stack's files are not part of it")
def test_the_settings_are_the_stacks():
    assert STACK == STAND_IN
    assert PLATFORM == "https://site-platform.example.org" and SITE == "https://site-teams.example.org"
    assert STACK["host_prefix"] and STACK["cookie_path"] == "/" and STACK["root_path"] == "" and STACK["site_app"] == "lablynx-one"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("handoff")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=PLATFORM, root_path=STACK["root_path"],
                              session_cookie_path=STACK["cookie_path"], session_cookie_host_prefix=STACK["host_prefix"],
                              site_app=STACK["site_app"], site_address=STACK["site_address"], timezone="America/Chicago",
                              pool_size=4, rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    settings_mod._cookie_rules(c)              # the Platform would start on these
    assert settings_mod.stack_site(c) == ("lablynx-one", SITE_HOST)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    return c


@pytest.fixture(scope="module")
def idp(pool, world):
    i = LocalIdP()
    with pool.tx() as tx:
        i.install(tx, binding=CODE_REDIRECT)
    return i


@pytest.fixture(scope="module")
def app(cfg, world, idp):
    from oap.main import create_app
    return create_app(cfg)


BROWSER_COOKIE_LIMIT = 4096        # what Chromium and Firefox keep of a cookie's name and value together (RFC 6265 6.1)
PROXY_HEADER_LIMIT = 4096          # nginx's default proxy_buffer_size on a 4 KB page: an answer's whole header block
FRONT_REQUEST_LINE = 8192          # the front's large_client_header_buffers 8k: a longer request line is refused as 414
SERVER_LINES = 160                 # what the server adds beyond the test client's view: status line, date, server, CRLFs


def header_bytes(response):
    return SERVER_LINES + sum(len(k) + len(v.encode("latin-1", "replace")) + 4 for k, v in response.headers.multi_items())


def browser(app):
    """One browser behind the stack's front. Like a real one, it ignores a Set-Cookie whose name and value pass
    BROWSER_COOKIE_LIMIT and keeps the cookie it had; like the front's nginx, it notes an answer whose headers pass
    PROXY_HEADER_LIMIT, which nginx would refuse as 502. A test client keeps any size, so without this an oversize
    cookie or answer would pass unseen. A dropped cookie is listed in b.oversize, an answer nginx would refuse in b.too_big."""
    from fastapi.testclient import TestClient
    b = TestClient(app, base_url=PLATFORM, follow_redirects=False)
    before = {}

    def remember(request):
        b.requests.append(request)
        before.clear()
        before.update({(c.name, c.domain, c.path): c for c in b.cookies.jar})

    def drop_oversize(response):
        if header_bytes(response) > PROXY_HEADER_LIMIT:
            b.too_big.append((response.request.url.path, header_bytes(response)))
        for header in response.headers.get_list("set-cookie"):
            pair = header.split(";", 1)[0]
            if len(pair.encode()) - 1 <= BROWSER_COOKIE_LIMIT:
                continue
            name = pair.split("=", 1)[0]
            b.oversize.append((name, len(pair) - 1))
            for c in [c for c in b.cookies.jar if c.name == name and c.domain.lstrip(".") == response.request.url.host]:
                b.cookies.jar.clear(c.domain, c.path, c.name)
                kept = before.get((c.name, c.domain, c.path))
                if kept is not None:
                    b.cookies.jar.set_cookie(kept)

    b.oversize, b.too_big, b.requests = [], [], []
    b.event_hooks = {"request": [remember], "response": [drop_oversize]}
    return b


def cookies_set(r, name):
    return [h for h in r.headers.get_list("set-cookie") if h.startswith(name + "=")]


def jar(b, name, host):
    return next((c.value for c in b.cookies.jar if c.name == name and c.domain.lstrip(".") == host), None)


def start_on_site(b, page="/one", **params):
    """The front's gate sends a signed-out person to /oap/auth/saml/login?next=<page> on the site."""
    return b.get(SITE + "/auth/saml/login", params=dict(next=page, **params))


def walk_to_code(b, idp, page="/one", email="alice@example.com", passive=False, nid=None, si=None):
    """From the site, through the Platform's own address and the identity provider, to the page that posts the code.
    Returns (the page's answer, the code, the action it posts to). si: the SessionIndex the provider sends (False: none)."""
    r = start_on_site(b, page, **({"passive": 1} if passive else {}))
    assert r.status_code == 302, r.text
    r = b.get(r.headers["location"])
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.sso_url
    req = xmldsig.parse(saml.inflate(parse_qs(loc.query)["SAMLRequest"][0]))
    assert req.get("AssertionConsumerServiceURL") == ACS      # the provider answers at the Platform's own address, as today
    nid = nid or "_nid" + os.urandom(4).hex()
    r = b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=req.get("ID"),
                                                       email=email, name_id=nid,
                                                       session_index=("_si-" + nid) if si is None else si),
                          "RelayState": req.get("ID")})
    assert r.status_code == 200, r.text
    form = re.search(r'<form id="f" method="post" action="([^"]+)"><input type="hidden" name="code" value="([^"]+)">', r.text)
    assert form, r.text
    return r, form.group(2), form.group(1)


def redeem(b, code):
    return b.post(SITE + "/auth/saml/handoff", data={"code": code})


def refused(b, r):
    """A refusal: 403 in plain words, no session cookie set, and nobody signed in on the site."""
    assert r.status_code == 403, r.text
    assert "Sign in again" in r.text
    assert not cookies_set(r, SESSION)
    assert b.get(SITE + "/api/v2/oap/session").status_code == 401


# ------------------------------------------------------------------------------------------------- the hand-over
def test_a_sign_in_on_the_site_is_sent_on_to_the_platforms_own_address_with_a_binding_cookie(app):
    b = browser(app)
    r = start_on_site(b, "/one?x=1")
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == PLATFORM + "/auth/saml/login"
    q = parse_qs(loc.query)
    assert q["next"] == [SITE + "/one?x=1"]
    bound = cookies_set(r, BIND)
    assert len(bound) == 1
    low = bound[0].lower()
    assert "secure" in low and "httponly" in low and "path=/" in low and "domain=" not in low
    assert "samesite=lax" in low                       # the two addresses are one site; a cross-site post never carries it (L5)
    value = bound[0].split(";")[0].split("=", 1)[1]
    assert q["bind"] == [handoff.bind_hash(value)] and value not in r.headers["location"]      # only its hash leaves the site
    assert jar(b, BIND, SITE_HOST) == value and jar(b, BIND, urlparse(PLATFORM).hostname) is None
    assert r.headers["cache-control"] == "no-store"


def test_after_the_assertion_the_code_is_posted_to_the_site_and_opens_a_session_there(app, idp, world, pool):
    b = browser(app)
    r, code, action = walk_to_code(b, idp, "/one")
    assert action == SITE + "/oap/auth/saml/handoff"                      # the site's /oap/auth/saml/handoff, in a form body
    assert "location" not in r.headers
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert "form-action https://%s" % SITE_HOST in r.headers["content-security-policy"]
    assert cookies_set(r, SESSION)                                        # the Platform's own address keeps its own session
    assert SESSION not in code and jar(b, SESSION, urlparse(PLATFORM).hostname) not in code
    got = redeem(b, code)
    assert got.status_code == 303, got.text
    assert got.headers["location"] == "/one"
    set_ = cookies_set(got, SESSION)
    assert len(set_) == 1 and "domain=" not in set_[0].lower() and "path=/" in set_[0].lower() and "secure" in set_[0].lower()
    assert not cookies_set(got, BIND)               # the binding stays until it expires, for a second tab's sign-in (L4)
    site_cookie, platform_cookie = jar(b, SESSION, SITE_HOST), jar(b, SESSION, urlparse(PLATFORM).hostname)
    assert site_cookie and platform_cookie and site_cookie != platform_cookie
    here = b.get(SITE + "/api/v2/oap/session").json()
    there = b.get(PLATFORM + "/api/v2/oap/session").json()
    assert here["userid"] == there["userid"] == world.users["alice"] and here["team"] == there["team"]
    with pool.tx() as tx:
        rows = tx.all("SELECT idp_id, saml_name_id, saml_session_index FROM oap.sessions WHERE id_hash = ANY(:h)",
                      h=[sessions.hash_cookie(site_cookie), sessions.hash_cookie(platform_cookie)])
    assert len(rows) == 2 and rows[0] == rows[1] and rows[0]["saml_session_index"]       # the same identity-provider session


def test_a_passive_sign_in_started_on_the_site_is_refused(app, idp):
    """#103 R42: no sign-in starts without the person, on the site either; nothing goes on to the provider."""
    b = browser(app)
    r = start_on_site(b, "/one", passive=1)
    assert r.status_code == 400 and "location" not in r.headers, r.text


# ---------------------------------------------------------------------------------------------------- refusals
def test_refused_without_the_binding_cookie(app, idp):
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp)
    b.cookies.delete(BIND, domain=SITE_HOST)
    refused(b, redeem(b, code))


def test_refused_with_another_browsers_binding_cookie(app, idp):
    b, other = browser(app), browser(app)
    _r, code, _a = walk_to_code(b, idp)
    assert start_on_site(other).status_code == 302                       # the other browser holds a binding cookie of its own
    refused(other, redeem(other, code))


def test_refused_when_the_code_was_spent_once(app, idp):
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp)
    value = jar(b, BIND, SITE_HOST)
    assert redeem(b, code).status_code == 303
    b2 = browser(app)                                                     # the same code, again, with the right binding
    b2.cookies.set(BIND, value, domain=SITE_HOST, path="/")
    refused(b2, redeem(b2, code))


def test_refused_when_the_code_is_past_60_seconds(app, idp, monkeypatch):
    assert handoff.LIFETIME_SECONDS == 60
    b = browser(app)
    monkeypatch.setattr(handoff, "LIFETIME_SECONDS", -1)                 # made as a code 61 seconds old would be
    _r, code, _a = walk_to_code(b, idp)
    monkeypatch.setattr(handoff, "LIFETIME_SECONDS", 60)
    refused(b, redeem(b, code))


def test_refused_when_the_code_is_altered_by_one_character(app, idp):
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp)
    body, mac = code.split(".")
    i = len(mac) // 2
    altered = body + "." + mac[:i] + ("A" if mac[i] != "A" else "B") + mac[i + 1:]
    refused(b, redeem(b, altered))


@pytest.mark.parametrize("change", ["another user", "another binding", "another page", "a later expiry"])
def test_refused_when_the_codes_contents_are_altered_under_its_signature(app, idp, world, change):
    """The attack that matters is a body edit under the original signature, not a broken signature."""
    import base64
    import json
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp)
    body, mac = code.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if change == "another user":
        claims["user"] = world.users["bob"] if "bob" in world.users else claims["user"] + 1
    elif change == "another binding":
        claims["bind"] = handoff.bind_hash("x" * 43)
    elif change == "another page":
        claims["next"] = "/elsewhere"
    else:
        claims["expires"] += 3600
    body2 = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode()
    assert body2 != body
    refused(b, redeem(b, body2 + "." + mac))
    assert redeem(b, code).status_code == 303            # the untouched code was not spent by the forgery, and still works


def test_two_sign_ins_in_two_tabs_of_one_browser_both_complete(app, idp):
    """Both tabs start a sign-in on the site, both reach their code, and both codes are redeemed."""
    b = browser(app)
    _r, first, _a = walk_to_code(b, idp, "/one?tab=1")
    _r, second, _a = walk_to_code(b, idp, "/one?tab=2")
    got = redeem(b, first)
    assert got.status_code == 303 and got.headers["location"] == "/one?tab=1", got.text
    got = redeem(b, second)
    assert got.status_code == 303 and got.headers["location"] == "/one?tab=2", got.text


@pytest.mark.parametrize("page,lands", [("/one?q=" + "a" * 1000, None), ("/one?q=" + '"' * 2000, "/one")])
def test_a_long_page_address_still_makes_a_code_that_is_redeemed(app, idp, page, lands):
    """A page as long as a sign-in allows (2048 characters) makes a code the site redeems: whole when it fits, and trimmed
    to its path when JSON escaping would not let it. Before, it was refused as 'not one this server made'."""
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp, page)
    assert len(code) <= handoff.MAX_CODE
    got = redeem(b, code)
    assert got.status_code == 303, got.text
    assert got.headers["location"] == (lands or page)


LONGEST = ("/" + "a" * 2047, "/one?" + '"' * 2043, "/" + "\u00e9" * 2047, "/" + '"' * 2047, "/one?q=" + "\U0001f600" * 2041)


PLAIN = ("/" + "a" * 2047, "/one?q=" + "a" * 2041)     # pages whose characters no address escapes


@pytest.mark.parametrize("page", LONGEST)
def test_a_sign_in_from_a_page_as_long_as_allowed_keeps_its_request_cookie(app, idp, page):
    """The pending-request cookie carries the page. At the longest page a sign-in allows (2048 characters, of the
    kinds JSON escapes most), the browser keeps every cookie it is given and the sign-in completes, landing on the page
    or, when it had to be trimmed, on its path. Before, the cookie passed 4096 bytes, a browser ignored it, and the
    identity provider's answer matched no request. Every answer on the way also fits the front's proxy buffer, for
    every shape: before, a page whose characters an address escapes (to three or six times its length) overflowed it in the
    addresses that carry it, and the front would have answered 502."""
    assert len(page) == 2048 and saml.safe_next(page, SITE) in (page, page.split("?", 1)[0], "/")
    if page in PLAIN:
        assert saml.safe_next(page, SITE) == page
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp, page)
    got = redeem(b, code)
    assert got.status_code == 303, got.text
    assert got.headers["location"] in (page, page.split("?", 1)[0], "/"), got.headers["location"][:80]
    assert b.oversize == [], b.oversize
    assert b.too_big == [], b.too_big
    # every address an answer sent the browser to (the first request is the page's own, not ours) fits the front's line
    sent_to = [len(r.url.raw_path) for r in b.requests[1:]]
    assert sent_to and max(sent_to) <= FRONT_REQUEST_LINE, ("a request line the front refuses as 414", sent_to)


def test_four_tabs_of_long_pages_all_sign_in(app, idp):
    """As many sign-ins as one browser holds at once (MAX_PENDING), each from a long page, all complete."""
    b = browser(app)
    pages = ["/one?tab=%d&q=" % i + "x" * 2000 for i in range(saml.MAX_PENDING)]
    walks = []
    for page in pages:
        r = start_on_site(b, page)
        assert r.status_code == 302, r.text
        walks.append(r.headers["location"])
    sent = []
    for loc in walks:
        r = b.get(loc)
        assert r.status_code == 302, r.text
        q = parse_qs(urlparse(r.headers["location"]).query)
        sent.append(xmldsig.parse(saml.inflate(q["SAMLRequest"][0])).get("ID"))
    assert b.oversize == [], b.oversize
    for rid in sent:
        nid = "_nid" + os.urandom(4).hex()
        r = b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid, email="alice@example.com",
                                                           name_id=nid, session_index="_si-" + nid), "RelayState": rid})
        assert r.status_code == 200, r.text
        code = re.search(r'name="code" value="([^"]+)"', r.text).group(1)
        assert redeem(b, code).status_code == 303
    assert b.oversize == [] and b.too_big == [], (b.oversize, b.too_big)


@pytest.mark.parametrize("site", [SITE, ""])
def test_the_pending_request_cookie_always_fits_a_browser(site):
    """Every shape: MAX_PENDING sign-ins at once, each with the longest page of each kind, as a page on the site
    (the hand-over) and as a path here, always pack within the limit and still verify. Pages that fit are left whole, and a
    trimmed page is only ever cut to its path or its site's root."""
    pepper, name = b"p" * 32, "__Host-" + saml.REQ_COOKIE
    for page in LONGEST + ("/short?x=1",):
        items = [{"rid": saml.new_id(), "next": site + page, "passive": 0, "idp": 1, "exp": 4102444800, "team": None,
                  "handoff": "0" * 64} for _ in range(saml.MAX_PENDING)]
        value = saml.fit_pending(pepper, items, name)
        assert len(name) + 1 + len(value) <= saml.PENDING_COOKIE_LIMIT <= BROWSER_COOKIE_LIMIT // 2, page[:20]
        kept = saml.unpack_pending(pepper, value)
        assert [p["rid"] for p in kept] == [p["rid"] for p in items], page[:20]
        for p in kept:
            assert p["next"] in (site + page, site + page.split("?", 1)[0], site + "/"), p["next"][:60]
        if page == "/short?x=1":
            assert all(p["next"] == site + page for p in kept)


def test_every_page_a_sign_in_allows_fits_a_code():
    pepper = b"p" * 32
    for page in ("/" + "a" * 2047, "/one?" + '"' * 2042, "/" + "é" * 2047, "/" + '"' * 2047):
        code = handoff.make(pepper, 1, 1, "cookie", "0" * 64, page)
        assert len(code) <= handoff.MAX_CODE and handoff.read(pepper, code) is not None, page


# --------------------------------------------------------------------------------------------- half a stack (L3)
def test_the_platform_does_not_start_with_a_separate_site_and_no_host_prefixed_names(tmp_path):
    """OAP_SITE_* naming a host other than the Platform's own, with OAP_SESSION_COOKIE_HOST_PREFIX off, stops the
    Platform at start instead of switching the hand-over off in silence. On, it starts."""
    base = ("OAP_BASE_URL=%s\nOAP_SITE_APP=%s\nOAP_SITE_ADDRESS=%s\n" % (PLATFORM, STACK["site_app"], SITE))
    off = tmp_path / "off.env"
    off.write_text(base)
    with pytest.raises(ValueError, match="OAP_SESSION_COOKIE_HOST_PREFIX"):
        settings_mod.load(env_file=str(off))
    on = tmp_path / "on.env"
    on.write_text(base + "OAP_SESSION_COOKIE_HOST_PREFIX=1\n")
    assert settings_mod.stack_site(settings_mod.load(env_file=str(on))) == ("lablynx-one", SITE_HOST)
    same = tmp_path / "same.env"                     # the site on the Platform's own host needs no hand-over, and starts
    same.write_text("OAP_BASE_URL=%s\nOAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=%s\n" % (PLATFORM, PLATFORM))
    assert settings_mod.load(env_file=str(same)).site_address == PLATFORM


def test_refused_when_its_platform_session_has_ended(app, idp, pool):
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp)
    with pool.tx() as tx:
        sessions.revoke(tx, jar(b, SESSION, urlparse(PLATFORM).hostname))
    refused(b, redeem(b, code))


@pytest.mark.parametrize("elsewhere", ["https://evil.example/one", "https://site-lablynx-one.example.org/one",
                                       "https://site-teams.example.org.evil.example/one"])
def test_refused_when_the_destination_is_not_the_stacks_site(app, elsewhere):
    b = browser(app)
    r = b.get(PLATFORM + "/auth/saml/login", params={"next": elsewhere, "bind": "0" * 64})
    assert r.status_code == 400, r.text
    assert not cookies_set(r, saml.req_cookie_name(app.state.settings))


def test_the_site_cannot_be_named_by_the_request(app, idp):
    """A sign-in started at an address that is not the site (any Host header) is not sent on, and the code is redeemed
    only at the site."""
    b = browser(app)
    r = b.get("https://evil.example/auth/saml/login", params={"next": "/one"})
    assert r.status_code == 302 and urlparse(r.headers["location"]).netloc != urlparse(PLATFORM).netloc
    assert not cookies_set(r, BIND)
    _r, code, action = walk_to_code(b, idp)
    assert urlparse(action).hostname == SITE_HOST
    assert b.post(PLATFORM + "/auth/saml/handoff", data={"code": code}).status_code == 404


def test_a_sign_in_for_the_site_cannot_start_at_the_platform_without_a_binding(app):
    b = browser(app)
    r = b.get(PLATFORM + "/auth/saml/login", params={"next": SITE + "/one"})
    assert r.status_code == 400, r.text


# --------------------------------------------------------------------------------------------------- signing out
def _signed_in_on_both(app, idp, nid=None, si=None):
    b = browser(app)
    _r, code, _a = walk_to_code(b, idp, nid=nid, si=si)
    assert redeem(b, code).status_code == 303
    assert b.get(SITE + "/api/v2/oap/session").status_code == 200 and b.get(PLATFORM + "/api/v2/oap/session").status_code == 200
    return b


@pytest.mark.parametrize("index", ["per sign-in", "none"])
@pytest.mark.parametrize("where", [SITE, PLATFORM])
def test_signing_out_at_either_address_ends_both_sessions(app, idp, where, index):
    """A real provider's name_id is stable per person, so both browsers carry the same one; the
    SessionIndex is either the provider's own per sign-in, or absent, which SAML allows."""
    nid = "_nid" + os.urandom(4).hex()
    def si():
        return False if index == "none" else "_si-" + os.urandom(4).hex()
    b = _signed_in_on_both(app, idp, nid=nid, si=si())
    other = _signed_in_on_both(app, idp, nid=nid, si=si())               # another sign-in of the same person stays
    token = b.get(where + "/api/v2/oap/session").json()["csrf_token"]
    assert b.delete(where + "/api/v2/oap/session", headers={"X-CSRF-Token": token}).status_code == 200
    assert b.get(SITE + "/api/v2/oap/session").status_code == 401
    assert b.get(PLATFORM + "/api/v2/oap/session").status_code == 401
    assert other.get(SITE + "/api/v2/oap/session").status_code == 200 and other.get(PLATFORM + "/api/v2/oap/session").status_code == 200


def test_v724_signing_in_again_on_the_site_ends_the_browsers_previous_sessions_at_both_addresses(app, idp):
    """ASVS V7.2.4: a new sign-in ends the session the browser already had, at the site and at the Platform's address."""
    b = _signed_in_on_both(app, idp)
    old_site, old_platform = jar(b, SESSION, SITE_HOST), jar(b, SESSION, urlparse(PLATFORM).hostname)
    _r, code, _a = walk_to_code(b, idp)
    assert redeem(b, code).status_code == 303
    assert jar(b, SESSION, SITE_HOST) != old_site and jar(b, SESSION, urlparse(PLATFORM).hostname) != old_platform
    assert b.get(SITE + "/api/v2/oap/session").status_code == 200 and b.get(PLATFORM + "/api/v2/oap/session").status_code == 200
    for where, host, old in ((SITE, SITE_HOST, old_site), (PLATFORM, urlparse(PLATFORM).hostname, old_platform)):
        stale = browser(app)
        stale.cookies.set(SESSION, old, domain=host)
        assert stale.get(where + "/api/v2/oap/session").status_code == 401, where


def test_v724_signing_in_directly_at_the_platform_ends_the_browsers_previous_session(app, idp):
    b = _signed_in_on_both(app, idp)
    old_site, old_platform = jar(b, SESSION, SITE_HOST), jar(b, SESSION, urlparse(PLATFORM).hostname)
    r = b.get(PLATFORM + "/auth/saml/login", params={"idp": idp.id})
    assert r.status_code == 302, r.text
    rid = xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0])).get("ID")
    nid = "_nid" + os.urandom(4).hex()
    r = b.post(ACS, data={"SAMLResponse": idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid,
                                                       email="alice@example.com", name_id=nid, session_index="_si-" + nid),
                          "RelayState": rid})
    assert r.status_code == 302, r.text
    for where, host, old in ((SITE, SITE_HOST, old_site), (PLATFORM, urlparse(PLATFORM).hostname, old_platform)):
        stale = browser(app)
        stale.cookies.set(SESSION, old, domain=host)
        assert stale.get(where + "/api/v2/oap/session").status_code == 401, where


def test_a_signed_sign_out_from_the_identity_provider_ends_both(app, idp):
    b = browser(app)
    nid = "_nid" + os.urandom(4).hex()
    _r, code, _a = walk_to_code(b, idp, nid=nid)
    assert redeem(b, code).status_code == 303
    q = idp.redirect_query("SAMLRequest", idp.logout_request(SP_ENTITY, PLATFORM + "/auth/saml/sls", nid, "_si-" + nid))
    assert browser(app).get(PLATFORM + "/auth/saml/sls?" + q).status_code == 302
    assert b.get(SITE + "/api/v2/oap/session").status_code == 401 and b.get(PLATFORM + "/api/v2/oap/session").status_code == 401


# ------------------------------------------------------------------------------------- where nothing changes (h)
def test_the_hand_over_needs_the_host_prefixed_cookie_names(app, cfg, monkeypatch):
    """Without the __Host- names a neighboring host could plant the binding cookie, so the hand-over stays off."""
    monkeypatch.setattr(cfg, "session_cookie_host_prefix", False)
    assert handoff.site(cfg) is None
    b = browser(app)
    r = b.get(SITE + "/auth/saml/login", params={"next": "/one"})
    assert r.status_code == 302 and not urlparse(r.headers["location"]).netloc.endswith(urlparse(PLATFORM).netloc)
    assert b.post(SITE + "/auth/saml/handoff", data={"code": "x.y"}).status_code == 404


@pytest.mark.parametrize("case", ["own-site", "unset", "same-host"])
def test_without_a_separate_site_the_routes_answer_as_before(app, idp, cfg, monkeypatch, case):
    if case == "own-site":        # the Platform's base address is LabLynx.One's own site, at /oap; no stack site
        here = "https://one.example.org"
        monkeypatch.setattr(cfg, "base_url", here)
        monkeypatch.setattr(cfg, "root_path", "/oap")
        monkeypatch.setattr(cfg, "session_cookie_host_prefix", False)
        monkeypatch.setattr(cfg, "session_cookie_path", "")
        monkeypatch.setattr(cfg, "site_app", "")
        monkeypatch.setattr(cfg, "site_address", "")
    elif case == "unset":         # a stack's Platform with OAP_SITE_APP and OAP_SITE_ADDRESS unset
        here = SITE
        monkeypatch.setattr(cfg, "site_app", "")
        monkeypatch.setattr(cfg, "site_address", "")
    else:                         # a server moving from 2.x with LABLYNXONE_TEAMS_SUFFIX=-platform: the site is the Platform's host
        here = PLATFORM
        monkeypatch.setattr(cfg, "site_address", PLATFORM)
    assert handoff.site(cfg) is None
    b = browser(app)
    r = b.get(here + "/auth/saml/login", params={"next": "/one"})
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert "%s://%s%s" % (loc.scheme, loc.netloc, loc.path) == idp.sso_url          # straight to the provider, as before
    assert not cookies_set(r, BIND) and not cookies_set(r, "oap_signin_bind")
    assert b.get(here + "/auth/saml/login", params={"next": SITE + "/one", "bind": "0" * 64}).status_code == 400
    assert b.post(here + "/auth/saml/handoff", data={"code": "x.y"}).status_code == 404


# ------------------------------------------------------------------------- the ticket route's sign-in on the site
def test_a_ticket_asked_for_signed_out_on_the_site_signs_in_through_the_sites_own_route(app):
    """LabLynx.One's sign-on page sends a signed-out browser to the ticket route at the address it publishes (<site>/oap).
    On the site, the ticket route's way to sign in is the site's /oap/auth/saml/login, which starts the hand-over, and it
    comes back to the ticket route there. At the Platform's own address it is as before."""
    b = browser(app)
    q = "app=lablynx-one&state=s1"
    r = b.get(SITE + "/api/v2/oap/application-tickets/start?" + q)
    assert r.status_code in (302, 303), r.text
    loc = urlparse(r.headers["location"])
    assert loc.path == "/oap/auth/saml/login" and not loc.netloc
    assert parse_qs(loc.query)["next"] == ["/oap/api/v2/oap/application-tickets/start?" + q]
    r = b.get(PLATFORM + "/api/v2/oap/application-tickets/start?" + q)
    loc = urlparse(r.headers["location"])
    assert loc.path == "/auth/saml/login" and parse_qs(loc.query)["next"] == ["/api/v2/oap/application-tickets/start?" + q]


# ------------------------------------------------------------------------------- a person's writes on the site
def _write(b, where, origin, fetch_site="same-origin"):
    """What a page's fetch sends for a cookie-authenticated write: switch to the team the session is already in (a write that
    changes nothing, through the same check every write meets), with the session's token, the page's Origin and the
    browser's Sec-Fetch-Site."""
    s = b.get(where + "/api/v2/oap/session").json()
    return b.patch(where + "/api/v2/oap/session", json={"team": s["team"]},
                   headers={"X-CSRF-Token": s["csrf_token"], "Origin": origin, "Sec-Fetch-Site": fetch_site})


def test_a_write_from_a_page_on_the_site_is_taken_through_the_published_prefix(app, idp):
    """A person signed in on the site writes from LabLynx.One's page there: the browser sends Origin https://<site>-teams to
    <site>-teams/oap/api/v2/... (the front strips /oap). It is taken, as it is at the Platform's own address from its own
    pages."""
    b = _signed_in_on_both(app, idp)
    got = _write(b, SITE, SITE)
    assert got.status_code == 200, got.text
    assert _write(b, PLATFORM, PLATFORM).status_code == 200


@pytest.mark.parametrize("origin", ["https://evil.example", "https://site-other.example.org",
                                    "http://site-teams.example.org", "https://site-teams.example.org:8443",
                                    "null"])
def test_a_write_from_any_other_origin_is_still_refused_on_the_site(app, idp, origin):
    b = _signed_in_on_both(app, idp)
    got = _write(b, SITE, origin)
    assert got.status_code == 403 and "another site or address" in got.text, got.text


def test_the_sites_origin_is_taken_only_at_the_site(app, idp):
    """The site's Origin does not open the Platform's own address: there a write still comes from that address alone."""
    b = _signed_in_on_both(app, idp)
    assert _write(b, PLATFORM, SITE).status_code == 403


def test_a_write_the_browser_says_came_from_a_neighbor_is_refused_on_the_site(app, idp):
    b = _signed_in_on_both(app, idp)
    assert _write(b, SITE, SITE, fetch_site="same-site").status_code == 403


def test_without_a_separate_site_the_sites_origin_opens_nothing(app, idp, cfg, monkeypatch):
    """With OAP_SITE_APP and OAP_SITE_ADDRESS unset, only the Platform's own address is a write's origin."""
    b = _signed_in_on_both(app, idp)
    monkeypatch.setattr(cfg, "site_app", "")
    monkeypatch.setattr(cfg, "site_address", "")
    assert _write(b, SITE, SITE).status_code == 403
    assert _write(b, PLATFORM, PLATFORM).status_code == 200


# ------------------------------------------------------------------------------------- one idle clock (#103 R42)
def _both_rows(pool, nid):
    with pool.tx(readonly=True) as tx:
        return [dict(r) for r in tx.all("SELECT id_hash, created_at, last_seen_at, expires_at FROM oap.sessions "
                                          "WHERE saml_name_id = :n AND revoked_at IS NULL ORDER BY id_hash", n=nid)]


def test_the_hand_over_never_restarts_the_idle_clock(app, idp, pool):
    """The session the hand-over opens at the other address takes the first one's last activity, so moving between
    addresses gives no fresh idle period."""
    b = browser(app)
    nid = "_nid" + os.urandom(4).hex()
    _r, code, _a = walk_to_code(b, idp, nid=nid)
    with pool.tx() as tx:      # the platform session was last used 5 minutes ago
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '5 minutes', "
               "expires_at = now() + interval '10 minutes' WHERE saml_name_id = :n", n=nid)
    assert redeem(b, code).status_code == 303
    rows = _both_rows(pool, nid)
    assert len(rows) == 2 and rows[0]["created_at"] == rows[1]["created_at"]
    assert rows[0]["last_seen_at"] == rows[1]["last_seen_at"]
    assert abs((rows[0]["expires_at"] - rows[1]["expires_at"]).total_seconds()) < 1


@pytest.mark.parametrize("where", [SITE, PLATFORM])
def test_the_activity_signal_at_either_address_moves_both_sessions_of_the_sign_in(app, idp, pool, where):
    nid = "_nid" + os.urandom(4).hex()
    b = _signed_in_on_both(app, idp, nid=nid)
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '3 minutes', "
               "expires_at = now() + interval '12 minutes' WHERE saml_name_id = :n", n=nid)
    token = b.get(where + "/api/v2/oap/session").json()["csrf_token"]
    r = b.post(where + "/api/v2/oap/session/activity", headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
    rows = _both_rows(pool, nid)
    assert rows[0]["last_seen_at"] == rows[1]["last_seen_at"] and rows[0]["expires_at"] == rows[1]["expires_at"]
    with pool.tx(readonly=True) as tx:
        assert all(r["last_seen_at"] > tx.val("SELECT now() - interval '1 minute'") for r in rows)


def test_when_the_idle_limit_passes_both_addresses_end_together(app, idp, pool):
    nid = "_nid" + os.urandom(4).hex()
    b = _signed_in_on_both(app, idp, nid=nid)
    with pool.tx() as tx:
        tx.run("UPDATE oap.sessions SET last_seen_at = now() - interval '16 minutes' WHERE saml_name_id = :n", n=nid)
    assert b.get(SITE + "/api/v2/oap/session").status_code == 401
    assert b.get(PLATFORM + "/api/v2/oap/session").status_code == 401

# ------------------------------------------------------------------------ where the sign-in is handed back (a setting)
def test_the_return_path_is_a_setting_that_defaults_to_oap(cfg):
    """The pinned Platform handed a sign-in back only to <site>/oap/. OAP_SITE_SIGNIN_PREFIX names the path the front
    publishes the Platform at; unset it is /oap, as before. A value that is not a plain path stops the start."""
    assert settings_mod.Settings().site_signin_prefix == "/oap" == handoff.SITE_PREFIX and handoff.site_prefix(cfg) == "/oap"
    for bad in ("oap", "/oap/", "//x", "/a/../b", "/a b", "http://x/oap", "/"):
        c = settings_mod.Settings(site_signin_prefix=bad)
        with pytest.raises(ValueError, match="OAP_SITE_SIGNIN_PREFIX"):
            settings_mod._site_rules(c)
    for good in ("", "/oap", "/platform/v1"):
        settings_mod._site_rules(settings_mod.Settings(site_signin_prefix=good))


@pytest.mark.parametrize("prefix", ["/platform", "/a/b", ""])
def test_the_code_is_posted_to_the_configured_return_path(app, idp, cfg, monkeypatch, prefix):
    monkeypatch.setattr(cfg, "site_signin_prefix", prefix)
    b = browser(app)
    r, code, action = walk_to_code(b, idp, "/one")
    assert action == SITE + prefix + "/auth/saml/handoff"
    assert "form-action https://%s" % SITE_HOST in r.headers["content-security-policy"]


def test_the_ticket_route_signs_in_through_the_configured_return_path(app, cfg, monkeypatch):
    monkeypatch.setattr(cfg, "site_signin_prefix", "/platform")
    q = "app=lablynx-one&state=s1"
    r = browser(app).get(SITE + "/api/v2/oap/application-tickets/start?" + q)
    loc = urlparse(r.headers["location"])
    assert loc.path == "/platform/auth/saml/login"
    assert parse_qs(loc.query)["next"] == ["/platform/api/v2/oap/application-tickets/start?" + q]


def test_the_env_value_reaches_the_settings(tmp_path):
    f = tmp_path / "x.env"
    f.write_text("OAP_SITE_SIGNIN_PREFIX=/platform\n")
    assert settings_mod.load(env_file=str(f)).site_signin_prefix == "/platform"
