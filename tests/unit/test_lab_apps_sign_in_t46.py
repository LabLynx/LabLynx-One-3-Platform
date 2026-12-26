# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#152 T46 (the A6 defect found live by T23B on r60): a member of a lab whose apps were narrowed signs in fresh and is
sent on to the application, never stopped at a raw 403.

On teams.lablynx.one (r60, 12-26) a lab saved with only Stability and LabDrive ticked, or with nothing ticked, made every
member's next fresh sign-in end on the JSON page {"code":403,"message":"This application is not switched on for your
team."} at /application-tickets/start: the lab screen never offers the application every other app is drawn in
(labportal.HOST_APP), so the lab's list took it away. Here the whole path runs as the person meets it: a real SAML
sign-in through the local test identity provider into a team whose lab narrows its apps, then the ticket start the
application sends the tab to. Every test here fails on r60's oap/auth/signup.py (403) and passes now.
"""
import itertools
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap.auth import apikeys, signup  # noqa: E402
from oap.people.labportal import HOST_APP  # noqa: E402
from test_signup import open_site, put, sign_in  # noqa: E402,F401
from test_sso import app, cfg, idp  # noqa: E402,F401
from test_packages_api import ready  # noqa: E402
from test_signup_team_db import START  # noqa: E402

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)
_READY = set()


def _web(tmp_path, client, app):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
    was = client.app.state.settings.web_settings_file
    client.app.state.settings.web_settings_file = str(web)
    app.state.settings.web_settings_file = str(web)
    return was


def _team_in_lab(cfg, pool, client, apps):
    """An Enterprise team (no app list of its own) whose owner puts it in a lab and saves the lab's apps."""
    n = next(_n)
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'T46', 'Owner', true) "
                     "RETURNING id", e="t46-owner-%s-%d@labs.test" % (RUN, n))
        tid = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="T46 %s team %d" % (RUN, n))
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_owner, is_admin) VALUES (:u, :t, true, true)", u=uid, t=tid)
        _k, key = apikeys.create(tx, pepper, uid, tid, "t46", can_write=True)
    h = {"Authorization": key}
    r = client.post("/api/v2/oap/labs", json={"name": "T46 Lab %s %d" % (RUN, n), "teams": [tid]}, headers=h)
    assert r.status_code in (200, 201), r.text
    assert client.patch("/api/v2/oap/labs/%d" % r.json()["id"], json={"apps": apps}, headers=h).status_code == 200
    return tid


def _member_signs_in(app, idp, pool, tid):
    """A fresh sign-in of a new person, who joins the lab's team (saml_team_default names it)."""
    put(pool, "saml_team_default", str(tid))
    b, r = sign_in(app, idp, "t46-member-%s-%d@labs.test" % (RUN, next(_n)))
    assert r.status_code == 302, r.text
    s = b.get("/api/v2/oap/session").json()
    assert s["team"] == tid
    return b, s


def _setup(app, client, world, tmp_path):
    was = _web(tmp_path, client, app)
    for key in (HOST_APP, "stability", "uot"):
        if key not in _READY:          # a version never changes: each application is uploaded once per file
            ready(client, world, key, permissions=("api:identity.read",))
            _READY.add(key)
    return was


def _restore(app, client, was):
    client.app.state.settings.web_settings_file = was
    app.state.settings.web_settings_file = was


def test_a_member_of_a_lab_that_ticks_only_other_apps_lands_in_the_application(app, idp, open_site, pool, client, world,
                                                                                cfg, tmp_path):
    was = _setup(app, client, world, tmp_path)
    try:
        tid = _team_in_lab(cfg, pool, client, ["stability", "labdrive"])
        b, s = _member_signs_in(app, idp, pool, tid)
        first = b.get(START, params={"app": HOST_APP, "state": "first"})
        assert first.status_code == 302, first.text                   # r60: 403 "not switched on for your team"
        assert first.headers["location"].startswith("https://") and "ticket=" in first.headers["location"]
        assert HOST_APP in s["apps"] and "stability" in s["apps"]     # the session names the app the person is in
        ok = b.get(START, params={"app": "stability", "state": "x"})
        assert ok.status_code == 302 and "ticket=" in ok.headers["location"], ok.text
        no = b.get(START, params={"app": "uot", "state": "x"})        # the lab still narrows every other app
        assert no.status_code == 403 and "not switched on for your team" in no.text
    finally:
        _restore(app, client, was)


def test_a_member_of_a_lab_with_nothing_ticked_still_lands_in_the_application(app, idp, open_site, pool, client, world,
                                                                              cfg, tmp_path):
    was = _setup(app, client, world, tmp_path)
    try:
        tid = _team_in_lab(cfg, pool, client, [])
        b, s = _member_signs_in(app, idp, pool, tid)
        first = b.get(START, params={"app": HOST_APP, "state": "first"})
        assert first.status_code == 302 and "ticket=" in first.headers["location"], first.text
        assert s["apps"] == [HOST_APP]
        no = b.get(START, params={"app": "stability", "state": "x"})
        assert no.status_code == 403
    finally:
        _restore(app, client, was)
