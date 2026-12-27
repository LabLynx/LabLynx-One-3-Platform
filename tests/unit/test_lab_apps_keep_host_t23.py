# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#152 T23 (#157 A6, R10): a lab's apps setting never takes away the application every app is drawn in.

Found live on teams.lablynx.one (r60, 12-26): the lab screen's "Only the apps I tick" list does not offer that
application, so a lab saved with [stability, labdrive], or with nothing ticked, left its teams with no application to
sign in to, and every member's next fresh sign-in stopped at a raw 403 "This application is not switched on for your
team." at /application-tickets/start (may_use refused). The lab list still narrows every other app.
"""
import itertools
import uuid

from oap.auth import apikeys, signup
from oap.people.labportal import HOST_APP

RUN = uuid.uuid4().hex[:6]
_n = itertools.count(1)


def _owner(cfg, pool, free):
    n = next(_n)
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'T23', 'Lab', true) "
                     "RETURNING id", e="t23-%s-%d@labs.test" % (RUN, n))
        tid = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="T23 %s team %d" % (RUN, n))
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_owner, is_admin) VALUES (:u, :t, true, true)", u=uid, t=tid)
        if free:      # a Free sign-up team: the site gives it its own list, the free_signup_apps setting's
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=signup.APPS_PREFIX + str(tid), v=HOST_APP)
        _k, key = apikeys.create(tx, pepper, uid, tid, "t23", can_write=True)
    return tid, {"Authorization": key}


def _lab(client, h, tid, apps):
    r = client.post("/api/v2/oap/labs", json={"name": "T23 Lab %s %d" % (RUN, next(_n)), "teams": [tid]}, headers=h)
    assert r.status_code in (200, 201), r.text
    lid = r.json()["id"]
    assert client.patch("/api/v2/oap/labs/%d" % lid, json={"apps": apps}, headers=h).status_code == 200
    return lid


def test_a_free_team_in_a_lab_that_ticks_other_apps_can_still_sign_in(client, cfg, pool):
    tid, h = _owner(cfg, pool, free=True)
    _lab(client, h, tid, ["stability", "labdrive"])
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, tid) == [HOST_APP]
        assert signup.may_use(tx, tid, HOST_APP)              # the live 403 at application-tickets/start
        assert not signup.may_use(tx, tid, "stability")       # its own list never had it: still not offered
        assert signup.all_team_apps(tx)[tid] == [HOST_APP]


def test_a_lab_with_nothing_ticked_still_leaves_the_host_application(client, cfg, pool):
    tid, h = _owner(cfg, pool, free=False)
    _lab(client, h, tid, [])
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, tid) == [HOST_APP]
        assert signup.may_use(tx, tid, HOST_APP)
        assert not signup.may_use(tx, tid, "stability")


def test_an_enterprise_team_keeps_the_host_and_only_the_ticked_apps(client, cfg, pool):
    tid, h = _owner(cfg, pool, free=False)
    _lab(client, h, tid, ["stability", "labdrive"])
    with pool.tx(readonly=True) as tx:
        assert signup.team_apps(tx, tid) == [HOST_APP, "stability", "labdrive"]
        assert signup.may_use(tx, tid, HOST_APP) and signup.may_use(tx, tid, "labdrive")
        assert not signup.may_use(tx, tid, "uot")             # the lab still narrows every other app


def test_with_lab_keeps_the_host_and_reads_none_as_every_app():
    assert signup._with_lab(None, None) is None
    assert signup._with_lab(["a"], None) == ["a"]
    assert signup._with_lab([HOST_APP, "a", "b"], ["b"]) == [HOST_APP, "b"]
    assert signup._with_lab(["a"], ["b"]) == []                 # a team list without the host is not given it
    assert signup._with_lab(None, [HOST_APP, "b"]) == [HOST_APP, "b"]
