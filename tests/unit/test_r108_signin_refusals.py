# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A refused sign-in is a refused try (#103 R95 (3), R108): the sign-in answer and the hand-over code's redemption, when they
refuse, are kept in oap.refused_tries as kind signin, by source address, before the refusal is sent, and the person is told
what they were told before. Runs against this file's own scratch database and the local test identity provider."""
import datetime as dt
import itertools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import timefmt  # noqa: E402
from oap.audit import refused  # noqa: E402
from oap.people import standing  # noqa: E402
from test_signup import open_site, put, sign_in  # noqa: E402,F401
from test_sso import app, browser, cfg, idp  # noqa: E402,F401

_n = itertools.count(1)


def _tries(pool, top):
    with pool.tx() as tx:
        return [dict(r) for r in tx.all("SELECT * FROM oap.refused_tries WHERE id > :t ORDER BY id", t=top)]


def _top(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")


def test_a_sign_in_to_an_ended_account_is_a_refused_try_and_says_what_it_said(app, idp, open_site, pool):
    email = "r108-%d@signup.test" % next(_n)
    b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 302
    with pool.tx() as tx:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)
        tx.run("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u", u=uid)
        tx.run("UPDATE oap.users SET valid_until = :d WHERE id = :u", d=timefmt.today() - dt.timedelta(days=1), u=uid)
    top = _top(pool)
    b, r = sign_in(app, idp, email, uid="u-" + email)
    assert r.status_code == 403 and r.json()["message"] == standing.CANT_SIGN_IN       # unchanged for the person
    rows = _tries(pool, top)
    assert [x["kind"] for x in rows] == [refused.KIND_SIGNIN]
    assert rows[0]["who_kind"] == "source" and rows[0]["route"].startswith("POST /auth/saml/")
    assert email not in " ".join(str(v) for v in rows[0].values())                    # never who they said they were
