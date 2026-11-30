# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A pooled database connection the database closed while it sat idle (the database restarted under a running
service, or the network cut an idle connection) is replaced, not handed to the next request as a 500.

Found when a sign-in start for a disabled, emptied identity provider answered 500 on a stack server, where the same
code on a fresh process answers 400 "No such identity provider is enabled." The provider logic was never reached: the
request's first statement failed on a dead pooled connection."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import db, settings as settings_mod  # noqa: E402
from oap.auth import apikeys  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

BASE = "https://testserver"


@pytest.fixture(scope="module")
def cfg(scratchdb, tmp_path_factory):
    t = tmp_path_factory.mktemp("oappool")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    return c


def _kill_idle(pool):
    """The database closes every connection the pool holds idle, as a database restart does."""
    held = list(pool._idle.queue)
    assert held, "the pool holds no idle connection to close"
    pids = [c.run("SELECT pg_backend_pid()")[0][0] for c in held]
    other = db.connect(pool.params)
    try:
        for pid in pids:
            other.run("SELECT pg_terminate_backend(:p)", p=pid)
    finally:
        other.close()
    return len(pids)


def test_a_connection_the_database_closed_is_replaced_not_answered_500(pool):
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT 1") == 1
    assert _kill_idle(pool) == 1
    with pool.tx(readonly=True) as tx:                       # before the fix: InterfaceError (network error)
        assert tx.val("SELECT 2") == 2
    assert pool._made == 1                                   # the dead one was counted out, the new one in


def test_every_dead_idle_connection_is_skipped(pool):
    (a, _), (b, _) = pool._get(), pool._get()                    # two connections, both put back idle
    pool._put(a)
    pool._put(b)
    assert _kill_idle(pool) >= 2
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT 3") == 3
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT 4") == 4


def test_a_failure_inside_the_transaction_is_not_retried(pool):
    """Only the BEGIN of a reused idle connection is retried: once a statement of the request has run, an error goes up."""
    calls = []
    with pytest.raises(ZeroDivisionError):
        with pool.tx(readonly=True) as tx:
            calls.append(tx.val("SELECT 5"))
            raise ZeroDivisionError
    assert calls == [5]


def test_sign_in_start_for_a_disabled_emptied_provider_is_refused_after_the_database_closed_its_connection(cfg, pool, world):
    """GET /auth/saml/login?idp=N for a provider disabled and emptied answers 400, also when the
    service's pooled connection was closed by the database while it sat idle."""
    from fastapi.testclient import TestClient
    from oap.main import create_app
    i = LocalIdP()
    with pool.tx() as tx:
        iid = i.install(tx, binding=CODE_REDIRECT, name="Stress test (temporary)")
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=iid)
        tx.run("DELETE FROM oap.idp_endpoints WHERE idp_id = :i", i=iid)
        tx.run("DELETE FROM oap.idp_certs WHERE idp_id = :i", i=iid)
    app = create_app(cfg)
    with TestClient(app, base_url=BASE, follow_redirects=False) as b:
        r = b.get("/auth/saml/login", params={"idp": iid}, headers={"Accept": "text/html"})
        assert r.status_code == 400, r.text
        assert "No such identity provider is enabled." in r.text
        _kill_idle(app.state.pool)
        r = b.get("/auth/saml/login", params={"idp": iid}, headers={"Accept": "text/html"})
        assert r.status_code == 400, r.text                  # before the fix: 500 "Something went wrong on the server."
        assert "No such identity provider is enabled." in r.text
