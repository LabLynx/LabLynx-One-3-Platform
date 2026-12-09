# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.4232: behind the front, a refused try's source address is the person's, not the front's (#103 R108, D.3996).

A refused try with an unknown credential is kept by its source address (oap/audit/refused.py after()). In a stack the
API runs behind the front with uvicorn's proxy headers off, so the socket peer of every request is the front. The
Platform's own TrustedProxies (oap/proxies.py), told the front by OAP_TRUSTED_PROXIES, takes the address the front
forwards, and only from the front. These tests send through the running app as the front and as another sender and
read the stored row:

(1) through the front, the source kept is the end user's address the front forwarded, never the front's;
(2) a chain through the front keeps the address the front added (the rightmost untrusted one);
(3) any other sender naming an address is not believed: its own socket address is kept;
(4) the front forwarding the loopback is kept as that source, and still never opens a loopback-only route (D.3996);
(5) a refused credential's lockout counts against the end user's address, not the front's (one person's guessing
    does not lock out everyone behind the front);
(6) the access record of a good read (R107) keeps no network address at all, the front's or the person's.

Scratch databases only: the module's own, from conftest."""
import pytest
from fastapi.testclient import TestClient

from oap import proxies
from oap.audit import refused

from test_access_recording import ENTRIES, sealed  # noqa: F401  (sealed is a fixture)
from test_charter_v11_gaps import _top

FRONT = ("10.0.1.7", 42000)        # the stack's front (tasks.<stack>_front)
OTHER = ("10.0.2.9", 42001)        # any other service or application on the stack's networks
PERSON = "203.0.113.9"
ROUTE = "/api/v2/teams"


@pytest.fixture
def front_trusted(client, monkeypatch):
    """The running app's own TrustedProxies, told the front is 10.0.1.7 (reverted after the test)."""
    mw = [m for m in client.app.user_middleware if m.cls is proxies.TrustedProxies][0]
    trusted = mw.kwargs["trusted"]
    monkeypatch.setattr(trusted, "networks", [proxies.ipaddress.ip_network("10.0.1.7/32")])
    return trusted


def _from(client, peer):
    return TestClient(client.app, client=peer, raise_server_exceptions=False)


def _top_id(pool):
    with pool.tx() as tx:
        return tx.val("SELECT coalesce(max(id), 0) FROM oap.refused_tries")


def _sources(pool, top):
    with pool.tx() as tx:
        return [(r["who_kind"], r["who_ref"], r["kind"]) for r in
                tx.all("SELECT who_kind, who_ref, kind FROM oap.refused_tries WHERE id > :t ORDER BY id", t=top)]


def _refused_try(client, pool, peer, xff=None):
    top = _top_id(pool)
    headers = {"Authorization": "NOT-A-KEY-d4232"}
    if xff is not None:
        headers["X-Forwarded-For"] = xff
    assert _from(client, peer).get(ROUTE, headers=headers).status_code == 401
    return _sources(pool, top)


def test_through_the_front_the_source_kept_is_the_persons_address(client, pool, front_trusted):
    rows = _refused_try(client, pool, FRONT, xff=PERSON)
    assert rows == [("source", PERSON, refused.KIND_UNKNOWN_CREDENTIAL)]
    assert FRONT[0] not in str(rows)


def test_a_chain_through_the_front_keeps_the_address_the_front_added(client, pool, front_trusted):
    rows = _refused_try(client, pool, FRONT, xff="198.51.100.250, %s" % PERSON)
    assert rows == [("source", PERSON, refused.KIND_UNKNOWN_CREDENTIAL)]


def test_another_sender_cannot_name_the_source(client, pool, front_trusted):
    rows = _refused_try(client, pool, OTHER, xff=PERSON)
    assert rows == [("source", OTHER[0], refused.KIND_UNKNOWN_CREDENTIAL)]


def test_the_front_forwarding_the_loopback_is_kept_as_that_source_and_opens_nothing(client, pool, front_trusted):
    rows = _refused_try(client, pool, FRONT, xff="127.0.0.1")
    assert rows == [("source", "127.0.0.1", refused.KIND_UNKNOWN_CREDENTIAL)]
    for path in ("/healthz", "/readyz", "/metrics"):
        assert _from(client, FRONT).get(path, headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404


def test_a_refused_credentials_lockout_counts_against_the_persons_address(client, front_trusted, monkeypatch):
    seen = []
    limiter = client.app.state.limiter
    real = limiter.failed

    def spy(host, who):
        seen.append(host)
        return real(host, who)
    monkeypatch.setattr(limiter, "failed", spy)
    _from(client, FRONT).get(ROUTE, headers={"Authorization": "NOT-A-KEY-d4232-lock", "X-Forwarded-For": PERSON})
    assert seen == [PERSON]


def test_a_good_reads_access_record_keeps_no_network_address(sealed, pool, world, front_trusted):  # noqa: F811
    atop = _top(pool)
    r = _from(sealed.client, FRONT).get("%s/%d" % (ENTRIES, sealed.entry),
                                         headers=dict(world.h("alice"), **{"X-Forwarded-For": PERSON}))
    assert r.status_code == 200
    with pool.tx() as tx:
        entries = [dict(x) for x in tx.all("SELECT * FROM oap.audit_events WHERE id > :t", t=atop)]
    assert entries, "the read made its R107 entry"
    text = " ".join(str(v) for e in entries for v in e.values())
    assert PERSON not in text and FRONT[0] not in text
