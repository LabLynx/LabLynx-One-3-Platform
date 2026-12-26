# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Read-only mode refuses writes, not reads sent as a POST: the structured query and the batch read
answer every caller who may read while the site is read-only, the permission engine still decides
what each caller sees, and every real write, and a POST to any other route, is still refused."""
import pytest

READ_ONLY = "This is a read-only preview of LabLynx.One 3.x."


def _new(client, world, who, title):
    r = client.post("/api/v2/experiments", json={"title": title}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


@pytest.fixture(scope="module")
def recs(client, world):
    return {"a": _new(client, world, "alice", "RO alpha"), "b": _new(client, world, "bea", "RO bee")}


@pytest.fixture
def read_only(pool):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = '1' WHERE name = 'read_only'")
    try:
        yield
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.site_config SET value = '0' WHERE name = 'read_only'")


def _query(client, world, who):
    return client.post("/api/v2/oap/query", headers=world.h(who),
                       json={"from": "entries", "select": ["title"], "order_by": ["title"],
                             "where": [{"field": "title", "op": "like", "value": "RO %"}]})


def test_the_structured_query_answers_under_read_only(client, world, recs, read_only):
    for who in ("alice", "alice_ro", "bob"):
        r = _query(client, world, who)
        assert r.status_code == 200, (who, r.text)
        assert [row[0] for row in r.json()["rows"]] == ["RO alpha"]           # team A only
    assert [row[0] for row in _query(client, world, "bea").json()["rows"]] == ["RO bee"]
    site = _query(client, world, "sys_site")
    assert site.status_code == 200 and [row[0] for row in site.json()["rows"]] == ["RO alpha", "RO bee"]


def test_the_batch_read_answers_under_read_only(client, world, recs, read_only):
    r = client.post("/api/v2/oap/entries/batch-read", json={"ids": [recs["a"], recs["b"]], "fields": ["title"]},
                    headers=world.h("alice"))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["records"] == [{"title": "RO alpha"}] and d["refused"] == [recs["b"]]   # the engine still applies
    r = client.post("/api/v2/oap/entries/batch-read", json={"ids": [recs["a"]]}, headers=world.h("alice_ro"))
    assert r.status_code == 200 and [x["title"] for x in r.json()["records"]] == ["RO alpha"]


def test_real_writes_are_still_refused_under_read_only(client, world, recs, read_only):
    h = world.h("alice")
    for method, path, body in (("POST", "/api/v2/experiments", {"title": "no"}),
                               ("PATCH", "/api/v2/experiments/%d" % recs["a"], {"title": "changed"}),
                               ("DELETE", "/api/v2/experiments/%d" % recs["a"], None),
                               ("POST", "/api/v2/oap/entries/%d/notes" % recs["a"], {"note": "no"}),
                               ("POST", "/api/v2/oap/mail", {"to": "x@example.com", "subject": "s", "text": "t"})):
        r = client.request(method, path, json=body, headers=h)
        assert r.status_code == 403 and r.json()["message"] == READ_ONLY, (method, path, r.status_code, r.text)
    r = client.get("/api/v2/experiments/%d" % recs["a"], headers=h)
    assert r.json()["title"] == "RO alpha"                                   # nothing changed


def _routes(routes):
    """Every route the app answers, including those of routers it includes."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        else:
            yield r


def test_only_the_four_read_routes_carry_the_mark(client):
    every = list(_routes(client.app.routes))
    assert len(every) > 50
    marked = sorted((tuple(sorted(r.methods)), r.path) for r in every
                    if getattr(getattr(r, "endpoint", None), "oap_reads_only", False))
    # lxnum-123: begin (Entry Numbering, held from a Platform release)
    # the fourth: an identifier rule's preview (records/identifiers.py), which answers what a rule would give and takes nothing
    # and the fifth: recording an access a server makes (#103 R107 (10)), which changes no customer data
    # and the sixth: LabPortal's request search (#157, H-09), a POST only so typed words never go into an address
    assert marked == [(("POST",), "/api/v2/oap/access-records"), (("POST",), "/api/v2/oap/labportal/requests/search"),
                      (("POST",), "/api/v2/oap/query"),
                      (("POST",), "/api/v2/oap/teams/{team}/identifier-rule/preview"),
                      (("POST",), "/api/v2/oap/{kind:ownkind}/batch-read"),
                      (("POST",), "/api/v2/oap/{kind:ownkind}/where-found")]
    # lxnum-123: instead
    #> assert marked == [(("POST",), "/api/v2/oap/labportal/requests/search"),
    #>                   (("POST",), "/api/v2/oap/query"), (("POST",), "/api/v2/oap/{kind:ownkind}/batch-read"),
    #>                   (("POST",), "/api/v2/oap/{kind:ownkind}/where-found")]
    # lxnum-123: end
