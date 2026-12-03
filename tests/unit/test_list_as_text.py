# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives record lists through the Compatibility API (Charter Article 8), whose paths and parameters keep the earlier product's names
"""A list's rows are written by the database as JSON text (records.service._TEXT_RENDER), and shape_row() is still the
definition of a row. So every row a list answers that way must equal what shape_row() makes of the same record: the same
fields, the same values, canread and canwrite the same text, in the same order of rows.

shape_row() still answers a list asked for in full (full=1), with the body and metadata added. So each list here is
asked for twice, plain and in full, and the two must agree once body and metadata are set aside. The records are made to
reach every field the text writes: tags (one a favorite), a comment and a deleted one, a finished step and an unfinished
one, read, write and booking access to teams, people and groups, a pin, a lock, a signature, a timestamp, an empty date,
a status and a category, and titles holding quotes, a backslash, a control character and text outside ASCII.

Written for the time target of a list with no limit (p95 under 3 s): the row text is what made it fast enough."""
import pytest

KINDS = ("experiments", "items")
ORDERS = ("id", "date", "title", "lastchange", "category", "status", "rating", "customid", "user")
TITLES = ('Plain', 'He said "stop"', 'back\\slash', 'tab\there', 'bell\x07', 'Résumé ünïcödé 測試', "it's", '</script>')


@pytest.fixture(scope="module")
def made(client, world, pool):
    h = world.h("alice")
    out = {}
    for kind in KINDS:
        ids = []
        for n, title in enumerate(TITLES):
            r = client.post("/api/v2/" + kind, json={"title": title}, headers=h)
            assert r.status_code == 201, r.text
            ids.append(int(r.headers["Location"].rsplit("/", 1)[1]))
        first, second, third = ids[0], ids[1], ids[2]
        for tag in ("zeta", "alpha", "mid"):
            assert client.post("/api/v2/%s/%d/tags" % (kind, first), json={"tag": "%s-%s" % (kind, tag)}, headers=h).status_code == 201
        assert client.post("/api/v2/%s/%d/tags" % (kind, second), json={"tag": "%s-alpha" % kind}, headers=h).status_code == 201
        for body in ("older", "newer"):
            assert client.post("/api/v2/%s/%d/comments" % (kind, first), json={"comment": body}, headers=h).status_code == 201
        for body in ("first step", "second step"):
            assert client.post("/api/v2/%s/%d/steps" % (kind, first), json={"body": body}, headers=h).status_code == 201
        assert client.post("/api/v2/%s/%d/steps" % (kind, second), json={"body": "only step"}, headers=h).status_code == 201
        assert client.patch("/api/v2/%s/%d" % (kind, second), json={"action": "pin"}, headers=h).status_code == 200
        assert client.patch("/api/v2/%s/%d" % (kind, third), json={"action": "lock"}, headers=h).status_code == 200
        out[kind] = ids
    with pool.tx() as tx:
        for kind, ids in out.items():
            rid = {i: tx.val("SELECT r.rid FROM oap.records r JOIN oap.record_kinds k ON k.id = r.kind_id WHERE k.code = :k AND r.id = :i",
                             k=kind, i=i) for i in ids}
            a, b, c, d = (rid[i] for i in ids[:4])
            for (right, principal, pid) in (("r", "u", world.users["bob"]), ("r", "u", world.users["admin"]), ("r", "t", world.teams["B"]),
                                            ("r", "g", world.group), ("w", "u", world.users["bob"]), ("w", "t", world.teams["A"]),
                                            ("b", "u", world.users["bea"]), ("b", "g", world.group)):
                tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) VALUES (:r, :a, :k, :p)",
                       r=b, a=right, k=principal, p=pid)
            tx.run("UPDATE oap.records SET canbook_base = 30 WHERE rid = :r", r=b)
            tx.run("UPDATE oap.records SET canbook_base = NULL WHERE rid = :r", r=c)
            tx.run("UPDATE oap.comments SET deleted_at = now() WHERE rid = :r AND body = 'newer'", r=a)
            tx.run("UPDATE oap.steps SET finished = true, finished_at = now() WHERE rid = :r AND body = 'first step'", r=a)
            tx.run("UPDATE oap.records SET date = NULL, rating = 4, custom_id = 7 WHERE rid = :r", r=c)
            tx.run("UPDATE oap.records SET signature_count = 2, last_signed_at = '2026-03-08 08:30:59.999+00', last_signed_by = :u, "
                   "timestamped = true, timestamped_by = :u, modified_at = '2026-11-01 06:59:59.5+00' WHERE rid = :r", r=d, u=world.users["admin"])
            tx.run("INSERT INTO oap.favorite_tags (user_id, tag_id) SELECT :u, tg.id FROM oap.tags tg WHERE tg.tag = :t ON CONFLICT DO NOTHING",
                   u=world.users["alice"], t="%s-alpha" % kind)
            lookup = tx.one("SELECT lookup_group, team_id FROM oap.records WHERE rid = :r", r=a)
            status = tx.val("INSERT INTO oap.statuses (lookup_group, id, team_id, title, color) SELECT :g, coalesce(max(id), 0) + 1, :t, "
                            "'Running \"now\"', 'FF0000' FROM oap.statuses WHERE lookup_group = :g RETURNING id", **lookup_args(lookup))
            category = tx.val("INSERT INTO oap.categories (lookup_group, id, team_id, title, color) SELECT :g, coalesce(max(id), 0) + 1, :t, "
                              "'Assay ü', '00FF00' FROM oap.categories WHERE lookup_group = :g RETURNING id", **lookup_args(lookup))
            tx.run("UPDATE oap.records SET status_id = :s, category_id = :c WHERE rid = :r", s=status, c=category, r=a)
    return out


def lookup_args(lookup):
    return {"g": lookup["lookup_group"], "t": lookup["team_id"]}


def _both(client, h, kind, params):
    plain = client.get("/api/v2/" + kind, params=params, headers=h)
    full = client.get("/api/v2/" + kind, params=dict(params, full=1), headers=h)
    assert plain.status_code == 200 and full.status_code == 200, (plain.text, full.text)
    assert plain.headers["content-type"].startswith("application/json")
    rows = [{k: v for k, v in row.items() if k not in ("body", "metadata")} for row in full.json()]
    return plain.json(), rows


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("sort", ("asc", "desc"))
def test_every_row_written_as_text_equals_shape_row(client, world, made, kind, order, sort):
    text, rows = _both(client, world.h("alice"), kind, {"order": order, "sort": sort, "limit": 1000})
    assert len(text) >= len(TITLES)
    assert text == rows


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("who", ("alice", "bob", "bea", "sys_site"))
@pytest.mark.parametrize("params", ({}, {"limit": 3, "offset": 2}, {"limit": 2}, {"state": "1,2"}, {"scope": 1}, {"tags": ["experiments-alpha"]}),
                         ids=lambda p: ",".join("%s=%s" % kv for kv in p.items()) or "nothing")
def test_each_reader_and_page_agree(client, world, made, kind, who, params):
    text, rows = _both(client, world.h(who), kind, params)
    assert text == rows


def test_the_fields_the_text_reaches_are_really_there(client, world, made):
    """A comparison of two empty answers proves nothing: the rows hold what the fixture made."""
    rows = {r["id"]: r for r in client.get("/api/v2/items", params={"limit": 1000}, headers=world.h("alice")).json()}
    first, second, third, fourth = (rows[i] for i in made["items"][:4])
    assert first["tags"] == "items-alpha|items-mid|items-zeta" and first["recent_comment"] == "older" and first["next_step"] == "second step"
    assert first["status_title"] and first["category_title"]
    assert second["is_pinned"] == 1 and second["canbook_base"] == 30 and '"users": [%d]' % world.users["bea"] in second["canbook"]
    assert any(t["is_favorite"] for t in second["tags_decoded"])
    assert '"teamgroups": [%d]' % world.group in second["canread"] and "canbook" not in third
    assert third["locked"] == 1 and third["date"] is None
    assert fourth["timestamped"] == 1 and fourth["last_signed_at"] and fourth["modified_at"] == "2026-11-01 01:59:59"
    assert {r["title"] for r in rows.values()} >= set(TITLES)
