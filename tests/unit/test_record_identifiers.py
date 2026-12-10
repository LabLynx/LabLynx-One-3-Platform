# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - creates and reads records through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names; the identifier routes themselves are the platform's own
"""Record identifiers (records/identifiers.py, migration 0018): a unique, retire-forever identifier given by a team's rule
in the creating transaction, numbered sequences given out atomically, and a change that needs a reason.

Scratch database only (conftest.py). Each test names the requirement of the application that asked for the capability
it proves, so the application's validation run can read these lines: [#123 Rn].
"""
import concurrent.futures as cf
import datetime as dt

import pytest

from oap import timefmt
from oap.records import identifiers as I
from oap.records import kinds as K
from oap.records import service as S
from oap.audit import writer as audit

E, IT = "/api/v2/experiments", "/api/v2/items"


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _cid(client, world, path, rid, who="admin"):
    r = client.get("%s/%d" % (path, rid), headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()["custom_id"]


@pytest.fixture(scope="module")
def numbered(client, world, pool):
    """Team A with the site scope 'team', a project category and the rule RD-<year>-<project>-<seq:4>, children -NN."""
    r = client.put("/api/v2/oap/identifier-scope", json={"scope": "team"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["scope"] == "team", r.text
    proj = _id(client.post("/api/v2/teams/current/experiments_categories", json={"name": "Project"}, headers=world.h("admin")))
    rule = {"on": True, "separator": "-", "parts": [{"type": "text", "value": "RD", "label": "team"},
                                                     {"type": "year", "digits": 4},
                                                     {"type": "link", "kind": "entries", "category": proj, "width": 3, "missing": "NA"},
                                                     {"type": "sequence", "width": 4}],
            "derived": {"separator": "-", "width": 2}}
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["A"], json={"rule": rule}, headers=world.h("admin"))
    assert r.status_code == 200 and r.json()["active"], r.text
    return {"project_category": proj, "rule": r.json()["rule"], "year": timefmt.today().year}


def test_scope_and_rule_are_refused_to_people_who_may_not_set_them(client, world):
    """[#123 R14] [#123 R15] a member, and a team admin who is not a site admin, are refused by the platform itself."""
    assert client.put("/api/v2/oap/identifier-scope", json={"scope": "site"}, headers=world.h("admin")).status_code == 403
    assert client.put("/api/v2/oap/identifier-scope", json={"scope": "site"}, headers=world.h("alice")).status_code == 403
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["A"],
                   json={"rule": {"parts": [{"type": "text", "value": "X"}, {"type": "sequence", "width": 3}]}},
                   headers=world.h("alice"))
    assert r.status_code == 403
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["B"],
                   json={"rule": {"parts": [{"type": "text", "value": "X"}, {"type": "sequence", "width": 3}]}},
                   headers=world.h("admin"))
    assert r.status_code == 403                    # admin of A is not admin of B


def test_a_rule_while_identifiers_are_off_is_refused(client, world, pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = 'identifier_scope'")
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["B"],
                   json={"rule": {"parts": [{"type": "text", "value": "BB"}, {"type": "sequence"}]}}, headers=world.h("sys"))
    assert r.status_code == 409, r.text


def test_a_rule_needs_exactly_one_sequence(client, world, numbered):
    """[#123 R3] a format with no counter, or two, is refused."""
    t = world.teams["A"]
    for parts in ([{"type": "text", "value": "RD"}], [{"type": "text", "value": "RD"}, {"type": "sequence"}, {"type": "sequence"}],
                  [{"type": "text", "value": "RD"}, {"type": "year"}, {"type": "year"}, {"type": "sequence"}]):
        r = client.put("/api/v2/oap/teams/%d/identifier-rule" % t, json={"rule": {"parts": parts}}, headers=world.h("admin"))
        assert r.status_code == 400, (parts, r.text)


def test_create_gives_the_identifier_in_the_first_saved_state(client, world, pool, numbered):
    """[#123 R1] [#123 R2] [#123 R13] a direct create, of either kind, carries its identifier at once, as custom_id."""
    y = numbered["year"]
    e1 = _id(client.post(E, json={"title": "First"}, headers=world.h("alice")))
    i1 = _id(client.post(IT, json={"title": "Reagent"}, headers=world.h("alice")))
    a, b = _cid(client, world, E, e1), _cid(client, world, IT, i1)
    assert a.startswith("RD-%d-NA-" % y) and b.startswith("RD-%d-NA-" % y)
    na, nb = int(a.rsplit("-", 1)[1]), int(b.rsplit("-", 1)[1])
    assert nb == na + 1                              # entries and items share the team's sequence
    with pool.tx() as tx:
        ev = tx.all("SELECT category, new_value, rid FROM oap.audit_events WHERE category IN ('record.create', 'record.identifier') "
                    "AND record_id = :i AND kind_id = :k ORDER BY id", i=e1, k=K.KINDS["experiments"].id)
    assert [x["category"] for x in ev] == ["record.create", "record.identifier"] and ev[1]["new_value"] == a
    # the list and the search find it, whole and in part
    lst = client.get(E, params={"q": a}, headers=world.h("alice")).json()
    assert [x["id"] for x in lst] == [e1] and lst[0]["custom_id"] == a
    part = a.rsplit("-", 1)[1]
    assert any(x["id"] == e1 for x in client.get(E, params={"q": "NA-" + part}, headers=world.h("alice")).json())


def test_templates_get_none_and_a_record_from_a_template_gets_a_new_one(client, world, numbered):
    """[#123 R10]"""
    tpl = _id(client.post("/api/v2/experiments_templates", json={"title": "Tpl"}, headers=world.h("admin")))
    assert client.get("/api/v2/experiments_templates/%d" % tpl, headers=world.h("admin")).json()["custom_id"] is None
    e = _id(client.post(E, json={"template": tpl}, headers=world.h("alice")))
    assert str(_cid(client, world, E, e)).startswith("RD-")


def test_a_copy_gets_a_new_identifier(client, world, numbered):
    """[#123 R10]"""
    e = _id(client.post(E, json={"title": "Original"}, headers=world.h("alice")))
    r = client.post("%s/%d" % (E, e), json={"action": "duplicate"}, headers=world.h("alice"))
    c = _id(r)
    a, b = _cid(client, world, E, e), _cid(client, world, E, c)
    assert a != b and b.startswith("RD-")


def test_a_record_created_under_another_extends_its_identifier(client, world, numbered):
    """[#123 R8] [#123 R16] children count 01, 02; a grandchild extends its parent's; a later link changes nothing."""
    p = _id(client.post(IT, json={"title": "Sample"}, headers=world.h("alice")))
    pv = _cid(client, world, IT, p)
    c1 = _id(client.post(IT, json={"title": "Aliquot 1", "identifier_parent": {"kind": "items", "id": p}}, headers=world.h("alice")))
    c2 = _id(client.post(IT, json={"title": "Aliquot 2", "identifier_parent": {"kind": "items", "id": p}}, headers=world.h("alice")))
    assert _cid(client, world, IT, c1) == pv + "-01" and _cid(client, world, IT, c2) == pv + "-02"
    g = _id(client.post(E, json={"title": "Test of aliquot", "identifier_parent": {"kind": "items", "id": c1}}, headers=world.h("alice")))
    assert _cid(client, world, E, g) == pv + "-01-01"
    links = client.get("%s/%d" % (E, g), headers=world.h("alice")).json()["items_links"]
    assert [x["entityid"] for x in links] == [c1] and links[0]["custom_id"] == pv + "-01"
    other = _id(client.post(IT, json={"title": "Loose"}, headers=world.h("alice")))
    ov = _cid(client, world, IT, other)
    assert client.post("%s/%d/items_links/%d" % (IT, other, p), headers=world.h("alice")).status_code in (200, 201, 204)
    assert _cid(client, world, IT, other) == ov and _cid(client, world, IT, p) == pv


def test_the_link_part_takes_the_linked_record_number_or_the_missing_text(client, world, numbered):
    """[#123 R9] [#123 R16]"""
    proj = _id(client.post(E, json={"title": "Project Alpha", "category": numbered["project_category"]}, headers=world.h("admin")))
    pn = int(_cid(client, world, E, proj).rsplit("-", 1)[1])
    s = _id(client.post(IT, json={"title": "In project", "links": [{"kind": "entries", "id": proj}]}, headers=world.h("alice")))
    v = _cid(client, world, IT, s)
    assert v.split("-")[2] == "%03d" % pn, v
    n = _id(client.post(IT, json={"title": "No project"}, headers=world.h("alice")))
    assert _cid(client, world, IT, n).split("-")[2] == "NA"
    # unlinking later changes nothing
    client.delete("%s/%d/experiments_links/%d" % (IT, s, proj), headers=world.h("alice"))
    assert _cid(client, world, IT, s) == v


def test_typed_and_counted_custom_ids_are_refused_on_a_team_with_a_rule(client, world, numbered):
    """[#123 R11] nobody types a number or takes Get next on a numbered team, not even its admin."""
    cat = numbered["project_category"]
    e = _id(client.post(E, json={"title": "Typed", "category": cat}, headers=world.h("alice")))
    for who in ("alice", "admin"):
        assert client.patch("%s/%d" % (E, e), json={"custom_id": 99}, headers=world.h(who)).status_code == 403
        assert client.patch("%s/%d" % (E, e), json={"action": "setnextcustomid"}, headers=world.h(who)).status_code == 403
    assert client.post(E, json={"title": "Typed at create", "custom_id": 5}, headers=world.h("alice")).status_code == 403


def test_a_change_needs_an_admin_and_a_reason_and_retires_the_old_value(client, world, pool, numbered):
    """[#123 R7] [#123 R11] [#123 R12] [#123 R13]"""
    e = _id(client.post(E, json={"title": "To renumber"}, headers=world.h("alice")))
    old = _cid(client, world, E, e)
    url = "/api/v2/oap/entries/%d/identifier" % e
    assert client.post(url, json={"value": "RD-FIX-1", "reason": "typo"}, headers=world.h("alice")).status_code == 403
    assert client.post(url, json={"value": "RD-FIX-1"}, headers=world.h("admin")).status_code == 400
    assert client.post(url, json={"value": "RD-FIX-1", "reason": "  "}, headers=world.h("admin")).status_code == 400
    r = client.post(url, json={"value": "RD-FIX-1", "reason": "Paper log number agreed with QA"}, headers=world.h("admin"))
    assert r.status_code == 200 and r.json()["old"] == old, r.text
    assert _cid(client, world, E, e) == "RD-FIX-1"
    # the old value is retired: no change and no other record can take it, in any case
    other = _id(client.post(E, json={"title": "Other"}, headers=world.h("alice")))
    r = client.post("/api/v2/oap/entries/%d/identifier" % other, json={"value": old.lower(), "reason": "try the old one"},
                    headers=world.h("admin"))
    assert r.status_code == 409
    assert client.get("/api/v2/oap/identifiers", params={"value": old}, headers=world.h("alice")).json()["state"] == "retired"
    # the history shows the given value and the change, with who, old, new and the reason
    log = client.get("%s/%d" % (E, e), headers=world.h("admin")).json()["changelog"]
    ch = [x for x in log if x.get("reason")]
    assert ch and ch[0]["content"] == "RD-FIX-1" and ch[0]["old_value"] == old and ch[0]["fullname"] == "Admin Test"
    assert any(x["target"] == "custom_id" and x["content"] == old for x in log)
    hist = client.get("/api/v2/oap/identifiers/history", params={"team": world.teams["A"]}, headers=world.h("admin")).json()
    assert any(h["record"] == e and h["how"] == "change" and h["reason"] == "Paper log number agreed with QA" for h in hist)
    assert client.get("/api/v2/oap/identifiers/history", params={"team": world.teams["A"]}, headers=world.h("alice")).status_code == 403


def test_a_deleted_record_keeps_its_value_from_everyone_else_and_a_restore_keeps_it(client, world, pool, numbered):
    """[#123 R7]"""
    e = _id(client.post(E, json={"title": "To delete"}, headers=world.h("alice")))
    v = _cid(client, world, E, e)
    assert client.delete("%s/%d" % (E, e), headers=world.h("alice")).status_code == 204
    assert client.get("/api/v2/oap/identifiers", params={"value": v}, headers=world.h("alice")).json()["state"] == "retired"
    o = _id(client.post(E, json={"title": "After"}, headers=world.h("alice")))
    assert client.post("/api/v2/oap/entries/%d/identifier" % o, json={"value": v, "reason": "reuse"}, headers=world.h("admin")).status_code == 409
    assert client.patch("%s/%d" % (E, e), json={"action": "restore"}, headers=world.h("alice")).status_code == 200
    assert _cid(client, world, E, e) == v
    # the sequence passes over it too: put the counter back below it and the next record skips it
    with pool.tx() as tx:
        n = tx.val("SELECT number FROM oap.record_identifiers WHERE value = :v", v=v)
        tx.run("UPDATE oap.sequences SET value = :n WHERE name = :s", n=n - 1,
               s="rid:team:%d:%d" % (world.teams["A"], numbered["year"]))
    nxt = _cid(client, world, E, _id(client.post(E, json={"title": "Skips"}, headers=world.h("alice"))))
    assert nxt != v


def test_an_older_record_keeps_its_custom_id_and_the_rule_skips_its_value(client, world, pool):
    """[#123 R18] a team that turns a rule on renumbers nothing, and a value an older record carries is passed over."""
    # team B's older record, numbered by hand before any rule
    pre = _id(client.post(E, json={"title": "Old one"}, headers=world.h("bea")))
    assert client.patch("%s/%d" % (E, pre), json={"custom_id": 2}, headers=world.h("bea")).status_code == 200
    client.put("/api/v2/oap/identifier-scope", json={"scope": "team"}, headers=world.h("sys"))
    rule = {"parts": [{"type": "sequence", "width": 1}], "separator": ""}
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["B"], json={"rule": rule}, headers=world.h("sys"))
    assert r.status_code == 422                       # [#123 R6] no text part: could give another team's values
    rule["parts"].insert(0, {"type": "text", "value": "B"})
    with pool.tx() as tx:                             # a rule whose values are plain numbers: force it, to prove the skip
        tx.run("INSERT INTO oap.identifier_rules (team_id, rule) VALUES (:t, CAST(:r AS jsonb)) ON CONFLICT (team_id) DO UPDATE "
               "SET rule = EXCLUDED.rule", t=world.teams["B"], r=I._json({"on": True, "parts": [{"type": "sequence", "width": 1}],
                                                                           "separator": "", "derived": {"separator": "-", "width": 2}, "start": 1}))
    a = _cid(client, world, E, _id(client.post(E, json={"title": "N1"}, headers=world.h("bea"))), "bea")
    b = _cid(client, world, E, _id(client.post(E, json={"title": "N2"}, headers=world.h("bea"))), "bea")
    assert (a, b) == ("1", "3")                       # 2 is the older record's
    assert _cid(client, world, E, pre, "bea") == 2    # unchanged, still a number
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.identifier_rules WHERE team_id = :t", t=world.teams["B"])


def test_two_teams_cannot_store_rules_with_the_same_fixed_text_per_team(client, world, numbered):
    """[#123 R6]"""
    r = client.put("/api/v2/oap/teams/%d/identifier-rule" % world.teams["B"],
                   json={"rule": {"parts": [{"type": "text", "value": "rd"}, {"type": "year"}, {"type": "sequence"}]}},
                   headers=world.h("sys"))
    assert r.status_code == 422 and "Team A" in r.json()["message"], r.text


def test_fifty_parallel_creates_get_fifty_different_identifiers(cfg, pool, world, numbered):
    """[#123 R6] fifty records made at the same moment, each in its own transaction."""
    from oap.auth import principal as P

    def one(i):
        with pool.tx() as tx:
            p = P.load(tx, world.users["alice"], world.teams["A"])
            actor = audit.actor_for(p)
            kind = K.KINDS["experiments" if i % 2 else "items"]
            rid = S.create(tx, p, actor, kind, {"title": "Parallel %d" % i})
            return tx.val("SELECT ri.value FROM oap.record_identifiers ri JOIN oap.records r ON r.rid = ri.rid "
                          "WHERE r.kind_id = :k AND r.id = :i", k=kind.id, i=rid)
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        got = list(ex.map(one, range(50)))
    assert len(got) == 50 and None not in got and len(set(got)) == 50


def test_the_preview_is_what_the_next_record_gets(client, world, numbered):
    """[#123 R3]"""
    t = world.teams["A"]
    pv = client.post("/api/v2/oap/teams/%d/identifier-rule/preview" % t, json={}, headers=world.h("alice")).json()
    got = _cid(client, world, IT, _id(client.post(IT, json={"title": "Preview check"}, headers=world.h("alice"))))
    assert got == pv["next"], (pv, got)
    pv = client.post("/api/v2/oap/teams/%d/identifier-rule/preview" % t, json={}, headers=world.h("alice")).json()
    got = _cid(client, world, E, _id(client.post(E, json={"title": "Preview check 2"}, headers=world.h("alice"))))
    assert got == pv["next"]


def test_the_year_starts_the_sequence_again_only_when_it_is_in_the_rule(client, world, pool, numbered, monkeypatch):
    """[#123 R5] 31 December, then 1 January."""
    for day in (dt.date(2031, 12, 31), dt.date(2032, 1, 1)):
        monkeypatch.setattr(timefmt, "today", lambda d=day: d)
        v = _cid(client, world, E, _id(client.post(E, json={"title": "Year %s" % day}, headers=world.h("alice"))))
        assert v.startswith("RD-%d-NA-" % day.year)
        if day.month == 1:
            assert v.endswith("-0001"), v
    # a rule without the year keeps counting across the change of year
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.identifier_rules (team_id, rule) VALUES (:t, CAST(:r AS jsonb))", t=world.teams["C"],
               r=I._json({"on": True, "parts": [{"type": "text", "value": "CC"}, {"type": "sequence", "width": 3}], "separator": "-",
                          "derived": {"separator": "-", "width": 2}, "start": 1}))
    vals = []
    for day in (dt.date(2031, 12, 31), dt.date(2032, 1, 1)):
        monkeypatch.setattr(timefmt, "today", lambda d=day: d)
        vals.append(_cid(client, world, E, _id(client.post(E, json={"title": "C %s" % day}, headers=world.h("sys"))), "sys"))
    assert int(vals[1].split("-")[1]) == int(vals[0].split("-")[1]) + 1, vals


def test_site_scope_shares_one_sequence_between_teams(client, world, pool, numbered, monkeypatch):
    """[#123 R4] alternate creates in two teams take consecutive values; switching leaves existing values alone."""
    monkeypatch.setattr(timefmt, "today", lambda: dt.date(2040, 6, 1))      # a year no other test used
    before = _cid(client, world, E, _id(client.post(E, json={"title": "Before switch"}, headers=world.h("alice"))))
    assert client.put("/api/v2/oap/identifier-scope", json={"scope": "site"}, headers=world.h("sys")).status_code == 200
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.identifier_rules (team_id, rule) VALUES (:t, CAST(:r AS jsonb)) ON CONFLICT (team_id) DO UPDATE "
               "SET rule = EXCLUDED.rule", t=world.teams["B"],
               r=I._json({"on": True, "parts": [{"type": "text", "value": "BX"}, {"type": "year", "digits": 4},
                                                 {"type": "sequence", "width": 4}], "separator": "-",
                          "derived": {"separator": "-", "width": 2}, "start": 1}))
    a = _cid(client, world, IT, _id(client.post(IT, json={"title": "S1"}, headers=world.h("alice"))))
    b = _cid(client, world, IT, _id(client.post(IT, json={"title": "S2"}, headers=world.h("bea"))), "bea")
    c = _cid(client, world, IT, _id(client.post(IT, json={"title": "S3"}, headers=world.h("alice"))))
    na, nb, nc = (int(x.rsplit("-", 1)[1]) for x in (a, b, c))
    assert (nb, nc) == (na + 1, na + 2) and b.startswith("BX-")
    assert client.get(E, params={"q": before}, headers=world.h("alice")).json()[0]["custom_id"] == before
    rd = client.get("/api/v2/oap/identifier-scope", headers=world.h("sys")).json()
    assert {t["team"] for t in rd["teams"] if t["on"]} >= {world.teams["A"], world.teams["B"]}
    client.put("/api/v2/oap/identifier-scope", json={"scope": "team"}, headers=world.h("sys"))
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.identifier_rules WHERE team_id = :t", t=world.teams["B"])


def test_a_named_sequence_is_taken_atomically_and_only_by_who_may(client, world):
    """[#123 R13] the generic sequence capability."""
    assert client.post("/api/v2/oap/sequences/demo.run/next", headers=world.h("alice")).status_code == 403
    assert client.post("/api/v2/oap/sequences/rid:team:1/next", headers=world.h("sys")).status_code == 400
    a = client.post("/api/v2/oap/sequences/demo.run/next", headers=world.h("sys")).json()["value"]
    b = client.post("/api/v2/oap/sequences/demo.run/next", headers=world.h("sys")).json()["value"]
    assert b == a + 1


def test_the_capability_speaks_the_platform_words_only():
    """[#123 R13] (Charter 7.1) the module and its routes carry no product word."""
    import inspect
    import re
    from oap.api.platform import identifiers as routes
    for mod in (I, routes):
        assert not re.search(r"experiments?|resources?|samples?|projects?", inspect.getsource(mod), re.I), mod.__name__


def test_a_read_only_key_changes_nothing_and_the_preview_is_a_read(client, world, numbered):
    """[#123 R13] a key that may not write is refused the scope and the rule; the preview, a POST that only reads, is
    answered for it."""
    h = world.h("alice_ro")
    assert client.put("/api/v2/oap/identifier-scope", json={"scope": "site"}, headers=world.h("sys_site")).status_code == 403
    assert client.post("/api/v2/oap/teams/%d/identifier-rule/preview" % world.teams["A"], json={}, headers=h).status_code == 200


def test_a_lookup_answers_only_within_what_the_caller_may_read(client, world, pool, numbered):
    """[#123 R7] [#123 R22] (#125, work list D.2122) Under the scope 'team' a member's lookup covers their own teams and
    the records they may read: a value another team holds answers free to them, held to its own team and to a site
    administrator. Under the scope 'site', one sequence for every team, the answer covers the whole site. Uniqueness is
    unchanged: a value that answers free to another team is still refused if anyone sets it there (D.4437)."""
    def look(who, v):
        return client.get("/api/v2/oap/identifiers", params={"value": v}, headers=world.h(who)).json()["state"]
    e = _id(client.post(E, json={"title": "Team A's own"}, headers=world.h("alice")))
    v = _cid(client, world, E, e)
    assert look("alice", v) == "held" and look("bob", v) == "held"
    assert look("sys", v) == "held" and look("sys_site", v) == "held"
    assert look("bea", v) == "free" and look("out", v) == "free"            # team B, and a person in neither team
    assert look("bea", v.lower()) == "free"
    # [#123 R22] what the lookup answers never changes what is enforced: the value is still refused in team B
    b = _id(client.post(E, json={"title": "Team B's own"}, headers=world.h("bea")))
    with pool.tx() as tx:                                   # bea administers team B for this one change
        tx.run("UPDATE oap.memberships SET is_admin = true WHERE user_id = :u AND team_id = :t",
               u=world.users["bea"], t=world.teams["B"])
    try:
        r = client.post("/api/v2/oap/entries/%d/identifier" % b, json={"value": v, "reason": "R22"}, headers=world.h("bea"))
        assert r.status_code == 409, r.text
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.memberships SET is_admin = false WHERE user_id = :u AND team_id = :t",
                   u=world.users["bea"], t=world.teams["B"])
    assert client.delete("%s/%d" % (E, e), headers=world.h("alice")).status_code == 204
    assert look("alice", v) == "retired" and look("bea", v) == "free"
    try:
        assert client.put("/api/v2/oap/identifier-scope", json={"scope": "site"}, headers=world.h("sys")).status_code == 200
        assert look("bea", v) == "retired"
    finally:
        client.put("/api/v2/oap/identifier-scope", json={"scope": "team"}, headers=world.h("sys"))
    assert client.patch("%s/%d" % (E, e), json={"action": "restore"}, headers=world.h("alice")).status_code == 200
