# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives compounds, lists, tags and people through the Compatibility API (Charter Article 8), whose paths, bodies and fields are eLabFTW's names
"""Five answers measured on eLabFTW 5.6.12, the Compatibility API's reference, and what the platform owes for each.

A compound's answer holds the same 62 names whether or not they are set. A row's tags_decoded is a list of objects. A
person cannot archive themselves, and the answer says they are forbidden. Renaming a team tag onto one that exists is
refused and changes nothing, because a merge cannot be undone. A list with no limit stops at nothing, and comes back by
last change.

What was read, with GET and SELECT only, on 2026-11-02:
  * a compound with nothing set: fp2_base64 null, has_fingerprint 0, every is_* name 0, every identifier null, team_name
    and userid_human the team's name and the owner's name;
  * tags_decoded: [{"id": 63, "tag": "...", "is_favorite": false}], and [] with no tags, on a list row and on one record;
  * a list with no limit: 589 of 589 readable experiments, against 5 with limit=5; a person's stored limit_nb of 15 and of
    3 made no difference. Exact order over 58 experiments and 56 items: modified_at descending, then id descending.

What was assumed, because it could not be read without a write. Each is a line to change here, with the reason, if a
two-sided run shows otherwise:
  * is_favorite IS TRUE FOR THE READER'S OWN FAVORITES. No row 2.x could show had one. It is a property of who reads, as
    eLabFTW's name says, and tests/parity/probes_baseline.py records it on both systems.
  * THE REFUSED RENAME HAS NO PARTICULAR WORDS. 2.x answered 400; its text was not recorded.

The platform keeps a person's stored limit_nb where one is stored. That differs from what 2.x's API does, on purpose,
an approved divergence. It is not carried from 2.x, so only someone who set one here holds one, and sending null clears it.

The default stop of 15 stayed until a list with no limit had been timed on the demo data. It went on 2026-11-03, when every
live experiment of the demo data read at a p95 under the 3-second target, so a list with no limit shows every readable
record.

Written before the code. Scratch databases only: one for this file from conftest, dropped when it finishes."""
import pytest

_serial = iter(range(1, 100000))

HAZARDS = ("is_antibiotic", "is_antibiotic_precursor", "is_cmr", "is_controlled", "is_corrosive", "is_drug", "is_drug_precursor",
           "is_ed2env", "is_ed2health", "is_explosive", "is_explosive_precursor", "is_flammable", "is_gas_under_pressure",
           "is_hazardous2env", "is_hazardous2health", "is_nano", "is_oxidising", "is_pbt", "is_pmt", "is_radioactive",
           "is_serious_health_hazard", "is_toxic", "is_vpvb", "is_vpvm")
IDENTIFIERS = ("cas_number", "chebi_id", "chembl_id", "dea_number", "drugbank_id", "dsstox_id", "ec_number", "hmdb_id", "inchi",
               "inchi_key", "iupac_name", "kegg_id", "metabolomics_wb_id", "molecular_formula", "nci_code", "nikkaji_number",
               "pharmgkb_id", "pharos_ligand_id", "pubchem_cid", "rxcui", "smiles", "unii", "wikidata", "wikipedia")
EMPTY_WHEN_UNSET = dict({k: 0 for k in HAZARDS}, **{k: None for k in IDENTIFIERS}, fp2_base64=None, has_fingerprint=0)
ALWAYS_THERE = ("created_at", "created_by", "id", "modified_at", "modified_by", "molecular_weight", "name", "state", "team",
                "team_name", "userid", "userid_human")
EVERY_NAME = frozenset(EMPTY_WHEN_UNSET) | frozenset(ALWAYS_THERE)


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def _word(stem):
    return "%s-%d" % (stem, next(_serial))


def _compound(client, world, **fields):
    h = world.h("alice")
    return _id(client.post("/api/v2/compounds", json=dict({"name": _word("compound")}, **fields), headers=h))


def _tagged(client, h, *tags):
    rid = _id(client.post("/api/v2/experiments", json={"title": _word("tagged")}, headers=h))
    for tag in tags:
        assert client.post("/api/v2/experiments/%d/tags" % rid, json={"tag": tag}, headers=h).status_code < 300
    return rid


def _row(client, h, rid):
    rows = client.get("/api/v2/experiments", params={"limit": 1000}, headers=h).json()
    return next(r for r in rows if r["id"] == rid)


def _team_tags(client, world, who="alice"):
    return {t["tag"]: t["id"] for t in client.get("/api/v2/teams/%d/tags" % world.teams["A"], headers=world.h(who)).json()}


# ---------------------------------------------------------------------------------- a compound's answer
def test_the_list_of_names_is_the_62_measured():
    assert len(EVERY_NAME) == 62


def test_a_compound_read_alone_carries_every_name(client, world):
    cid = _compound(client, world)
    assert set(client.get("/api/v2/compounds/%d" % cid, headers=world.h("alice")).json()) == EVERY_NAME


def test_every_row_of_the_compound_list_carries_every_name(client, world):
    _compound(client, world)
    rows = client.get("/api/v2/compounds", headers=world.h("alice")).json()
    assert rows and all(set(r) == EVERY_NAME for r in rows)


def test_the_answer_to_changing_a_compound_carries_every_name(client, world):
    cid = _compound(client, world)
    r = client.patch("/api/v2/compounds/%d" % cid, json={"name": _word("renamed")}, headers=world.h("alice"))
    assert r.status_code == 200 and set(r.json()) == EVERY_NAME


def test_a_name_with_nothing_set_is_empty_as_it_is_on_the_reference(client, world):
    got = client.get("/api/v2/compounds/%d" % _compound(client, world), headers=world.h("alice")).json()
    wrong = {k: got.get(k, "absent") for k, v in EMPTY_WHEN_UNSET.items() if k not in got or got[k] != v}
    assert not wrong


def test_team_name_and_userid_human_are_looked_up(client, world):
    got = client.get("/api/v2/compounds/%d" % _compound(client, world), headers=world.h("alice")).json()
    assert got["team_name"] == "Team A"
    assert got["userid_human"] == "Alice Test"


def test_sending_an_answer_back_stores_none_of_the_names_nobody_can_set(client, world):
    h = world.h("alice")
    cid = _compound(client, world)
    got = client.get("/api/v2/compounds/%d" % cid, headers=h).json()
    sent = dict(got, team_name="not a team", userid_human="not a person", fp2_base64="abc", has_fingerprint=1)
    assert client.patch("/api/v2/compounds/%d" % cid, json=sent, headers=h).status_code == 200
    after = client.get("/api/v2/compounds/%d" % cid, headers=h).json()
    assert set(after) == EVERY_NAME
    assert (after["team_name"], after["userid_human"], after["fp2_base64"], after["has_fingerprint"]) == ("Team A", "Alice Test", None, 0)


def test_what_is_set_on_a_compound_still_shows(client, world):
    cid = _compound(client, world, cas_number="64-17-5", ec_number="200-578-6", is_flammable=1)
    got = client.get("/api/v2/compounds/%d" % cid, headers=world.h("alice")).json()
    assert (got["cas_number"], got["ec_number"], got["is_flammable"]) == ("64-17-5", "200-578-6", 1)


# ---------------------------------------------------------------------------------- tags_decoded
def test_tags_decoded_on_a_row_is_a_list_of_objects_in_the_order_of_tags(client, world):
    h = world.h("alice")
    b, a = _word("tag-b"), _word("tag-a")
    row = _row(client, h, _tagged(client, h, b, a))
    ids = _team_tags(client, world)
    assert row["tags_decoded"] == [{"id": ids[a], "tag": a, "is_favorite": False}, {"id": ids[b], "tag": b, "is_favorite": False}]


def test_tags_decoded_on_one_record_is_the_same_as_on_its_row(client, world):
    h = world.h("alice")
    rid = _tagged(client, h, _word("tag-one"))
    one = client.get("/api/v2/experiments/%d" % rid, headers=h).json()
    assert isinstance(one["tags_decoded"][0], dict) and one["tags_decoded"] == _row(client, h, rid)["tags_decoded"]


def test_is_favorite_belongs_to_whoever_reads(client, world):
    alice, bob = world.h("alice"), world.h("bob")
    tag = _word("tag-liked")
    rid = _tagged(client, alice, tag)
    assert client.post("/api/v2/favtags", json={"tag": tag}, headers=alice).status_code == 201
    assert [t["is_favorite"] for t in _row(client, alice, rid)["tags_decoded"]] == [True]
    assert [t["is_favorite"] for t in _row(client, bob, rid)["tags_decoded"]] == [False]


def test_a_record_with_no_tags_decodes_to_an_empty_list(client, world):
    h = world.h("alice")
    assert _row(client, h, _tagged(client, h))["tags_decoded"] == []


# ---------------------------------------------------------------------------------- archiving yourself
def _archived(pool, uid):
    with pool.tx() as tx:
        return (tx.val("SELECT archived_at IS NOT NULL FROM oap.users WHERE id = :u", u=uid),
                [r["is_archived"] for r in tx.all("SELECT is_archived FROM oap.memberships WHERE user_id = :u", u=uid)])


@pytest.mark.parametrize("path", ["me", "own id"])
def test_archiving_yourself_is_forbidden_and_changes_nothing(client, world, pool, path):
    uid = world.users["bob"]
    before = _archived(pool, uid)
    r = client.patch("/api/v2/users/%s" % ("me" if path == "me" else uid), json={"action": "archive"}, headers=world.h("bob"))
    assert r.status_code == 403
    assert _archived(pool, uid) == before == (False, [False])


def test_archiving_yourself_in_a_named_team_is_forbidden_too(client, world, pool):
    uid = world.users["bob"]
    r = client.patch("/api/v2/users/me", json={"action": "archive", "team": world.teams["A"]}, headers=world.h("bob"))
    assert r.status_code == 403
    assert _archived(pool, uid) == (False, [False])


def test_an_admin_cannot_archive_themselves_either(client, world, pool):
    uid = world.users["admin"]
    before = _archived(pool, uid)
    assert client.patch("/api/v2/users/me", json={"action": "archive"}, headers=world.h("admin")).status_code == 403
    assert _archived(pool, uid) == before


def test_an_admin_still_archives_somebody_else(client, world, pool):
    uid = world.users["bob"]
    h = world.h("admin")
    assert client.patch("/api/v2/users/%d" % uid, json={"action": "archive", "team": world.teams["A"]}, headers=h).status_code == 200
    try:
        assert _archived(pool, uid)[1] == [True]
    finally:
        assert client.patch("/api/v2/users/%d" % uid, json={"action": "unarchive", "team": world.teams["A"]}, headers=h).status_code == 200


# ---------------------------------------------------------------------------------- renaming a team tag onto a tag
class Rename:
    """Two tags of Team A, a record on each and a favorite on the one to rename, and the answer to renaming it onto the other."""

    def __init__(self, client, world):
        self.client, self.world = client, world
        self.kept, self.renamed = _word("tag-kept"), _word("tag-renamed")
        h = world.h("alice")
        self.kept_record = _tagged(client, h, self.kept)
        self.renamed_record = _tagged(client, h, self.renamed)
        assert client.post("/api/v2/favtags", json={"tag": self.renamed}, headers=h).status_code == 201
        self.ids = _team_tags(client, world)
        self.url = "/api/v2/teams/%d/tags/%d" % (world.teams["A"], self.ids[self.renamed])

    def go(self):
        return self.client.patch(self.url, json={"tag": self.kept}, headers=self.world.h("admin"))


def _tag_changes(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'tag.update'")


def test_renaming_a_tag_onto_an_existing_tag_answers_400(client, world):
    assert Rename(client, world).go().status_code == 400


def test_a_refused_rename_keeps_both_tags_and_every_record_and_favorite_where_they_were(client, world):
    case = Rename(client, world)
    case.go()
    h = world.h("alice")
    after = _team_tags(client, world)
    assert (after[case.kept], after[case.renamed]) == (case.ids[case.kept], case.ids[case.renamed])
    assert _row(client, h, case.renamed_record)["tags"] == case.renamed
    assert _row(client, h, case.kept_record)["tags"] == case.kept
    assert [f["tag"] for f in client.get("/api/v2/favtags", headers=h).json() if f["tag"] in (case.kept, case.renamed)] == [case.renamed]


def test_a_refused_rename_leaves_no_merge_in_the_audit_log(client, world, pool):
    case = Rename(client, world)
    before = _tag_changes(pool)
    case.go()
    assert _tag_changes(pool) == before


def test_renaming_a_tag_onto_a_new_name_still_works(client, world, pool):
    case = Rename(client, world)
    fresh = _word("tag-fresh")
    before = _tag_changes(pool)
    r = client.patch(case.url, json={"tag": fresh}, headers=world.h("admin"))
    assert r.status_code == 200 and r.json() == {"id": case.ids[case.renamed], "tag": fresh, "team": world.teams["A"]}
    assert _tag_changes(pool) == before + 1                      # so the count above would have seen a merge
    assert _row(client, world.h("alice"), case.renamed_record)["tags"] == fresh


# ---------------------------------------------------------------------------------- a list with no limit
class Listed:
    """Twenty records of a person who has stored no preference, 20 being past the old stop of 15. Twenty is not the
    measurement: 2.x showed 589 of 589."""

    def __init__(self, client, world, pool):
        self.client, self.pool, self.h, self.who = client, pool, world.h("bea"), world.users["bea"]
        self.mine = [_id(client.post("/api/v2/experiments", json={"title": _word("listed")}, headers=self.h)) for _n in range(20)]

    def set(self, rid, **cols):
        with self.pool.tx() as tx:
            for col, value in cols.items():
                tx.run("UPDATE oap.records SET %s = CAST(:v AS timestamptz) WHERE kind_id = 1 AND id = :i" % col, v=value, i=rid)

    def ids(self, **params):
        r = self.client.get("/api/v2/experiments", params=params, headers=self.h)
        assert r.status_code == 200, r.text
        return [x["id"] for x in r.json()]

    def prefer(self, **names):
        assert self.client.patch("/api/v2/users/me", json=names, headers=self.h).status_code == 200


@pytest.fixture
def listed(client, world, pool):
    case = Listed(client, world, pool)
    with pool.tx() as tx:
        stored = tx.val("SELECT prefs FROM oap.users WHERE id = :u", u=world.users["bea"])
    assert not (stored or {}).get("limit_nb") and not (stored or {}).get("orderby")
    yield case
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET prefs = '{}'::jsonb WHERE id = :u", u=world.users["bea"])
        tx.run("UPDATE oap.records SET state = 3 WHERE owner_id = :u", u=world.users["bea"])


def test_a_list_with_no_limit_and_nothing_stored_shows_every_readable_record(listed):
    assert sorted(listed.ids()) == sorted(listed.mine)


def test_a_list_with_nothing_stored_comes_back_by_last_change(listed):
    first, second = listed.mine[0], listed.mine[1]
    listed.set(first, date="2030-01-01")                                 # the latest date, changed before anything else
    listed.set(first, modified_at="2026-01-01 00:00:00+00")
    listed.set(second, modified_at="2099-01-01 00:00:00+00")
    got = listed.ids(limit=1000)
    assert got[0] == second and got[-1] == first


def test_records_changed_in_the_same_moment_fall_newest_id_first(listed):
    same = "2099-06-01 00:00:00+00"
    a, b, c = listed.mine[3], listed.mine[7], listed.mine[11]
    for rid in (b, a, c):
        listed.set(rid, modified_at=same)
    assert listed.ids(limit=1000)[:3] == [c, b, a]


def _stored(listed):
    with listed.pool.tx() as tx:
        return tx.val("SELECT prefs FROM oap.users WHERE id = :u", u=listed.who) or {}


def test_null_clears_a_stored_limit(listed):
    listed.prefer(limit_nb=7)
    assert _stored(listed)["limit_nb"] == 7
    r = listed.client.patch("/api/v2/users/me", json={"limit_nb": None}, headers=listed.h)
    assert r.status_code == 200, r.text
    assert "limit_nb" not in _stored(listed)


def test_a_list_has_no_stop_once_the_limit_is_cleared(listed):
    listed.prefer(limit_nb=7)
    listed.prefer(limit_nb=None)
    assert sorted(listed.ids()) == sorted(listed.mine)


def test_clearing_a_limit_nobody_stored_changes_nothing(listed):
    listed.prefer(limit_nb=None)
    assert "limit_nb" not in _stored(listed)


@pytest.mark.parametrize("bad", (0, -1, 256, 10000, 10001, "many", "", [], {}), ids=repr)   # task 713: 1 to 255
def test_a_bad_limit_is_still_refused_and_the_stored_one_stays(listed, bad):
    """Passes today and must go on passing: null is the one new value."""
    listed.prefer(limit_nb=7)
    assert listed.client.patch("/api/v2/users/me", json={"limit_nb": bad}, headers=listed.h).status_code == 400
    assert _stored(listed)["limit_nb"] == 7


def test_a_persons_stored_limit_still_wins(listed):
    listed.prefer(limit_nb=7)
    assert len(listed.ids()) == 7


def test_a_limit_in_the_request_wins_over_a_stored_one(listed):
    listed.prefer(limit_nb=7)
    assert len(listed.ids(limit=9)) == 9


def test_a_persons_stored_order_still_wins(listed):
    target = listed.mine[0]
    with listed.pool.tx() as tx:
        tx.run("UPDATE oap.records SET date = CAST('2099-01-01' AS date) WHERE kind_id = 1 AND id = :i", i=target)
    listed.prefer(orderby="date", sort="desc")
    assert listed.ids(limit=1000)[0] == target
