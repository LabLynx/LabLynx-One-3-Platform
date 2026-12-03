# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Site configuration (secret values never answered), the usage report, storage units and compounds,
batch, identity-provider writes, team stats, purging a team's records and site assets."""
import json

import pytest

from oap.people import config as CFG


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _audit(pool, category):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE category = :c ORDER BY id", c=category)


@pytest.fixture(scope="module", autouse=True)
def site_config_restored(pool):
    """The session's database is shared by every test file: put site_config back as it was."""
    with pool.tx() as tx:
        before = tx.all("SELECT name, value, is_secret, value_enc FROM oap.site_config")
    yield
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config")
        for r in before:
            tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc) VALUES (:n, :v, :s, :e)",
                   n=r["name"], v=r["value"], s=r["is_secret"], e=r["value_enc"])


@pytest.fixture(scope="module")
def sealing(cfg, tmp_path_factory):
    path = str(tmp_path_factory.mktemp("seal") / "secret.key")
    CFG.make_secret_key(path)
    old = cfg.secret_key_file
    cfg.secret_key_file = path
    yield path
    cfg.secret_key_file = old


# ------------------------------------------------------------------------------------- config
def test_config_read_change_and_secrets(client, world, pool, cfg, sealing):
    assert client.get("/api/v2/config", headers=world.h("admin")).status_code == 403
    c = client.get("/api/v2/config", headers=world.h("sys")).json()
    assert c["smtp_port"] == "25" and c["max_revisions"] == "10" and c["smtp_password"] == ""
    assert c["smtp_password_is_set"] is False
    r = client.patch("/api/v2/config", json={"smtp_port": 2525, "max_revisions": "11"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["smtp_port"] == "2525" and r.json()["max_revisions"] == "11"
    r = client.patch("/api/v2/config", json={"no_such_setting": 1, "other_bad": 2}, headers=world.h("sys"))
    assert r.status_code == 400 and "no_such_setting" in r.json()["message"] and "other_bad" in r.json()["message"]
    # atomic: one unknown name changes nothing
    client.patch("/api/v2/config", json={"smtp_port": "26", "nope": 1}, headers=world.h("sys"))
    assert client.get("/api/v2/config", headers=world.h("sys")).json()["smtp_port"] == "2525"
    # a secret is sealed, never answered, never audited in clear
    r = client.patch("/api/v2/config", json={"smtp_password": "hunter2-very-secret"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.json()["smtp_password"] == "" and r.json()["smtp_password_is_set"] is True
    assert "hunter2" not in r.text
    with pool.tx() as tx:
        row = tx.one("SELECT value, is_secret, value_enc FROM oap.site_config WHERE name = 'smtp_password'")
        assert row["value"] is None and row["is_secret"] and b"hunter2" not in bytes(row["value_enc"])
        assert CFG.secret(tx, cfg, "smtp_password") == "hunter2-very-secret"
        assert not tx.val("SELECT count(*) FROM oap.audit_events WHERE coalesce(new_value,'') LIKE '%hunter2%' "
                          "OR coalesce(detail::text,'') LIKE '%hunter2%'")
    r = client.patch("/api/v2/config", json={"smtp_password": ""}, headers=world.h("sys"))
    assert r.json()["smtp_password_is_set"] is False
    assert client.patch("/api/v2/config", json={"schema": "99"}, headers=world.h("sys")).status_code == 400
    assert client.patch("/api/v2/config", json={"smtp_port": "25", "max_revisions": "10"},
                        headers=world.h("sys")).status_code == 200
    assert [a for a in _audit(pool, "config.update") if a["target"] == "smtp_port"]


def test_secret_needs_the_sealing_key(client, world, cfg):
    old = cfg.secret_key_file
    cfg.secret_key_file = "/nonexistent/secret.key"
    try:
        assert client.patch("/api/v2/config", json={"ts_password": "x" * 20},
                            headers=world.h("sys")).status_code == 503
    finally:
        cfg.secret_key_file = old


# ------------------------------------------------------------------------------------- report
def test_report(client, world):
    r = client.get("/api/v2/reports", headers=world.h("sys"))
    assert r.json() == {"query_parameters": {"format": ["csv", "json (not implemented)"],
                                             "scope": ["instance", "team"]}}
    assert client.get("/api/v2/reports", headers=world.h("alice")).status_code == 403
    r = client.get("/api/v2/reports", params={"format": "csv"}, headers=world.h("sys"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "userid,firstname" in r.text and "alice@example.com" in r.text
    r = client.get("/api/v2/reports", params={"format": "csv", "scope": "team"}, headers=world.h("admin"))
    assert r.status_code == 200 and "bea@example.com" not in r.text


# ---------------------------------------------------------------------------- storage, compounds
def test_storage_units(client, world, pool):
    h = world.h("alice")
    top = _id(client.post("/api/v2/storage_units", json={"name": "Cabinet Z"}, headers=h))
    child = _id(client.post("/api/v2/storage_units", json={"name": "Shelf", "parent_id": top}, headers=h))
    units = {u["id"]: u for u in client.get("/api/v2/storage_units", headers=h).json()}
    assert units[child]["full_path"] == "Cabinet Z > Shelf" and units[top]["children_count"] == 1
    r = client.delete("/api/v2/storage_units/%d" % top, headers=h)
    assert r.status_code == 400 and r.json()["message"] == "Cannot delete a storage unit with children!"
    assert client.patch("/api/v2/storage_units/%d" % top, json={"parent_id": child}, headers=h).status_code == 400
    r = client.patch("/api/v2/storage_units/%d" % child, json={"name": "Shelf 2"}, headers=h)
    assert r.status_code == 200 and r.json()["full_path"] == "Cabinet Z > Shelf 2"
    # one unit is read by its id, as 2.x answers it, and an id with none is 2.x's 404
    one = client.get("/api/v2/storage_units/%d" % child, headers=h)
    assert one.status_code == 200 and one.json()["name"] == "Shelf 2" and one.json()["parent_id"] == top
    gone = client.get("/api/v2/storage_units/999999999", headers=h)
    assert gone.status_code == 404 and gone.json()["message"] == "Nothing to show with this id"
    # with the edit-rights setting on, a plain member is refused
    client.patch("/api/v2/config", json={"inventory_require_edit_rights": "1"}, headers=world.h("sys"))
    try:
        assert client.post("/api/v2/storage_units", json={"name": "No"}, headers=h).status_code == 403
    finally:
        client.patch("/api/v2/config", json={"inventory_require_edit_rights": "0"}, headers=world.h("sys"))
    assert client.delete("/api/v2/storage_units/%d" % child, headers=h).status_code == 204
    assert client.delete("/api/v2/storage_units/%d" % top, headers=h).status_code == 204
    assert client.post("/api/v2/storage_units", json={"name": "x"}, headers=world.h("alice_ro")).status_code == 403
    assert _audit(pool, "storage.create") and _audit(pool, "storage.delete")


def test_compounds(client, world, pool):
    h = world.h("alice")
    cid = _id(client.post("/api/v2/compounds", json={"name": "Ethanol", "cas_number": "64-17-5",
                                                     "molecular_weight": 46.07, "ec_number": "200-578-6",
                                                     "is_flammable": 1}, headers=h))
    c = client.get("/api/v2/compounds/%d" % cid, headers=h).json()
    assert c["name"] == "Ethanol" and c["ec_number"] == "200-578-6" and c["is_flammable"] == 1
    assert c["molecular_weight"] == "46.07"
    r = client.patch("/api/v2/compounds/%d" % cid, json={"name": "Ethyl alcohol"}, headers=h)
    assert r.status_code == 200 and r.json()["name"] == "Ethyl alcohol"
    assert client.get("/api/v2/compounds/%d" % cid, headers=world.h("bea")).status_code == 403  # another team's: 403, as 2.x does (task 858)
    assert client.patch("/api/v2/compounds/%d" % cid, json={"Bad Name": 1}, headers=h).status_code == 400
    assert client.post("/api/v2/compounds", json={"iupac_name": "only"}, headers=h).status_code == 400
    assert client.delete("/api/v2/compounds/%d" % cid, headers=h).status_code == 204
    assert client.get("/api/v2/compounds/%d" % cid, headers=h).json()["state"] == 3
    assert _audit(pool, "compound.update")


# -------------------------------------------------------------------------------------- batch
def test_batch_is_atomic_audited_and_admin_only(client, world, pool):
    ha = world.h("admin")
    ids = [_id(client.post("/api/v2/experiments", json={"title": "Batch %d" % i}, headers=world.h("alice")))
           for i in range(2)]
    for i in ids:
        assert client.post("/api/v2/experiments/%d/tags" % i, json={"tag": "zz-batch-unit"},
                           headers=world.h("alice")).status_code == 201
    tag_id = client.get("/api/v2/experiments/%d/tags" % ids[0], headers=ha).json()[0]["tag_id"]
    assert client.post("/api/v2/batch", json={"action": "forcelock", "tags": [tag_id]},
                       headers=world.h("alice")).status_code == 403
    before = len(_audit(pool, "record.lock"))
    r = client.post("/api/v2/batch", json={"action": "forcelock", "tags": [tag_id]}, headers=ha)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/2")
    assert [client.get("/api/v2/experiments/%d" % i, headers=ha).json()["locked"] for i in ids] == [1, 1]
    assert len(_audit(pool, "record.lock")) == before + 2
    r = client.post("/api/v2/batch", json={"action": "forcelock", "tags": [tag_id]}, headers=ha)
    assert r.headers["location"].endswith("/batch/0")          # nothing more to change
    client.post("/api/v2/batch", json={"action": "forceunlock", "tags": [tag_id]}, headers=ha)
    client.post("/api/v2/batch", json={"action": "archive", "tags": [tag_id]}, headers=ha)
    assert [client.get("/api/v2/experiments/%d" % i, headers=ha).json()["state"] for i in ids] == [2, 2]
    client.post("/api/v2/batch", json={"action": "unarchive", "tags": [tag_id]}, headers=ha)
    assert [client.get("/api/v2/experiments/%d" % i, headers=ha).json()["state"] for i in ids] == [1, 1]
    # atomic: a bad category target fails the whole batch
    r = client.post("/api/v2/batch", json={"action": "updatecategory", "target": 999999, "tags": [tag_id]}, headers=ha)
    assert r.status_code in (400, 404)
    assert client.post("/api/v2/batch", json={"action": "nope", "tags": [tag_id]}, headers=ha).status_code == 400
    assert client.post("/api/v2/batch", json={"action": "archive"}, headers=ha).status_code == 400
    # 2.x's own lists, as New sends them: experiments_tags[] picks experiments only, the others empty
    elab = {"action": "forcelock", "experiments_tags": [tag_id], "items_tags": [], "users_experiments": [],
            "users_resources": [], "experiments_categories": [], "experiments_status": [], "items_types": [],
            "items_status": [], "users_experiments_templates": [], "users_resources_templates": []}
    r = client.post("/api/v2/batch", json=elab, headers=ha)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/2")
    client.post("/api/v2/batch", json=dict(elab, action="forceunlock"), headers=ha)
    assert client.post("/api/v2/batch", json=dict(elab, experiments_tags=[], items_tags=[tag_id]),
                       headers=ha).headers["location"].endswith("/batch/0")      # the tag is on experiments only
    assert client.post("/api/v2/batch", json=dict(elab, experiments_tags=[], items_categories=[999999]),
                       headers=ha).headers["location"].endswith("/batch/0")      # items_categories[] is taken
    r = client.post("/api/v2/batch", json=dict(elab, users_experiments_templates=[1]), headers=ha)
    assert r.status_code == 400 and "templates" in r.json()["message"]


def test_batch_owner_delete_restore_and_permissions(client, world, pool):
    """The five actions of 2.x's Batch actions tab New also sends: updateowner, destroy, restore,
    setcanread and setcanwrite (can, can_base). Each record is read back; a base the site does not allow is refused
    before any record changes; a member is refused."""
    ha, h = world.h("admin"), world.h("alice")
    ids = [_id(client.post("/api/v2/experiments", json={"title": "Batch five %d" % i}, headers=h)) for i in range(2)]
    for i in ids:
        client.post("/api/v2/experiments/%d/tags" % i, json={"tag": "zz-batch-five"}, headers=h)
    tag_id = client.get("/api/v2/experiments/%d/tags" % ids[0], headers=ha).json()[0]["tag_id"]
    sel = {"experiments_tags": [tag_id], "items_tags": [], "users_experiments": [], "users_resources": [],
           "experiments_categories": [], "experiments_status": [], "items_categories": [], "items_status": [],
           "users_experiments_templates": [], "users_resources_templates": []}
    read = lambda: [client.get("/api/v2/experiments/%d" % i, headers=ha).json() for i in ids]   # noqa: E731
    # destroy, then restore: the deleted ones are the ones restore chooses
    r = client.post("/api/v2/batch", json=dict(sel, action="destroy"), headers=ha)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/2")
    assert [x["state"] for x in read()] == [3, 3]
    assert client.post("/api/v2/batch", json=dict(sel, action="destroy"), headers=ha).headers["location"].endswith("/batch/0")
    r = client.post("/api/v2/batch", json=dict(sel, action="restore"), headers=ha)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/2")
    assert [x["state"] for x in read()] == [1, 1]
    assert _audit(pool, "record.restore") and _audit(pool, "record.delete")
    # updateowner: the new owner and the team, the owner read back on each
    bob = world.users["bob"]
    r = client.post("/api/v2/batch", json=dict(sel, action="updateowner", userid=bob, team=world.teams["A"]), headers=ha)
    assert r.status_code == 201 and r.headers["location"].endswith("/batch/2")
    assert [x["userid"] for x in read()] == [bob, bob]
    assert client.post("/api/v2/batch", json=dict(sel, action="updateowner", userid=world.users["bea"]),
                       headers=ha).status_code == 400                      # not a member of the team
    assert client.post("/api/v2/batch", json=dict(sel, action="updateowner"), headers=ha).status_code == 400
    # setcanread / setcanwrite: the base and the lists replace what each record had
    can = json.dumps({"teams": [], "teamgroups": [world.group], "users": [bob]})
    for action, col, base in (("setcanread", "canread", 20), ("setcanwrite", "canwrite", 10)):
        r = client.post("/api/v2/batch", json=dict(sel, action=action, can=can, can_base=base), headers=ha)
        assert r.status_code == 201 and r.headers["location"].endswith("/batch/2"), r.text
        for x in read():
            got = json.loads(x[col]) if isinstance(x[col], str) else x[col]
            assert int(x[col + "_base"]) == base
            assert [int(g) for g in got["teamgroups"]] == [world.group] and [int(u) for u in got["users"]] == [bob]
            assert not got.get("teams")
    before = [(x["canread"], x["canread_base"]) for x in read()]
    client.patch("/api/v2/config", json={"allow_permission_full": "0"}, headers=world.h("sys"))
    try:
        r = client.post("/api/v2/batch", json=dict(sel, action="setcanread", can=can, can_base=50), headers=ha)
        assert r.status_code == 400 and "does not allow the base 50" in r.json()["message"]
    finally:
        client.patch("/api/v2/config", json={"allow_permission_full": "1"}, headers=world.h("sys"))
    assert [(x["canread"], x["canread_base"]) for x in read()] == before   # nothing changed
    assert client.post("/api/v2/batch", json=dict(sel, action="setcanread", can="not json", can_base=30),
                       headers=ha).status_code == 400
    assert client.post("/api/v2/batch", json=dict(sel, action="setcanread", can=can, can_base=30),
                       headers=h).status_code == 403                       # a member is refused


# ---------------------------------------------------------------------------- identity providers
def test_identity_provider_writes(client, world, pool):
    h = world.h("sys")
    body = {"name": "ZZ test IdP", "entityid": "https://idp.example.invalid/meta", "enabled": 0,
            "certs": ["MIIBzz=="], "endpoints": [{"location": "https://idp.example.invalid/sso", "binding": 0}]}
    assert client.post("/api/v2/idps", json=body, headers=world.h("admin")).status_code == 403
    iid = _id(client.post("/api/v2/idps", json=body, headers=h))
    assert client.post("/api/v2/idps", json=body, headers=h).status_code == 400          # same entityid
    r = client.patch("/api/v2/idps/%d" % iid, json={"name": "ZZ renamed"}, headers=h)
    assert r.status_code == 200 and r.json()["name"] == "ZZ renamed" and r.json()["enabled"] == 0
    assert client.patch("/api/v2/idps/%d" % iid, json={"bogus": 1}, headers=h).status_code == 400
    # the only enabled one cannot be disabled or removed
    r = client.patch("/api/v2/idps/%d" % iid, json={"enabled": 1}, headers=h)
    assert r.json()["enabled"] == 1
    with pool.tx(readonly=True) as tx:
        only = tx.val("SELECT count(*) FROM oap.idps WHERE enabled") == 1
    if only:
        assert client.delete("/api/v2/idps/%d" % iid, headers=h).status_code == 400
        assert client.patch("/api/v2/idps/%d" % iid, json={"enabled": 0}, headers=h).status_code == 400
        with pool.tx() as tx:
            tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=iid)
    assert client.delete("/api/v2/idps/%d" % iid, headers=h).status_code == 204
    sid = _id(client.post("/api/v2/idps_sources", json={"url": "https://md.example.invalid/x.xml"}, headers=h))
    r = client.patch("/api/v2/idps_sources/%d" % sid, json={"auto_refresh": 1}, headers=h)
    assert r.status_code == 200 and r.json()["auto_refresh"] == 1
    # refresh is built (test_storage_idp.py); this source's .invalid address cannot be reached: 502
    assert client.patch("/api/v2/idps_sources/%d" % sid, json={"action": "refresh"}, headers=h).status_code == 502
    assert client.post("/api/v2/idps_sources", json={"url": "http://plain"}, headers=h).status_code == 400
    assert client.delete("/api/v2/idps_sources/%d" % sid, headers=h).status_code == 204


# ---------------------------------------------------------------------------------- stats, purge
def test_team_stats(client, world):
    A = world.teams["A"]
    s = client.get("/api/v2/oap/teams/%d/stats" % A, headers=world.h("admin")).json()
    for f in ("entries", "items", "entries_templates", "items_types", "members", "admins", "uploads_bytes",
              "by_category", "by_status"):
        assert f in s
    assert s["members"] >= 3 and s["admins"] >= 1
    assert client.get("/api/v2/oap/teams/%d/stats" % A, headers=world.h("alice")).status_code == 403
    assert client.get("/api/v2/oap/teams/%d/stats" % A, headers=world.h("sys")).status_code == 200


def test_purge_refusals_and_purge(client, world, pool):
    h = world.h("sys")
    tid = _id(client.post("/api/v2/teams", json={"name": "Purge me"}, headers=h))
    body = {"kinds": ["entries"], "confirm": "Purge me"}
    r = client.post("/api/v2/oap/teams/%d/purge" % tid, json=body, headers=h)
    assert r.status_code == 403                              # allow_purge is off
    client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=h)
    try:
        assert client.post("/api/v2/oap/teams/%d/purge" % tid, json=body,
                           headers=world.h("admin")).status_code == 403
        assert client.post("/api/v2/oap/teams/%d/purge" % tid, json={"kinds": ["entries"], "confirm": "no"},
                           headers=h).status_code == 400
        with pool.tx() as tx:
            u = world.users["sys"]
            for i, signed in ((1, 0), (2, 1)):
                tx.run("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title, "
                       "signature_count) VALUES (1, 900000 + :i, :e, :t, :u, :u, 'p', :s)",
                       i=i, e="20261028-%040d" % i, t=tid, u=u, s=signed)
        r = client.post("/api/v2/oap/teams/%d/purge" % tid, json=body, headers=h)
        assert r.status_code == 400 and "signed" in r.json()["message"]
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET signature_count = 0 WHERE team_id = :t", t=tid)
        r = client.post("/api/v2/oap/teams/%d/purge" % tid, json=body, headers=h)
        assert r.status_code == 200 and r.json() == {"removed": {"entries": 2}}
        assert [a for a in _audit(pool, "purge") if a["team_id"] == tid]
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=h)


# ---------------------------------------------------------------------------------- site assets
PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
       b"\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82")


def test_site_assets(client, world):
    assert client.get("/api/v2/oap/site/assets/logo").status_code == 404
    files = {"file": ("logo.png", PNG, "image/png")}
    assert client.put("/api/v2/oap/site/assets/logo", files=files, headers=world.h("admin")).status_code == 403
    assert client.put("/api/v2/oap/site/assets/nope", files=files, headers=world.h("sys")).status_code == 404
    assert client.put("/api/v2/oap/site/assets/logo", files={"file": ("x.txt", b"hi", "text/plain")},
                      headers=world.h("sys")).status_code == 400
    r = client.put("/api/v2/oap/site/assets/logo", files=files, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    g = client.get("/api/v2/oap/site/assets/logo")              # public, no key
    assert g.status_code == 200 and g.content == PNG and g.headers["content-type"] == "image/png"
    assert g.headers["x-content-type-options"] == "nosniff"
    assert json.loads(r.text)["size"] == len(PNG)
