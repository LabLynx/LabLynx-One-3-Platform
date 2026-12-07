# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
# TARGETS: a scratch Platform on a private PostgreSQL server
"""H-16 (5.3, end of service): signed, timestamped and corrected records are never removed by a normal purge. At the end of a
client's service they are HANDED TO THE CLIENT, THEN REMOVED: the client first receives the team's complete .eln archive (its
SHA-256 is recorded) and their site administrator's written receipt is recorded; only then may a purge in mode end_of_service
remove them, and its audit entry names the archive's hash and the receipt.

  NORMAL      a purge without the mode still refuses a team that holds a protected record, and removes nothing.
  NO HANDOVER the mode without a recorded handover is refused; so is a handover whose archive is not this team's, not an
              .eln, not finished, or not the whole team; so is a purge naming a different archive or receipt than recorded.
  STALE       an edit, a signature, a timestamp or a correction made after the archive voids the handover.
  OTHER TEAM  a handover recorded for one team lets no other team's purge through.
  REMOVAL     with a handover, the signatures, timestamps, corrections, records and their files go, and the one purge audit
              entry carries the archive hash, the receipt and the counts of protected rows removed."""
import hashlib
import json
import os

from oap.files import store as fstore, uploads as U
from oap.records import kinds as K

PASS = "a long enough passphrase"
RECEIPT = "Receipt letter signed by the client's site administrator, 2026-12-07"
RSHA = hashlib.sha256(b"the written receipt").hexdigest()


def _team(world, pool, cfg, tag):
    from oap.auth import apikeys
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        t = tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n="H16 " + tag)
        u = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, 'Eos', 'Person', true) RETURNING id",
                   e="eos-%s@example.com" % tag)
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, false)", u=u, t=t)
        _k, key = apikeys.create(tx, pepper, u, t, "eos", can_write=True)
    return {"team": t, "name": "H16 " + tag, "user": u, "h": {"Authorization": key}}


def _entry(client, tm, title):
    r = client.post("/api/v2/experiments", json={"title": title, "body": "B"}, headers=tm["h"])
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _protected_team(client, world, pool, cfg, tag):
    """A team with: one plain entry, one signed, one timestamped, one corrected (and a file on the signed one)."""
    tm = _team(world, pool, cfg, tag)
    assert client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASS}, headers=tm["h"]).status_code == 201
    tm["plain"], tm["signed"], tm["stamped"], tm["corrected"] = (_entry(client, tm, "%s %s" % (tag, w)) for w in ("plain", "signed", "stamped", "corrected"))
    r = client.patch("/api/v2/experiments/%d" % tm["signed"], json={"action": "sign", "passphrase": PASS, "meaning": 20}, headers=tm["h"])
    assert r.status_code == 200, r.text
    st = fstore.for_settings(cfg)
    with pool.tx() as tx:
        from oap.audit import writer as audit
        actor = audit.Actor(kind="user", user_id=tm["user"])
        data = ("H16 timestamp archive " + tag).encode()
        sha, size = st.put_bytes(data)
        row = tx.one("SELECT rid, id, team_id FROM oap.records WHERE kind_id = 1 AND id = :i", i=tm["stamped"])
        up = U.attach(tx, cfg, actor, K.BY_ID[1], row, "timestamp-archive.zip", "application/zip", sha, size, immutable=True, user_id=tm["user"])
        tx.run("INSERT INTO oap.timestamps (rid, user_id, tsa_authority, tsa_url, hash_algo, data_sha256, token, gen_time, serial, archive_upload_id) "
               "VALUES (:r, :u, 'test', 'http://tsa.invalid', 'sha256', :h, :t, now(), '1', :up)", r=row["rid"], u=tm["user"], h=hashlib.sha256(data).digest(), t=b"token", up=up)
        tx.run("UPDATE oap.records SET timestamped = true, timestamped_by = :u, timestamped_at = now() WHERE rid = :r", r=row["rid"], u=tm["user"])
    c = client.post("/api/v2/oap/entries/%d/corrections" % tm["corrected"], json={"reason": "Entered on the wrong patient"}, headers=tm["h"])
    assert c.status_code == 201, c.text
    assert client.post("/api/v2/oap/corrections/%d/approve" % c.json()["id"], json={}, headers=world.h("sys")).status_code == 200
    return tm


def _count(pool, tm):
    with pool.tx() as tx:
        return {"records": tx.val("SELECT count(*) FROM oap.records WHERE team_id = :t", t=tm["team"]),
                "signatures": tx.val("SELECT count(*) FROM oap.signatures s JOIN oap.records r ON r.rid = s.rid WHERE r.team_id = :t", t=tm["team"]),
                "timestamps": tx.val("SELECT count(*) FROM oap.timestamps s JOIN oap.records r ON r.rid = s.rid WHERE r.team_id = :t", t=tm["team"]),
                "corrections": tx.val("SELECT count(*) FROM oap.corrections WHERE team_id = :t", t=tm["team"])}


def _archive(pool, cfg, tm, tag, ids=None, team=None, fmt="eln", state=3):
    """A recorded .eln export; ids default to every record of the team. Returns its SHA-256 in hex."""
    st = fstore.for_settings(cfg)
    data = ("H16 archive %s %s" % (tag, fmt)).encode()
    sha, size = st.put_bytes(data)
    with pool.tx() as tx:
        if ids is None:
            ids = {}
            for r in tx.all("SELECT kind_id, id FROM oap.records WHERE team_id = :t", t=tm["team"]):
                ids.setdefault(K.BY_ID[r["kind_id"]].code, []).append(r["id"])
        fstore.register(tx, st, sha, size)
        tx.run("INSERT INTO oap.exports (requester_id, team_id, state, format, params, sha256, filesize, real_name) "
               "VALUES (:u, :t, :s, :f, CAST(:p AS jsonb), :h, :n, 'archive.eln')", u=tm["user"], t=team or tm["team"], s=state, f=fmt,
               p=json.dumps({"ids": ids}), h=sha, n=size)
    return hashlib.sha256(data).hexdigest()


def _post(client, world, tm, body):
    h = world.h("sys")
    client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=h)
    try:
        return client.post("/api/v2/oap/teams/%d/purge" % tm["team"], headers=h, json=dict({"confirm": tm["name"]}, **body))
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=h)


def _handover(client, world, tm, archive, ref=RECEIPT, rsha=RSHA):
    return _post(client, world, tm, {"mode": "handover", "archive_sha256": archive, "receipt_ref": ref, "receipt_sha256": rsha})


def _eos(client, world, tm, archive, ref=RECEIPT):
    return _post(client, world, tm, {"mode": "end_of_service", "kinds": ["entries"], "archive_sha256": archive, "receipt_ref": ref})


def test_a_normal_purge_still_never_removes_a_protected_record(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "normal")
    before = _count(pool, tm)
    assert before == {"records": 4, "signatures": 1, "timestamps": 1, "corrections": 1}
    assert _post(client, world, tm, {"kinds": ["entries"]}).status_code == 400
    arch = _archive(pool, cfg, tm, "normal")
    assert _handover(client, world, tm, arch).status_code == 200            # a recorded handover changes nothing for a normal purge
    assert _post(client, world, tm, {"kinds": ["entries"]}).status_code == 400
    assert _post(client, world, tm, {"kinds": ["entries"], "mode": None}).status_code == 400
    assert _count(pool, tm) == before


def test_the_mode_without_a_recorded_handover_is_refused(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "nohand")
    before = _count(pool, tm)
    arch = _archive(pool, cfg, tm, "nohand")
    assert _eos(client, world, tm, arch).status_code == 400                  # an archive exists but nothing was handed over
    assert _post(client, world, tm, {"mode": "end_of_service", "kinds": ["entries"]}).status_code == 400
    assert _post(client, world, tm, {"mode": "bogus", "kinds": ["entries"]}).status_code == 400
    assert _count(pool, tm) == before


def test_a_handover_is_recorded_only_for_a_complete_finished_eln_archive_of_this_team(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "badarch")
    other = _protected_team(client, world, pool, cfg, "badarch-other")
    h = lambda a, **k: _handover(client, world, tm, a, **k).status_code      # noqa: E731
    assert h("0" * 64) == 400                                                # no such export
    assert h("zz") == 400
    assert h(_archive(pool, cfg, other, "theirs")) == 400                    # the other team's archive
    assert h(_archive(pool, cfg, tm, "theirs-by-row", team=other["team"])) == 400
    assert h(_archive(pool, cfg, tm, "zip", fmt="zip")) == 400               # not .eln
    assert h(_archive(pool, cfg, tm, "pending", state=1)) == 400             # not finished
    assert h(_archive(pool, cfg, tm, "partial", ids={"experiments": [tm["plain"], tm["signed"]]})) == 400   # not the whole team
    good = _archive(pool, cfg, tm, "good")
    assert h(good, ref="x") == 400 and h(good, rsha="abc") == 400 and h(good, ref="") == 400    # a receipt is named and hashed
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'handover' AND team_id = :t", t=tm["team"]) == 0
    assert h(good) == 200
    with pool.tx() as tx:
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'handover' AND team_id = :t", t=tm["team"])
    assert d["archive_sha256"] == good and d["receipt_ref"] == RECEIPT and d["receipt_sha256"] == RSHA


def test_a_purge_naming_another_archive_or_receipt_than_recorded_is_refused(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "mismatch")
    before = _count(pool, tm)
    good = _archive(pool, cfg, tm, "good")
    assert _handover(client, world, tm, good).status_code == 200
    assert _eos(client, world, tm, _archive(pool, cfg, tm, "another")).status_code == 400
    assert _eos(client, world, tm, good, ref="Another receipt entirely").status_code == 400
    assert _eos(client, world, tm, good, ref="").status_code == 400
    assert _count(pool, tm) == before


def test_a_change_after_the_archive_voids_the_handover(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "stale")
    before = _count(pool, tm)
    good = _archive(pool, cfg, tm, "good")
    assert _handover(client, world, tm, good).status_code == 200
    assert client.patch("/api/v2/experiments/%d" % tm["plain"], json={"title": "edited after the archive"}, headers=tm["h"]).status_code in (200, 204)
    assert _eos(client, world, tm, good).status_code == 400                  # an edit
    assert _count(pool, tm) == before
    new = _entry(client, tm, "added after")
    assert _eos(client, world, tm, _archive(pool, cfg, tm, "redo", ids={"experiments": [tm["plain"]]})).status_code == 400   # still no handover for it
    assert new
    fresh = _archive(pool, cfg, tm, "fresh")
    assert _handover(client, world, tm, fresh).status_code == 200
    r = client.patch("/api/v2/experiments/%d" % tm["plain"], json={"action": "sign", "passphrase": PASS, "meaning": 20}, headers=tm["h"])
    assert r.status_code == 200, r.text
    assert _eos(client, world, tm, fresh).status_code == 400                 # a signature made after the archive
    assert _count(pool, tm)["records"] == before["records"] + 1


def test_a_handover_for_one_team_lets_no_other_team_through(client, world, pool, cfg):
    a = _protected_team(client, world, pool, cfg, "ta")
    b = _protected_team(client, world, pool, cfg, "tb")
    arch_a = _archive(pool, cfg, a, "a")
    assert _handover(client, world, a, arch_a).status_code == 200
    before = _count(pool, b)
    assert _eos(client, world, b, arch_a).status_code == 400
    assert _handover(client, world, b, arch_a).status_code == 400
    assert _count(pool, b) == before


def test_with_a_handover_the_protected_records_and_their_files_are_removed_and_the_entry_names_the_proof(client, world, pool, cfg):
    tm = _protected_team(client, world, pool, cfg, "removal")
    other = _protected_team(client, world, pool, cfg, "removal-bystander")
    keep = _count(pool, other)
    with pool.tx() as tx:
        shas = [bytes(r["sha256"]) for r in tx.all("SELECT DISTINCT u.sha256 FROM oap.uploads u JOIN oap.records r ON r.rid = u.rid WHERE r.team_id = :t", t=tm["team"])]
    assert shas
    arch = _archive(pool, cfg, tm, "removal")
    assert _handover(client, world, tm, arch).status_code == 200
    r = _eos(client, world, tm, arch)
    assert r.status_code == 200, r.text
    assert r.json()["removed"] == {"entries": 4}
    assert _count(pool, tm) == {"records": 0, "signatures": 0, "timestamps": 0, "corrections": 0}
    assert _count(pool, other) == keep                                       # nobody else lost a thing
    with pool.tx() as tx:
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'purge' AND team_id = :t", t=tm["team"])
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'purge.record' AND team_id = :t", t=tm["team"]) == 4
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'handover' AND team_id = :t", t=tm["team"]) == 1
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = ANY(CAST(:s AS bytea[]))", s=shas) == 0
    assert d["mode"] == "end_of_service" and d["archive_sha256"] == arch and d["receipt_ref"] == RECEIPT and d["receipt_sha256"] == RSHA
    assert d["protected_removed"] == {"signatures": 1, "timestamps": 1, "corrections": 1}
    assert d["team_name"] == tm["name"] and d["removed"] == {"entries": 4} and d["files_removed"] >= 2
    for sha in shas:
        assert not os.path.exists(os.path.join(cfg.files_root, sha.hex()[:2], sha.hex()[2:4], sha.hex()))
