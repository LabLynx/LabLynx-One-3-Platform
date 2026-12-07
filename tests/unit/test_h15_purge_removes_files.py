# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
# TARGETS: a scratch Platform on a private PostgreSQL server
"""H-15 (5.3, deletion): a team purge removed the records and their upload rows but left the file contents stored for good
(the blob's registration and its bytes stayed; the orphan sweep only removes bytes that have no registration).

  GONE     After a purge, a file only the purged records held is no longer registered and its bytes are gone from the store.
  KEPT     A file another team's record also holds stays, registered and readable; so does a file an export names.
  RECORD   The purge's audit row says how many files went.
  ROLLBACK A purge that is refused (a signed record in the team) removes no file."""
import hashlib
import os

from oap.files import store as fstore, uploads as U


def _id(r):
    assert r.status_code in (200, 201), r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _record(tx, team, owner, n, title):
    return tx.val("INSERT INTO oap.records (kind_id, id, elabid, team_id, owner_id, created_by, title) "
                  "VALUES (1, CAST(:n AS integer), '20261207-' || lpad(CAST(:n AS text), 40, '0'), :t, :u, :u, :ti) RETURNING rid",
                  n=n, t=team, u=owner, ti=title)


def _attach(tx, cfg, actor, rid, data, name):
    st = fstore.for_settings(cfg)
    sha, size = st.put_bytes(data)
    row = tx.one("SELECT rid, id, team_id FROM oap.records WHERE rid = :r", r=rid)
    from oap.records import kinds as K
    U.attach(tx, cfg, actor, K.BY_ID[1], row, name, "text/plain", sha, size, user_id=actor.user_id)
    return sha


def _path(cfg, data):
    h = hashlib.sha256(data).hexdigest()
    return os.path.join(cfg.files_root, h[:2], h[2:4], h)


def _purge(client, h, tid, name):
    client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=h)
    try:
        return client.post("/api/v2/oap/teams/%d/purge" % tid, headers=h, json={"kinds": ["entries"], "confirm": name})
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=h)


def _world(client, world, pool, cfg, tag):
    from oap.audit import writer as audit
    h = world.h("sys")
    u = world.users["sys"]
    mine = _id(client.post("/api/v2/teams", json={"name": "H15 %s purged" % tag}, headers=h))
    other = _id(client.post("/api/v2/teams", json={"name": "H15 %s other" % tag}, headers=h))
    only, shared = b"H15 only in the purged team " + tag.encode(), b"H15 held by two teams " + tag.encode()
    base = 5000000 + sum(map(ord, tag)) * 10
    with pool.tx() as tx:
        actor = audit.Actor(kind="user", user_id=u)
        r1 = _record(tx, mine, u, base + 1, "H15 a")
        r2 = _record(tx, mine, u, base + 2, "H15 b")
        r3 = _record(tx, other, u, base + 3, "H15 c")
        _attach(tx, cfg, actor, r1, only, "only.txt")
        _attach(tx, cfg, actor, r2, shared, "shared.txt")
        _attach(tx, cfg, actor, r3, shared, "shared-too.txt")
    return h, mine, other, only, shared, r1


def test_a_purge_removes_the_files_only_the_purged_records_held(client, world, pool, cfg):
    h, mine, other, only, shared, _ = _world(client, world, pool, cfg, "gone")
    sha_only, sha_shared = hashlib.sha256(only).digest(), hashlib.sha256(shared).digest()
    assert os.path.exists(_path(cfg, only)) and os.path.exists(_path(cfg, shared))
    r = _purge(client, h, mine, "H15 gone purged")
    assert r.status_code == 200, r.text
    assert not os.path.exists(_path(cfg, only))                       # GONE: the bytes
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=sha_only) == 0       # and the registration
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=sha_shared) == 1     # KEPT
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'purge' AND team_id = :t ORDER BY id DESC LIMIT 1",
                   t=mine)
    assert os.path.exists(_path(cfg, shared))
    assert d["files_removed"] == 1                                     # RECORD: only.txt went, shared.txt did not


def test_a_file_an_export_names_stays(client, world, pool, cfg):
    h, mine, other, only, shared, _ = _world(client, world, pool, cfg, "export")
    sha = hashlib.sha256(only).digest()
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.exports (requester_id, team_id, format, params, sha256) VALUES (:u, :t, 'zip', '{}', :s)", u=world.users["sys"], t=mine, s=sha)
    r = _purge(client, h, mine, "H15 export purged")
    assert r.status_code == 200, r.text
    assert os.path.exists(_path(cfg, only))
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=sha) == 1
        tx.run("DELETE FROM oap.exports WHERE sha256 = :s", s=sha)
        fstore.delete_if_unreferenced(tx, fstore.for_settings(cfg), sha)


def test_a_refused_purge_removes_no_file(client, world, pool, cfg):
    h, mine, other, only, shared, r1 = _world(client, world, pool, cfg, "refused")
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET timestamped = true WHERE rid = :r", r=r1)
    r = _purge(client, h, mine, "H15 refused purged")
    assert r.status_code == 400, r.text
    assert os.path.exists(_path(cfg, only))
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.file_blobs WHERE sha256 = :s", s=hashlib.sha256(only).digest()) == 1
