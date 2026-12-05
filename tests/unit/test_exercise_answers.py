# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# LIVE SYSTEM: one test (test_dr09) asks a database server's TCP port, 127.0.0.1:5432, for a login with a wrong password; needs LABLYNX_LIVE_APPROVAL
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""The answers to the Validation Manual's exercises that once said "record what happens".

Each test states, as a property, what the Platform was seen to do on a scratch database, so the exercise can state
its expected result and a change that breaks it fails here first.

  AC-04  An archived user: their open session and every API key they hold stop working at once (401), and their
         records remain, still attributed to them, readable by their team administrator.
  WS-05  A disguised upload (an executable named .pdf, a page named .png, an SVG with a script, a double extension):
         every download is sent as an attachment with X-Content-Type-Options: nosniff, byte for byte as uploaded.
  DR-03  The file store restored alone, older than the database: the record still lists each attachment whose file is
         gone, its download answers 404 "The file is missing from the store.", the weekly file check (blob-verify)
         writes one upload.blob_mismatch audit entry per missing file and counts it, and with the file back the
         download is byte for byte the upload again.
  DI-17  A purge: refused while allow_purge is off, and audited both ways: turning the setting on and off is a
         config.update entry, and the purge writes a purge.record entry per record and one summary purge entry.
  DR-06  The secret-sealing key replaced: the test mail and a timestamp each answer that the stored password
         cannot be unsealed and name the key (never a bare 500), the settings say each stored password cannot be
         unsealed, the health answer names the key and the settings (and the Platform stays ready), sign-in and API
         keys are unaffected, and entering both again under the new key restores both. Key file removed: each says so.
  DR-04  The database restored alone, older than the file store: the files of the lost records are named by nothing (no
         record, no list, not the weekly file check); the orphan sweep counts them as young for its grace period, then
         removes them and writes one upload.sweep audit entry naming each; every remaining file and the chain are intact.
  DR-07  The SAML key and certificate replaced: the next sign-in request is signed with the new key and the metadata
         serves the new certificate, without a restart; a key and certificate that do not belong together, or a missing
         one, answer 503 "Single sign-on is not set up on this server: ..."; the original pair back signs as before.
  DR-09  The wrong database password: the start stops at once (not waited out as an outage) naming "password
         authentication failed"; a running Platform's readiness says the database is unreachable (503) and an API call
         answers a bare 500; no record changes, and with the right password everything works again.
  DR-17  The API process killed during a save, at three points inside it: the record holds none of the save, its
         history and audit trail add nothing, the chain verifies, and the next save goes through.
  DR-18  The API process killed during a signature: the record carries no signature, no archive and no comment, the
         chain verifies, the archive's bytes left in the file store are unregistered (the orphan sweep's), and the next
         signature goes through.
  WS-09  Error answers: short JSON messages saying what was wrong, never a path, a trace, a query or a secret, including
         the answer to an error nobody expected.
"""
import dataclasses
import errno
import json
import logging
import os
import secrets
import signal
import subprocess
import sys
import time

import pytest

import safety_guard                      # the test safety guard (tests/safety_guard.py), loaded first by conftest.py
from oap.audit import verify as chain
from oap.auth import apikeys, saml, sessions, xmldsig
from oap.files import store as store_mod
from oap.files import sweep
from oap.worker import handlers, runner

ENTRIES = "/api/v2/experiments"


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _audit(pool, where, **kw):
    with pool.tx() as tx:
        return tx.all("SELECT * FROM oap.audit_events WHERE " + where + " ORDER BY id", **kw)


# ---------------------------------------------------------------------------------- AC-04
def test_ac04_an_archived_users_session_and_keys_stop_and_records_stay(client, world, pool, cfg):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    team = world.teams["A"]
    with pool.tx() as tx:
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) "
                     "VALUES (:e, 'Lee', 'Leaver', true) RETURNING id", e="leaver-%s@example.com" % secrets.token_hex(3))
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=team)
        _k, rw = apikeys.create(tx, pepper, uid, team, "leaver rw", can_write=True)
        _k, ro = apikeys.create(tx, pepper, uid, team, "leaver ro", can_write=False)
        cookie = sessions.create(tx, pepper, uid, team)
    jar = {sessions.COOKIE: cookie}
    rec = _id(client.post(ENTRIES, json={"title": "Leaver's entry"}, headers={"Authorization": rw}))
    before = client.get("%s/%d" % (ENTRIES, rec), headers=world.h("admin")).json()
    for creds in ({"cookies": jar}, {"headers": {"Authorization": rw}}, {"headers": {"Authorization": ro}}):
        assert client.get("/api/v2/users/me", **creds).status_code == 200

    r = client.patch("/api/v2/users/%d" % uid, json={"action": "archive"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text

    # every route the leaver had is closed at once: the session and each key, read and write
    for creds in ({"cookies": jar}, {"headers": {"Authorization": rw}}, {"headers": {"Authorization": ro}}):
        assert client.get("/api/v2/users/me", **creds).status_code == 401
        assert client.get("%s/%d" % (ENTRIES, rec), **creds).status_code == 401
    assert client.post(ENTRIES, json={"title": "after"}, headers={"Authorization": rw}).status_code == 401
    # the records remain, attributed to the leaver, with their history unchanged
    after = client.get("%s/%d" % (ENTRIES, rec), headers=world.h("admin"))
    assert after.status_code == 200
    assert after.json()["userid"] == uid and after.json()["fullname"] == before["fullname"]
    assert after.json()["title"] == before["title"]
    assert _audit(pool, "category = 'membership.update' AND detail->>'userid' = :u", u=str(uid))


# ---------------------------------------------------------------------------------- WS-05
DISGUISED = (
    ("report.pdf", b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + b"\x00" * 48 + b"PE\x00\x00", "application/pdf"),
    ("photo.png", b"<!doctype html><script>alert(document.cookie)</script>", "image/png"),
    ("chart.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', "image/svg+xml"),
    ("invoice.pdf.exe", b"MZ\x90\x00 an executable", "application/octet-stream"),
    ("page.png", b"<html><body onload=alert(1)>", "text/html"),
)


# SE13 (ASVS V5.2.2, 2026-12-05): a name claiming a type with a fixed signature over other bytes is refused, nothing attached
REFUSED = ("report.pdf", "photo.png", "page.png")


def test_ws05_a_disguised_upload_is_refused_or_is_always_a_download_never_a_page(client, world):
    h = world.h("alice")
    rec = _id(client.post(ENTRIES, json={"title": "Disguised uploads"}, headers=h))
    for name, data, claimed in DISGUISED:
        r = client.post("%s/%d/uploads" % (ENTRIES, rec), files={"file": (name, data, claimed)}, headers=h)
        if name in REFUSED:
            assert r.status_code == 415, (name, r.text)
            continue
        up = _id(r)
        r = client.get("%s/%d/uploads/%d?format=binary" % (ENTRIES, rec, up), headers=h)
        assert r.status_code == 200, name
        assert r.headers["content-disposition"].startswith("attachment;"), name
        assert r.headers["x-content-type-options"] == "nosniff", name
        assert r.content == data, name
        assert not r.headers["content-type"].startswith(("text/html", "application/pdf", "image/png")), name
    assert len(client.get("%s/%d/uploads" % (ENTRIES, rec), headers=h).json()) == len(DISGUISED) - len(REFUSED)


# ---------------------------------------------------------------------------------- DI-17
def test_di17_a_purge_is_refused_while_off_and_writes_its_own_audit_entries(client, world, pool, cfg):
    sys_h = world.h("sys")
    name = "Purge answer %s" % secrets.token_hex(3)
    tid = _id(client.post("/api/v2/teams", json={"name": name}, headers=sys_h))
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)",
               u=world.users["sys"], t=tid)
        _k, key = apikeys.create(tx, pepper, world.users["sys"], tid, "purge answer", can_write=True)
    recs = [_id(client.post(ENTRIES, json={"title": "Goes %d" % i}, headers={"Authorization": key})) for i in range(2)]
    body = {"kinds": ["entries"], "confirm": name}
    client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=sys_h)
    assert client.post("/api/v2/oap/teams/%d/purge" % tid, json=body, headers=sys_h).status_code == 403
    assert not _audit(pool, "category LIKE 'purge%%' AND team_id = :t", t=tid)
    mark = _audit(pool, "true")[-1]["id"]
    kept = len(_audit(pool, "id <= :m", m=mark))
    try:
        assert client.patch("/api/v2/config", json={"allow_purge": "1"}, headers=sys_h).status_code == 200
        r = client.post("/api/v2/oap/teams/%d/purge" % tid, json=body, headers=sys_h)
        assert r.status_code == 200 and r.json()["removed"] == {"entries": 2}
    finally:
        client.patch("/api/v2/config", json={"allow_purge": "0"}, headers=sys_h)
    for rec in recs:
        assert client.get("%s/%d" % (ENTRIES, rec), headers={"Authorization": key}).status_code == 404
    rows = _audit(pool, "id > :m", m=mark)
    switch = [(a["old_value"], a["new_value"]) for a in rows if a["category"] == "config.update" and a["target"] == "allow_purge"]
    assert switch == [("0", "1"), ("1", "0")], switch
    per_record = [a for a in rows if a["category"] == "purge.record" and a["team_id"] == tid]
    assert sorted(a["record_id"] for a in per_record) == sorted(recs)
    summary = [a for a in rows if a["category"] == "purge" and a["team_id"] == tid]
    assert len(summary) == 1 and summary[0]["actor_user_id"] == world.users["sys"]
    # the purge removed no audit entry: every entry before it is still there
    assert len(_audit(pool, "id <= :m", m=mark)) == kept


# ---------------------------------------------------------------------------------- DR-03
def test_dr03_a_file_store_older_than_the_database_is_named_not_hidden(client, world, pool, cfg):
    h = world.h("alice")
    st = store_mod.for_settings(cfg)
    rec = _id(client.post(ENTRIES, json={"title": "After the file store backup"}, headers=h))
    data = b"uploaded after the backup %s" % secrets.token_hex(8).encode()
    up = _id(client.post("%s/%d/uploads" % (ENTRIES, rec), files={"file": ("late.txt", data, "text/plain")}, headers=h))
    with pool.tx() as tx:
        sha = bytes(tx.val("SELECT sha256 FROM oap.uploads WHERE id = :u", u=up))
    path = os.path.join(st.root, store_mod.location(sha))
    kept = path + ".kept"
    os.rename(path, kept)                                  # the restored file store never had this file
    try:
        listed = client.get("%s/%d" % (ENTRIES, rec), headers=h).json()["uploads"]
        assert [u["id"] for u in listed] == [up]
        r = client.get("%s/%d/uploads/%d?format=binary" % (ENTRIES, rec, up), headers=h)
        assert r.status_code == 404 and r.json()["message"] == "The file is missing from the store."
        wctx = runner.WorkerCtx(pool=pool, settings=cfg, store=st, log=logging.getLogger("oap.worker.test"))
        out = handlers.blob_verify(wctx, {})
        assert sha.hex() in out["bad"]
        found = _audit(pool, "category = 'upload.blob_mismatch' AND detail->>'sha256' = :s", s=sha.hex())
        assert len(found) == 1 and found[0]["detail"]["reason"] == "the blob is missing from the file store"
    finally:
        os.rename(kept, path)                              # the current file store restored again
    r = client.get("%s/%d/uploads/%d?format=binary" % (ENTRIES, rec, up), headers=h)
    assert r.status_code == 200 and r.content == data


# ---------------------------------------------------------------------------------- DR-06
def _dr06_observe(client, world, pool, cfg, key_dir):
    """Seal the mail and timestamping passwords under key A, then replace the key with B, then remove the key file,
    then enter both again under B. At each stage: the test mail, a timestamp, the settings, the health answer and an
    API call. Returns {stage: {probe: (status, words)}}. The mail server and the authority are unreachable on purpose
    (port 9), so 'reached the network' is the good answer. Leaves key A in place and the settings cleared."""
    os.makedirs(key_dir, exist_ok=True)
    key_a, key_b = os.path.join(key_dir, "a.key"), os.path.join(key_dir, "b.key")
    for path in (key_a, key_b):
        with open(path, "wb") as fh:
            fh.write(os.urandom(32))
    old = cfg.secret_key_file
    sysh = world.h("sys")
    eid = _id(client.post(ENTRIES, json={"title": "DR-06 timestamp"}, headers=world.h("alice")))
    out = {}

    def probe():
        got = {}
        r = client.post("/api/v2/instance", json={"action": "test", "email": "dr06@example.com"}, headers=sysh)
        got["mail"] = (r.status_code, r.json().get("message", "") if r.status_code >= 400 else "")
        r = client.patch("%s/%d" % (ENTRIES, eid), json={"action": "timestamp"}, headers=world.h("alice"))
        got["timestamp"] = (r.status_code, r.json().get("message", "") if r.status_code >= 400 else "")
        conf = client.get("/api/v2/config", headers=sysh).json()
        got["settings"] = {k: conf.get(k) for k in ("smtp_password_is_set", "smtp_password_unseals",
                                                      "ts_password_is_set", "ts_password_unseals")}
        h = client.get("/api/v2/oap/health", headers=sysh).json()
        got["health"] = (h["ok"], h["checks"].get("secret_sealing_key", ""))
        got["api"] = client.get("/api/v2/users/me", headers=sysh).status_code
        return got

    def enter():
        r = client.patch("/api/v2/config", json={"smtp_password": "mail-secret-dr06", "ts_password": "tsa-secret-dr06"},
                         headers=sysh)
        assert r.status_code == 200, r.text

    try:
        cfg.secret_key_file = key_a
        r = client.patch("/api/v2/config", json={"smtp_address": "127.0.0.1", "smtp_port": "9", "smtp_username": "dr06",
                                                 "ts_url": "http://127.0.0.1:9/tsa", "ts_login": "dr06"}, headers=sysh)
        assert r.status_code == 200, r.text
        enter()
        out["a"] = probe()
        cfg.secret_key_file = key_b
        out["replaced"] = probe()
        cfg.secret_key_file = os.path.join(key_dir, "gone.key")
        out["missing"] = probe()
        cfg.secret_key_file = key_b
        enter()
        out["re-entered"] = probe()
    finally:
        cfg.secret_key_file = key_a
        client.patch("/api/v2/config", json={"smtp_password": "", "ts_password": "", "smtp_address": "", "smtp_port": "25",
                                             "smtp_username": "", "ts_url": "", "ts_login": ""}, headers=sysh)
        cfg.secret_key_file = old
    return out


def _dr06_verdicts(out):
    """The properties DR-06 states. Returns the names of those that do not hold."""
    bad = []
    a, rep, mis, back = out["a"], out["replaced"], out["missing"], out["re-entered"]
    every = {"smtp_password_is_set": True, "smtp_password_unseals": True, "ts_password_is_set": True, "ts_password_unseals": True}
    if not (a["mail"][0] == 400 and "could not be reached" in a["mail"][1] and a["timestamp"][0] == 502
            and a["settings"] == every and a["health"] == (True, "ok")):
        bad.append("key A: both secrets open and are used")
    if not (rep["mail"][0] == 400 and "password cannot be unsealed" in rep["mail"][1]
            and "secret-sealing key" in rep["mail"][1] and "Could not send email" not in rep["mail"][1]):
        bad.append("replaced key: the test mail names the sealing key")
    if not (rep["timestamp"][0] == 503 and "timestamping password cannot be unsealed" in rep["timestamp"][1]
            and "secret-sealing key" in rep["timestamp"][1]):
        bad.append("replaced key: a timestamp answers 503 naming the sealing key, never a bare 500")
    if not (rep["settings"] == dict(every, smtp_password_unseals=False, ts_password_unseals=False)):
        bad.append("replaced key: the settings say each password is stored but cannot be unsealed")
    ok, line = rep["health"]
    if not (ok is True and line.startswith("replaced:") and "smtp_password" in line and "ts_password" in line):
        bad.append("replaced key: the health answer names the key and both settings, and the Platform stays ready")
    if not (mis["mail"][0] == 400 and "key file is missing" in mis["mail"][1] and mis["timestamp"][0] == 503
            and "missing" in mis["timestamp"][1] and mis["health"][1].startswith("missing")
            and mis["settings"]["smtp_password_unseals"] is False):
        bad.append("key file missing: each answer says the key file is missing")
    if not (back["mail"] == a["mail"] and back["timestamp"][0] == 502 and back["settings"] == every
            and back["health"] == (True, "ok")):
        bad.append("re-entered under the new key: both work again")
    if not all(s["api"] == 200 for s in out.values()):
        bad.append("sign-in and API keys are unaffected throughout")
    for stage in out.values():
        for probe in ("mail", "timestamp"):
            if "secret-dr06" in stage[probe][1]:
                bad.append("no answer carries a password")
    return bad


def test_dr06_a_replaced_sealing_key_is_named_everywhere(client, world, pool, cfg, tmp_path):
    assert _dr06_verdicts(_dr06_observe(client, world, pool, cfg, str(tmp_path))) == []


def test_dr06_bites_on_the_old_behavior(client, world, pool, cfg, tmp_path, monkeypatch):
    """Planted faults: each put back as it was before the fix, and the properties it broke fail here."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from oap.people import config as config_mod
    import oap.main  # noqa: F401  (the readiness reads config_mod at call time)

    def old_unseal(c, name, blob):           # before: the cryptography error escaped
        blob = bytes(blob)
        return AESGCM(config_mod._key(c)).decrypt(blob[:12], blob[12:], name.encode("utf-8")).decode("utf-8")
    from fastapi.testclient import TestClient
    from oap.main import create_app
    with monkeypatch.context() as m:
        m.setattr(config_mod, "unseal", old_unseal)
        with TestClient(create_app(cfg), raise_server_exceptions=False) as raw:
            bad = _dr06_verdicts(_dr06_observe(raw, world, pool, cfg, str(tmp_path / "1")))
    assert "replaced key: a timestamp answers 503 naming the sealing key, never a bare 500" in bad
    assert "replaced key: the test mail names the sealing key" in bad
    assert "replaced key: the health answer names the key and both settings, and the Platform stays ready" in bad

    with monkeypatch.context() as m:         # before: the readiness said nothing of the key
        m.setattr(config_mod, "sealing_check", lambda tx, c: "ok")
        bad = _dr06_verdicts(_dr06_observe(client, world, pool, cfg, str(tmp_path / "2")))
    assert bad == ["replaced key: the health answer names the key and both settings, and the Platform stays ready",
                   "key file missing: each answer says the key file is missing"]

    with monkeypatch.context() as m:         # before: the settings said only "is set"
        m.setattr(config_mod, "unseals", lambda c, n, b: True)
        bad = _dr06_verdicts(_dr06_observe(client, world, pool, cfg, str(tmp_path / "3")))
    assert "replaced key: the settings say each password is stored but cannot be unsealed" in bad
# ---------------------------------------------------------------------------------- DR-04
def test_dr04_a_database_older_than_the_file_store_leaves_files_no_record_names_and_the_sweep_audits_them(
        client, world, pool, cfg):
    h = world.h("alice")
    st = store_mod.for_settings(cfg)
    rec = _id(client.post(ENTRIES, json={"title": "Before the database backup"}, headers=h))
    kept = b"in the backup %s" % secrets.token_hex(8).encode()
    up = _id(client.post("%s/%d/uploads" % (ENTRIES, rec), files={"file": ("kept.txt", kept, "text/plain")}, headers=h))
    # what the restored database never heard of: the files of two records made after its backup
    lost = [st.put_bytes(b"made after the backup %d %s" % (i, secrets.token_hex(8).encode()))[0] for i in range(2)]
    with pool.tx() as tx:
        assert not tx.all("SELECT 1 FROM oap.file_blobs WHERE sha256 = ANY(:s)", s=lost)
        assert not tx.all("SELECT 1 FROM oap.uploads WHERE sha256 = ANY(:s)", s=lost)
    wctx = runner.WorkerCtx(pool=pool, settings=cfg, store=st, log=logging.getLogger("oap.worker.test"))
    out = handlers.blob_verify(wctx, {})
    assert not set(out["bad"]) & {s.hex() for s in lost}          # the weekly file check reads only what records name
    first = sweep.sweep(pool, cfg, dry_run=True)
    assert first["unregistered_but_young"] >= 2 and all(st.exists(s) for s in lost)
    first = sweep.sweep(pool, cfg)                                 # within the grace period nothing goes
    assert all(st.exists(s) for s in lost)
    past = time.time() - (sweep.DEFAULT_GRACE_HOURS + 1) * 3600
    for s in lost:
        os.utime(os.path.join(st.root, store_mod.location(s)), (past, past))
    mark = _audit(pool, "true")[-1]["id"]
    out = sweep.sweep(pool, cfg)
    assert out["removed"] >= 2 and not any(st.exists(s) for s in lost)
    [entry] = _audit(pool, "id > :m AND category = 'upload.sweep'", m=mark)
    assert {s.hex() for s in lost} <= set(entry["detail"]["sha256"]) and entry["target"] == "file_blobs"
    r = client.get("%s/%d/uploads/%d?format=binary" % (ENTRIES, rec, up), headers=h)
    assert r.status_code == 200 and r.content == kept                # what the database names is untouched
    with pool.tx() as tx:
        assert chain.verify(tx)["ok"]


# ---------------------------------------------------------------------------------- DR-07
SAML_BASE = "https://testserver"


def _posted_request(c, idp_id):
    r = c.get("/auth/saml/login", params={"idp": idp_id})
    assert r.status_code == 200, r.text
    value = r.text.split('name="SAMLRequest" value="', 1)[1].split('"', 1)[0]
    import base64
    return xmldsig.parse(base64.b64decode(value))


def _signed_by(req, cert):
    try:
        xmldsig.verify(req, [cert])
        return True
    except xmldsig.SignatureError:
        return False


def _metadata_cert(c):
    import base64
    md = xmldsig.parse(c.get("/auth/saml/metadata").content)
    kd = md.find(saml.MD, "SPSSODescriptor").find(saml.MD, "KeyDescriptor")
    return base64.b64decode(kd.find(xmldsig.DSIG, "KeyInfo").find(xmldsig.DSIG, "X509Data")
                            .find(xmldsig.DSIG, "X509Certificate").text())


def test_dr07_a_replaced_saml_pair_signs_the_next_request_and_a_broken_one_is_named(cfg, world, pool, tmp_path):
    from cryptography.hazmat.primitives import serialization
    from fastapi.testclient import TestClient
    from oap.auth.saml import CODE_POST
    from oap.main import create_app
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from saml_idp_local import LocalIdP, make_keypair, write_keypair
    a_key, a_cert = make_keypair("exercise DR-07 pair A")
    b_key, b_cert = make_keypair("exercise DR-07 pair B")
    folder = tmp_path / "saml"
    folder.mkdir()
    kp, cp = write_keypair(folder, a_key, a_cert)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)   # noqa: E731
    idp = LocalIdP(entityid="https://idp-dr07.test.invalid/metadata")
    with pool.tx() as tx:
        idp.install(tx, binding=CODE_POST, name="DR-07 provider")
    tick = [time.time()]

    def put(key, cert):
        write_keypair(folder, key, cert)
        tick[0] += 5                                             # a new file time, as a replaced file has
        for f in (kp, cp):
            os.utime(f, (tick[0], tick[0]))

    try:
        c = TestClient(create_app(dataclasses.replace(cfg, base_url=SAML_BASE, saml_sp_key=kp, saml_sp_crt=cp)),
                       base_url=SAML_BASE, follow_redirects=False)
        req = _posted_request(c, idp.id)
        assert _signed_by(req, a_cert) and not _signed_by(req, b_cert) and _metadata_cert(c) == der(a_cert)
        put(b_key, b_cert)                                         # replaced, no restart
        req = _posted_request(c, idp.id)
        assert _signed_by(req, b_cert) and not _signed_by(req, a_cert), "a provider holding A refuses this"
        assert _metadata_cert(c) == der(b_cert)
        put(b_key, a_cert)                                         # a key and a certificate that do not belong together
        for path in ("/auth/saml/login?idp=%d" % idp.id, "/auth/saml/metadata"):
            r = c.get(path)
            assert r.status_code == 503 and r.json()["message"] == (
                "Single sign-on is not set up on this server: the service provider key and certificate do not belong "
                "together."), path
        os.remove(kp)
        r = c.get("/auth/saml/login", params={"idp": idp.id})
        assert r.status_code == 503 and "the service provider key or certificate file is missing" in r.json()["message"]
        put(a_key, a_cert)                                         # the original pair back
        req = _posted_request(c, idp.id)
        assert _signed_by(req, a_cert) and _metadata_cert(c) == der(a_cert)
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=idp.id)


# ---------------------------------------------------------------------------------- DR-09
def _fingerprint(pool):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT count(*) AS n, max(modified_at) AS m, (SELECT max(id) FROM oap.audit_events) AS a "
                      "FROM oap.records")


@safety_guard.live_system("a database server's TCP port, 127.0.0.1:5432, asked for a login with a wrong password")
def test_dr09_a_wrong_database_password_stops_the_start_at_once_and_changes_nothing(client, world, pool, cfg, tmp_path):
    import pg8000.native
    params = cfg.db_params()
    try:
        bad = "-".join(("not", "the", "right", "one"))   # built at run time, so neither credential scan reads a literal
        pg8000.native.Connection(user=params["user"], password=bad, host="127.0.0.1",
                                 database=params["database"]).close()
        pytest.fail("the database took a wrong password")
    except pg8000.native.InterfaceError:
        pytest.skip("this database server takes no TCP connections, so a password cannot be wrong")
    except RuntimeError as e:
        if type(e).__name__ != "SharedPostgresRefused":
            raise
        pytest.skip("the private cluster takes no TCP connections (the shared one is never used), so a password cannot be wrong")
    except pg8000.native.DatabaseError as e:
        assert "28P01" in str(e)                                   # it asks for a password over TCP, as the stack's does
    wrong = tmp_path / "db_password"
    wrong.write_text("not-the-password\n")
    url = "postgresql://%s@127.0.0.1:5432/%s" % (params["user"], params["database"])
    before = _fingerprint(pool)
    env = dict(os.environ, OAP_ENV_FILE="/nonexistent", OAP_DATABASE_URL=url, OAP_DATABASE_PASSWORD_FILE=str(wrong),
               OAP_DB_WAIT_SECONDS="30")
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    t0 = time.monotonic()
    run = subprocess.run([sys.executable, "-m", "oap.cli", "migrate"], cwd=here, env=env, capture_output=True, text=True,
                         timeout=120)
    took = time.monotonic() - t0
    assert run.returncode != 0 and "password authentication failed" in run.stderr
    assert took < 15, "a wrong password is not an outage to wait out (took %.0f s)" % took
    from fastapi.testclient import TestClient
    from oap.main import create_app
    bad = dataclasses.replace(cfg, database_url=url, database_password_file=str(wrong))
    with TestClient(create_app(bad)) as c:
        r = c.get("/readyz")
        assert r.status_code == 503 and r.json()["checks"]["database"].startswith("unreachable")
        r = c.get(ENTRIES, headers=world.h("alice"))
        assert r.status_code == 500 and r.json()["message"] == "Something went wrong on the server."
        assert "password" not in r.text and "127.0.0.1" not in r.text
    assert _fingerprint(pool) == before
    assert client.get(ENTRIES, headers=world.h("alice")).status_code == 200      # the right password: as before


# ---------------------------------------------------------------------------------- DR-17, DR-18
KILLED = r'''
import json, sys, time
a = json.loads(sys.argv[1])
from fastapi.testclient import TestClient
from oap import settings as settings_mod
from oap.audit import writer as audit
from oap.main import create_app
from oap.records import service as S
cfg = settings_mod.Settings(database_url=a["db"], api_key_pepper_file=a["pepper"], files_root=a["files"],
                            base_url="http://testserver", timezone="America/Chicago", pool_size=2, rate_burst=0)
cfg.write_lock_record_file = a["write_lock"]     # the tests' installation is open for writes (tests/conftest.py cfg)
def hold():
    sys.stdout.write("held\n")
    sys.stdout.flush()
    time.sleep(120)
if a["at"] == 0:                       # after the last write, before the commit
    real_touch = S.touch
    def touch(*x, **k):
        real_touch(*x, **k)
        hold()
    S.touch = touch
else:                                  # after the request's n-th audit entry
    real_write, seen = audit.write, [0]
    def write(*x, **k):
        out = real_write(*x, **k)
        seen[0] += 1
        if seen[0] == a["at"]:
            hold()
        return out
    audit.write = write
with TestClient(create_app(cfg)) as c:
    c.patch(a["path"], json=a["body"], headers={"Authorization": a["key"]})
sys.stdout.write("finished\n")
'''


def _killed_during(cfg, key, path, body, at):
    """Run the request in a process of its own, hold it inside its transaction at the point named, and kill it (SIGKILL):
    what a power loss or a killed API process does to a request in flight."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    # the database as this process reaches it (the run's private cluster), so the child needs no redirect of its own
    sock = cfg.db_params().get("unix_sock")
    url = "%s?host=%s" % (cfg.database_url.split("?")[0], os.path.dirname(sock)) if sock else cfg.database_url
    a = {"db": url, "pepper": cfg.api_key_pepper_file, "files": cfg.files_root, "key": key, "path": path,
         "body": body, "at": at, "write_lock": cfg.write_lock_record_file}
    p = subprocess.Popen([sys.executable, "-c", KILLED, json.dumps(a)], cwd=here, stdout=subprocess.PIPE, text=True)
    try:
        said = p.stdout.readline().strip()
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=30)
    assert said == "held", "the request did not reach the point it is killed at (%r)" % said


def _record_trail(pool, rec):
    """The record's audit entries other than reads: the test's own GET after the kill is recorded as a read
    (read.access) by design, and a killed request must leave nothing else."""
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.audit_events WHERE record_id = :r AND category NOT LIKE 'read.%'", r=rec)


def test_dr17_a_save_killed_part_way_leaves_the_whole_record_as_it_was(client, world, pool, cfg):
    h = world.h("alice")
    rec = _id(client.post(ENTRIES, json={"title": "Killed while saving"}, headers=h))
    fields = {"f%02d" % i: {"type": "text", "value": "value %d" % i} for i in range(40)}
    for at in (1, 3, 0):                                       # early, part way, after every write
        before = client.get("%s/%d" % (ENTRIES, rec), headers=h).json()
        trail = _record_trail(pool, rec)
        body = {"title": "Half saved at %d" % at, "body": "<p>%s</p>" % ("a long main text " * 3000),
                "metadata": json.dumps({"extra_fields": fields})}
        _killed_during(cfg, world.keys["alice"], "%s/%d" % (ENTRIES, rec), body, at)
        after = client.get("%s/%d" % (ENTRIES, rec), headers=h).json()
        for k in ("title", "body", "metadata", "modified_at", "changelog"):
            assert after[k] == before[k], (at, k)
        assert _record_trail(pool, rec) == trail, at
        with pool.tx(readonly=True) as tx:
            assert chain.verify(tx)["ok"], at
    r = client.patch("%s/%d" % (ENTRIES, rec), json={"title": "Saved whole"}, headers=h)
    assert r.status_code == 200 and r.json()["title"] == "Saved whole"


PASSPHRASE = "a long enough passphrase for DR-18"


def test_dr18_a_signature_killed_part_way_leaves_no_signature_archive_or_comment(client, world, pool, cfg):
    h = world.h("bob")
    assert client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASSPHRASE},
                       headers=h).status_code in (200, 201)
    rec = _id(client.post(ENTRIES, json={"title": "Killed while signing"}, headers=h))
    st = store_mod.for_settings(cfg)
    for at in (1, 0):                                          # after the archive is attached; after every write
        trail = _record_trail(pool, rec)
        blobs = {sha for sha, _age in st.blobs()}
        _killed_during(cfg, world.keys["bob"], "%s/%d" % (ENTRIES, rec),
                       {"action": "sign", "passphrase": PASSPHRASE, "meaning": 20}, at)
        r = client.get("%s/%d" % (ENTRIES, rec), headers=h).json()
        assert r["signature_count"] == 0 and r["uploads"] == [] and r["comments"] == [], at
        with pool.tx(readonly=True) as tx:
            assert not tx.val("SELECT count(*) FROM oap.signatures s JOIN oap.records x ON x.rid = s.rid "
                              "WHERE x.id = :i", i=rec)
            assert chain.verify(tx)["ok"], at
            left = {sha for sha, _age in st.blobs()} - blobs
            assert not tx.all("SELECT 1 FROM oap.file_blobs WHERE sha256 = ANY(:s)", s=list(left)), \
                "bytes a killed signature left are unregistered, so the orphan sweep removes them"
        assert _record_trail(pool, rec) == trail, at
    r = client.patch("%s/%d" % (ENTRIES, rec), json={"action": "sign", "passphrase": PASSPHRASE, "meaning": 20},
                     headers=h)
    assert r.status_code == 200 and r.json()["signature_count"] == 1


# ---------------------------------------------------------------------------------- WS-09
SECRETISH = "/srv/oap/secret/db_password=hunter2 SELECT * FROM oap.users"


def test_ws09_error_answers_are_short_and_name_no_path_trace_query_or_secret(client, world, monkeypatch):
    h = world.h("alice")
    asks = [("GET", "/nothing/here", {}, None, 404), ("GET", "/api/v2/nothing", h, None, 400),
            ("GET", ENTRIES + "/abc", h, None, 400), ("GET", ENTRIES + "/99999999", h, None, 404),
            ("POST", ENTRIES, h, b"{not json", 400), ("PATCH", ENTRIES + "/1", h, b"[1, 2", 400),
            ("GET", "/api/v2/users/me", {"Authorization": "wrong key"}, None, 401),
            ("GET", "/api/v2/users/me", {"Authorization": "1-" + "a" * 84}, None, 401),
            ("GET", "/api/v2/users/me", {}, None, 401), ("DELETE", "/api/v2/info", h, None, 405),
            ("GET", ENTRIES + "?order=;drop table", h, None, 400),
            ("GET", ENTRIES + "/1/uploads/../../../etc/passwd", h, None, 400),
            ("POST", "/auth/saml/acs", {}, b"SAMLResponse=%%%", 400)]
    from oap.records import service as S

    def broken(*_a, **_k):
        raise RuntimeError("cannot open " + SECRETISH)
    asks.append(("GET", ENTRIES + "?q=anything", h, None, 500))   # an error nobody expected, asked last
    for method, path, headers, body, status in asks:
        if status == 500:
            monkeypatch.setattr(S, "list_records", broken)
        r = client.request(method, path, headers=headers, content=body)
        assert r.status_code == status, (method, path, r.status_code, r.text)
        assert r.headers["content-type"] == "application/json", path
        answer = r.json()
        assert set(answer) == {"code", "message", "description"} and len(r.text) < 1200, path
        text = r.text.lower()
        for leak in ("traceback", "file \"", ".py", "/opt/", "/home/", "/etc/", "hunter2", "select ", "oap.users",
                     "pg8000", "psycopg", "exception", "uvicorn", "python"):
            assert leak not in text, (path, leak, r.text)
    assert answer["message"] == "Something went wrong on the server." and answer["description"].startswith("request id ")
