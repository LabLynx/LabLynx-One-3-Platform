# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""#103 R100: a timestamp is called trusted only with the approved certificate (A107), and new signing keys are
sealed with Argon2id at no less than the standard's values, which the key file records (A130)."""
import base64
import os
import struct
import sys

import pytest

from oap.signing import minisign, trust

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tsa_local import LocalTSA  # noqa: E402

PASS = "a long enough passphrase"


def _set(pool, **values):
    with pool.tx() as tx:
        for k, v in values.items():
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n=k)
            if v is not None:
                tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=k, v=v)


def _new(client, world, title):
    r = client.post("/api/v2/experiments", json={"title": title, "body": "<p>x</p>"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[-1])


def _stamp(client, world, eid):
    return client.patch("/api/v2/experiments/%d" % eid, json={"action": "timestamp"}, headers=world.h("alice"))


def _rec(client, world, eid):
    return client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()


def _token_row(pool, eid):
    with pool.tx() as tx:
        return dict(tx.one("SELECT t.token, t.data_sha256, t.gen_time, t.serial FROM oap.timestamps t "
                           "JOIN oap.records r ON r.rid = t.rid WHERE r.kind_id = 1 AND r.id = :i", i=eid))


def test_a_timestamp_is_trusted_only_against_the_approved_certificate(client, world, pool, tmp_path):
    eid = _new(client, world, "Trust")
    assert _rec(client, world, eid)["timestamp_trust"] is None
    with LocalTSA(str(tmp_path / "a")) as good, LocalTSA(str(tmp_path / "b")) as other:
        _set(pool, ts_url=good.url, ts_cert=good.ca_pem)
        r = _stamp(client, world, eid)
        assert r.status_code == 200 and r.json()["timestamp_trust"] == "trusted"
        before = _token_row(pool, eid)
        # the certificate is changed to another authority's: the same stored token is no longer called trusted
        _set(pool, ts_cert=other.ca_pem)
        assert _rec(client, world, eid)["timestamp_trust"] == "not verified"
        # the certificate is removed: labeled for what it is
        _set(pool, ts_cert=None)
        assert _rec(client, world, eid)["timestamp_trust"].startswith("not verified: the site has no approved")
        # and reading never changes what is stored
        assert _token_row(pool, eid) == before
        _set(pool, ts_cert=good.ca_pem)
        assert _rec(client, world, eid)["timestamp_trust"] == "trusted"
    _set(pool, ts_url=None, ts_cert=None)


def test_with_the_site_rule_on_no_timestamp_is_accepted_without_the_certificate(client, world, pool, tmp_path):
    eid = _new(client, world, "Required")
    with LocalTSA(str(tmp_path / "a")) as t:
        _set(pool, ts_url=t.url, ts_cert=None)
        old = _stamp(client, world, eid)                           # rule off: accepted, but not called trusted
        assert old.status_code == 200 and old.json()["timestamp_trust"].startswith("not verified")
        kept = _token_row(pool, eid)
        _set(pool, ts_require_trusted="1")
        served = t.served
        r = _stamp(client, world, _new(client, world, "Refused"))
        assert r.status_code == 400 and "requires trusted timestamps" in r.json()["message"]
        assert t.served == served                                   # the authority was not even asked
        assert _token_row(pool, eid) == kept                        # an earlier timestamp reads as before
        _set(pool, ts_cert=t.ca_pem)
        eid2 = _new(client, world, "Allowed")
        ok = _stamp(client, world, eid2)
        assert ok.status_code == 200 and ok.json()["timestamp_trust"] == "trusted"
    _set(pool, ts_url=None, ts_cert=None, ts_require_trusted=None)


def test_the_audit_checkpoint_is_refused_without_the_certificate_when_the_site_requires_one(pool, cfg):
    from oap.signing import service as SG
    _set(pool, ts_url="https://tsa.example/x", ts_cert=None, ts_require_trusted="1")
    with pool.tx(readonly=True) as tx:
        auth = SG.authority_or_none(tx, cfg)
    assert auth[0] is None and "requires trusted timestamps" in auth[1]
    _set(pool, ts_url=None, ts_require_trusted=None)


# ------------------------------------------------------------------------------ A130: the key's protection
def test_a_new_key_is_argon2id_at_the_standard_and_its_file_says_so():
    kp = minisign.generate()
    text = kp.secret_file(PASS)
    assert "argon2id m=%d t=%d p=%d" % (65536, 3, 1) in text.splitlines()[0]
    prot = minisign.key_protection(text)
    assert prot["function"] == "argon2id" and prot["meets_standard"]
    assert (prot["memory_kib"], prot["iterations"], prot["lanes"]) == (65536, 3, 1)
    assert minisign.open_secret(text, PASS).public == kp.public
    with pytest.raises(minisign.BadPassphrase):
        minisign.open_secret(text, "not the passphrase at all")
    # the values are what the OWASP minimum names or stronger
    assert minisign.ARGON2_MIN == {"memory_kib": 19456, "iterations": 2, "lanes": 1}
    assert minisign.key_protection(kp.secret_file(PASS, 19456, 2, 1))["meets_standard"]


@pytest.mark.parametrize("values", [(19455, 2, 1), (19456, 1, 1), (19456, 2, 0), (8, 1, 1)])
def test_a_key_with_weaker_values_is_refused(values):
    with pytest.raises(minisign.WeakKey):
        minisign.generate().secret_file(PASS, *values)


def test_a_key_file_with_weaker_or_missing_values_is_refused_on_opening():
    kp = minisign.generate()
    good = kp.secret_file(PASS)
    blob = bytearray(base64.b64decode(good.splitlines()[1]))
    weak = bytes(blob[:38]) + struct.pack("<III", 8192, 1, 1) + bytes(blob[50:])
    with pytest.raises(minisign.WeakKey):
        minisign.open_secret("c\n" + base64.b64encode(weak).decode() + "\n", PASS)
    short = bytes(blob[:38])                                         # no recorded values at all
    with pytest.raises(minisign.FormatError):
        minisign.open_secret("c\n" + base64.b64encode(short).decode() + "\n", PASS)


def test_an_older_scrypt_key_still_works_and_is_labeled():
    kp = minisign.generate()
    old = kp.secret_file_scrypt(PASS)
    assert minisign.open_secret(old, PASS).public == kp.public
    prot = minisign.key_protection(old)
    assert prot["function"] == "scrypt" and not prot["meets_standard"] and "before the Argon2id standard" in prot["label"]


def test_the_key_made_through_the_api_is_argon2id_and_listed_with_its_values(client, world, pool):
    h = world.h("alice")
    assert client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASS},
                       headers=h).status_code == 201
    keys = client.get("/api/v2/users/me/sig_keys", headers=h).json()
    assert keys[0]["protection"] == "Argon2id, m=65536 KiB, t=3, p=1"
    with pool.tx() as tx:
        row = tx.one("SELECT privkey_enc FROM oap.sig_keys ORDER BY id DESC LIMIT 1")
        ev = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'user.sigkey_create' ORDER BY id DESC LIMIT 1")
    assert minisign.key_protection(row["privkey_enc"])["meets_standard"]
    assert "Argon2id" in str(ev["detail"])


def test_an_older_key_in_the_store_is_listed_labeled_and_still_signs(client, world, pool):
    h = world.h("alice")
    kp = minisign.generate()
    assert client.post("/api/v2/users/me/sig_keys", json={"action": "create", "passphrase": PASS},
                       headers=h).status_code == 201
    with pool.tx() as tx:                                   # make the key the way keys were made before R100
        tx.run("UPDATE oap.sig_keys SET pubkey = :p, privkey_enc = :s, key_id = :k WHERE id = "
               "(SELECT max(id) FROM oap.sig_keys)", p=kp.public_file(), s=kp.secret_file_scrypt(PASS), k=kp.key_id_hex)
    keys = client.get("/api/v2/users/me/sig_keys", headers=h).json()
    assert "before the Argon2id standard" in keys[0]["protection"]
    eid = _new(client, world, "Signed by an older key")
    r = client.patch("/api/v2/experiments/%d" % eid, json={"action": "sign", "meaning": 10, "passphrase": PASS},
                     headers=h)
    assert r.status_code == 200, r.text


def test_the_release_record_names_the_pinned_standard_and_agrees_with_the_code():
    import json
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    std = json.load(open(os.path.join(root, "docs", "dependencies.json")))["key_protection_standard"]
    pinned = [ln.strip() for ln in open(os.path.join(root, "requirements.txt")) if ln.startswith("cryptography==")]
    assert pinned == ["cryptography==" + std["library_version"]]
    assert std["function"] == "Argon2id" and "RFC 9106" in std["specification"]
    assert std["minimum"] == minisign.ARGON2_MIN
    assert std["values_used"] == minisign.ARGON2_NEW
