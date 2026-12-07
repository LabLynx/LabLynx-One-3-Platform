# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - keys are made and revoked through the Compatibility API (Charter Article 8), whose paths and fields keep the earlier product's names
# TARGETS: any (the Platform's own unit test, on its scratch database; touches no application)
"""The key policy, rule 5 (H-40; SF 13 V13.2.1, V13.3.1): every key change is recorded in the audit log, and what is recorded is
the change, never the key.

(1) Making a key and revoking it are one entry each (apikey.create, apikey.delete) naming the key by its number and the person.
(2) Recording the replaced pepper is one entry (config.update) that names the command and never holds the pepper or its check
    value.
(3) No entry of any of these holds the key's text, the pepper or a hash of either.
(4) Each rule is shown able to fail: a version that skips the entry, and one that writes the key into it, are each caught.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import json

import pytest

from oap.auth import apikeys

from test_charter_v11_gaps import _rows, _top


def _entries(pool, top, category):
    return [dict(r) for r in _rows(pool, "id > :t AND category = :c", t=top, c=category)]


def check_create_and_revoke(client, world, pool):
    top = _top(pool)
    made = client.post("/api/v2/apikeys", json={"name": "policy-test"}, headers=world.h("bea"))
    assert made.status_code == 201, made.text
    key, kid = made.json()["key"], made.json()["id"]
    created = _entries(pool, top, "apikey.create")
    assert len(created) == 1 and created[0]["actor_user_id"] == world.users["bea"], created
    assert client.delete("/api/v2/apikeys/%d" % kid, headers=world.h("bea")).status_code in (200, 204)
    revoked = _entries(pool, top, "apikey.delete")
    assert len(revoked) == 1 and revoked[0]["actor_user_id"] == world.users["bea"], revoked
    everything = json.dumps([created, revoked], default=str)
    assert key not in everything and key.split("_", 2)[2] not in everything, "a key's text is in the audit log"


def test_making_and_revoking_a_key_are_each_one_entry_and_never_hold_the_key(client, world, pool):
    check_create_and_revoke(client, world, pool)


def test_replacing_the_pepper_is_one_entry_and_never_holds_the_pepper(cfg, pool, tmp_path):
    other = str(tmp_path / "audited-pepper")
    assert apikeys.make_pepper_file(other)
    top = _top(pool)
    try:
        assert apikeys.accept_pepper(pool, apikeys.read_pepper(other)) is True
        assert apikeys.accept_pepper(pool, apikeys.read_pepper(other)) is False        # nothing changed, nothing recorded
        rows = _entries(pool, top, "config.update")
        assert len(rows) == 1 and rows[0]["detail"]["by"] == "oap accept-pepper", rows
        pepper = apikeys.read_pepper(other)
        pepper_text = pepper.decode() if isinstance(pepper, bytes) else str(pepper)
        text = json.dumps(rows, default=str)
        assert pepper_text not in text and apikeys.pepper_check_value(pepper) not in text, "the pepper or its check value was recorded"
    finally:
        apikeys.accept_pepper(pool, apikeys.read_pepper(cfg.api_key_pepper_file))


# ---------------------------------------------------------------------------------------- (4) a planted fault is caught
def test_a_planted_missing_entry_is_caught(client, world, pool, monkeypatch):
    from oap.people import me
    monkeypatch.setattr(me.audit, "write", lambda *a, **k: None)             # the fault: the change leaves no entry
    with pytest.raises(AssertionError):
        check_create_and_revoke(client, world, pool)


def test_a_planted_key_in_the_entry_is_caught(client, world, pool, monkeypatch):
    from oap.people import me
    real_create, real_write, seen = me.apikeys.create, me.audit.write, {}

    def create(*a, **k):
        kid, key = real_create(*a, **k)
        seen["key"] = key
        return kid, key

    def leaky(tx, actor, category, **k):                     # the fault: the key's text goes into the entry
        if category == "apikey.create":
            k["detail"] = dict(k.get("detail") or {}, key=seen["key"])
        return real_write(tx, actor, category, **k)
    monkeypatch.setattr(me.apikeys, "create", create)
    monkeypatch.setattr(me.audit, "write", leaky)
    with pytest.raises(AssertionError):
        check_create_and_revoke(client, world, pool)
