# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What LabLynx OAP Admin's settings screens need from the API.

The upload limit: the screen and the settings route use upload_max_size, and the upload code has to read the
same name, or the limit has no effect. Lowering upload_max_size through the settings route decides the next upload.

email_send_grouped and ts_password are here so that a screen is never built on a promise nobody is checking.

This file is separate from test_admin_api_gaps.py on purpose: each is run by a check of its own.
Scratch database only: one per file, from conftest.
"""
import pytest

from oap.people import config as CFG
from oap.worker import handlers, runner

CONFIG = "/api/v2/config"
LIMIT = "upload_max_size"
OLD_NAME = "max_upload_size"
TOO_LARGE = 413


@pytest.fixture(scope="module", autouse=True)
def site_config_restored(pool):
    """Put site_config back as it was, whatever a test left."""
    with pool.tx() as tx:
        before = tx.all("SELECT name, value, is_secret, value_enc FROM oap.site_config")
    yield
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config")
        for r in before:
            tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc) VALUES (:n, :v, :s, :e)",
                   n=r["name"], v=r["value"], s=r["is_secret"], e=r["value_enc"])


@pytest.fixture(scope="module", autouse=True)
def sealing(cfg, tmp_path_factory):
    path = str(tmp_path_factory.mktemp("seal") / "secret.key")
    CFG.make_secret_key(path)
    old = cfg.secret_key_file
    cfg.secret_key_file = path
    yield path
    cfg.secret_key_file = old


@pytest.fixture
def clean_limit(pool):
    """Neither name stored, before and after: what an installation that never set a limit holds."""
    def wipe():
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = ANY(CAST(:n AS text[]))", n=[LIMIT, OLD_NAME])
    wipe()
    yield
    wipe()


def _set(client, world, **values):
    r = client.patch(CONFIG, json=values, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    return r.json()


def _entry(client, world, who="alice"):
    r = client.post("/api/v2/experiments", json={"title": "An entry to attach to"}, headers=world.h(who))
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rstrip("/").rsplit("/", 1)[-1])


def _upload(client, world, entry, size, who="alice"):
    return client.post("/api/v2/experiments/%d/uploads" % entry, files={"file": ("sized.bin", b"x" * size)},
                       headers=world.h(who))


# ------------------------------------------------------------------------ the upload limit
def test_lowering_the_limit_refuses_an_upload_above_it(client, world, clean_limit):
    entry = _entry(client, world)
    assert _upload(client, world, entry, 3000).status_code == 201, "an upload before the limit is lowered"
    _set(client, world, **{LIMIT: "2000"})
    r = _upload(client, world, entry, 3000)
    assert r.status_code == TOO_LARGE, "upload_max_size is 2000 and a 3000-byte upload answered %d" % r.status_code


def test_lowering_the_limit_accepts_an_upload_below_it(client, world, clean_limit):
    entry = _entry(client, world)
    _set(client, world, **{LIMIT: "2000"})
    assert _upload(client, world, entry, 1000).status_code == 201


def test_the_limit_is_exact_at_its_edge(client, world, clean_limit):
    entry = _entry(client, world)
    _set(client, world, **{LIMIT: "2000"})
    assert _upload(client, world, entry, 2000).status_code == 201
    assert _upload(client, world, entry, 2001).status_code == TOO_LARGE


def test_a_change_takes_effect_on_the_next_upload_up_and_down(client, world, clean_limit):
    entry = _entry(client, world)
    _set(client, world, **{LIMIT: "2000"})
    assert _upload(client, world, entry, 3000).status_code == TOO_LARGE
    _set(client, world, **{LIMIT: "4000"})
    assert _upload(client, world, entry, 3000).status_code == 201
    _set(client, world, **{LIMIT: "2000"})
    assert _upload(client, world, entry, 3000).status_code == TOO_LARGE


def test_a_new_version_of_a_file_is_held_to_the_same_limit(client, world, clean_limit):
    entry = _entry(client, world)
    first = _upload(client, world, entry, 1000)
    assert first.status_code == 201, first.text
    upload_id = int(first.headers["location"].rstrip("/").rsplit("/", 1)[-1])
    _set(client, world, **{LIMIT: "2000"})
    r = client.post("/api/v2/experiments/%d/uploads/%d" % (entry, upload_id), data={"action": "replace"},
                    files={"file": ("sized.bin", b"x" * 3000)}, headers=world.h("alice"))
    assert r.status_code == TOO_LARGE, r.text


def test_the_refusal_names_the_limit_that_decided_it(client, world, clean_limit):
    entry = _entry(client, world)
    _set(client, world, **{LIMIT: "2000"})
    r = _upload(client, world, entry, 3000)
    assert r.status_code == TOO_LARGE
    assert "2000" in r.text


def test_the_old_name_stays_refused_at_the_route(client, world, clean_limit):
    r = client.patch(CONFIG, json={OLD_NAME: "1"}, headers=world.h("sys"))
    assert r.status_code == 400, r.text
    assert OLD_NAME in r.text


def test_a_stored_row_under_the_old_name_decides_nothing(client, world, pool, clean_limit):
    """One setting, one name: the limit an administrator can see is the one that applies."""
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '10')", n=OLD_NAME)
    entry = _entry(client, world)
    assert _upload(client, world, entry, 1000).status_code == 201


def test_an_unset_limit_is_still_the_default(client, world, pool, clean_limit):
    from oap.files import uploads
    with pool.tx(readonly=True) as tx:
        assert uploads.max_bytes(tx) == uploads.DEFAULT_MAX_BYTES


def test_the_read_answer_is_the_setting_the_upload_obeys(client, world, pool, clean_limit):
    from oap.files import uploads
    conf = _set(client, world, **{LIMIT: "2000"})
    with pool.tx(readonly=True) as tx:
        assert str(uploads.max_bytes(tx)) == conf[LIMIT]


# ---------------------------------------------------------------- email_send_grouped
def _notify(cfg, pool, world, who, count):
    """count notifications for one person, then the worker's hand-off. The outbox rows it made."""
    with pool.tx() as tx:
        before = tx.val("SELECT coalesce(max(id), 0) FROM oap.email_outbox")
        for _n in range(count):
            tx.run("INSERT INTO oap.notifications (user_id, category, body, send_email) VALUES (:u, 13, '{}', true)",
                   u=world.users[who])
    handlers.notify_email(runner.make_ctx(cfg, pool=pool), None)
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT subject FROM oap.email_outbox WHERE id > :b ORDER BY id", b=before)


def test_grouped_on_sends_a_person_one_email(client, world, cfg, pool):
    _set(client, world, email_send_grouped="1")
    rows = _notify(cfg, pool, world, "bob", 3)
    assert len(rows) == 1
    assert "3 new notifications" in rows[0]["subject"]


def test_grouped_off_sends_one_email_for_each(client, world, cfg, pool):
    _set(client, world, email_send_grouped="0")
    assert len(_notify(cfg, pool, world, "bob", 3)) == 3


def test_grouped_keeps_different_people_apart(client, world, cfg, pool):
    _set(client, world, email_send_grouped="1")
    with pool.tx() as tx:
        before = tx.val("SELECT coalesce(max(id), 0) FROM oap.email_outbox")
        for who in ("bob", "bea"):
            for _n in range(2):
                tx.run("INSERT INTO oap.notifications (user_id, category, body, send_email) VALUES (:u, 13, '{}', true)",
                       u=world.users[who])
    handlers.notify_email(runner.make_ctx(cfg, pool=pool), None)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.email_outbox WHERE id > :b", b=before) == 2


# ---------------------------------------------------------------------- ts_password
SECRET = "sentinel-ts-password-for-the-unit-test"


def test_the_password_is_never_read_back(client, world):
    conf = _set(client, world, ts_password=SECRET)
    assert conf["ts_password"] == "" and conf["ts_password_is_set"] is True
    r = client.get(CONFIG, headers=world.h("sys"))
    assert r.status_code == 200 and SECRET not in r.text
    assert r.json()["ts_password"] == "" and r.json()["ts_password_is_set"] is True


def test_the_password_is_sealed_where_it_is_stored(client, world, pool):
    _set(client, world, ts_password=SECRET)
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT value, is_secret, value_enc FROM oap.site_config WHERE name = 'ts_password'")
    assert row["value"] is None and row["is_secret"] is True
    assert SECRET.encode() not in bytes(row["value_enc"])


def test_the_audit_log_says_set_and_never_the_value(client, world):
    _set(client, world, ts_password=SECRET + "-audited")
    r = client.get("/api/v2/oap/audit?category=config.update&limit=1000", headers=world.h("sys"))
    assert r.status_code == 200 and "ts_password" in r.text
    assert SECRET not in r.text


def test_the_password_can_be_cleared(client, world):
    _set(client, world, ts_password=SECRET)
    conf = _set(client, world, ts_password="")
    assert conf["ts_password"] == "" and conf["ts_password_is_set"] is False


@pytest.mark.parametrize("who", ["admin", "alice", "bea"])
def test_nobody_else_reads_the_config_at_all(client, world, who):
    assert client.get(CONFIG, headers=world.h(who)).status_code == 403
