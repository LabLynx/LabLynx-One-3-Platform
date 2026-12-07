# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R92 (1), R93 (1), R93 (11): on a release installation (one with a setup record) only `oap mint-key --grant` makes
a key, apart from the write-lock setup command, which makes only Core's credential. `oap mint-key` without --grant and
`oap bootstrap` are refused there: they make no key, no account and no key file, and the refused try is in the audit log
without any key text. An installation without a setup record (a demonstration server or a test) keeps its present rules
(test_mint_key_expect_email.py). The grant's own key still works on a release installation. Runs against this file's own
scratch database; touches no live system."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli, settings as settings_mod  # noqa: E402
from test_access_grants import (_approved_grant, _mint, _setup_record_checked_elsewhere, mailbox, record,  # noqa: E402,F401
                                run)


def _counts(pool):
    with pool.tx(readonly=True) as tx:
        return (tx.val("SELECT count(*) FROM oap.api_keys"), tx.val("SELECT count(*) FROM oap.users"),
                tx.val("SELECT count(*) FROM oap.teams"))


def _detail(row):
    d = row["detail"]
    return d if isinstance(d, dict) else json.loads(d)


def _refusals(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT detail FROM oap.audit_events WHERE category = 'apikey.refused' ORDER BY id")


def test_a_key_without_a_grant_is_refused_on_a_release_installation(cfg, pool, world, record, tmp_path):
    before, refused = _counts(pool), len(_refusals(pool))
    kf = tmp_path / "standing.key"
    for site_scope in (False, True):
        with pytest.raises(cli.NoKeyOnRelease, match=r"mint-key --grant"):
            cli.mint_key(cfg, world.users["sys"], world.teams["C"], "a standing key", str(kf), site_scope=site_scope,
                         expect_email="sys@example.com")
    assert _counts(pool) == before
    assert not kf.exists()
    got = [_detail(r) for r in _refusals(pool)[refused:]]
    assert len(got) == 2
    for d in got:
        assert d["refused"] is True and d["command"] == "oap mint-key without --grant" and d["userid"] == world.users["sys"]
    assert [d["site_scope"] for d in got] == [False, True]


def test_the_command_line_refuses_it_too_and_says_how_a_key_is_made(run, world, record, tmp_path, pool):
    before = _counts(pool)
    kf = tmp_path / "cli.key"
    with pytest.raises(SystemExit) as ex:
        run(["mint-key", "--user", str(world.users["sys"]), "--team", str(world.teams["C"]), "--name", "x",
             "--site-scope", "--key-file", str(kf)])
    assert ex.value.code and "only under an approved access grant" in str(ex.value.code)
    assert _counts(pool) == before and not kf.exists()


def test_bootstrap_is_refused_on_a_release_installation_before_anything_is_looked_at(cfg, pool, record, tmp_path):
    before, refused = _counts(pool), len(_refusals(pool))
    kf = tmp_path / "boot.key"
    with pytest.raises(cli.NoKeyOnRelease, match="oap bootstrap makes no key"):
        cli.bootstrap(cfg, "hidden@example.com", "Hidden", "Admin", "Back door", str(kf))
    assert _counts(pool) == before and not kf.exists()
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT 1 FROM oap.users WHERE lower(email) = 'hidden@example.com'")
    got = [_detail(r) for r in _refusals(pool)[refused:]]
    assert len(got) == 1 and got[0]["command"] == "oap bootstrap"


def test_the_grants_own_key_still_works_on_a_release_installation(run, cfg, world, record, mailbox, tmp_path, pool):
    assert settings_mod.is_release(cfg)
    gid = _approved_grant(run, world, mailbox)
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    assert kf.exists() and oct(os.stat(kf).st_mode & 0o777) == "0o600"
    assert run(["grant-end", "--grant", str(gid), "--operator", "Olive Operator"])[0] == 0


def test_no_refusal_record_holds_key_text(pool, world, record, tmp_path, cfg):
    with pytest.raises(cli.NoKeyOnRelease):
        cli.mint_key(cfg, world.users["alice"], world.teams["A"], "k", str(tmp_path / "k"))
    for row in _refusals(pool):
        text = json.dumps(_detail(row))
        assert "key_file" not in text and "api_key_id" not in text and str(tmp_path) not in text


def test_the_refusal_stands_when_the_audit_log_cannot_be_written(cfg, pool, world, record, tmp_path, monkeypatch):
    before = _counts(pool)

    def broken(*a, **k):
        raise OSError("the database could not be reached")
    monkeypatch.setattr(cli.db, "Pool", broken)
    with pytest.raises(cli.NoKeyOnRelease, match="could not be recorded"):
        cli.mint_key(cfg, world.users["sys"], world.teams["C"], "k", str(tmp_path / "k"))
    monkeypatch.undo()
    assert _counts(pool) == before and not (tmp_path / "k").exists()


def test_planted_fault_without_the_release_check_a_standing_key_is_made(cfg, pool, world, record, tmp_path, monkeypatch):
    """The deliberate break: with the release check taken out, the same call makes a key. So the refusal above comes
    from the check, not from something else in the test."""
    monkeypatch.setattr(cli, "_is_release_for_keys", lambda s: False)      # the one check (setup record or flag file)
    before = _counts(pool)[0]
    out = cli.mint_key(cfg, world.users["sys"], world.teams["C"], "planted", str(tmp_path / "planted.key"))
    assert out["api_key_id"] and _counts(pool)[0] == before + 1


def test_without_a_setup_record_the_present_rules_stay(cfg, pool, world, tmp_path):
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)
    try:
        assert not settings_mod.is_release(cfg)
        out = cli.mint_key(cfg, world.users["alice"], world.teams["A"], "demo", str(tmp_path / "demo.key"))
        assert out["api_key_id"]
    finally:
        if saved is not None:
            cfg.extra["OAP_SETUP_RECORD_FILE"] = saved


# ------------------------------------------------------------------ a lockout grant names its account by address
def _request_for(run, world, account):
    access = {"routes": [{"method": "GET", "path": "/api/v2/users/{id}"}], "scope": {"site": True}, "account": account}
    import datetime as dt
    ends = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)).isoformat()
    return run(["grant-request", "--requester", "alice@example.com", "--operator", "Olive Operator", "--identity-check",
                "called back on the number on file", "--reason", "no administrator can sign in", "--access",
                json.dumps(access), "--ends-at", ends])


def test_in_a_lockout_the_grant_names_the_account_by_its_address_and_stores_its_number(run, world, record, mailbox,
                                                                                       tmp_path, pool):
    rc, out = _request_for(run, world, "SYS@example.com")
    assert rc == 0, out
    gid = json.loads(out)["grant"]
    with pool.tx(readonly=True) as tx:
        access = tx.val("SELECT access FROM oap.access_grants WHERE id = :g", g=gid)
    access = access if isinstance(access, dict) else json.loads(access)
    assert access["account"] == world.users["sys"]
    assert run(["grant-approve", "--grant", str(gid), "--approver", "bob@example.com", "--operator", "Olive Operator"],
               code=__import__("test_access_grants")._code(mailbox, "bob-codes@example.com"))[0] == 0
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0, out
    run(["grant-end", "--grant", str(gid), "--operator", "Olive Operator"])


def test_an_address_that_is_no_account_or_not_an_address_makes_no_grant(run, world, record, pool):
    with pool.tx(readonly=True) as tx:
        before = tx.val("SELECT count(*) FROM oap.access_grants")
    for bad in ("nobody@example.com", "sys", "", "sys@example.com OR 1=1"):
        rc, out = _request_for(run, world, bad)
        assert rc != 0 and "the number or the address of one existing account" in out, (bad, out)
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.access_grants") == before


# ------------------------------------------------------------------ a release image whose setup record isn't written yet
@pytest.fixture
def flag_only(cfg, tmp_path, monkeypatch):
    """A release image's flag file says release, and no setup record is named yet."""
    from oap.people import handover
    saved = cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)
    flag = tmp_path / "release_flag.txt"
    flag.write_text("# staged release image\nrelease\n")
    monkeypatch.setattr(handover, "RELEASE_FLAG", str(flag))
    assert not settings_mod.is_release(cfg) and handover.is_release(cfg)
    yield cfg
    if saved is not None:
        cfg.extra["OAP_SETUP_RECORD_FILE"] = saved


def test_a_release_image_without_its_setup_record_makes_no_key_either(flag_only, pool, world, tmp_path):
    before, refused = _counts(pool), len(_refusals(pool))
    for site_scope in (False, True):
        with pytest.raises(cli.NoKeyOnRelease, match=r"mint-key --grant"):
            cli.mint_key(flag_only, world.users["sys"], world.teams["C"], "k", str(tmp_path / "flag.key"),
                         site_scope=site_scope)
    with pytest.raises(cli.NoKeyOnRelease, match="oap bootstrap makes no key"):
        cli.bootstrap(flag_only, "flag@example.com", "F", "L", "T", str(tmp_path / "boot.key"))
    assert _counts(pool) == before and not (tmp_path / "flag.key").exists()
    assert len(_refusals(pool)) == refused + 3


def test_planted_fault_with_only_the_setup_record_test_the_flag_only_image_makes_a_key(flag_only, pool, world, tmp_path,
                                                                                         monkeypatch):
    """The deliberate break: if the refusal asked only the setup-record test (the rule before this change), a release
    image without its record would make a standing key. So the refusal above comes from asking the flag file too."""
    monkeypatch.setattr(cli, "_is_release_for_keys", lambda c: settings_mod.is_release(c))
    before = _counts(pool)[0]
    out = cli.mint_key(flag_only, world.users["sys"], world.teams["C"], "planted", str(tmp_path / "planted.key"))
    assert out["api_key_id"] and _counts(pool)[0] == before + 1
