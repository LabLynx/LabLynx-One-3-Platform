# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (11): the first use of `oap setup-write-lock-credential` on a new installation has the approval of the person
the setup record names as its checker (R93 (2)), who is not the person running it and not the person who did the setup;
a later use needs a grant approved by an approver the record names. Each use is audited against the record. The
credential's value is never printed."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli  # noqa: E402
from test_r93_handover import cfg_with, complete  # noqa: E402


class A:
    operator, approved_by, grant, reset_issue_time = "operator@lablynx.example", None, None, False

    def __init__(self, to, **kw):
        self.to = to
        self.__dict__.update(kw)


def made(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.write_lock_credentials")


@pytest.fixture()
def new_installation(cfg, tmp_path):
    """A second, new database (no credential, no record) with its own protected credential record file."""
    import dataclasses
    import re
    from oap import db
    from oap.db import scratch
    with scratch.scratch(cfg.db_params(), suffix="r93bfc_%d" % os.getpid()) as name:
        url = re.sub(r"/[^/?]*(\?|$)", "/" + name + r"\1", cfg.database_url, count=1) if "?" in cfg.database_url else \
            cfg.database_url.rsplit("/", 1)[0] + "/" + name
        c2 = dataclasses.replace(cfg, database_url=url, write_lock_record_file=str(tmp_path / "wl.json"))
        p2 = db.Pool(c2.db_params(), size=1)
        try:
            yield c2, p2
        finally:
            p2.close()


def test_the_first_use_must_be_approved_by_the_records_checker(new_installation, tmp_path, capsys):
    cfg, pool = new_installation
    c = cfg_with(cfg, tmp_path, complete())
    to = str(tmp_path / "cred")
    for who in ("stranger@lablynx.example", "second@lablynx.example", "", "OPERATOR@lablynx.example"):
        assert cli.setup_write_lock_credential(c, A(to, approved_by=who)) == 1
    assert made(pool) == 0 and not os.path.exists(to)
    out = capsys.readouterr().out
    assert "checker" in out or "operator" in out
    # the person who did the setup can't approve, even if the record also names them as its checker
    bad = complete()
    bad["checked_by"] = bad["setup_by"]
    (tmp_path / "b").mkdir()
    c2 = cfg_with(cfg, tmp_path / "b", bad)
    assert cli.setup_write_lock_credential(c2, A(to, operator="someone@lablynx.example", approved_by=bad["setup_by"])) == 1
    assert made(pool) == 0
    capsys.readouterr()
    assert cli.setup_write_lock_credential(c, A(to, approved_by="Checker@lablynx.example")) == 0     # the record's checker
    assert made(pool) == 1 and oct(os.stat(to).st_mode & 0o777) == "0o600"
    token = open(to).read().strip()
    assert token not in capsys.readouterr().out
    with pool.tx(readonly=True) as tx:
        d = tx.val("SELECT detail FROM oap.audit_events WHERE category = 'write_lock.credential' ORDER BY id DESC LIMIT 1")
    assert d["use"] == "first" and d["approved_by"] == "Checker@lablynx.example" and d["checked_against_record"] is True
    assert token not in str(d)


def test_a_release_installation_with_no_record_refuses_every_use(cfg, pool, tmp_path, monkeypatch, capsys):
    from oap.people import handover
    flag = tmp_path / "flag.txt"
    flag.write_text("release\n")
    monkeypatch.setattr(handover, "RELEASE_FLAG", str(flag))
    assert cli.setup_write_lock_credential(cfg, A(str(tmp_path / "c2"), approved_by="checker@lablynx.example")) == 1
    assert "no setup record" in capsys.readouterr().out


def test_a_later_use_needs_a_grant_approved_by_an_approver_the_record_names(cfg, pool, tmp_path, capsys):
    c = cfg_with(cfg, tmp_path, complete())
    to = str(tmp_path / "c3")

    def grant(approver):
        with pool.tx() as tx:
            return tx.val(
                "INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, request_operator, identity_check, "
                "reason, access, starts_at, ends_at, approved_by, approval, approved_at) VALUES ('r@customer.example', 'R', "
                "'command', 'op', 'called back', 'replace', '{\"routes\": [], \"scope\": {\"site\": true}, \"details\": "
                "{\"command\": \"setup-write-lock-credential\"}}'::jsonb, now() - interval '1 minute', now() + interval '1 hour', "
                ":a, '{}'::jsonb, now()) RETURNING id", a=approver)
    capsys.readouterr()
    assert cli.setup_write_lock_credential(c, A(to, grant=grant("nobody@elsewhere.example"))) == 1
    assert "approver the setup record names" in capsys.readouterr().out
    before = made(pool)
    assert cli.setup_write_lock_credential(c, A(to, grant=grant("a1@customer.example"))) == 0
    assert made(pool) == before + 1
