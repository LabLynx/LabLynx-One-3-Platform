# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R92 (1), (3), (4), (5), (6): the one lockout procedure in the guides uses only commands 1.0.0 has and no recovery
command, and walking it end to end with made-up accounts works: a grant is asked for and approved by different people,
the key is made, used on the grant's routes only, ended, refused afterward and its file deleted, and every step is in the
audit log under the grant. Codes go to a stand-in, never to a mail server. Touches no live system."""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import cli  # noqa: E402
from oap.auth import grants  # noqa: E402
from test_access_grants import (_approved_grant, _cmd_request, _code, _mint, _setup_record_checked_elsewhere,  # noqa: E402,F401
                                mailbox, record, run)

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "docs")


def _section(name, heading):
    with open(os.path.join(DOCS, name), encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("## " + heading)
    end = text.find("\n## ", start + 3)
    return text[start:end if end > 0 else len(text)]


def _commands(text):
    return set(re.findall(r"`oap ([a-z][a-z-]+)", text))


def _real_commands():
    import argparse
    parser = cli.build_parser() if hasattr(cli, "build_parser") else None
    if parser is None:
        src = open(cli.__file__, encoding="utf-8").read()
        return set(re.findall(r'sub\.add_parser\("([a-z-]+)"', src))
    names = set()
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            names |= set(a.choices)
    return names


# ------------------------------------------------------------------------------------------------ (1) the procedure
def test_the_procedure_names_only_commands_that_exist_and_no_recovery_command():
    text = _section("admin-guide.md", "When site administrators are locked out")
    named = _commands(text)
    assert named, "the procedure names no command"
    assert named <= _real_commands(), named - _real_commands()
    for banned in ("recover", "recovery", "reset-admin", "unlock", "make-admin", "bypass", "backdoor", "set-password"):
        assert not [c for c in named if banned in c], banned
    allowed = {"sign-in-binding", "mint-key", "provider-mfa-values", "grant-request", "grant-approve", "grant-end",
               "grant-list", "grant-resend", "audit-verify", "handover-check"}
    assert named <= allowed, named - allowed
    low = re.sub(r"\s+", " ", text.lower())
    assert "adds no recovery command, password, hidden account or sign-in bypass" in low
    assert "never changes the database directly" in low
    for sql in ("psql", "insert into", "delete from", "update oap", "oap.users", "alter table"):
        assert sql not in low, sql


def test_the_procedure_gives_no_promise_for_the_case_with_no_administrator_and_does_not_remove_the_risk():
    low = re.sub(r"\s+", " ", _section("admin-guide.md", "When site administrators are locked out").lower())
    assert "no tested way to fix this case" in low and "report it as a product fault" in low
    assert "doesn't promise a fix" in low and "no steps to change the database" in low
    assert "doesn't remove that risk" in low
    for claim in ("removes the risk", "eliminates the risk", "guarantees", "is safe"):
        assert claim not in low


def test_the_five_cases_and_the_after_steps_are_written():
    low = re.sub(r"\s+", " ", _section("admin-guide.md", "When site administrators are locked out").lower())
    for case in ("identity provider is down", "identifier for an active administrator changed", "address is wrong",
                 "administrators have left", "there is no active site administrator"):
        assert case in low, case
    assert "two site administrators sign in normally" in low and "audit-verify" in low and "the key is now refused" in low


def test_the_install_guide_points_to_the_procedure_and_says_what_it_cannot_do():
    low = re.sub(r"\s+", " ", _section("install-guide.md", "Two administrators before handover").lower())
    assert "at least two people sign in as site administrators" in low and "when site administrators are locked out" in low
    assert "no tested way to fix an installation with no active administrator" in low


# ----------------------------------------------------------------------------------- (3), (5), (6) walking it through
def _audit(pool, gid):
    with pool.tx(readonly=True) as tx:
        return [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE new_value = :g AND category LIKE "
                                              "'access_grant.%' ORDER BY id", g=str(gid))]


def test_walking_the_procedure_with_made_up_accounts(run, world, record, mailbox, client, tmp_path, pool):
    # (3) asked by a named requester, identity checked, approved by a different named approver, done by an operator
    gid = _approved_grant(run, world, mailbox)
    g = client.get("/api/v2/oap/access-grants/%d" % gid, headers=world.h("sys")).json()
    assert g["requested_by"] == "alice@example.com" and g["identity_check"] and g["reason"]
    assert g["approved_by"] == "bob@example.com" and g["request_operator"] == "Olive Operator"
    assert g["approved_by"] != g["requested_by"]
    # (5) the key: made, file readable only by its account, never shown, used on the grant's route only
    rc, out, kf = _mint(run, gid, tmp_path)
    assert rc == 0 and oct(os.stat(kf).st_mode & 0o777) == "0o600"
    key = kf.read_text().strip()
    assert key not in out
    h = {"Authorization": key}
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 200
    assert client.get("/api/v2/users", headers=h).status_code == 403
    # the grant ends, the key is refused, the file is deleted
    rc, out = run(["grant-end", "--grant", str(gid), "--operator", "Olive Operator"])
    assert rc == 0 and json.loads(out)["ended_by"] == "operator: Olive Operator"
    assert client.get("/api/v2/users/%d" % world.users["alice"], headers=h).status_code == 401
    os.remove(kf)
    assert not kf.exists()
    # every step is in the audit log under the grant, and no key text is
    cats = _audit(pool, gid)
    for c in ("access_grant.request", "access_grant.code_sent", "access_grant.approve", "access_grant.key",
              "access_grant.use", "access_grant.refused", "access_grant.end"):
        assert c in cats, (c, cats)
    with pool.tx(readonly=True) as tx:
        dump = json.dumps([dict(r) for r in tx.all("SELECT detail, old_value, new_value FROM oap.audit_events WHERE "
                                                  "category LIKE 'access_grant.%'")], default=str)
    assert key not in dump
    # (6) afterward the whole chain is checked and the result is printed to record
    rc, out = run(["audit-verify"])
    assert rc in (0, 2) and "result" in json.loads(out)


def test_a_key_is_not_made_for_an_administrator_past_an_end_date(run, world, record, mailbox, tmp_path, pool):
    import datetime as dt
    gid = _approved_grant(run, world, mailbox)
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET valid_until = :d WHERE id = :u", d=dt.date(2000, 1, 1), u=world.users["sys"])
    try:
        assert _mint(run, gid, tmp_path)[0] == 1                 # not the active administrator the approval names
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET valid_until = NULL WHERE id = :u", u=world.users["sys"])
    assert _mint(run, gid, tmp_path)[0] == 0
