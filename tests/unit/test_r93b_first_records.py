# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (12): for the first records (LabLynx OAP's release record and 3's stack record) the person who checks the setup
record, never the operator, approves both exact manifest fingerprints. The approval is kept with the setup record until the
first start adds it to the audit log once; a record being installed must be exactly the one approved."""
import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oap import start  # noqa: E402
from oap.people import handover as H  # noqa: E402
from test_r93_handover import cfg_with, complete  # noqa: E402


def checks(rec):
    return {c for c, _w in H.record_problems(rec)}


def with_fr(**change):
    rec = complete()
    rec["first_records"].update(change)
    return rec


def test_a_record_without_the_approval_is_refused_and_a_complete_one_passes():
    assert "first_records" not in checks(complete())
    rec = complete()
    del rec["first_records"]
    assert "first_records" in checks(rec)


@pytest.mark.parametrize("make", [
    lambda r: r["first_records"].pop("oap"),
    lambda r: r["first_records"].pop("stack"),
    lambda r: r["first_records"]["oap"].update(fingerprint="abc"),
    lambda r: r["first_records"]["stack"].update(fingerprint="zz" * 32),
    lambda r: r["first_records"]["stack"].update(fingerprint=r["first_records"]["oap"]["fingerprint"]),
    lambda r: r["first_records"].update(approved_by="someone.else@lablynx.example"),
    lambda r: r["first_records"].update(approved_by=""),
    lambda r: r["first_records"].update(approved_at="not a time"),
    lambda r: r["first_records"].pop("approved_at"),
])
def test_each_missing_or_wrong_part_is_refused(make):
    rec = complete()
    make(rec)
    assert "first_records" in checks(rec)


def test_the_person_who_did_the_setup_never_approves_even_when_named_checker_and_no_fingerprint_is_shown():
    rec = complete()
    rec["checked_by"] = rec["setup_by"]
    rec["first_records"]["approved_by"] = rec["setup_by"]
    words = " ".join(w for c, w in H.record_problems(rec) if c == "first_records")
    assert "did the setup" in words and ("1a" * 32) not in words
    rec = complete()
    rec["first_records"]["oap"]["fingerprint"] = "short"
    assert ("2b" * 32) not in str(H.record_problems(rec))


def test_a_record_installed_must_be_exactly_the_approved_one():
    rec = complete()
    assert H.first_records_match(rec, "oap", "1A" * 32) is True
    assert H.first_records_match(rec, "stack", "2b" * 32) is True
    assert H.first_records_match(rec, "oap", "2b" * 32) is False           # the other record's
    assert H.first_records_match(rec, "stack", "3c" * 32) is False
    assert H.first_records_match(rec, "stack", "") is False
    bad = with_fr(approved_by="x@y.z")
    assert H.first_records_match(bad, "oap", "1a" * 32) is False           # an approval that isn't valid approves nothing


def test_the_approval_goes_into_the_audit_log_once_and_a_bad_one_never(pool):
    def entries():
        with pool.tx(readonly=True) as tx:
            return tx.all("SELECT detail FROM oap.audit_events WHERE category = 'setup.first_records_approved'")
    assert H.first_records_audit(pool, with_fr(approved_by="nobody@x.y")) is False and entries() == []
    rec = complete()
    with pool.tx(readonly=True) as tx:
        assert "first_records" in {x for x, _ in H.database_problems(tx, rec)}      # the handover check wants it
    assert H.first_records_audit(pool, rec) is True
    assert H.first_records_audit(pool, rec) is False                      # once
    got = entries()
    assert len(got) == 1
    d = got[0]["detail"]
    assert d["oap_fingerprint"] == "1a" * 32 and d["stack_fingerprint"] == "2b" * 32 and d["approved_by"] == "checker@lablynx.example"


def test_the_start_adds_it_once_and_the_handover_check_wants_it(cfg, pool, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    rec = complete()
    done = start.run(c, pool, lambda: b"p" * 32)                  # (the audit test above may already have written it)
    assert done["sign_in_provider"] == [] and done["first_records"] in (True, False)
    assert start.run(c, pool, lambda: b"p" * 32)["first_records"] is False        # every start does it; the log holds one
    with pool.tx(readonly=True) as tx:
        assert "first_records" not in {x for x, _ in H.database_problems(tx, rec)}
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'setup.first_records_approved'") == 1
        other = copy.deepcopy(rec)
        other["first_records"]["oap"]["fingerprint"] = "9f" * 32
        assert "first_records" in {x for x, _ in H.database_problems(tx, other)}      # differs from what was logged


def test_a_first_start_writes_the_approval_into_a_database_that_has_none(cfg, tmp_path):
    import dataclasses
    from oap import db
    from oap.db import scratch
    with scratch.scratch(cfg.db_params(), suffix="r93bfr_%d" % os.getpid()) as name:
        c = dataclasses.replace(cfg_with(cfg, tmp_path, complete()), database_url="postgresql:///" + name)
        p2 = db.Pool(c.db_params(), size=1)
        try:
            assert start.run(c, p2, lambda: b"p" * 32)["first_records"] is True
            assert start.run(c, p2, lambda: b"p" * 32)["first_records"] is False
            with p2.tx(readonly=True) as tx:
                assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'setup.first_records_approved'") == 1
        finally:
            p2.close()
