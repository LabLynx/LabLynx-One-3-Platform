# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An unlisted Core or Entries permission is refused with the lock off too (work list D.4153; #103 R115 (3), #111 R67
(1) (c): the route "lets no Core or Notebook package have a permission its record doesn't list").

With the write lock OFF and the Host's checked list of the two sealed records reported:

  * a package the list names (any version) whose approval would give it a permission the stack record doesn't allow it
    is refused, says which permission, and nothing is approved (no approval row, no permission, no audit entry);
  * the same package asking only for listed permissions is approved as before;
  * a package the list doesn't name is approved as before (it isn't a sealed Core or Entries package here);
  * with no list reported, or a list whose records are no longer both approved, nothing is refused by this rule;
  * a planted fault (the check taken out) is caught.

Runs against this file's own scratch database; touches no live system."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap.packages import sealed_records as SRec  # noqa: E402

from test_packages_api import approve, host_key, uploaded  # noqa: E402,F401
from test_d4118_checked_list import CORE, CORE_PERMS, LIST, _approve_first_records, _body  # noqa: E402


@pytest.fixture(scope="module")
def host(host_key):
    return {"Authorization": host_key}


@pytest.fixture(scope="module")
def approved(pool):
    _approve_first_records(pool)


@pytest.fixture
def listed(client, host, approved):
    r = client.put(LIST, headers=host, json=_body(core="3.0.0"))
    assert r.status_code == 200, r.text


def _granted(pool, app):
    with pool.tx(readonly=True) as tx:
        return sorted(r["permission"] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a", a=app))


def _audits(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'package.approve'")


def test_an_unlisted_permission_is_refused_with_the_lock_off(client, world, pool, listed):
    pkg = uploaded(client, world, CORE, "3.0.5", tuple(CORE_PERMS) + ("api:users.read",), files={"server/u.py": b"u\n"})
    before, granted = _audits(pool), _granted(pool, CORE)
    r = approve(client, world, pkg)
    assert r.status_code == 403 and "api:users.read" in r.text and "stack record" in r.text, r.text
    assert _audits(pool) == before and _granted(pool, CORE) == granted
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.package_approvals WHERE package_id = :p", p=pkg["id"]) == 0


def test_listed_permissions_are_approved(client, world, listed):
    pkg = uploaded(client, world, CORE, "3.0.6", tuple(CORE_PERMS), files={"server/l.py": b"l\n"})
    assert approve(client, world, pkg).status_code == 200


def test_a_package_the_list_does_not_name_is_unchanged(client, world, listed):
    pkg = uploaded(client, world, "not-a-sealed-app", "1.0.0", ("api:users.read",))
    assert approve(client, world, pkg).status_code == 200


def test_no_list_refuses_nothing(client, world, pool, approved):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=SRec.LIST_SETTING)
    pkg = uploaded(client, world, CORE, "3.0.7", ("api:users.read",), files={"server/n.py": b"n\n"})
    assert approve(client, world, pkg).status_code == 200


def test_a_list_whose_records_are_not_approved_lists_nothing(pool, listed):
    with pool.tx() as tx:
        assert SRec.allowed_permissions(tx, CORE) == sorted(CORE_PERMS)
        tx.run("UPDATE oap.site_config SET value = replace(value, :a, :b) WHERE name = :n",
               a="a" * 64, b="9" * 64, n=SRec.LIST_SETTING)
        assert SRec.allowed_permissions(tx, CORE) is None


def test_the_check_taken_out_is_caught(client, world, pool, listed, monkeypatch):
    monkeypatch.setattr(SRec, "allowed_permissions", lambda tx, app: None)
    pkg = uploaded(client, world, CORE, "3.0.8", tuple(CORE_PERMS) + ("api:users.read",), files={"server/m.py": b"m\n"})
    assert approve(client, world, pkg).status_code == 200     # the mutant lets it through
