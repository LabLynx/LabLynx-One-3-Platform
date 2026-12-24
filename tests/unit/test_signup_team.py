# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Free sign-up (plan line T3 of #152): each new person gets their own team. Fast checks of the logic with a stand-in
transaction and no database. The proof against the real database (two sign-ups, a failure midway leaving nothing, the
API refusals) is test_signup_team_db.py."""
import os
import re
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

try:
    import pg8000  # noqa: F401
except ImportError:      # a machine without the database driver: these tests never open a connection
    class _Stub(types.ModuleType):
        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            return type(name, (Exception,), {}) if name.endswith("Error") else (lambda *a, **k: None)

    for _m in ("pg8000", "pg8000.converters", "pg8000.native"):
        sys.modules.setdefault(_m, _Stub(_m))
    sys.modules["pg8000"].converters, sys.modules["pg8000"].native = sys.modules["pg8000.converters"], sys.modules["pg8000.native"]

from oap.auth import signup  # noqa: E402


class Tx:
    """Rows in memory, for the logic alone; it does not roll back (the real database does, test_signup_team_db.py)."""

    def __init__(self, settings, fail_on=None):
        self.cfg, self.users, self.teams, self.members, self.audit = dict(settings), {}, {}, [], []
        self.fail_on, self.ids = fail_on, 0

    def val(self, sql, **kw):
        if "FROM oap.site_config" in sql:
            return self.cfg.get(kw.get("n") or re.search(r"name = '(\w+)'", sql).group(1))
        if "FROM oap.users" in sql:
            return None
        if "FROM oap.teams WHERE lower" in sql:
            return 1 if kw["n"].lower() in [t.lower() for t in self.teams.values()] else None
        if "FROM oap.idps" in sql:
            return None
        if "pg_advisory_xact_lock" in sql:      # the sign-up rate limit's lock (#152 R7)
            return None
        if "FROM oap.audit_events" in sql:      # the sign-up rate limit's count: none made yet
            return 0
        if sql.startswith("INSERT INTO oap.users"):
            self.ids += 1
            self.users[self.ids] = kw["e"]
            return self.ids
        if sql.startswith("INSERT INTO oap.teams"):
            self.ids += 1
            self.teams[self.ids] = kw["n"]
            return self.ids
        raise AssertionError(sql)

    def one(self, sql, **kw):
        return None

    def run(self, sql, **kw):
        if sql.startswith("INSERT INTO oap.memberships"):
            if self.fail_on == "membership":
                raise RuntimeError("forced")
            self.members.append((kw["u"], kw["t"], "true, true" in sql))
        elif sql.startswith("INSERT INTO oap.site_config"):
            if self.fail_on == "apps":
                raise RuntimeError("forced")
            self.cfg[kw["n"]] = kw["v"]


_KEEP = (signup.audit.write, signup.audit.Actor, signup.team)


def restore():
    """Put back what make() and the fixed-team test replaced, so other tests in the run see the real ones."""
    signup.audit.write, signup.audit.Actor, signup.team = _KEEP


try:
    import pytest

    @pytest.fixture(autouse=True)
    def _restore_after():
        yield
        restore()
except ImportError:      # run by hand without pytest
    pass


def make(settings, fail_on=None):
    tx = Tx(settings, fail_on)
    def write(t, a, cat, **k):
        if t.fail_on == "audit:" + cat:
            raise RuntimeError("forced")
        t.audit.append((cat, k.get("team_id")))
    signup.audit.write = write
    signup.audit.Actor = lambda **k: types.SimpleNamespace(**k)
    return tx


def login(email):
    return types.SimpleNamespace(email=email, idp_id=1, attributes={})


def test_two_new_people_get_two_teams_each_owner_with_only_the_free_app():
    tx = make({"free_signup": "on", "free_signup_apps": "lab-app"})
    a, b = signup.create(tx, login("a@x.test")), signup.create(tx, login("b@x.test"))
    assert len(tx.teams) == 2 and len({m[1] for m in tx.members}) == 2
    assert all(m[2] for m in tx.members)
    assert [m[0] for m in tx.members] == [a, b]
    assert all(tx.cfg["team_apps_%d" % t] == "lab-app" for t in tx.teams)
    assert [c for c, _ in tx.audit].count("team.create") == 2


def test_a_failure_midway_stops_the_sign_up_at_once():
    """Each write that fails raises out of create() (nothing swallows it), so the caller's transaction rolls back. That
    the database then holds nothing is proved against the real database in test_signup_team_db.py."""
    for where in ("membership", "apps", "audit:user.create", "audit:team.create", "audit:membership.add"):
        tx = make({"free_signup": "on", "free_signup_apps": "lab-app"}, fail_on=where)
        try:
            signup.create(tx, login("c@x.test"))
            raise AssertionError("the forced failure did not happen: " + where)
        except RuntimeError:
            pass


def test_off_keeps_the_fixed_team_and_makes_no_team():
    tx = make({"saml_user_default": "1", "saml_team_default": "7"})
    signup.team = lambda t: 7
    signup.create(tx, login("d@x.test"))
    assert not tx.teams and tx.members == [(1, 7, False)]


def test_test_mode_refuses_an_address_not_on_the_list():
    tx = make({"free_signup": "test", "free_signup_test_addresses": "ok@x.test", "free_signup_apps": "lab-app"})
    try:
        signup.create(tx, login("no@x.test"))
        assert False
    except signup.Refused:
        assert not tx.users and not tx.teams
    signup.create(tx, login("ok@x.test"))
    assert len(tx.teams) == 1


def test_free_sign_up_with_no_app_named_is_refused_and_makes_nothing():
    """The Platform names no product: the site names the app a new Free team may use (free_signup_apps). While it names
    none, a Free sign-up is refused as closed and no account or team is made."""
    for settings in ({"free_signup": "on"}, {"free_signup": "on", "free_signup_apps": " , "},
                     {"free_signup": "test", "free_signup_test_addresses": "ok@x.test"}):
        tx = make(settings)
        try:
            signup.create(tx, login("ok@x.test"))
        except signup.Refused as e:
            assert (e.message, e.hint) == (signup.CLOSED, signup.NO_APPS_HINT)
        else:
            raise AssertionError("made an account with no app named")
        assert tx.users == {} and tx.teams == {} and tx.members == [] and tx.audit == []


def test_the_free_team_gets_every_app_the_site_names_in_order_each_once():
    tx = make({"free_signup": "on", "free_signup_apps": "Lab-App, other.app lab-app"})
    signup.create(tx, login("two@x.test"))
    (team,) = tx.teams
    assert tx.cfg["team_apps_%d" % team] == "lab-app,other.app"
