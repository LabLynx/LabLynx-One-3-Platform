# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What an independent review of acting keys found, written as tests before the fixes.

An acting request may change a record, but it was still told all about it. An acting create took everything a person's
create takes. What a site administrator approves on a key passed for a package's approval. And a sealed key could be lost
or never delivered. Each test marked NOT_BUILT fails today for that reason. The unmarked tests pass today and pin
something the fixes must keep, or something no earlier test caught when it was removed.

What was assumed, because the rule leaves it to the build. Each is a line to change here, with the reason, if the build
decides otherwise:
  * AN ACTING CHANGE ANSWERS 200 AND {"id": n}. Every module looks only at the status, and the status stays comparable with
    the person's own.
  * THE WANTED ROW CARRIES app_key_ref BESIDE app_key, and a report that names the same reference clears the sealed copy.
    The reference is opaque and is new with each sealing.
  * THE ONE REFUSAL OF AN ACTING CREATE IS A 403, and it is the same answer for every field, base and list it refuses.

Written before the code. Scratch databases and a temporary folder only: nothing here touches an install."""
import os
import uuid

import pytest

from oap import errors
from oap.audit import writer as audit
from oap.auth import principal as P
from oap.records import kinds as K
from oap.records import service as S

from test_acting_team_and_actions import (APPROVED_MESSAGE, ENTRIES, ITEMS, NO_SUCH_ID, NO_SUCH_TEAM, TEMPLATES, Reach, _key_row, _next, _revoke,
                                          _scoped)
from test_charter_v11_gaps import _application_key, _id, _top
from test_charter_v12_gaps import MAKE_KEY, _fingerprint
from test_host_takes_a_new_key import APP, NEW, OLD, SHA, VERSION, _env, _restarts, _row, host  # noqa: F401  (host is a fixture)
from test_packages_api import HOST_KEYS, approve, report, uploaded, want, wanted_row

ENTRY, ITEM = 1, 2
SECRET_BODY, SECRET_COMMENT, SECRET_FILE = "<p>Only the record says this</p>", "Only the comment says this", "only-the-file-says-this.txt"
OTHER_SHA, OTHER_VERSION = "b" * 64, "2.0.0"


@pytest.fixture(scope="module")
def reach(client, cfg, pool, world):
    return Reach(client, cfg, pool, world)


def _link(pool, from_kind, from_id, to_kind, to_id):
    """A link made straight in this scratch database, as a person's session could have made it."""
    with pool.tx() as tx:
        made = tx.run("INSERT INTO oap.record_links (from_rid, to_rid, created_by) SELECT f.rid, t.rid, f.owner_id FROM oap.records f, oap.records t "
                      "WHERE f.kind_id = :fk AND f.id = :f AND t.kind_id = :tk AND t.id = :t", fk=from_kind, f=from_id, tk=to_kind, t=to_id)
    assert made == 1


def _kind_of_template(pool, eid):
    with pool.tx() as tx:
        return tx.val("SELECT kind_id FROM oap.records WHERE id = :i AND kind_id NOT IN (1, 2) ORDER BY rid DESC LIMIT 1", i=eid)


def _link_teams(pool, eid):
    """The teams of what this entry links to."""
    with pool.tx() as tx:
        return {r["team_id"] for r in tx.all("SELECT t.team_id FROM oap.record_links l JOIN oap.records f ON f.rid = l.from_rid "
                                             "JOIN oap.records t ON t.rid = l.to_rid WHERE f.kind_id = 1 AND f.id = :e", e=eid)}


def _how_many(pool, title):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.records WHERE title = :t", t=title)


def _filled(client, world, reach, path=ENTRIES):
    """A record of Team A with a body, a comment and a file, which any member may write."""
    eid = reach.record(_next("Filled"), "alice", path, 30, 30)
    url = "%s/%d" % (path, eid)
    assert client.patch(url, json={"body": SECRET_BODY}, headers=world.h("alice")).status_code == 200
    assert client.post(url + "/comments", json={"comment": SECRET_COMMENT}, headers=world.h("alice")).status_code == 201
    assert client.post(url + "/uploads", files={"file": (SECRET_FILE, b"a small file", "text/plain")}, headers=world.h("alice")).status_code == 201
    return eid, url


# ------------------------------------------------------------------------------ an acting change tells nothing back
def test_a_change_names_no_record_of_another_team(client, pool, reach):
    a_entry = reach.record(_next("In Team A"), "alice", ENTRIES, 30, 30)
    b_item_title, b_entry_title = _next("Only Team B has this item"), _next("Only Team B has this entry")
    b_item = reach.record(b_item_title, "bea", ITEMS, 10, 10)
    b_entry = reach.record(b_entry_title, "bea", ENTRIES, 10, 10)
    _link(pool, ENTRY, a_entry, ITEM, b_item)
    _link(pool, ENTRY, b_entry, ENTRY, a_entry)
    r = client.patch("%s/%d" % (ENTRIES, a_entry), json={"rating": 2}, headers=reach.acting(reach.team_key, "dana"))
    assert r.status_code == 200, r.text
    assert b_item_title not in r.text
    assert b_entry_title not in r.text


@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("path", (ENTRIES, ITEMS, TEMPLATES), ids=("entry", "item", "template"))
def test_an_acting_change_answers_only_the_id(client, world, reach, key, path):
    eid, url = _filled(client, world, reach, path)
    by_session = reach.cast.by_session("bob", "PATCH", url, json={"rating": 1})
    assert by_session.status_code == 200 and SECRET_BODY in by_session.text              # the person's own session is unchanged
    r = client.patch(url, json={"rating": 2}, headers=reach.acting(getattr(reach, key), "bob"))
    assert r.status_code == 200, r.text
    assert r.json() == {"id": eid}


def test_a_change_that_changes_nothing_reads_nothing(client, pool, world, reach):
    """It writes no audit row either, so this read would leave no trace at all."""
    _, url = _filled(client, world, reach)
    h = reach.acting(reach.team_key, "bob")
    assert client.get(url, headers=h).status_code == 403                                # a read is closed to acting
    top = _top(pool)
    r = client.patch(url, json={"rating": 0}, headers=h)
    assert r.status_code == 200, r.text
    assert _top(pool) == top
    for private in (SECRET_BODY, SECRET_COMMENT, SECRET_FILE):
        assert private not in r.text


def test_a_template_cannot_be_read_through_a_record_made_from_it(client, world, reach):
    tpl = reach.record(_next("Team A's template"), "alice", TEMPLATES, 30, 10)
    assert client.patch("%s/%d" % (TEMPLATES, tpl), json={"body": SECRET_BODY}, headers=world.h("alice")).status_code == 200
    h = reach.acting(reach.team_key, "bob")
    made = client.post(ENTRIES, json={"template": tpl}, headers=h)
    assert made.status_code == 201, made.text
    assert SECRET_BODY not in made.text
    r = client.patch("%s/%d" % (ENTRIES, _id(made)), json={"rating": 0}, headers=h)
    assert r.status_code == 200, r.text
    assert SECRET_BODY not in r.text


# ------------------------------------------------------------------------------ what a key is approved for is not a package's approval
def _key_with_write(client, reach):
    app = _next("approved-on-its-key")
    r = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "a key", "permissions": ["api:entries.write"]}, headers=reach.cast.keeper["h"])
    assert r.status_code == 201, r.text
    return app, {"id": r.json()["id"], "key": r.json()["key"], "h": {"Authorization": r.json()["key"]}}


def test_a_keys_permission_does_not_let_a_package_nobody_approved_be_wanted(client, world, reach):
    app, _ = _key_with_write(client, reach)
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.write",))
    r = want(client, world, app, pkg)
    assert r.status_code == 409, r.text
    assert "api:entries.write" in r.json()["message"]


def test_an_update_gaining_what_the_key_was_approved_for_still_needs_approval(client, world, reach):
    app, _ = _key_with_write(client, reach)
    first = uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    assert approve(client, world, first).status_code == 200
    assert want(client, world, app, first).status_code == 200
    gains = uploaded(client, world, app, "2.0.0", ("api:entries.read", "api:entries.write"))
    r = want(client, world, app, gains)
    assert r.status_code == 409, r.text


def test_naming_nobody_a_keys_permission_gives_nothing_even_with_a_package_wanted(client, world, pool, reach):
    """On the record, the application holds what its package's approval says, and nobody approved this."""
    app, key = _key_with_write(client, reach)
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.write",))
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.wanted (app, package_id, requested_by) VALUES (:a, :p, :u)", a=app, p=pkg["id"], u=world.users["sys"])
    title = _next("Naming nobody")
    r = client.post(ENTRIES, json={"title": title}, headers=key["h"])
    assert r.status_code == 403, r.text
    assert _how_many(pool, title) == 0


def test_a_package_only_uploaded_leaves_a_key_as_it_was(client, world, reach):
    app, key = _key_with_write(client, reach)
    h = reach.acting(key, "alice")
    assert client.post(ENTRIES, json={"title": _next("Before the upload")}, headers=h).status_code == 201
    uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    r = client.post(ENTRIES, json={"title": _next("After the upload")}, headers=h)
    assert r.status_code == 201, r.text


def test_the_record_shows_a_keys_permission_as_nobodys_approval(client, world, reach):
    app, _ = _key_with_write(client, reach)
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    assert wanted_row(client, world.h("sys"), app)["approved_permissions"] == ["api:entries.read"]


# ------------------------------------------------------------------------------ a template's links stay in the team
def test_a_new_record_takes_no_link_to_another_team_from_its_template(client, pool, reach):
    tpl = reach.record(_next("Team A's linked template"), "alice", TEMPLATES, 30, 30)
    in_a, in_b = reach.record(_next("A's item"), "alice", ITEMS, 40, 40), reach.record(_next("B's item"), "bea", ITEMS, 10, 10)
    kind = _kind_of_template(pool, tpl)
    _link(pool, kind, tpl, ITEM, in_a)
    _link(pool, kind, tpl, ITEM, in_b)
    site = client.post(ENTRIES, json={"template": tpl}, headers=reach.acting(reach.site_key, "dana"))
    assert site.status_code == 201, site.text
    assert _link_teams(pool, _id(site)) == {reach.cast.a, reach.cast.b}                  # the site-scope key answers as the person
    r = client.post(ENTRIES, json={"template": tpl}, headers=reach.acting(reach.team_key, "dana"))
    assert r.status_code == 201, r.text
    assert _link_teams(pool, _id(r)) == {reach.cast.a}


# ------------------------------------------------------------------------------ what an acting create takes
CLOSED_FIELDS = (("read-permission", {"canread": {"base": 30}}), ("booking-permission", {"canbook": {"base": 30}}),
                 ("read-target", {"canread_target": {"base": 30}}), ("write-target", {"canwrite_target": {"base": 30}}),
                 ("tags", {"tags": ["A tag"]}), ("custom-id", {"custom_id": 4242}), ("content-type", {"content_type": 2}),
                 ("hidden-text", {"hide_main_text": True}), ("color", {"color": "112233"}), ("ordering", {"ordering": 3}),
                 ("available", {"available": False}), ("booking-field", {"is_bookable": True}), ("no-such-field", {"added_later": 1}),
                 ("an-action", {"action": "lock"}), ("another-case", {"Title": "x"}))
CLOSED_IDS = tuple(c[0] for c in CLOSED_FIELDS)


def _refused_create(client, pool, h, body):
    """Refused, nothing changed, and made by nothing."""
    title, top = _next("Must not exist"), _top(pool)
    r = client.post(ENTRIES, json=dict({"title": title}, **body), headers=h)
    assert r.status_code == 403, r.text
    assert _top(pool) == top
    assert _how_many(pool, title) == 0


@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("name, body", CLOSED_FIELDS, ids=CLOSED_IDS)
def test_an_acting_create_takes_only_the_fields_it_was_given(client, pool, reach, key, name, body):
    _refused_create(client, pool, reach.acting(getattr(reach, key), "admin"), body)


def test_every_refused_create_is_one_identical_answer(client, pool, reach):
    h = reach.acting(reach.team_key, "admin")
    bodies = [dict(body, title="Refused") for _, body in CLOSED_FIELDS]
    bodies += [{"title": "Refused", "canread": {"base": 30}, "template": NO_SUCH_ID}, {"title": "Refused", "canwrite": {"base": 50}},
               {"title": "Refused", "canwrite": {"base": 30, "teams": [reach.cast.b]}}]
    answers = {_fingerprint(client.post(ENTRIES, json=body, headers=h)) for body in bodies}
    assert len(answers) == 1, answers
    assert answers.pop()[0] == 403


def _outside(reach, world):
    return (("another-team", {"teams": [reach.cast.b]}), ("a-team-that-does-not-exist", {"teams": [NO_SUCH_TEAM]}),
            ("a-person-of-another-team", {"users": [world.users["bea"]]}), ("a-person-who-does-not-exist", {"users": [NO_SUCH_ID]}),
            ("a-group-of-another-team", {"teamgroups": [reach.group(reach.cast.b, world.users["bea"])]}),
            ("a-group-that-does-not-exist", {"teamgroups": [NO_SUCH_ID]}))


def test_a_team_scope_create_cannot_name_anyone_outside_the_team(client, pool, world, reach):
    h = reach.acting(reach.team_key, "alice")
    for name, lists in _outside(reach, world):
        _refused_create(client, pool, h, {"canwrite": dict({"base": 30}, **lists)})


@pytest.mark.parametrize("key", ("team_key", "site_key"))
@pytest.mark.parametrize("canwrite", ({"base": 40}, {"base": 50}, {"base": "50"}, '{"base": 50}'), ids=("everyone", "link", "as-text", "as-json"))
def test_no_acting_create_sets_a_base_above_a_team(client, pool, reach, key, canwrite):
    _refused_create(client, pool, reach.acting(getattr(reach, key), "alice"), {"canwrite": canwrite})


def _module_creates(reach, world):
    """What each module sends, and what it may send: one list so the refusals above cannot grow over them."""
    tpl = reach.record(_next("A module's template"), "alice", TEMPLATES, 30, 30)
    return ({}, {"title": _next("Titled")}, {"template": tpl}, {"title": _next("A companion"), "canwrite": {"base": 30}},
            {"title": _next("All of it"), "date": "2026-11-01", "body": "<p>Hello</p>", "rating": 1, "metadata": {"a": 1}},
            {"title": _next("In the team"), "canwrite": {"base": 30, "teams": [reach.cast.a], "users": [world.users["bob"]],
                                                         "teamgroups": [reach.group(reach.cast.a, world.users["bob"])]}},
            {"title": _next("Named team"), "team": reach.cast.a})


@pytest.mark.parametrize("key", ("team_key", "site_key"))
def test_what_a_module_creates_still_works(client, world, reach, key):
    h = reach.acting(getattr(reach, key), "alice")
    for body in _module_creates(reach, world):
        r = client.post(ENTRIES, json=body, headers=h)
        assert r.status_code == 201, (body, r.text)


def test_a_site_scope_key_may_still_list_another_team(client, reach):
    r = client.post(ENTRIES, json={"title": _next("Shared"), "canwrite": {"base": 30, "teams": [reach.cast.b]}}, headers=reach.acting(reach.site_key, "dana"))
    assert r.status_code == 201, r.text


def test_a_persons_own_create_is_unchanged(reach):
    for _, body in CLOSED_FIELDS[:3] + CLOSED_FIELDS[5:6]:
        assert reach.cast.by_session("alice", "POST", ENTRIES, json=dict({"title": _next("By session")}, **body)).status_code != 403


# ------------------------------------------------------------------------------ a request stays among the team's people
def _ask(client, h, eid, who):
    return client.post("%s/%d/request_actions" % (ENTRIES, eid), json={"target_userid": who, "target_action": 20}, headers=h)


def _notifications(pool):
    with pool.tx() as tx:
        return tx.val("SELECT count(*) FROM oap.notifications")


@pytest.mark.parametrize("base", (30, 40), ids=("they-cannot-read-it", "they-can-read-it"))
def test_someone_outside_the_team_answers_as_someone_who_does_not_exist(client, pool, world, reach, base):
    eid = reach.record(_next("A's record"), "alice", ENTRIES, base, base)
    h = reach.acting(reach.team_key, "alice")
    top, notes = _top(pool), _notifications(pool)
    r = _ask(client, h, eid, world.users["bea"])
    assert _fingerprint(r) == _fingerprint(_ask(client, h, eid, NO_SUCH_ID)), r.text
    assert _top(pool) == top
    assert _notifications(pool) == notes


def test_someone_in_the_team_still_gets_their_own_answers(client, world, reach):
    h = reach.acting(reach.team_key, "alice")
    assert _ask(client, h, reach.record(_next("Open"), "alice", ENTRIES, 30, 30), world.users["bob"]).status_code == 201
    closed = _ask(client, h, reach.record(_next("Closed"), "alice", ENTRIES, 10, 10), world.users["bob"])
    assert (closed.status_code, closed.json()["message"]) == (400, "That person cannot read this entry, so they cannot be asked to act on it.")


def test_a_site_scope_key_may_still_ask_someone_elsewhere(client, world, reach):
    eid = reach.record(_next("Open to everyone"), "alice", ENTRIES, 40, 40)
    assert _ask(client, reach.acting(reach.site_key, "alice"), eid, world.users["bea"]).status_code == 201


# ------------------------------------------------------------------------------ one place decides
def _acting_principal(tx, reach, uid):
    return P.load(tx, uid, reach.cast.a, api_key_id=reach.site_key["id"], via="apikey", acting=True,
                  limit={"role": "application", "app": "in-this-test", "act_for_scope": "site"})


@pytest.mark.parametrize("body", ({"canread": {"base": 50}}, {"action": "lock"}), ids=("a-field", "an-action"))
def test_the_function_that_changes_a_record_holds_the_list_itself(pool, world, reach, body):
    """So a route opened later that calls it cannot forget."""
    eid = reach.record(_next("Mine"), "alice", ENTRIES, 30, 30)
    with pytest.raises(errors.OAPError) as refused:
        with pool.tx() as tx:
            p = _acting_principal(tx, reach, world.users["alice"])
            S.patch(tx, p, audit.actor_for(p, str(uuid.uuid4())), K.get("experiments"), eid, body, "http://nowhere.invalid")
    assert refused.value.status == 403


def test_the_function_that_makes_a_record_holds_the_list_itself(pool, world, reach):
    title = _next("Must not exist")
    with pytest.raises(errors.OAPError) as refused:
        with pool.tx() as tx:
            p = _acting_principal(tx, reach, world.users["alice"])
            S.create(tx, p, audit.actor_for(p, str(uuid.uuid4())), K.get("experiments"), {"title": title, "canread": {"base": 50}})
    assert refused.value.status == 403
    assert _how_many(pool, title) == 0


# ------------------------------------------------------------------------------ the team reads: each guard on its own
def _team_key(pool, cfg, reach):
    return _scoped(pool, _application_key(pool, cfg, reach.cast.a, _next("team-reader"), ("api:teams.read",)), "team")


def _hidden_team(pool):
    with pool.tx() as tx:
        return tx.val("INSERT INTO oap.teams (name, visible) VALUES (:n, false) RETURNING id", n=_next("Hidden team"))


def test_a_team_scope_key_is_refused_another_team_by_the_permission_rule(client, cfg, pool, reach):
    """The membership rule behind it would also say no, in other words, and would hide this rule being removed."""
    key, b = _team_key(pool, cfg, reach), reach.cast.b
    for url in ("/api/v2/teams/%d", "/api/v2/teams/%d/experiments_status", "/api/v2/teams/%d/teamgroups"):
        r = client.get(url % b, headers=key["h"])
        assert (r.status_code, r.json()["message"]) == (403, APPROVED_MESSAGE), url
        assert _fingerprint(r) == _fingerprint(client.get(url % NO_SUCH_TEAM, headers=key["h"]))


def test_a_team_scope_key_lists_teams_as_a_person_does(client, cfg, pool, reach):
    """Its own team's reads are open to it. Every team's full row is not, and neither is a hidden team."""
    key, hidden = _team_key(pool, cfg, reach), _hidden_team(pool)
    rows = client.get("/api/v2/teams", headers=key["h"]).json()
    assert hidden not in [r["id"] for r in rows]
    assert all(set(r) == {"id", "name", "visible"} for r in rows)


@pytest.mark.parametrize("scope", (None, "site"), ids=("no-scope", "site"))
def test_a_job_lists_every_team_in_full(client, cfg, pool, reach, scope):
    key, hidden = _application_key(pool, cfg, reach.cast.a, _next("job"), ("api:teams.read",)), _hidden_team(pool)
    if scope:
        _scoped(pool, key, scope)
    rows = {r["id"]: r for r in client.get("/api/v2/teams", headers=key["h"]).json()}
    assert hidden in rows
    assert {"orgid", "force_exp_tpl", "users_canwrite_experiments"} <= set(rows[reach.cast.b])


# ------------------------------------------------------------------------------ a sealed key: the platform's half
def _host_key(client, world):
    return {"Authorization": client.post(HOST_KEYS, json={"name": "this file's Host"}, headers=world.h("sys")).json()["key"]}


def _remade(client, pool, world, reach):
    """An application whose first key has gone out, with a second one sealed for the Host."""
    app = _next("sealed")
    pkg = uploaded(client, world, app, "1.0.0", ("api:entries.read",))
    assert approve(client, world, pkg).status_code == 200
    assert want(client, world, app, pkg).status_code == 200
    host_h = _host_key(client, world)
    first = wanted_row(client, host_h, app)
    assert report(client, host_h["Authorization"], app, pkg, app_key_ref=first.get("app_key_ref")).status_code == 201
    with pool.tx() as tx:
        tx.run("UPDATE oap.wanted SET app_key_sealed = NULL WHERE app = :a", a=app)
    _revoke(pool, _key_row(pool, app)["api_key_id"])
    made = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "the second"}, headers=reach.cast.keeper["h"])
    assert made.status_code == 201, made.text
    return app, pkg, host_h, made.json()


def test_a_report_of_an_older_key_leaves_the_new_one_sealed(client, pool, world, reach):
    app, pkg, host_h, second = _remade(client, pool, world, reach)
    older = wanted_row(client, host_h, app)["app_key_ref"]
    _revoke(pool, second["id"])
    third = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "the third"}, headers=reach.cast.keeper["h"]).json()
    assert report(client, host_h["Authorization"], app, pkg, action="update", step="key", app_key_ref=older).status_code == 201
    row = wanted_row(client, host_h, app)
    assert row.get("app_key") == third["key"]
    assert row["app_key_ref"] != older


@pytest.mark.parametrize("step", ("open", "key"))
def test_a_report_that_names_no_key_leaves_it_sealed(client, pool, world, reach, step):
    app, pkg, host_h, second = _remade(client, pool, world, reach)
    assert report(client, host_h["Authorization"], app, pkg, action="update", step=step).status_code == 201
    assert wanted_row(client, host_h, app).get("app_key") == second["key"]


def test_a_report_of_that_key_clears_it(client, pool, world, reach):
    app, pkg, host_h, _ = _remade(client, pool, world, reach)
    ref = wanted_row(client, host_h, app)["app_key_ref"]
    assert report(client, host_h["Authorization"], app, pkg, action="update", step="key", app_key_ref=ref).status_code == 201
    row = wanted_row(client, host_h, app)
    assert "app_key" not in row and "app_key_ref" not in row


def test_a_failed_report_of_that_key_leaves_it_sealed(client, pool, world, reach):
    app, pkg, host_h, second = _remade(client, pool, world, reach)
    ref = wanted_row(client, host_h, app)["app_key_ref"]
    assert report(client, host_h["Authorization"], app, pkg, action="update", result="failed", step="key", app_key_ref=ref).status_code == 201
    assert wanted_row(client, host_h, app).get("app_key") == second["key"]


def test_the_reference_gives_the_key_away_to_nobody(client, pool, world, reach):
    app, _, host_h, second = _remade(client, pool, world, reach)
    row = wanted_row(client, host_h, app)
    assert row["app_key_ref"] and second["key"] not in row["app_key_ref"]
    assert "app_key_ref" not in wanted_row(client, world.h("sys"), app)                  # only the read that carries the key


# ------------------------------------------------------------------------------ a sealed key: the Host's half
def _service_env(h, version=VERSION):
    return h.path("etc/oap-apps/%s.env" % h.instance(APP, version))


def _results(h):
    return [r["result"] for r in h.state["pending"]]


def test_the_host_names_the_key_it_took(host):  # noqa: F811
    host.write_secret(_service_env(host), OLD)
    host.consider(_row(app_key=NEW, app_key_ref="this-sealing"))
    assert [(r["result"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", "this-sealing")]


def test_a_host_already_holding_the_key_names_it_too(host):  # noqa: F811
    """This is how a first key clears: the install wrote it, and the next look says so."""
    host.write_secret(host.path("etc/oap-apps/%s/app.env" % APP), "OAP_API_KEY=%s\n" % NEW)
    host.write_secret(_service_env(host), "OAP_API_KEY=%s\n" % NEW)
    host.consider(_row(app_key=NEW, app_key_ref="this-sealing"))
    assert _restarts(host) == []
    assert [(r["result"], r.get("app_key_ref")) for r in host.state["pending"]] == [("ok", "this-sealing")]


def test_a_new_key_reaches_a_running_version_the_record_does_not_name(host):  # noqa: F811
    """After a rollback, or an update that was refused, the record goes on naming a version that is not running."""
    row = _row(sha256=OTHER_SHA, version=OTHER_VERSION)
    host.state["settled"][APP] = host.fingerprint(row)
    host.write_secret(_service_env(host), OLD + "OAP_APP=sample-app\n")
    host.consider(dict(row, app_key=NEW))
    assert _env(host) == "OAP_API_KEY=%s\n" % NEW
    with open(_service_env(host), encoding="utf-8") as fh:
        assert fh.read() == "OAP_API_KEY=%s\nOAP_APP=sample-app\n" % NEW
    assert len(_restarts(host)) == 1
    done = host.state["pending"]
    assert [(r["result"], r["version"], r["sha256"]) for r in done] == [("ok", VERSION, SHA)]


def test_a_service_with_no_env_file_is_not_reported_as_holding_its_key(host):  # noqa: F811
    assert not os.path.exists(_service_env(host))
    host.consider(_row(app_key=NEW))
    assert _results(host) == ["failed"]
    assert _env(host) == OLD                                                             # so the next look tries again


def test_a_file_the_host_cannot_write_is_reported_once_and_tried_again(host):  # noqa: F811
    host.write_secret(_service_env(host), OLD)
    real = host.write_secret

    def refused(path, text):
        raise PermissionError(13, "Permission denied", path)
    host.write_secret = refused
    host.consider(_row(app_key=NEW))
    assert _results(host) == ["failed"]
    host.consider(_row(app_key=NEW))
    assert _results(host) == ["failed"]
    host.write_secret = real
    host.consider(_row(app_key=NEW))
    assert _results(host) == ["failed", "ok"]
    assert _env(host) == "OAP_API_KEY=%s\n" % NEW
