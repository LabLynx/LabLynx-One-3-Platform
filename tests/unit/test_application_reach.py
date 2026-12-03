# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths keep the earlier product's names
"""What an application may ask of the API beyond records. Written before the code, as its contract (Charter 17.5).

Today a permission reaches only the two record kinds, a job's team reads and the ticket route. What these add, for whoever
builds it. Each is a line to change here, with the reason, if the build decides otherwise.

  A PERMISSION NAMES A ROUTE, not only a record kind. The table is ROUTES below. A permission is api:<kind>.read or
  api:<kind>.write. api:query.read covers POST /api/v2/oap/query, which is a read whatever its verb. api:mail.write and
  api:team_purge.write stand in for the site administrator those two routes otherwise need, for that key and those routes
  alone; purging still needs allow_purge and the team's name typed as confirm.

  UPLOADS ARE A KIND OF THEIR OWN. Today api:entries.read reaches /api/v2/experiments/<id>/uploads, because the check looks
  at the first path segment only. Here it does not: that route needs api:uploads.read.

  THE ROUTES THAT RUN THE PACKAGE SYSTEM CANNOT BE NAMED: packages, approvals, the wanted record, reports, keys. A key that
  could reach those could approve itself. So "any published route" stops there.

  A MANIFEST MAY CARRY "key": {"site_wide": true, "act_for": "team" or "site"}. Either part may be left out, and so may the
  key. New manifest keys are optional, so a package sealed before them stays sealed and its meaning does not change.

  WHAT A PACKAGE ASKS BEYOND ITS PERMISSIONS IS ONE LIST, oap.packages.manifest.asks(m), and oap_host.package.asks(m) says the
  same. It is sorted strings: key:site-wide, key:act-for:team, key:act-for:site, and the kinds other test files add. Package
  rows gain "asks". POST .../approve takes {"permissions": [...], "asks": [...]} and each must be exactly what the package
  asks; "asks" may be left out when it would be empty. PUT /wanted answers 409, naming each, for what nobody approved. Wanted
  rows gain "approved_asks", and the Host refuses a sealed manifest that asks for anything outside it.

  WHAT THE BUILD DECIDED, line by line (each is a question for whoever approves the next version):
    * A KEY ALONE AND THE PERMISSIONS THAT ALREADY MEANT "FOR A PERSON". api:users.read, api:users.write and api:teams.write
      count for a person, and test_v17_review_findings.py holds that a key naming nobody reaches nothing with them.
      So a key alone reaches the users routes and the team's creation only when its package also asks for a site-wide key.
      The kinds with no meaning for a person (events, uploads, query, changes, session, mail, team purge) open their routes
      for a key alone. Those tests here ask for a site-wide key.
    * THERE IS NO api:uploads.write: adding an upload keeps its kind's write permission. Its row stays in
      ROUTES as a name that opens nothing.
    * READING UPLOADS NEEDS api:uploads.read AND THE READ PERMISSION OF THE RECORD'S KIND, so that row's key holds both.
    * A PURGE NAMES AT LEAST ONE KIND, as it always has: kinds [] answers 400 before anything is removed.
    * A SITE-WIDE KEY ALONE READS RECORDS AS A TEAM ADMIN OF EVERY TEAM WOULD: a base of 20 or above. Without one, a key alone
      reads no record, as before.

  ACT-FOR AND A SITE-WIDE KEY COME FROM THE APPROVED PACKAGE. An update that gains one has it on the live key after the new
  approval, with the key's text unchanged, and an update that drops one loses it. PUT /wanted {"scope"} naming a scope the
  package did not ask for is refused. test_a_wanted_request_makes_the_key_with_the_scope_it_names, in
  test_acting_team_and_actions.py, uses a package that asks for nothing, and has to ask for it once this is built.

Scratch database and a temporary folder only. Nothing here reaches a live installation.
"""
import pytest

from oap.packages import limits
from oap.packages import manifest as M

from host_stand_in import Server
from oap_host import package as host_package
from oap_host.package import Refused
from test_packages_api import PACKAGES, WANTED, host_key, package, upload, uploaded, wanted_row  # noqa: F401  (host_key is a fixture)

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
ROUTES = {"api:users.read": ("GET", "/api/v2/users", None), "api:users.write": ("POST", "/api/v2/users", {"email": "new@example.com"}),
          "api:teams.read": ("GET", "/api/v2/teams", None), "api:teams.write": ("POST", "/api/v2/teams", {"name": "A team"}),
          "api:events.read": ("GET", "/api/v2/events", None), "api:events.write": ("POST", "/api/v2/events/1", {}),
          "api:uploads.read": ("GET", "/api/v2/experiments/1/uploads", None), "api:uploads.write": ("POST", "/api/v2/experiments/1/uploads", None),
          "api:query.read": ("POST", "/api/v2/oap/query", {}), "api:changes.read": ("GET", "/api/v2/oap/changes", None),
          "api:session.read": ("GET", "/api/v2/oap/session", None),
          "api:mail.write": ("POST", "/api/v2/oap/mail", {"to": "someone@example.com", "subject": "Hello", "text": "Hello"}),
          "api:team_purge.write": ("POST", "/api/v2/oap/teams/1/purge", {})}
NO_SUCH_PERMISSION = ("api:uploads.write",)
FOR_A_PERSON = ("api:users.read", "api:users.write", "api:teams.write")
BESIDE = {"api:uploads.read": ("api:entries.read",)}
RUNS_THE_SYSTEM = (("POST", PACKAGES), ("POST", PACKAGES + "/1/approve"), ("GET", WANTED), ("PUT", WANTED + "/some-app"), ("DELETE", WANTED + "/some-app"),
                   ("POST", "/api/v2/oap/reports"), ("POST", "/api/v2/oap/host/keys"), ("POST", "/api/v2/oap/application-keys"), ("GET", "/api/v2/oap/apikeys"))
_serial = iter(range(1, 100000))


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


def approve_all(client, world, pkg):
    r = client.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"], "asks": pkg.get("asks", [])}, headers=world.h("sys"))
    assert r.status_code == 200, r.text


def put_wanted(client, world, app, pkg, **more):
    return client.put("%s/%s" % (WANTED, app), json=dict({"package_id": pkg["id"]}, **more), headers=world.h("sys"))


def key_for(client, world, host_key, app, permissions=(), version="1.0.0", **keys):  # noqa: F811
    pkg = uploaded(client, world, app, version, tuple(permissions), extra=keys)
    approve_all(client, world, pkg)
    r = put_wanted(client, world, app, pkg)
    assert r.status_code == 200, r.text
    return wanted_row(client, {"Authorization": host_key}, app)["app_key"]


def call(client, key, method, path, body=None):
    return client.request(method, path, json=body, headers={"Authorization": key})


def _as_name(permission):
    return permission.replace(":", "-").replace(".", "-").replace("_", "-")


@pytest.mark.parametrize("permission", [p for p in ROUTES if p not in NO_SUCH_PERMISSION])
def test_a_permission_passes_on_its_own_route(client, world, host_key, permission):  # noqa: F811
    keys = {"key": {"site_wide": True}} if permission in FOR_A_PERSON else {}
    key = key_for(client, world, host_key, _next(_as_name(permission)), (permission,) + BESIDE.get(permission, ()), **keys)
    method, path, body = ROUTES[permission]
    assert limits.NOT_APPROVED not in call(client, key, method, path, body).text


@pytest.mark.parametrize("permission", FOR_A_PERSON)
def test_a_permission_for_a_person_opens_nothing_to_a_key_alone_that_is_not_site_wide(client, world, host_key, permission):  # noqa: F811
    key = key_for(client, world, host_key, _next(_as_name(permission)), (permission,))
    method, path, body = ROUTES[permission]
    r = call(client, key, method, path, body)
    assert r.status_code == 403 and limits.NOT_APPROVED in r.text


def test_there_is_no_permission_that_adds_an_upload(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("uploads-write"), ("api:uploads.write",))
    method, path, body = ROUTES["api:uploads.write"]
    r = call(client, key, method, path, body)
    assert r.status_code == 403 and limits.NOT_APPROVED in r.text


def test_uploads_need_the_records_read_as_well(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("uploads-only"), ("api:uploads.read",))
    method, path, body = ROUTES["api:uploads.read"]
    r = call(client, key, method, path, body)
    assert r.status_code == 403 and limits.NOT_APPROVED in r.text


@pytest.mark.parametrize("permission", list(ROUTES))
def test_a_permission_is_refused_on_every_neighbor(client, world, host_key, permission):  # noqa: F811
    """The control for the test above. It holds today only because nothing is open yet, and has to stay true when it is."""
    key = key_for(client, world, host_key, _next(_as_name(permission)), (permission,))
    for other, (method, path, body) in ROUTES.items():
        if other != permission:
            r = call(client, key, method, path, body)
            assert r.status_code == 403 and limits.NOT_APPROVED in r.text, "%s reached %s %s: %s" % (permission, method, path, r.text)


def test_a_permission_on_records_no_longer_covers_their_uploads(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("entries-only"), ("api:entries.read",))
    r = call(client, key, "GET", "/api/v2/experiments/1/uploads")
    assert r.status_code == 403 and limits.NOT_APPROVED in r.text


def test_an_application_with_the_permission_reads_every_user(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("people"), ("api:users.read",), key={"site_wide": True})
    r = call(client, key, "GET", "/api/v2/users")
    assert r.status_code == 200 and "alice@example.com" in r.text


def test_an_application_with_the_permission_sends_mail(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("mailer"), ("api:mail.write",))
    method, path, body = ROUTES["api:mail.write"]
    assert call(client, key, method, path, body).status_code == 202


def _spare_team(pool, name):
    with pool.tx() as tx:
        return tx.val("INSERT INTO oap.teams (name) VALUES (:n) RETURNING id", n=name)


def _allow_purge(pool, value):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('allow_purge', :v) ON CONFLICT (name) DO UPDATE SET value = :v", v=value)


def test_an_application_with_the_permission_purges_a_team_while_the_site_allows_it(client, pool, world, host_key):  # noqa: F811
    name = _next("Spare team")
    team = _spare_team(pool, name)
    key = key_for(client, world, host_key, _next("purger"), ("api:team_purge.write",))
    _allow_purge(pool, "1")
    try:
        r = call(client, key, "POST", "/api/v2/oap/teams/%d/purge" % team, {"confirm": name, "kinds": ["entries"]})
    finally:
        _allow_purge(pool, "0")
    assert r.status_code == 200, r.text


def test_the_site_setting_still_stops_a_purge(client, pool, world, host_key):  # noqa: F811
    name = _next("Kept team")
    team = _spare_team(pool, name)
    key = key_for(client, world, host_key, _next("stopped"), ("api:team_purge.write",))
    _allow_purge(pool, "0")
    r = call(client, key, "POST", "/api/v2/oap/teams/%d/purge" % team, {"confirm": name, "kinds": []})
    assert r.status_code == 403 and "allow_purge" in r.text


@pytest.mark.parametrize("route", RUNS_THE_SYSTEM, ids=lambda r: "%s-%s" % r)
def test_no_permission_reaches_what_runs_the_package_system(client, world, host_key, route):  # noqa: F811
    wide = sorted(ROUTES) + ["api:packages.write", "api:packages.read", "api:wanted.write", "api:wanted.read", "api:reports.write", "api:keys.write", "api:apikeys.read"]
    key = key_for(client, world, host_key, _next("wide"), wide)
    method, path = route
    assert call(client, key, method, path, {}).status_code == 403


# ----------------------------------------------------------------------------------- what a package asks, on one list

ASKS = {"key": {"site_wide": True, "act_for": "site"}}
THOSE_ASKS = ["key:act-for:site", "key:site-wide"]


def test_the_platform_and_the_host_read_a_manifest_the_same_way():
    manifest = dict(ASKS, permissions=["api:entries.read"])
    assert M.asks(manifest) == host_package.asks(manifest) == THOSE_ASKS


def test_a_package_that_asks_for_nothing_more_asks_for_an_empty_list():
    assert M.asks({"permissions": ["api:entries.read"]}) == host_package.asks({"permissions": ["api:entries.read"]}) == []


@pytest.mark.parametrize("key", [{"site_wide": "yes"}, {"act_for": "everyone"}, {"act_for": None}, {"run_as": "root"}, "site", ["site"]], ids=range(6))
def test_a_key_the_format_does_not_know_is_refused_with_its_own_reason(client, world, key):
    r = upload(client, world, package(_next("odd-key"), extra={"key": key}))
    assert r.status_code == 422 and "the manifest key key is not allowed" not in r.text


@pytest.mark.parametrize("key", [{"run_as": "root"}, "site"], ids=range(2))
def test_the_host_finds_that_key_beyond_api_access(key):
    assert host_package.beyond_api({"permissions": [], "key": key})


def test_the_row_shows_what_the_package_asks(client, world):
    pkg = uploaded(client, world, _next("shown"), extra=ASKS)
    assert pkg["asks"] == THOSE_ASKS


def test_approving_must_name_those_too(client, world):
    pkg = uploaded(client, world, _next("named"), extra=ASKS)
    r = client.post("%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"]}, headers=world.h("sys"))
    assert r.status_code == 422 and "key:site-wide" in r.text


def test_what_nobody_approved_cannot_be_wanted(client, world):
    app = _next("unapproved")
    pkg = uploaded(client, world, app, extra=ASKS)
    r = put_wanted(client, world, app, pkg)
    assert r.status_code == 409 and "key:site-wide" in r.text


def test_the_record_tells_the_host_what_was_approved(client, world, host_key):  # noqa: F811
    app = _next("told")
    key_for(client, world, host_key, app, **ASKS)
    assert wanted_row(client, {"Authorization": host_key}, app)["approved_asks"] == THOSE_ASKS


def test_the_host_refuses_a_sealed_manifest_that_asks_for_more_than_was_approved(tmp_path):
    server = Server(tmp_path)
    h = server.install(server.seal(key={"site_wide": True}), approved_asks=[])
    assert [(r["result"], "key:site-wide" in r["reason"]) for r in h.state["pending"]] == [("refused", True)]
    assert not server.running


def test_the_host_runs_what_was_approved(tmp_path):
    server = Server(tmp_path)
    h = server.install(server.seal(key={"site_wide": True}), approved_asks=["key:site-wide"])
    assert [r["result"] for r in h.state["pending"]] == ["ok"]


def test_the_host_still_refuses_a_permission_nobody_approved(tmp_path):
    server = Server(tmp_path)
    package_here = server.seal(permissions=["api:users.read"])
    with pytest.raises(Refused):
        server.host().permissions(server.entry(package_here, approved_permissions=[]), package_here.manifest)


# ----------------------------------------------------------------------------------- a key that reaches past one team

def _private_record(client, world):
    r = client.post("/api/v2/experiments", json={"title": "Team B's own"}, headers=world.h("bea"))
    assert r.status_code == 201, r.text
    record = int(r.headers["location"].rstrip("/").split("/")[-1])
    r = client.patch("/api/v2/experiments/%d" % record, json={"canread": '{"base": 20, "teams": [], "teamgroups": [], "users": []}'}, headers=world.h("bea"))
    assert r.status_code == 200, r.text
    return record


def test_a_key_with_no_site_wide_reach_stays_out_of_another_teams_record(client, world, host_key):  # noqa: F811
    record = _private_record(client, world)
    key = key_for(client, world, host_key, _next("team-bound"), ("api:entries.read",))
    assert call(client, key, "GET", "/api/v2/experiments/%d" % record).status_code in (403, 404)


def test_a_site_wide_key_reads_across_teams(client, world, host_key):  # noqa: F811
    record = _private_record(client, world)
    key = key_for(client, world, host_key, _next("site-wide"), ("api:entries.read",), key={"site_wide": True})
    assert call(client, key, "GET", "/api/v2/experiments/%d" % record).status_code == 200


def test_a_site_wide_key_is_bound_by_its_permissions_all_the_same(client, world, host_key):  # noqa: F811
    record = _private_record(client, world)
    key = key_for(client, world, host_key, _next("site-reader"), ("api:entries.read",), key={"site_wide": True})
    r = call(client, key, "PATCH", "/api/v2/experiments/%d" % record, {"title": "Changed"})
    assert r.status_code == 403 and limits.NOT_APPROVED in r.text
    assert call(client, key, "GET", "/api/v2/users").status_code == 403


def test_a_site_wide_key_is_no_site_administrator(client, world, host_key):  # noqa: F811
    key = key_for(client, world, host_key, _next("not-admin"), ("api:entries.read",), key={"site_wide": True})
    assert call(client, key, "GET", "/api/v2/oap/audit").status_code == 403


def test_a_site_wide_key_shows_in_the_audit_log(client, world, host_key):  # noqa: F811
    app = _next("audited")
    key_for(client, world, host_key, app, key={"site_wide": True})
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "apikey.create"}).json()["events"]
    assert [e["detail"].get("site_wide") for e in events if e["detail"].get("app") == app or e.get("new") == "application " + app] == [True]


def _limit(pool, app):
    with pool.tx(readonly=True) as tx:
        return tx.one("SELECT l.act_for_scope FROM oap.key_limits l JOIN oap.api_keys k ON k.id = l.api_key_id WHERE l.app = :a AND k.revoked_at IS NULL", a=app)


@pytest.mark.parametrize("scope", ("team", "site"))
def test_the_key_the_host_hands_over_carries_the_act_for_the_package_asked_for(client, pool, world, host_key, scope):  # noqa: F811
    app = _next("acts")
    key_for(client, world, host_key, app, key={"act_for": scope})
    assert _limit(pool, app)["act_for_scope"] == scope


def test_a_wanted_request_cannot_give_a_scope_the_package_did_not_ask_for(client, pool, world):
    app = _next("no-ask")
    pkg = uploaded(client, world, app)
    approve_all(client, world, pkg)
    assert put_wanted(client, world, app, pkg, scope="site").status_code in (400, 409)
    assert _limit(pool, app) is None


def test_an_update_gaining_reach_stops_for_a_new_approval_and_the_key_gains_nothing(client, world, host_key):  # noqa: F811
    app = _next("gains")
    key = key_for(client, world, host_key, app, ("api:entries.read",))
    record = _private_record(client, world)
    newer = uploaded(client, world, app, "2.0.0", ("api:entries.read",), extra={"key": {"site_wide": True}})
    assert put_wanted(client, world, app, newer).status_code == 409
    assert call(client, key, "GET", "/api/v2/experiments/%d" % record).status_code in (403, 404)
    approve_all(client, world, newer)
    assert put_wanted(client, world, app, newer).status_code == 200
    assert call(client, key, "GET", "/api/v2/experiments/%d" % record).status_code == 200


def test_an_update_dropping_reach_loses_it(client, world, host_key):  # noqa: F811
    app = _next("drops")
    key = key_for(client, world, host_key, app, ("api:entries.read",), key={"site_wide": True})
    record = _private_record(client, world)
    newer = uploaded(client, world, app, "2.0.0", ("api:entries.read",))
    approve_all(client, world, newer)
    assert put_wanted(client, world, app, newer).status_code == 200
    assert call(client, key, "GET", "/api/v2/experiments/%d" % record).status_code in (403, 404)


def test_an_update_dropping_a_permission_loses_it_although_its_approval_stays_on_record(client, world, host_key):  # noqa: F811
    """The application guide says an update that drops a permission loses it. Its approval stays on record for the application,
    so what keeps it from the key is that the package the record now names no longer asks for it."""
    app = _next("drops-permission")
    key = key_for(client, world, host_key, app, ("api:entries.read", "api:session.read"))
    assert call(client, key, "GET", "/api/v2/oap/session").status_code == 200
    newer = uploaded(client, world, app, "2.0.0", ("api:entries.read",))
    assert put_wanted(client, world, app, newer).status_code == 200          # it asks for less, so it needs no approval
    assert call(client, key, "GET", "/api/v2/oap/session").status_code == 403
