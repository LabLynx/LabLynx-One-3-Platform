# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The first sign-in provider through the API: GET /idps answers first_sign_in 1 on the provider a
site administrator named for first sign-ins (binding.first_provider), and PATCH or POST /idps with first_sign_in 1
names it, 0 clears it. It is the same act as `oap sign-in-binding first-provider`: the same setting, the same audit
event (auth.binding, target first-provider). Removing the named provider clears it. Only a site administrator."""
from oap.auth import binding as B


def _idp(tx, name, entity):
    return tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES (:n, :e, true) RETURNING id", n=name, e=entity)


def _events(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT actor_user_id, old_value, new_value FROM oap.audit_events WHERE category = 'auth.binding' "
                      "AND target = 'first-provider' ORDER BY id")


def test_the_screen_and_the_command_name_the_same_provider(client, world, pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=B.FIRST)
        a, b = _idp(tx, "A", "https://a.invalid/m"), _idp(tx, "B", "https://b.invalid/m")
    h = world.h("sys")
    shown = lambda: {p["id"]: p["first_sign_in"] for p in client.get("/api/v2/idps", headers=h).json()}  # noqa: E731
    assert shown()[a] == 0 and shown()[b] == 0
    before = len(_events(pool))

    r = client.patch("/api/v2/idps/%d" % b, json={"first_sign_in": 1}, headers=h)
    assert r.status_code == 200 and r.json()["first_sign_in"] == 1, r.text
    assert shown()[b] == 1 and shown()[a] == 0
    with pool.tx(readonly=True) as tx:
        assert B.first_provider(tx) == b and B.status(tx)["first_provider"] == b
    ev = _events(pool)
    assert len(ev) == before + 1 and ev[-1]["actor_user_id"] == world.users["sys"]

    # 0 on a provider that is not the named one changes nothing; on the named one it clears
    assert client.patch("/api/v2/idps/%d" % a, json={"first_sign_in": 0}, headers=h).status_code == 200
    assert shown()[b] == 1 and len(_events(pool)) == before + 1
    # #103 R94: with two or more enabled, the named one is never cleared (name another instead)
    r = client.patch("/api/v2/idps/%d" % b, json={"first_sign_in": 0}, headers=h)
    assert r.status_code == 400 and shown()[b] == 1
    with pool.tx(readonly=True) as tx:
        assert B.first_provider(tx) == b
    assert len(_events(pool)) == before + 1

    # the command's act shows on the API, and the API's on the command
    with pool.tx() as tx:
        B.set_first_provider(tx, a, world.users["sys"])
    assert shown()[a] == 1

    # a read-back object can be sent again unchanged
    obj = client.get("/api/v2/idps/%d" % a, headers=h).json()
    assert client.patch("/api/v2/idps/%d" % a, json={"name": obj["name"], "first_sign_in": obj["first_sign_in"]},
                        headers=h).status_code == 200
    assert client.patch("/api/v2/idps/%d" % a, json={"first_sign_in": "maybe"}, headers=h).status_code == 400


def test_only_a_site_administrator_names_it_and_removing_it_names_another(client, world, pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=B.FIRST)
        _idp(tx, "A", "https://a2.invalid/m")
    assert client.patch("/api/v2/idps/1", json={"first_sign_in": 1}, headers=world.h("admin")).status_code == 403
    r = client.post("/api/v2/idps", json={"name": "Temp", "entityid": "https://temp.invalid/m", "first_sign_in": 1},
                    headers=world.h("sys"))
    assert r.status_code == 201, r.text
    tid = int(r.headers["location"].rsplit("/", 1)[-1])
    with pool.tx(readonly=True) as tx:
        assert B.first_provider(tx) == tid
    # removing the named one is refused while two or more others are enabled, unless the same request names another
    with pool.tx(readonly=True) as tx:
        others = [i for i in B.enabled_ids(tx) if i != tid]
    assert len(others) >= 2
    assert client.delete("/api/v2/idps/%d" % tid, headers=world.h("sys")).status_code == 400
    with pool.tx(readonly=True) as tx:
        assert B.first_provider(tx) == tid
    assert client.delete("/api/v2/idps/%d?first_sign_in_to=%d" % (tid, others[0]), headers=world.h("sys")).status_code == 204
    with pool.tx(readonly=True) as tx:
        assert B.first_provider(tx) == others[0]
