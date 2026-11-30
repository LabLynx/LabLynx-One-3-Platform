# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - this file proves behavior through the Compatibility API's own paths
"""Found on a proof run: reordering a list as it was read works on migrated data.

A team copied from 2.x carries deleted statuses (state 3) and sees other teams' shared statuses
(is_private 0) in its list, as 2.x shows them. Sending the list exactly as read, in a new order, must
reorder the team's own entries; another team's shared entries and the team's deleted entries are accepted
and left as they are, as 2.x leaves rows of another team when it writes an ordering. Leaving out one
of the team's own live entries is still refused."""


def _ids(rows):
    return [x["id"] for x in rows]


def test_the_list_as_read_reorders_with_shared_and_deleted_entries_present(client, world, pool):
    h = world.h("admin")
    a, b = world.teams["A"], world.teams["B"]
    with pool.tx() as tx:
        shared = [tx.val("INSERT INTO oap.statuses (lookup_group, team_id, title, color, is_private, ordering) "
                         "VALUES (1, :t, :n, '29AEB9', false, :o) RETURNING id", t=b, n="B shared %d" % n, o=n)
                  for n in (1, 2)]
        gone = tx.val("INSERT INTO oap.statuses (lookup_group, team_id, title, color, is_private, state) "
                      "VALUES (1, :t, 'A deleted', '29AEB9', true, 3) RETURNING id", t=a)
    made = []
    for name in ("F1 one", "F1 two", "F1 three"):
        r = client.post("/api/v2/teams/current/experiments_status", json={"name": name, "color": "29AEB9"}, headers=h)
        assert r.status_code == 201, r.text
        made.append(int(r.headers["location"].rsplit("/", 1)[-1]))
    read = client.get("/api/v2/teams/current/experiments_status", headers=h).json()
    assert set(shared) <= set(_ids(read)) and gone not in _ids(read)
    own = [x["id"] for x in read if x["team"] == a]
    want = list(reversed(_ids(read)))
    path = "/api/v2/oap/teams/%d/entries_status/order" % a

    r = client.put(path, json={"ids": want}, headers=h)
    assert r.status_code == 200, r.text
    after = client.get("/api/v2/teams/current/experiments_status", headers=h).json()
    assert _ids(r.json()) == _ids(after)                                 # the answer is the list as a read gives it
    assert [x["id"] for x in after if x["team"] == a] == list(reversed(own))
    assert [x["ordering"] for x in after if x["id"] in shared] == [1, 2]  # another team's entries untouched

    r = client.put(path, json={"ids": want + [gone]}, headers=h)        # the team's own deleted entry: accepted
    assert r.status_code == 200, r.text
    r = client.put(path, json={"ids": [x for x in want if x != made[0]]}, headers=h)
    assert r.status_code == 400                                         # an own live entry left out: refused
    r = client.put(path, json={"ids": want + [want[0]]}, headers=h)
    assert r.status_code == 400                                         # named twice: refused
    r = client.put(path, json={"ids": want + [987654]}, headers=h)
    assert r.status_code == 400                                         # not on the list at all: refused
    r = client.put(path, json={"ids": own}, headers=h)                  # only the team's own: still accepted
    assert r.status_code == 200, r.text
