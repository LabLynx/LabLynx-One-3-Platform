# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R117 (#9 R40): a value copied from a linked record the reader can't open is left out of every record answer,
in the fx-used token too, with every result that depends on it; the saved values never change."""
import json


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def _meta(link_id):
    return {"extra_fields": {
        "Material": {"type": "items", "value": str(link_id)},
        "Force": {"type": "number", "value": "100"},
        "Strength": {"type": "number", "value": "250",
                     "description": "[fx: Material > Minimum tensile strength * 1 -> MPa, 0 dp] "
                                    "[fx-used: Material > Minimum tensile strength = 250 MPa on 2026-08-25]"},
        "Ratio": {"type": "number", "value": "2.5", "description": "[fx: Strength / Force -> x, 1 dp]"},
        "Plain": {"type": "number", "value": "7", "description": "[fx: Force * 2 -> N, 0 dp]"}}}


def _change_as_one_who_can_see(client, world, pool, rid, item, m):
    """A change written by someone who can open the linked item (it is opened to every signed-in person meanwhile), so
    the history holds the copied values; a reader who can't open it never overwrites them (keep_hidden)."""
    with pool.tx() as tx:
        before = tx.val("SELECT canread_base FROM oap.records WHERE kind_id = 2 AND id = :i", i=item)
        tx.run("UPDATE oap.records SET canread_base = 40 WHERE kind_id = 2 AND id = :i", i=item)
    try:
        assert client.patch("/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(m)},
                            headers=world.h("sys")).status_code == 200
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET canread_base = :b WHERE kind_id = 2 AND id = :i", b=before or 30, i=item)


def _experiment(client, world, pool, link_id):
    rid = _id(client.post("/api/v2/experiments", json={"title": "R117 test"}, headers=world.h("sys")))
    with pool.tx() as tx:                    # as the module saved it (a formula is a system administrator's to write)
        # The record is moved into team A by hand, so its owner (the system administrator) must belong to team A: an owner
        # who is not a member of the record's team has no access to it (#103 R36, step 5.12, H-06).
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING",
               u=world.users["sys"], t=world.teams["A"])
        tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb), team_id = :t, canread_base = 30 "
               "WHERE kind_id = 1 AND id = :i", m=json.dumps(_meta(link_id)), t=world.teams["A"], i=rid)
    return rid


def test_a_reader_who_cant_open_the_linked_record_gets_unavailable_everywhere_it_shows(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 material", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))                     # team B, its owner only
    rid = _experiment(client, world, pool, secret)
    for answer in (client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json(),
                   next(r for r in client.get("/api/v2/experiments", params={"full": 1, "limit": 200},
                                              headers=world.h("alice")).json() if r["id"] == rid)):
        meta = json.loads(answer["metadata"])
        f = meta["extra_fields"]
        assert f["Strength"]["value"] is None and f["Strength"]["state"] == "unavailable"
        assert f["Ratio"]["value"] is None and f["Ratio"]["state"] == "unavailable"     # through another result
        assert f["Plain"]["value"] == "7" and "state" not in f["Plain"]                  # no linked value in it
        assert "250 MPa" not in json.dumps(answer.get("metadata_decoded") or meta)
        assert "= unavailable]" in f["Strength"]["description"]
    with pool.tx(readonly=True) as tx:                                     # the saved values never change
        saved = tx.val("SELECT metadata FROM oap.records WHERE kind_id = 1 AND id = :i", i=rid)
    assert saved["extra_fields"]["Strength"]["value"] == "250" and "250 MPa" in saved["extra_fields"]["Strength"]["description"]


def test_a_reader_who_can_open_it_sees_the_values(client, world, pool):
    mine = _id(client.post("/api/v2/items", json={"title": "R117 open material"}, headers=world.h("alice")))
    rid = _experiment(client, world, pool, mine)
    f = json.loads(client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["metadata"])["extra_fields"]
    assert f["Strength"]["value"] == "250" and "250 MPa" in f["Strength"]["description"]


def test_a_linked_record_that_no_longer_exists_is_unavailable(client, world, pool):
    rid = _experiment(client, world, pool, 987654)
    f = json.loads(client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["metadata"])["extra_fields"]
    assert f["Strength"]["state"] == "unavailable" and f["Ratio"]["state"] == "unavailable"


def test_the_history_leaves_the_copied_value_out_too(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 hist", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    rid = _experiment(client, world, pool, secret)
    m = _meta(secret)
    m["extra_fields"]["Strength"]["value"] = "260"
    m["extra_fields"]["Strength"]["description"] = m["extra_fields"]["Strength"]["description"].replace("250", "260")
    _change_as_one_who_can_see(client, world, pool, rid, secret, m)
    for entries in (client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["changelog"],
                    client.get("/api/v2/oap/entries/%d/changelog" % rid, headers=world.h("alice")).json()):
        entries = entries["entries"] if isinstance(entries, dict) else entries
        strength = [e for e in entries if e["target"] == "metadata_Strength"]
        assert strength and all(e["content"] is None and e["state"] == "unavailable" for e in strength)
        assert "260" not in json.dumps(entries) and "250 MPa" not in json.dumps(entries)
    # with a linked record the reader can open, the same history shows the values
    mine = _id(client.post("/api/v2/items", json={"title": "R117 hist open"}, headers=world.h("alice")))
    rid2 = _experiment(client, world, pool, mine)
    m2 = _meta(mine)
    m2["extra_fields"]["Strength"]["value"] = "260"
    _change_as_one_who_can_see(client, world, pool, rid2, mine, m2)
    seen = client.get("/api/v2/experiments/%d" % rid2, headers=world.h("alice")).json()["changelog"]
    assert any(e["target"] == "metadata_Strength" and e["content"] for e in seen)


# ---------------------------------------------------------------------- the structured query (filters, order, totals)
def test_the_structured_query_never_reaches_a_value_the_reader_cant_see(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 query", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    hidden = _experiment(client, world, pool, secret)
    mine = _id(client.post("/api/v2/items", json={"title": "R117 query open"}, headers=world.h("alice")))
    shown = _experiment(client, world, pool, mine)

    def q(body):
        r = client.post("/api/v2/oap/query", json=dict({"from": "entries"}, **body), headers=world.h("alice"))
        assert r.status_code == 200, r.text
        return r.json()["rows"]
    rows = {r[0]: r[1] for r in q({"select": ["id", "meta:Strength"], "where": [{"field": "id", "op": "in",
                                                                                   "value": [hidden, shown]}]})}
    assert rows[hidden] is None and rows[shown] == "250"
    found = [r[0] for r in q({"select": ["id"], "where": [{"field": "meta:Strength", "op": "=", "value": "250"},
                                                          {"field": "id", "op": "in", "value": [hidden, shown]}]})]
    assert found == [shown]                                           # a filter can't find it by the hidden value
    total = q({"select": [], "aggregates": ["count"], "where": [{"field": "meta:Ratio", "op": "=", "value": "2.5"},
                                                                {"field": "id", "op": "in", "value": [hidden, shown]}]})
    assert total[0][-1] == 1                                          # nor can a total count it
    plain = q({"select": ["id", "meta:Plain"], "where": [{"field": "meta:Plain", "op": "=", "value": "7"},
                                                         {"field": "id", "op": "in", "value": [hidden, shown]}]})
    assert sorted(r[0] for r in plain) == sorted([hidden, shown])     # a value that copies nothing stays reachable


# --------------------------------------------------------------------------------------------- the extended search
def test_the_extended_search_never_finds_a_record_by_a_value_the_reader_cant_see(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 ext", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    hidden = _experiment(client, world, pool, secret)
    mine = _id(client.post("/api/v2/items", json={"title": "R117 ext open"}, headers=world.h("alice")))
    shown = _experiment(client, world, pool, mine)
    for rid, item in ((hidden, secret), (shown, mine)):              # values written as the module saves them
        m = _meta(item)
        m["extra_fields"]["Strength"]["value"] = "8642"
        _change_as_one_who_can_see(client, world, pool, rid, item, m)

    def found(expr):
        r = client.get("/api/v2/experiments", params={"extended": expr, "limit": 200}, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        return {x["id"] for x in r.json()} & {hidden, shown}
    assert found('extrafield."Strength":8642') == {shown}
    assert found("8642") == {shown}                                   # a word in search_text, too
    assert found('extrafield."Plain":7') == {hidden, shown}           # a value that copies nothing stays findable
    assert found('"R117 test"') == {hidden, shown}                    # and the visible text finds both

    def found_q(word):                                                # #103 R48: q reaches extra-field values as well
        r = client.get("/api/v2/experiments", params={"q": word, "limit": 200}, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        return {x["id"] for x in r.json()} & {hidden, shown}
    assert found_q("8642") == {shown}                                 # so q never finds a value the reader can't see
    assert found_q("R117 TEST") == {hidden, shown}


def test_where_found_never_says_a_word_is_in_a_field_the_reader_cant_see(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 wf", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    hidden = _experiment(client, world, pool, secret)
    mine = _id(client.post("/api/v2/items", json={"title": "R117 wf open"}, headers=world.h("alice")))
    shown = _experiment(client, world, pool, mine)
    for rid, item in ((hidden, secret), (shown, mine)):
        m = _meta(item)
        m["extra_fields"]["Strength"]["value"] = "9753"
        _change_as_one_who_can_see(client, world, pool, rid, item, m)
    r = client.post("/api/v2/oap/entries/where-found", json={"word": "9753", "teams": [world.teams["A"]]},
                    headers=world.h("alice"))
    assert r.status_code == 200, r.text
    found = {int(k): v for k, v in r.json()["found"].items()}
    assert found.get(shown) == ["a field"] and hidden not in found, found


# ------------------------------------------------------------------------------------- exports and printable copies
def test_exports_and_printable_copies_leave_the_copied_value_out(client, world, pool):
    import io
    import zipfile
    from pypdf import PdfReader
    secret = _id(client.post("/api/v2/items", json={"title": "R117 export", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    rid = _experiment(client, world, pool, secret)
    m = _meta(secret)
    m["extra_fields"]["Strength"]["value"] = "4826"
    m["extra_fields"]["Strength"]["description"] = m["extra_fields"]["Strength"]["description"].replace("250", "4826")
    _change_as_one_who_can_see(client, world, pool, rid, secret, m)
    csv = client.get("/api/v2/experiments/%d" % rid, params={"format": "csv"}, headers=world.h("alice"))
    assert csv.status_code == 200 and "4826" not in csv.text
    pdf = client.get("/api/v2/experiments/%d" % rid, params={"format": "pdf"}, headers=world.h("alice"))
    assert pdf.status_code == 200
    text = "".join(pg.extract_text() or "" for pg in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "4826" not in text and "R117 test" in text
    eln = client.get("/api/v2/experiments/%d" % rid, params={"format": "eln"}, headers=world.h("alice"))
    assert eln.status_code == 200
    with zipfile.ZipFile(io.BytesIO(eln.content)) as z:
        assert not any(b"4826" in z.read(n) for n in z.namelist())


def test_what_a_reader_saves_never_clears_or_overwrites_what_is_hidden_from_them(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 save", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    rid = _experiment(client, world, pool, secret)
    with pool.tx() as tx:              # alice may write it, as a team member
        tx.run("UPDATE oap.records SET canwrite_base = 30 WHERE kind_id = 1 AND id = :i", i=rid)
    seen = json.loads(client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).json()["metadata"])
    seen["extra_fields"]["Force"]["value"] = "120"                  # she changes what she can see, and sends all back
    r = client.patch("/api/v2/experiments/%d" % rid, json={"metadata": json.dumps(seen)}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    with pool.tx(readonly=True) as tx:
        saved = tx.val("SELECT metadata FROM oap.records WHERE kind_id = 1 AND id = :i", i=rid)["extra_fields"]
    assert saved["Force"]["value"] == "120"
    # Strength (its input unchanged) is kept as saved; Ratio, which reads Force, is worked out again in the same save
    # from Strength's saved answer (250 / 120), as #103 R117's recalculation says (tests/unit/test_r117_recalculation.py)
    assert saved["Strength"]["value"] == "250" and saved["Ratio"]["value"] == "2.1" and "state" not in saved["Strength"]
    assert "= 250 MPa on 2026-08-25]" in saved["Strength"]["description"]


def test_a_saved_archive_of_the_record_is_not_given_to_a_reader_it_would_show_hidden_values_to(client, world, pool):
    secret = _id(client.post("/api/v2/items", json={"title": "R117 archive", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    rid = _experiment(client, world, pool, secret)
    mine = _id(client.post("/api/v2/items", json={"title": "R117 archive open"}, headers=world.h("alice")))
    shown = _experiment(client, world, pool, mine)
    ups = {}
    for r in (rid, shown):                    # as signing stores its archive: an immutable file on the record
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET canwrite_base = 30 WHERE kind_id = 1 AND id = :i", i=r)
        up = client.post("/api/v2/experiments/%d/uploads" % r, files={"file": ("archive.pdf", b"%PDF archive 250 MPa")},
                         headers=world.h("alice"))
        assert up.status_code == 201, up.text
        ups[r] = int(up.headers["location"].rsplit("/", 1)[1])
        with pool.tx() as tx:
            tx.run("UPDATE oap.uploads SET immutable = true WHERE id = :i", i=ups[r])
    got = client.get("/api/v2/experiments/%d/uploads/%d" % (rid, ups[rid]), params={"format": "binary"},
                     headers=world.h("alice"))
    assert got.status_code == 403 and "linked record" in got.text
    ok = client.get("/api/v2/experiments/%d/uploads/%d" % (shown, ups[shown]), params={"format": "binary"},
                    headers=world.h("alice"))
    assert ok.status_code == 200 and b"250 MPa" in ok.content


def _entries_since(pool, top):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT category, detail FROM oap.audit_events WHERE id > :t AND category LIKE 'read.%' ORDER BY id", t=top)


def test_a_view_names_the_linked_record_whose_copied_values_it_shows(client, world, pool):
    """#103 R107 (2) with R117: the copied values are disclosed with the record, so its access entry names the linked
    record too; a reader who can't open that record sees none of them, and the entry doesn't name it."""
    mine = _id(client.post("/api/v2/items", json={"title": "R117 named material"}, headers=world.h("alice")))
    rid = _experiment(client, world, pool, mine)
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT max(id) FROM oap.audit_events")
    assert client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice")).status_code == 200
    rows = _entries_since(pool, top)
    assert len(rows) == 1 and rows[0]["detail"]["records"] == [[1, rid], [2, mine]] and rows[0]["detail"]["linked"] == [[2, mine]]
    secret = _id(client.post("/api/v2/items", json={"title": "R117 unnamed material", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    other = _experiment(client, world, pool, secret)
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT max(id) FROM oap.audit_events")
    assert client.get("/api/v2/experiments/%d" % other, headers=world.h("alice")).status_code == 200
    rows = _entries_since(pool, top)
    assert rows[0]["detail"]["records"] == [[1, other]] and "linked" not in rows[0]["detail"]


def test_with_the_recording_of_the_view_made_to_fail_the_reader_gets_nothing(client, world, pool, monkeypatch):
    from oap.audit import access
    mine = _id(client.post("/api/v2/items", json={"title": "R117 failing material"}, headers=world.h("alice")))
    rid = _experiment(client, world, pool, mine)

    def broken(*a, **k):
        raise RuntimeError("not writable")
    monkeypatch.setattr(access, "write", broken)
    r = client.get("/api/v2/experiments/%d" % rid, headers=world.h("alice"))
    assert r.status_code == 503 and b"250" not in r.content


# ----------------------------------------------------------------------- a search looks only at rows it can return (D.5693)
def test_a_search_works_out_hidden_values_only_for_the_rows_it_can_return(client, world, pool, monkeypatch):
    from oap.records import private_links
    secret = _id(client.post("/api/v2/items", json={"title": "R117 d5693", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    mine = _id(client.post("/api/v2/items", json={"title": "R117 d5693 open"}, headers=world.h("alice")))
    hidden = _experiment(client, world, pool, secret)          # team A, its link is closed to alice
    shown = _experiment(client, world, pool, mine)             # team A, its link is open to her
    for rid, item in ((hidden, secret), (shown, mine)):
        m = _meta(item)
        m["extra_fields"]["Strength"]["value"] = "5693"
        _change_as_one_who_can_see(client, world, pool, rid, item, m)
    decoys = []
    for _ in range(3):                                         # other team, readable by her, same link field: never in a scope=2 list
        d = _experiment(client, world, pool, secret)
        m = _meta(secret)
        m["extra_fields"]["Decoy"] = {"type": "number", "value": "1"}
        with pool.tx() as tx:
            tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb), team_id = :t, canread_base = 40 WHERE kind_id = 1 AND id = :i",
                   m=json.dumps(m), t=world.teams["B"], i=d)
        decoys.append(d)
    looked = []
    real = private_links.hidden_fields

    def counting(tx, p, meta, cache=None):
        looked.append("Decoy" in (meta or {}).get("extra_fields", {}))
        return real(tx, p, meta, cache)
    monkeypatch.setattr(private_links, "hidden_fields", counting)

    def found(**q):
        r = client.get("/api/v2/experiments", params=dict(q, scope=2, limit=200), headers=world.h("alice"))
        assert r.status_code == 200, r.text
        return {x["id"] for x in r.json()}
    for q in ({"extended": 'extrafield."Strength":5693'}, {"extended": "5693"}, {"q": "5693"}):
        looked.clear()
        got = found(**q)
        assert got & {hidden, shown, *decoys} == {shown}, (q, got)       # R117 holds as before: the hidden value is never matched
        assert looked and not any(looked), (q, looked)                   # and no row of the other team was worked out


# ------------------------------------------------- a full list checks its linked records in one statement (D.5696)
def test_a_full_list_checks_its_linked_records_together_not_one_by_one(client, world, pool, monkeypatch):
    from oap.records import service as S
    secret = _id(client.post("/api/v2/items", json={"title": "R117 d5696 closed", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    hidden = _experiment(client, world, pool, secret)
    opened = []
    for n in range(8):                                         # eight experiments, each linking an item of its own
        item = _id(client.post("/api/v2/items", json={"title": "R117 d5696 open %d" % n}, headers=world.h("alice")))
        opened.append((_experiment(client, world, pool, item), item))
    one_by_one = []
    real = S.fetch

    def counting(tx, p, kind, rec_id, *a, **k):
        one_by_one.append(rec_id)
        return real(tx, p, kind, rec_id, *a, **k)
    monkeypatch.setattr(S, "fetch", counting)
    r = client.get("/api/v2/experiments", params={"full": 1, "limit": 200}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    rows = {x["id"]: json.loads(x["metadata"])["extra_fields"] for x in r.json() if x.get("metadata")}
    assert rows[hidden]["Strength"]["state"] == "unavailable"           # R117 holds as before
    for rid, _item in opened:
        assert rows[rid]["Strength"]["value"] == "250"
    linked = {secret} | {i for _r, i in opened}
    assert not (set(one_by_one) & linked), sorted(set(one_by_one) & linked)   # no linked record fetched one at a time


def test_a_full_lists_entry_names_its_linked_records_without_reading_the_records_again(client, world, pool, monkeypatch):
    """D.5696: the entry of a full list names the same linked records as before (#103 R107 (2), R117), worked out from the
    rows the list already read: shown_links(), which reads every record again, is not called."""
    from oap.records import private_links
    mine = _id(client.post("/api/v2/items", json={"title": "R117 d5696 named"}, headers=world.h("alice")))
    rid = _experiment(client, world, pool, mine)
    secret = _id(client.post("/api/v2/items", json={"title": "R117 d5696 unnamed", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    other = _experiment(client, world, pool, secret)

    def never(*a, **k):
        raise AssertionError("shown_links read the records again")
    monkeypatch.setattr(private_links, "shown_links", never)
    with pool.tx(readonly=True) as tx:
        top = tx.val("SELECT max(id) FROM oap.audit_events")
    r = client.get("/api/v2/experiments", params={"full": 1, "limit": 200}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    got = {x["id"] for x in r.json()}
    assert {rid, other} <= got
    rows = _entries_since(pool, top)
    assert len(rows) == 1
    linked = rows[0]["detail"].get("linked") or []
    assert [2, mine] in linked and [2, secret] not in linked
    assert [2, mine] in rows[0]["detail"]["records"] and [2, secret] not in rows[0]["detail"]["records"]


# ------------------------------------------- a batch read checks its linked records in one statement (D.5702)
def test_a_batch_read_checks_its_linked_records_together_not_one_by_one(client, world, pool, monkeypatch):
    """D.5702 (site acceptance 12-23): POST /oap/entries/batch-read checked each record's linked records with their own
    read (664 entries of Stability Testing: 4.3 s for their titles, 0.24 s on the old demo). They are now checked together;
    R117 holds as before: the value copied from a record the reader can't open stays hidden."""
    from oap.records import service as S
    secret = _id(client.post("/api/v2/items", json={"title": "R117 d5702 closed", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    hidden = _experiment(client, world, pool, secret)
    opened = []
    for n in range(8):
        item = _id(client.post("/api/v2/items", json={"title": "R117 d5702 open %d" % n}, headers=world.h("alice")))
        opened.append((_experiment(client, world, pool, item), item))
    ids = [hidden] + [r for r, _i in opened]
    one_by_one = []
    real = S.fetch

    def counting(tx, p, kind, rec_id, *a, **k):
        one_by_one.append(rec_id)
        return real(tx, p, kind, rec_id, *a, **k)
    monkeypatch.setattr(S, "fetch", counting)
    linked = {secret} | {i for _r, i in opened}
    for fields in (None, ["id", "metadata"], ["id", "title"]):
        one_by_one.clear()
        body = {"ids": ids} if fields is None else {"ids": ids, "fields": fields}
        r = client.post("/api/v2/oap/entries/batch-read", json=body, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        recs = {x["id"]: x for x in r.json()["records"]}
        assert set(recs) == set(ids), (fields, sorted(recs))
        if fields != ["id", "title"]:
            got = {i: json.loads(x["metadata"])["extra_fields"] for i, x in recs.items()}
            assert got[hidden]["Strength"]["state"] == "unavailable"           # R117 holds as before
            for rid, _item in opened:
                assert got[rid]["Strength"]["value"] == "250"
        assert not (set(one_by_one) & linked), (fields, sorted(set(one_by_one) & linked))


# ------------------------------------------- a full list is written as text by the database (D.5710)
def test_a_full_list_as_text_equals_the_list_read_row_by_row_for_every_reader(client, world, pool, monkeypatch):
    """D.5710: a full list (full=1) is now written as text by the database, as a plain list is. Its answer must equal,
    row for row and value for value, what the earlier path (each row read and shaped in Python) answers: for every
    reader, with a value copied from a record one reader can't open (R117), and text outside ASCII and decimals."""
    from oap.records import service as S
    secret = _id(client.post("/api/v2/items", json={"title": "R117 d5710 secret", "canread": json.dumps({"base": 10})},
                             headers=world.h("bea")))
    mine = _id(client.post("/api/v2/items", json={"title": "R117 d5710 open"}, headers=world.h("alice")))
    _experiment(client, world, pool, secret)
    plain = _experiment(client, world, pool, mine)
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET body = :b WHERE kind_id = 1 AND id = :i", b="<p>Résumé 測試 \"q\" 0.10</p>", i=plain)
    assert client.post("/api/v2/experiments", json={"title": "D5710 no metadata ü"}, headers=world.h("alice")).status_code == 201
    real = S.list_records

    def as_rows(tx, p, kind, q, as_text=False, **k):
        return real(tx, p, kind, q, as_text=False, **k)
    for who in ("alice", "bob", "bea", "sys"):
        for params in ({"full": 1, "limit": 200}, {"full": 1, "limit": 3, "offset": 1}, {"full": 1, "order": "title"}):
            text = client.get("/api/v2/experiments", params=params, headers=world.h(who))
            monkeypatch.setattr(S, "list_records", as_rows)
            rows = client.get("/api/v2/experiments", params=params, headers=world.h(who))
            monkeypatch.setattr(S, "list_records", real)
            assert text.status_code == rows.status_code == 200, (text.text, rows.text)
            a, b = text.json(), rows.json()
            assert a or who == "bea", (who, params)
            for x, y in zip(a, b):
                for row in (x, y):     # metadata is JSON in a string: compared as its meaning, key order aside
                    if isinstance(row.get("metadata"), str):
                        row["metadata"] = json.loads(row["metadata"])
            assert a == b, (who, params)
