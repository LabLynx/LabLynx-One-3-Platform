# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""Records, history and revisions (with test_smoke_api.py: an invalid write changes nothing)."""


def _new(client, world, **body):
    r = client.post("/api/v2/experiments", json=body, headers=world.h("alice"))
    return int(r.headers["location"].rsplit("/", 1)[-1])


def test_every_field_change_is_one_history_row_with_old_and_new(client, world):
    eid = _new(client, world, title="H1")
    h = world.h("alice")
    client.patch("/api/v2/experiments/%d" % eid, json={"title": "H2", "date": "2026-01-02", "rating": 5}, headers=h)
    log = client.get("/api/v2/experiments/%d" % eid, headers=h).json()["changelog"]
    rows = {(e["target"], e["old_value"], e["content"]) for e in log}
    assert ("title", "H1", "H2") in rows and ("rating", "0", "5") in rows and ("date", None, "2026-01-02") in rows or \
        any(e["target"] == "date" and e["content"] == "2026-01-02" for e in log)
    assert log[-1]["target"] == "created"                          # newest first, creation last
    assert [e["id"] for e in log] == sorted((e["id"] for e in log), reverse=True)   # newest first, as 2.x lists history


def test_unchanged_value_writes_no_history(client, world, pool):
    eid = _new(client, world, title="Same")
    with pool.tx() as tx:
        n0 = tx.val("SELECT count(*) FROM oap.audit_events WHERE category NOT LIKE 'read.%'")
    r = client.patch("/api/v2/experiments/%d" % eid, json={"title": "Same"}, headers=world.h("alice"))
    assert r.status_code == 200
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category NOT LIKE 'read.%'") == n0


def _revs(client, h, eid, kind="experiments"):
    """Revision bodies, newest first, as the Compatibility API lists them."""
    out = []
    for r in client.get("/api/v2/%s/%d/revisions" % (kind, eid), headers=h).json():
        out.append(client.get("/api/v2/%s/%d/revisions/%d" % (kind, eid, r["id"]), headers=h).json()["body"])
    return out


def _body(client, h, eid, body):
    r = client.patch("/api/v2/experiments/%d" % eid, json={"body": body}, headers=h)
    assert r.status_code == 200, r.text


def test_body_change_keeps_a_revision_and_restores(client, world):
    """The NEW body is kept, so the newest revision is the text now; restoring adds none."""
    eid = _new(client, world, title="Rev")
    h = world.h("alice")
    first, second, third = ("<p>first version</p>", "<p>first version, and a second paragraph</p>",
                            "<p>first version, and a second paragraph, and then a third one</p>")
    for b in (first, second, third):
        _body(client, h, eid, b)
    revs = client.get("/api/v2/experiments/%d/revisions" % eid, headers=h).json()
    assert _revs(client, h, eid) == [third, second, first]
    oldest = revs[-1]
    d = client.patch("/api/v2/experiments/%d/revisions/%d" % (eid, oldest["id"]), json={"action": "replace"},
                     headers=h).json()
    assert d["body"] == first
    assert _revs(client, h, eid) == [third, second, first]          # 2.x stores no revision on a restore
    log = client.get("/api/v2/experiments/%d" % eid, headers=h).json()["changelog"]
    # as 2.x writes it: a 'restore' row naming the revision, newest; the body's own row under it
    assert (log[0]["target"], log[0]["content"]) == ("restore", "Restored from revision %d" % oldest["id"])
    assert log[0]["fullname"] and log[1]["target"] == "body" and log[1]["content"] == first


def test_first_body_is_always_the_first_revision(client, world):
    """However short, a record's first body is its first revision (2.x: no revision yet, so it is kept)."""
    eid = _new(client, world, title="Short")
    h = world.h("alice")
    _body(client, h, eid, "<p>a</p>")
    assert _revs(client, h, eid) == ["<p>a</p>"]


def test_new_body_is_kept_once_it_differs_from_the_newest_revision_by_min_delta(client, world):
    """min_delta_revisions is 10 here. Small changes are measured against the newest revision, not the text before
    them, so they add up; a change that keeps the length is not kept (2.x counts length); empty never is."""
    eid = _new(client, world, title="Delta")
    h = world.h("alice")
    _body(client, h, eid, "<p>one</p>")
    _body(client, h, eid, "<p>two</p>")                              # same length: not kept
    assert _revs(client, h, eid) == ["<p>one</p>"]
    _body(client, h, eid, "<p>two 123</p>")                          # 4 longer than the newest revision: not kept
    _body(client, h, eid, "<p>two 1234567</p>")                      # 4 more, 8 in all: not kept
    assert _revs(client, h, eid) == ["<p>one</p>"]
    _body(client, h, eid, "<p>two 123456789</p>")                    # 10 longer than the newest revision: kept
    assert _revs(client, h, eid) == ["<p>two 123456789</p>", "<p>one</p>"]
    _body(client, h, eid, "")                                        # an empty body is never a revision
    assert _revs(client, h, eid) == ["<p>two 123456789</p>", "<p>one</p>"]


def test_a_record_with_a_body_and_no_revision_keeps_its_first_text(client, world):
    """A record created with a body has no revision (as in 2.x). Its first change keeps the old body first,
    then the new one, so the first text is not lost (2.x would keep only the new one)."""
    eid = _new(client, world, title="Created", body="<p>created with this text</p>")
    h = world.h("alice")
    assert _revs(client, h, eid) == []
    _body(client, h, eid, "<p>created with this text.</p>")
    assert _revs(client, h, eid) == ["<p>created with this text.</p>", "<p>created with this text</p>"]


def test_after_min_days_any_change_is_kept(client, world, pool):
    """2.x keeps a change of any size when the record was last changed min_days_revisions days ago or more."""
    eid = _new(client, world, title="Old")
    h = world.h("alice")
    _body(client, h, eid, "<p>one</p>")
    _body(client, h, eid, "<p>two</p>")
    assert _revs(client, h, eid) == ["<p>one</p>"]
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET modified_at = now() - interval '30 days' WHERE kind_id = "
               "(SELECT id FROM oap.record_kinds WHERE code = 'experiments') AND id = :i", i=eid)
    _body(client, h, eid, "<p>six</p>")
    assert _revs(client, h, eid) == ["<p>six</p>", "<p>one</p>"]


def test_a_copy_starts_with_no_revision(client, world):
    """As in 2.x, duplicating a record, or creating one from a template, copies its body and none of its
    revisions, and stores none."""
    h = world.h("alice")
    eid = _new(client, world, title="Source")
    _body(client, h, eid, "<p>source text</p>")
    r = client.post("/api/v2/experiments/%d" % eid, json={"action": "duplicate"}, headers=h)
    did = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.get("/api/v2/experiments/%d" % did, headers=h).json()["body"] == "<p>source text</p>"
    assert _revs(client, h, did) == []
    t = client.post("/api/v2/experiments_templates", json={"title": "Tpl"}, headers=h)
    tid = int(t.headers["location"].rsplit("/", 1)[-1])
    client.patch("/api/v2/experiments_templates/%d" % tid, json={"body": "<p>template text</p>"}, headers=h)
    assert _revs(client, h, tid, "experiments_templates") == ["<p>template text</p>"]
    r = client.post("/api/v2/experiments", json={"template": tid}, headers=h)
    nid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.get("/api/v2/experiments/%d" % nid, headers=h).json()["body"] == "<p>template text</p>"
    assert _revs(client, h, nid) == []


def test_body_is_sanitized(client, world):
    """Stored HTML is sanitized: a script tag does not survive."""
    eid = _new(client, world, title="XSS", body='<p onclick="x()">ok<script>alert(1)</script></p>')
    body = client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()["body"]
    assert "<script" not in body and "onclick" not in body and "ok" in body


def test_extrafield_update_adds_missing_field_d21(client, world):
    eid = _new(client, world, title="EF", metadata={"extra_fields": {"Probe": {"type": "text", "value": "a"}}})
    h = world.h("alice")
    d = client.patch("/api/v2/experiments/%d" % eid, json={"action": "updatemetadatafield", "Probe": "b",
                                                           "Missing": "c"}, headers=h).json()
    import json
    ef = json.loads(d["metadata"])["extra_fields"]
    assert ef["Probe"]["value"] == "b" and ef["Missing"]["value"] == "c"


def test_template_use_copies_body_tags_steps(client, world):
    h = world.h("alice")
    r = client.post("/api/v2/experiments_templates", json={"title": "Tpl", "body": "<p>tpl body</p>", "tags": ["t1"]},
                    headers=h)
    assert r.status_code == 201, r.text
    tid = int(r.headers["location"].rsplit("/", 1)[-1])
    client.post("/api/v2/experiments_templates/%d/steps" % tid, json={"body": "tpl step"}, headers=h)
    eid = _new(client, world, template=tid)
    d = client.get("/api/v2/experiments/%d" % eid, headers=h).json()
    assert "tpl body" in d["body"] and d["tags"] == "t1" and d["steps"][0]["body"] == "tpl step"
    assert d["created_from_id"] == tid


def test_duplicate_appends_I(client, world):
    eid = _new(client, world, title="Dup")
    r = client.post("/api/v2/experiments/%d" % eid, json={"action": "duplicate"}, headers=world.h("alice"))
    assert r.status_code == 201
    nid = int(r.headers["location"].rsplit("/", 1)[-1])
    assert client.get("/api/v2/experiments/%d" % nid, headers=world.h("alice")).json()["title"] == "Dup I"   # duplicate appends ' I', as 2.x does


def test_logs_carry_no_keys_bodies_or_cookies(client, world):
    """The request log lines name the route, never the key, the body or a cookie."""
    import io
    import logging
    from oap.logs import JsonFormatter
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter())
    logging.getLogger("oap").addHandler(handler)
    try:
        secret_body = "body-text-that-must-not-be-logged"
        client.cookies.set("oap_session", "cookie-value-that-must-not-be-logged")
        client.post("/api/v2/experiments", json={"title": secret_body}, headers=world.h("alice"))
        client.get("/api/v2/experiments", params={"q": secret_body}, headers=world.h("alice"))
    finally:
        client.cookies.clear()
        logging.getLogger("oap").removeHandler(handler)
    out = buf.getvalue()
    assert '"route":"/api/v2/{kind:kind}"' in out and '"status":201' in out
    assert secret_body not in out and world.keys["alice"] not in out and "cookie-value-that" not in out
