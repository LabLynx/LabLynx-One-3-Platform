# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#157 step 4 gaps (T30): the site administrator's review of held well-known web names (A16) and Welcome page files counting
against the lab's storage (A10), through the API and the real administration program, against the scratch database.

A16  a name close to a well-known laboratory's is held; a site administrator approves one and refuses another, each acts as stated
     and leaves its audit entry; the held names raise a notice (and a count) for site administrators only.
A10  uploading a Welcome file raises the lab's storage used by its size; a lab over its limit is refused in plain words.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_welcome_157 import PDF, PNG, RUN, W, api, make, make_lab, sysadmin  # noqa: E402,F401
from test_labportal_157 import _free_apps_named  # noqa: E402,F401
from test_signup import put  # noqa: E402,F401


def _held(client, make, sysadmin, tag, web):
    owner, _s, lab_id = make_lab(client, make, sysadmin, tag, grant=True, source="sales")
    assert api(client, "patch", "/labs/%d" % lab_id, owner, json={"web_name": web}).status_code == 200
    api(client, "put", "/labs/%d/welcome" % lab_id, owner, json={"title": tag, "blocks": []})
    v = api(client, "post", "/labs/%d/welcome/publish" % lab_id, owner).json()
    assert v["state"] == "review"
    return owner, lab_id


def _audit(pool, category, lab_id):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT category, new_value FROM oap.audit_events WHERE category = :c AND (detail->>'lab')::int = :l", c=category, l=lab_id)


def test_a_site_administrator_approves_one_held_name_and_refuses_another(client, make, sysadmin, pool):
    ok_owner, ok_lab = _held(client, make, sysadmin, "ap", "quest-diagnostics")
    no_owner, no_lab = _held(client, make, sysadmin, "rf", "eurofins")
    names = {x["lab"] for x in api(client, "get", "/welcome-reviews", sysadmin).json()}
    assert {ok_lab, no_lab} <= names
    # only a site administrator
    assert api(client, "post", "/labs/%d/welcome/refuse" % no_lab, no_owner).status_code == 403
    assert api(client, "post", "/labs/%d/welcome/approve" % ok_lab, ok_owner).status_code == 403
    # approve: the page goes live, the entry is audited
    assert api(client, "post", "/labs/%d/welcome/approve" % ok_lab, sysadmin).status_code == 200
    assert client.get("/lab/quest-diagnostics").status_code == 200
    assert _audit(pool, "welcome.review_approved", ok_lab)
    # refuse: the page comes down, stays dark, leaves the list, is audited, and the other lab is untouched
    r = api(client, "post", "/labs/%d/welcome/refuse" % no_lab, sysadmin)
    assert r.status_code == 200 and r.json()["review"] == "refused", r.text
    assert client.get("/lab/eurofins").status_code == 404
    assert api(client, "get", "/labs/%d/welcome" % no_lab, no_owner).json()["state"] == "unpublished"
    names = {x["lab"] for x in api(client, "get", "/welcome-reviews", sysadmin).json()}
    assert ok_lab not in names and no_lab not in names
    assert _audit(pool, "welcome.review_refused", no_lab) and not _audit(pool, "welcome.review_refused", ok_lab)
    # asking again puts it back on the list (the name is still close to a well-known one)
    assert api(client, "post", "/labs/%d/welcome/publish" % no_lab, no_owner).json()["state"] == "review"
    assert no_lab in {x["lab"] for x in api(client, "get", "/welcome-reviews", sysadmin).json()}


def test_held_names_raise_a_notice_for_site_administrators_only(client, make, sysadmin):
    owner, lab_id = _held(client, make, sysadmin, "nt", "illumina")
    got = api(client, "get", "/notices", sysadmin).json()["notices"]
    n = [x for x in got if x["kind"] == "welcome_review"]
    assert len(n) == 1 and n[0]["count"] >= 1 and "waiting for your review" in n[0]["message"]
    assert not [x for x in api(client, "get", "/notices", owner).json()["notices"] if x["kind"] == "welcome_review"]
    api(client, "post", "/labs/%d/welcome/refuse" % lab_id, sysadmin)
    got2 = [x for x in api(client, "get", "/notices", sysadmin).json()["notices"] if x["kind"] == "welcome_review"]
    assert (got2[0]["count"] if got2 else 0) == n[0]["count"] - 1


def test_a_welcome_file_raises_the_labs_storage_used_by_its_size(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "st", grant=True, source="sales")
    before = api(client, "get", "/labs/%d" % lab_id, owner).json()["storage"]["used_bytes"]
    f = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("a.png", PNG, "image/png")}).json()
    after = api(client, "get", "/labs/%d" % lab_id, owner).json()["storage"]["used_bytes"]
    assert after - before == len(PNG) == f["size"]
    api(client, "delete", "/labs/%d/welcome/files/%d" % (lab_id, f["id"]), owner)
    assert api(client, "get", "/labs/%d" % lab_id, owner).json()["storage"]["used_bytes"] == before


def test_a_lab_over_its_storage_limit_is_refused_with_a_plain_message(client, make, sysadmin, pool):
    owner, _s, lab_id = make_lab(client, make, sysadmin, "ov", grant=True, source="sales")
    team = owner.teams[0]
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '1') ON CONFLICT (name) DO UPDATE SET value = '1'", n="team_storage_mb_%d" % team)
    put(pool, "free_owner_storage_mb", "1")                      # a 1 MB pool for the owner's Free teams
    try:
        big = PDF + b"0" * (600 * 1024)
        r1 = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("a.pdf", big, "application/pdf")})
        assert r1.status_code == 201, r1.text
        used = api(client, "get", "/labs/%d" % lab_id, owner).json()["storage"]
        assert used["used_bytes"] == len(big) and used["limit_bytes"] == 1024 * 1024
        r2 = api(client, "post", "/labs/%d/welcome/files" % lab_id, owner, files={"file": ("b.pdf", big, "application/pdf")})
        assert r2.status_code == 413, r2.text
        assert "of storage" in r2.text and "cannot be added" in r2.text
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT count(*) FROM oap.lab_welcome_files WHERE lab_id = :l", l=lab_id) == 1
    finally:
        put(pool, "free_owner_storage_mb", None)
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = :n", n="team_storage_mb_%d" % team)


@pytest.mark.skipif(not (os.environ.get("LABLYNX_PLAYWRIGHT") and __import__("shutil").which("node")), reason="LABLYNX_PLAYWRIGHT (the browser library) and node are needed")
def test_the_review_screen_is_driven_in_a_browser_approve_one_refuse_another():
    import json
    import subprocess
    import tempfile
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pw = os.environ["LABLYNX_PLAYWRIGHT"]
    pw = os.path.join(pw, "index.mjs") if os.path.isdir(pw) else pw
    shots = os.environ.get("LABLYNX_SHOTS") or tempfile.mkdtemp(prefix="reviews157-")
    r = subprocess.run(["node", os.path.join(root, "tests", "admin_reviews_probe.mjs"), pw, os.path.join(root, "admin"), shots],
                       capture_output=True, text=True, timeout=180)
    d = json.loads(r.stdout.strip().splitlines()[-1])
    assert d["errors"] == [] and d["rowsBefore"] == 2
    assert d["badge"] == "2" and "waiting for your review" in d["notice"] and d["badgeAfter"] is None
    assert d["posts"] == [[11, "approve"], [12, "refuse"]] and d["empty"] == "Nothing to review."
