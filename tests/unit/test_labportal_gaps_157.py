# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The gaps found in the new LabPortal (#157 step 3b, D.5796), through the API against the scratch database.

1  files on a request, client and staff, through the Platform's file store, with the same isolation as the request
2  email notices: a new request or client message to the lab's staff; a staff message or released results to the client team
3  a staff reply moves a request out of "needs action"; the client's next message moves it back
4  a read of a request, the list or a file names the request's record in the access log (R107), for staff and clients
"""
import email
import email.policy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_invitations_db import deliver  # noqa: E402
from test_labportal_157 import (RUN, _free_apps_named, api, client_team, make, make_lab, session, sysadmin)  # noqa: E402,F401
from test_worker import no_smtp_password, smtp, wctx  # noqa: E402,F401


def upload(client, who, req, name="results.txt", data=b"lead 0.4 ug/L\n", comment=None):
    kw = {"data": {"comment": comment}} if comment else {}
    return api(client, "post", "/labportal/requests/%d/files" % req, who, files={"file": (name, data, "text/plain")}, **kw)


def mails(smtp):
    out = []
    for rcpt, data in smtp.received:
        m = email.message_from_bytes(data, policy=email.policy.default)
        out.append((rcpt[0].strip("<>").lower(), str(m["Subject"]), m.get_body(("plain",)).get_content(), m))
    return out


def sent_to(smtp, who, since=0):
    return [(s, b) for a, s, b, _m in mails(smtp)[since:] if a == who.email.lower()]


# ----------------------------------------------------------------------------------------------------------- 1, files
def test_files_on_a_request_from_a_client_and_from_staff_with_the_requests_isolation(client, make, sysadmin, pool, cfg):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "files")
    o2, s2, lab2 = make_lab(client, make, sysadmin, "filesother")
    t1, [a, a2] = client_team(client, make, owner, lab_id, "Files client one", people=2)
    t2, [b] = client_team(client, make, owner, lab_id, "Files client two")
    req = api(client, "post", "/labportal/requests", a, json={"title": "Sample sheet"}).json()["id"]
    r = upload(client, a, req, "samples.txt", b"S1,S2,S3\n", comment="the sample list")
    assert r.status_code == 201, r.text
    fid = int(r.headers["location"].rsplit("/", 1)[1])
    # staff attach their own (a report, say); both sides see both, with who sent each
    assert upload(client, staff, req, "report.txt", b"all within limits\n").status_code == 201
    got = api(client, "get", "/labportal/requests/%d" % req, staff).json()
    assert [(f["name"], f["from_staff"], f["comment"]) for f in got["files"]] == [("samples.txt", False, "the sample list"),
                                                                                 ("report.txt", True, None)]
    assert got["files"][0]["size"] == 9
    mine = api(client, "get", "/labportal/requests/%d" % req, a2).json()      # a colleague in the same client team
    assert [f["name"] for f in mine["files"]] == ["samples.txt", "report.txt"]
    # the bytes come back as an attachment, to the client and to the lab's staff
    for who in (a, a2, staff, owner):
        d = api(client, "get", "/labportal/requests/%d/files/%d" % (req, fid), who)
        assert d.status_code == 200 and d.content == b"S1,S2,S3\n"
        assert d.headers["content-disposition"].startswith("attachment") and d.headers["x-content-type-options"] == "nosniff"
    # the same isolation as the request: another client, and another lab's staff, find nothing
    for who in (b, s2, o2):
        assert api(client, "get", "/labportal/requests/%d/files/%d" % (req, fid), who).status_code in (403, 404)
        assert upload(client, who, req).status_code in (403, 404)
        assert api(client, "get", "/labportal/requests/%d" % req, who).status_code in (403, 404)
    # a file of one request is not reachable through another request of the same client
    other = api(client, "post", "/labportal/requests", a, json={"title": "Second sheet"}).json()["id"]
    assert api(client, "get", "/labportal/requests/%d/files/%d" % (other, fid), a).status_code == 404
    # the file lives with the request's record in the client team (counted in that team, kept once per content in the store)
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT u.real_name, r.team_id FROM oap.labportal_requests q JOIN oap.uploads u ON u.rid = q.rid "
                      "JOIN oap.records r ON r.rid = q.rid WHERE q.id = :i ORDER BY u.id", i=req)
        assert [(x["real_name"], x["team_id"]) for x in rows] == [("samples.txt", t1), ("report.txt", t1)]
    # limits: a file name is data, an empty request id is not found, a cancelled request takes no more files
    assert upload(client, a, 999999999).status_code == 404
    assert api(client, "patch", "/labportal/requests/%d" % other, a, json={"status": "cancelled"}).status_code == 200
    assert upload(client, a, other).status_code == 409


# ----------------------------------------------------------------------------------------------------------- 2, email
def test_email_notices_for_new_requests_messages_and_released_results(client, make, sysadmin, pool, smtp, wctx):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('mail_reply_to', 'lab-desk@example.com') ON CONFLICT (name) "
               "DO UPDATE SET value = EXCLUDED.value")
    try:
        owner, staff, lab_id = make_lab(client, make, sysadmin, "mail")
        t1, [a, a2] = client_team(client, make, owner, lab_id, "Mail client one", people=2)
        t2, [b] = client_team(client, make, owner, lab_id, "Mail client two")
        # a new client request tells the lab's staff (the owner and the named staff), not the client
        req = api(client, "post", "/labportal/requests", a, json={"title": "Metals panel"}).json()["id"]
        deliver(wctx)
        assert [s for s, _b in sent_to(smtp, staff)] == ["New request from Mail client one %s: Metals panel" % RUN]
        assert len(sent_to(smtp, owner)) == 1 and sent_to(smtp, a) == [] and sent_to(smtp, b) == []
        n = len(smtp.received)
        # a client message tells the staff; a staff message tells every member of that client team and no one else
        api(client, "post", "/labportal/requests/%d/messages" % req, a, json={"body": "SECRET-BODY-TEXT please hurry"})
        deliver(wctx)
        got = sent_to(smtp, staff, n)
        assert len(got) == 1 and "Metals panel" in got[0][0] and "SECRET-BODY-TEXT" not in got[0][1]
        assert sent_to(smtp, a, n) == []
        n = len(smtp.received)
        api(client, "post", "/labportal/requests/%d/messages" % req, staff, json={"body": "Working on it"})
        deliver(wctx)
        assert len(sent_to(smtp, a, n)) == 1 and len(sent_to(smtp, a2, n)) == 1
        assert sent_to(smtp, b, n) == [] and sent_to(smtp, staff, n) == [] and sent_to(smtp, owner, n) == []
        assert "Working on it" not in sent_to(smtp, a, n)[0][1] and "sign in" in sent_to(smtp, a, n)[0][1].lower()
        # released results tell the client team; the values are not in the email
        api(client, "patch", "/labportal/requests/%d" % req, staff, json={"status": "completed"})
        n = len(smtp.received)
        api(client, "post", "/labportal/requests/%d/release" % req, staff,
            json={"results": [{"name": "Lead", "value": "0.4817", "unit": "ug/L"}]})
        deliver(wctx)
        res = sent_to(smtp, a, n)
        assert len(res) == 1 and res[0][0] == "Results are ready: Metals panel" and "0.4817" not in res[0][1]
        assert len(sent_to(smtp, a2, n)) == 1 and sent_to(smtp, b, n) == []
        # the site's Reply-To is on every notice
        assert {m["Reply-To"] for *_x, m in mails(smtp)} == {"lab-desk@example.com"}
        # an assigned request sends a client's message to the assignee alone
        api(client, "patch", "/labportal/requests/%d" % req, staff, json={"status": "in_progress", "assignee": staff.id})
        n = len(smtp.received)
        api(client, "post", "/labportal/requests/%d/messages" % req, a, json={"body": "One more thing"})
        deliver(wctx)
        assert len(sent_to(smtp, staff, n)) == 1 and sent_to(smtp, owner, n) == []
    finally:
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.site_config WHERE name = 'mail_reply_to'")


# ----------------------------------------------------------------------------------------------------------- 3, needs action
def test_a_staff_reply_moves_a_request_out_of_needs_action_and_the_clients_reply_moves_it_back(client, make, sysadmin):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "needs")
    t, [a] = client_team(client, make, owner, lab_id, "Needs client")
    r1 = api(client, "post", "/labportal/requests", a, json={"title": "Needs one"}).json()["id"]
    r2 = api(client, "post", "/labportal/requests", a, json={"title": "Needs two"}).json()["id"]

    def needs():
        got = api(client, "get", "/labportal/requests?needs_action=1", staff).json()
        assert got["summary"]["needs_action_today"] == got["total"]
        return sorted(x["title"] for x in got["requests"])
    assert needs() == ["Needs one", "Needs two"]
    # staff reply: that request leaves the count (it is waiting on the client), the other stays; it is no longer "submitted"
    got = api(client, "post", "/labportal/requests/%d/messages" % r1, staff, json={"body": "Received, starting."}).json()
    assert got["status"] == "in_progress" and got["needs_action"] is False
    assert needs() == ["Needs two"]
    # a request in progress, undated, with a staff reply last, stays out; the client's answer puts it back
    api(client, "post", "/labportal/requests/%d/messages" % r1, a, json={"body": "Thanks, here is the rest"})
    assert needs() == ["Needs one", "Needs two"]
    api(client, "post", "/labportal/requests/%d/messages" % r1, staff, json={"body": "Done on our side"})
    assert needs() == ["Needs two"]
    # a closed request needs nothing whoever wrote last
    api(client, "patch", "/labportal/requests/%d" % r2, staff, json={"status": "completed"})
    assert needs() == []


# ----------------------------------------------------------------------------------------------------------- 4, access log
def test_reading_requests_forms_and_files_is_recorded_in_the_access_log(client, make, sysadmin, pool):
    owner, staff, lab_id = make_lab(client, make, sysadmin, "access")
    t, [a] = client_team(client, make, owner, lab_id, "Access client")
    req = api(client, "post", "/labportal/requests", a, json={"title": "Logged", "form": {"matrix": "water"}}).json()["id"]
    fid = int(upload(client, a, req).headers["location"].rsplit("/", 1)[1])
    with pool.tx(readonly=True) as tx:
        rec = tx.one("SELECT r.kind_id, r.id, r.rid FROM oap.labportal_requests q JOIN oap.records r ON r.rid = q.rid WHERE q.id = :i", i=req)

    def seen_by(user_id, access):
        with pool.tx(readonly=True) as tx:
            return tx.val("SELECT count(*) FROM oap.audit_events e JOIN oap.access_index i ON i.event_id = e.id "
                          "WHERE e.category = 'read.access' AND e.actor_user_id = :u AND i.kind_id = :k AND i.record_id = :r "
                          "AND e.detail->>'access' = :a", u=user_id, k=rec["kind_id"], r=rec["id"], a=access)
    assert seen_by(staff.id, "view") == 0
    api(client, "get", "/labportal/requests/%d" % req, staff)
    assert seen_by(staff.id, "view") == 1                       # staff read the request and its form
    api(client, "get", "/labportal/requests", staff)
    assert seen_by(staff.id, "list") == 1                       # and the list that shows it
    api(client, "get", "/labportal/requests/%d/files/%d" % (req, fid), staff)
    assert seen_by(staff.id, "download") == 1
    api(client, "get", "/labportal/requests/%d" % req, a)
    assert seen_by(a.id, "view") == 1                           # a client's read of their own request is recorded too
    # "who saw this record" finds the staff person through the index, as for any record
    r = client.get("/api/v2/oap/audit", params={"accessed": "entries:%d" % rec["id"]}, headers=sysadmin)
    assert r.status_code == 200 and str(staff.id) in r.text
    # a read that is refused records nothing
    other, [c] = client_team(client, make, owner, lab_id, "Access other")
    assert api(client, "get", "/labportal/requests/%d" % req, c).status_code == 404
    assert seen_by(c.id, "view") == 0
