# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A version sent by LabLynx (#111 R74), end to end.

LabLynx's package store lists an application version for this installation alone, marked as sent by LabLynx with who sent it
and when; another version is listed for a different installation. LabLynx OAP Host reads the store once a day unasked (and
when an administrator asks), fetches and checks the sent version as for any other, and hands it in not approved. The
Applications screen's data shows it first; Approve and install is one action; Decline removes the copy and changes nothing;
a withdrawn version stops being offered, and the Host reads the store again before it installs one and refuses if LabLynx
withdrew it or the store cannot be reached.

The real platform on a scratch database and the real Host in a temporary folder, its calls carried to the platform's real
routes with its own key, as in test_store_pick.py. The store is a stand-in answering the store's read routes in memory. One
test per part of R74. Nothing here reaches a live installation or the real store.
"""
import hashlib
import json
import os
import socket
import urllib.error
import urllib.parse

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from host_stand_in import Server
from oap_host import store as S
from test_host_store import HOST_KEY, STORE, SC
from test_packages_api import PACKAGES, WANTED, host_key  # noqa: F401  (host_key is a fixture)
from test_store_pick import REQUESTS, STORE_ROUTE, Pair, Store, _unique

SENT = STORE_ROUTE + "/sent"
HOST_REQUESTS = STORE_ROUTE + "/host-requests"
OTHER_KEY = "the-other-installations-key"
WHO = "Pat Sender (LabLynx)"
WHEN = "2026-12-09T10:00:00Z"
DAY = 24 * 3600


class SentStore(Store):
    """The store, with rows listed for one installation alone: this Host's key sees its own sent rows and every ordinary row,
    never a row sent to another installation. Every request is kept, so a test can say what reached it; down makes it
    unreachable."""

    def __init__(self):
        super().__init__()
        self.to, self.methods, self.down = {}, [], False

    def send(self, data, name, version, to="A", sent_by=WHO, sent_at=WHEN, **extra):
        self.put(data, name, version, sent_by=sent_by, sent_at=sent_at, **extra)
        self.to[(name, version)] = to

    def withdraw(self, name, version):
        for d in (self.packages, self.listed, self.extra, self.to, self.records):
            d.pop((name, version), None)

    def open(self, req, timeout):
        self.methods.append(req.get_method())
        if self.down:
            raise urllib.error.URLError("the store is down")
        parts = urllib.parse.urlsplit(req.full_url).path.split("/")[1:]
        if parts == ["v1", "packages"] and req.headers.get("Authorization") == "Bearer " + HOST_KEY:
            hidden = {k for k, to in self.to.items() if to != "A"}
            rows = [dict(SC.row(n, v, self.packages[(n, v)], has_record=(n, v) in self.records, sha256=self.listed[(n, v)]),
                         **self.extra[(n, v)]) for n, v in self.packages if (n, v) not in hidden]
            self.asked.append(req.full_url)
            return SC.listing(rows)
        if len(parts) >= 4 and self.to.get(tuple(parts[2:4]), "A") != "A":
            raise SC.no_version(req.full_url)
        return super().open(req, timeout)


class SentPair(Pair):
    def __init__(self, client, world, host_key, tmp_path, validated=False):  # noqa: F811
        super().__init__(client, world, host_key, tmp_path)
        self.server = Server(tmp_path / "sent", validated=validated, store={"api_base": STORE, "key_file": "etc/oap-host/host.key"})
        self.store = SentStore()
        self.clock = 1_900_000_000.0

    def host(self):
        h = super().host()
        h.store_opener = self.store.open
        return h

    def daily(self, later=DAY + 1):
        """The Host's pass, a day after the last: the daily read runs."""
        self.clock += later
        h = self.host()
        return S.daily_read(h, opener=self.store.open, now=self.clock)

    def sent(self):
        return self.view()["sent"]

    def one_sent(self, name):
        return next(r for r in self.sent() if r["name"] == name)

    def approve(self, row, **body):
        p = row["package"]
        return self.admin("POST", "%s/%d/approve" % (SENT, row["id"]), json=body or {"permissions": p["permissions"], "asks": p["asks"]})

    def decline(self, row):
        return self.admin("POST", "%s/%d/decline" % (SENT, row["id"]))

    def wanted_row(self, app):
        return next((w for w in self.client.get(WANTED, headers={"Authorization": self.key}).json() if w["app"] == app), None)

    def install(self, app):
        """The Host's pass over the record's row for app."""
        row = self.wanted_row(app)
        h = self.host()
        h.keys[app] = row.get("app_key") or "the-applications-key"
        h.consider(row)
        h.flush()                   # the Host's report reaches the platform, as at the end of its pass
        return self.server.host().state["apps"].get(app), row

    def audit(self, prefix="store.sent."):
        events = self.admin("GET", "/api/v2/oap/audit", params={"limit": 500}).json()["events"]
        return [e for e in events if e["category"].startswith(prefix)]


@pytest.fixture
def pair(client, world, host_key, tmp_path):  # noqa: F811
    return SentPair(client, world, host_key, tmp_path)


@pytest.fixture
def validated_pair(client, world, host_key, tmp_path):  # noqa: F811
    return SentPair(client, world, host_key, tmp_path, validated=True)


@pytest.fixture
def no_outbound(monkeypatch):
    """(8) Every connection to a network address made while the test runs, by the platform or anything else in this process.
    The Host's store and the platform are in this process, so a connection the platform made to the store would be here."""
    made = []
    real = socket.socket.connect

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            made.append(address)
        return real(self, address)
    monkeypatch.setattr(socket.socket, "connect", connect)
    return made


def _sent_version(pair, app, version="1.0.0", to="A", sent_at=WHEN, **manifest):
    data, m = pair.sealed(app, version, **manifest)
    pair.store.send(data, app, version, to=to, sent_at=sent_at)
    return data, m


# ---------------------------------------------------------------------------------------------- (1) what the mark is
def test_r74_1_the_mark_comes_only_from_the_hosts_listing_and_only_on_an_application(pair):
    app = _unique("sent-mark")
    # an administrator's request carrying the mark makes a list request and nothing else
    r = pair.ask(kind="list", sent_by=WHO, sent_at=WHEN, name=app, version="1.0.0")
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    planted = {"packages": [{"name": app, "version": "1.0.0", "kind": "application", "seal": "verified", "sent_by": WHO, "sent_at": WHEN}]}
    # nobody but the Host answers a listing, or makes a request of the Host's own
    for who in ("sys", "sys_site", "admin", "alice"):
        assert pair.client.post("%s/%d/listing" % (REQUESTS, rid), json=planted, headers=pair.world.h(who)).status_code == 403, who
        assert pair.client.post(HOST_REQUESTS, json={"kind": "list"}, headers=pair.world.h(who)).status_code == 403, who
    assert pair.client.post(HOST_REQUESTS, json={"kind": "list"}).status_code == 401
    # an application's own key is not the Host's either
    assert not [x for x in pair.sent() if x["name"] == app], "a mark arrived without the Host"
    # a sent row whose seal the Host refused, and one of kind platform, from the Host itself
    listing = {"packages": [{"name": "lablynx-oap", "version": "9.9.9", "kind": "platform", "seal": "verified", "sent_by": WHO, "sent_at": WHEN},
                            {"name": app, "version": "1.0.0", "kind": None, "seal": "unchecked", "sent_by": WHO, "sent_at": WHEN},
                            {"name": app, "version": "1.0.1", "kind": "application", "seal": "verified", "sent_by": WHO, "sent_at": "yesterday"}]}
    r = pair.client.post("%s/%d/listing" % (REQUESTS, rid), json=listing, headers={"Authorization": pair.key})
    assert r.status_code == 200, r.text
    rows = {(x["name"], x["version"]): x for x in pair.view()["packages"]}
    assert "sent_by" not in rows[("lablynx-oap", "9.9.9")], "a mark on a package of kind platform is dropped"
    assert "sent_by" not in rows[(app, "1.0.0")] and "sent_by" not in rows[(app, "1.0.1")], "an unknown kind or a bad time drops the mark"
    assert not [x for x in pair.sent() if x["name"] in (app, "lablynx-oap")]


def test_r74_1_a_manifest_field_claiming_the_mark_is_refused_and_no_route_takes_one(pair):
    app = _unique("sent-manifest")
    data, _m = pair.sealed(app, "1.0.0", sent_by=WHO, sent_at=WHEN)      # the sealed manifest claims it; the store does not
    pair.store.put(data, app, "1.0.0")
    pair.daily()
    row = next(x for x in pair.view()["packages"] if x["name"] == app)
    assert "sent_by" not in row and "sent_at" not in row, "a manifest field is not the store's mark"
    assert not [x for x in pair.sent() if x["name"] == app] and pair.package(app, "1.0.0") is None, "nothing was fetched unasked"
    # the approve and decline routes take no mark either: they act on a row the Host's listing made, by its id
    assert pair.admin("POST", "%s/%d/approve" % (SENT, 987654), json={"sent_by": WHO}).status_code == 404


# ---------------------------------------------------------------------------------------------- (2) how it arrives
def test_r74_2_the_daily_read_runs_once_a_day_and_fetches_a_sent_version_not_approved(pair):
    app = _unique("sent-daily")
    data, _m = _sent_version(pair, app, permissions=["api:entries.read"])
    other = _unique("sent-other")
    _sent_version(pair, other, to="B")
    done = pair.daily()
    assert done and [x["result"] for x in done["sent"]] == ["handed_in"], done
    assert pair.daily(later=3600) is None, "a second read within the day"
    assert pair.daily(later=DAY - 3600 + 1) is not None, "the next day reads again"
    pkg = pair.package(app, "1.0.0")
    assert pkg and pkg["sha256"] == hashlib.sha256(data).hexdigest() and pkg["approval"] is None
    assert pair.wanted_row(app) is None, "fetching wants nothing"
    assert app not in pair.server.host().state["apps"], "fetching installs nothing"
    assert pair.package(other, "1.0.0") is None and not [x for x in pair.view()["packages"] if x["name"] == other], \
        "another installation's version is not seen"
    journal = [json.loads(line) for line in open(pair.server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") if '"store"' in line]
    assert any(j.get("store") == "daily" and j.get("result") == "ok" for j in journal)
    assert any(j.get("store") == "sent" and j.get("result") == "handed_in" and j.get("app") == app for j in journal)


def test_r74_2_an_installation_marked_validated_is_fetched_the_same_and_nothing_is_wanted(validated_pair):
    pair = validated_pair
    app = _unique("sent-val")
    _sent_version(pair, app)
    pair.daily()
    assert pair.package(app, "1.0.0")["approval"] is None
    assert pair.wanted_row(app) is None and app not in pair.server.host().state["apps"]


def test_r74_2_an_administrators_check_of_the_store_finds_it_too(pair):
    app = _unique("sent-asked")
    _sent_version(pair, app)
    pair.ask(kind="list")
    pair.serve()
    row = pair.one_sent(app)
    assert row["state"] == "waiting" and row["package"] is None, "found on an asked read; fetched on the daily pass"
    pair.daily()
    assert pair.one_sent(app)["package"]["approval"] is None


def test_r74_2_a_store_that_cannot_be_reached_is_journaled_and_tried_again(pair):
    app = _unique("sent-down")
    _sent_version(pair, app)
    pair.store.down = True
    assert pair.daily() is None
    assert not [x for x in pair.sent() if x["name"] == app]
    pair.store.down = False
    assert pair.daily(later=60) is None, "not before the retry interval"
    assert pair.daily(later=S.RETRY) is not None
    assert pair.one_sent(app)["package"]


# ---------------------------------------------------------------------------------------------- (3) on the screen
def test_r74_3_sent_versions_come_first_with_who_when_and_what_they_ask(pair):
    app = _unique("sent-view")
    _sent_version(pair, app, permissions=["api:entries.read"])
    plain, _m = pair.sealed(_unique("plain"), "1.0.0")
    pair.daily()
    view = pair.view()
    row = pair.one_sent(app)
    assert row["sent_by"] == WHO and row["sent_at"].startswith("2026-12-09") and row["state"] == "waiting"
    assert row["running"] is None and row["package"]["permissions"] == ["api:entries.read"]
    listed = next(x for x in view["packages"] if x["name"] == app)
    assert listed["sent_by"] == WHO and listed["sent_at"] == WHEN, "the store's row carries the mark as the Host read it"


def test_r74_3_a_sent_version_with_a_bad_seal_altered_file_or_wrong_checksum_is_refused_with_no_approval(pair):
    rows = {}
    for fault in ("stranger", "changed", "checksum"):
        app = _unique("sent-bad-" + fault)
        if fault == "stranger":
            data, _m = pair.sealed(app, "1.0.0", key=Ed25519PrivateKey.generate())
            pair.store.send(data, app, "1.0.0")
        elif fault == "changed":
            data, _m = pair.sealed(app, "1.0.0", change_file=True)
            pair.store.send(data, app, "1.0.0")
        else:
            data, _m = pair.sealed(app, "1.0.0")
            pair.store.send(data, app, "1.0.0", listed_sha="a" * 64)
        rows[fault] = app
    pair.daily()
    for fault, words in (("stranger", "the seal does not match"), ("changed", "changed after sealing"), ("checksum", "not the one the store lists")):
        row = pair.one_sent(rows[fault])
        assert row["state"] == "refused" and words in row["reason"] and row["package"] is None, row
        assert pair.approve(row, permissions=[], asks=[]).status_code == 409, "a refused version offers no approval"


# ---------------------------------------------------------------------------------------------- (4) one step
def test_r74_4_approve_and_install_is_one_action_and_the_host_installs_the_stores_bytes(pair, no_outbound):
    app = _unique("sent-install")
    data, _m = _sent_version(pair, app, permissions=["api:entries.read"])
    pair.daily()
    row = pair.one_sent(app)
    r = pair.approve(row)
    assert r.status_code == 200 and r.json()["action"] == "install" and r.json()["sent"]["state"] == "approved", r.text
    wanted = pair.wanted_row(app)
    assert wanted["approval"] and wanted["sent"] == {"id": row["id"], "name": app, "version": "1.0.0"}
    have, _w = pair.install(app)
    assert have and have["version"] == "1.0.0" and have["sha256"] == hashlib.sha256(data).hexdigest()
    assert not [x for x in pair.sent() if x["name"] == app], "an approved version is no longer waiting"
    asked = len([c for c in pair.calls if c == ("POST", "/oap/store/host-requests")])
    pair.daily()
    assert len([c for c in pair.calls if c == ("POST", "/oap/store/host-requests")]) == asked + 1, \
        "the next daily read lists the store and asks for no fetch of a version this server runs"
    assert pair.store.methods and set(pair.store.methods) == {"GET"}, "the Host only reads the store"
    assert no_outbound == [], "nothing in this process opened a network connection: the platform never reached the store"


def test_r74_4_approve_and_update_and_an_update_asking_for_more_needs_this_approval(pair):
    app = _unique("sent-update")
    _sent_version(pair, app, "1.0.0", permissions=["api:entries.read"])
    pair.daily()
    assert pair.approve(pair.one_sent(app)).status_code == 200
    pair.install(app)
    two, _m = _sent_version(pair, app, "1.1.0", sent_at="2026-12-10T09:00:00Z", permissions=["api:entries.read", "api:items.read"])
    pair.daily()
    row = pair.one_sent(app)
    assert row["version"] == "1.1.0" and row["running"] == "1.0.0"
    # naming less than it asks is refused, and nothing changes: no approval, no wanted change
    r = pair.approve(row, permissions=["api:entries.read"], asks=[])
    assert r.status_code == 422 and "api:items.read" in r.text
    assert pair.package(app, "1.1.0")["approval"] is None and pair.wanted_row(app)["version"] == "1.0.0"
    r = pair.approve(row)
    assert r.status_code == 200 and r.json()["action"] == "update", r.text
    have, _w = pair.install(app)
    assert have["version"] == "1.1.0" and have["sha256"] == hashlib.sha256(two).hexdigest()


def test_r74_4_an_older_version_is_refused_and_nothing_changes(pair):
    app = _unique("sent-old")
    _sent_version(pair, app, "2.0.0")
    pair.daily()
    pair.approve(pair.one_sent(app))
    pair.install(app)
    _sent_version(pair, app, "1.5.0", sent_at="2026-12-10T09:00:00Z")
    pair.daily()
    row = pair.one_sent(app)
    r = pair.approve(row)
    assert r.status_code == 409 and "older" in r.text, r.text
    assert pair.one_sent(app)["state"] == "waiting" and pair.package(app, "1.5.0")["approval"] is None, "the approval was undone too"
    assert pair.wanted_row(app)["version"] == "2.0.0"


def test_r74_4_on_a_validated_installation_the_change_runs_only_with_the_approval_on_record(validated_pair):
    pair = validated_pair
    app = _unique("sent-r15")
    data, _m = _sent_version(pair, app)
    pair.daily()
    pkg = pair.package(app, "1.0.0")
    # a record row naming the sent version with no approval, as a fault would make it: the Host refuses
    forged = pair.server.entry(type("P", (), {"sha": pkg["sha256"], "manifest": dict(_m)})(), approval=None, package_id=pkg["id"],
                               requested_at="2026-12-09", sent={"id": 1, "name": app, "version": "1.0.0"})
    h = pair.host()
    h.keys[app] = "the-applications-key"
    h.consider(forged)
    assert app not in pair.server.host().state["apps"]
    # Approve and install records the approval, and then it runs
    assert pair.approve(pair.one_sent(app)).status_code == 200
    have, wanted = pair.install(app)
    assert wanted["approval"]["sha256"] == hashlib.sha256(data).hexdigest() and have["version"] == "1.0.0"


# ---------------------------------------------------------------------------------------------- (5) declined or left
def test_r74_5_decline_removes_the_copy_and_the_mark_changes_nothing_and_tells_the_store_nothing(pair):
    app = _unique("sent-decline")
    data, _m = _sent_version(pair, app)
    pair.daily()
    row = pair.one_sent(app)
    sha = row["package"]["sha256"]
    copy = pair.server.path("var/lib/oap-host/packages/%s.oappkg" % sha)
    assert os.path.exists(copy)
    asked = len(pair.store.methods)
    r = pair.decline(row)
    assert r.status_code == 200 and r.json()["state"] == "declined" and r.json()["decided_by"], r.text
    assert len(pair.store.methods) == asked, "the store receives nothing about a decline"
    assert pair.package(app, "1.0.0") is None and not [x for x in pair.sent() if x["name"] == app]
    assert pair.wanted_row(app) is None and app not in pair.server.host().state["apps"]
    assert S.prune_sent(pair.host()) == [sha] and not os.path.exists(copy), "the Host's own copy goes too"
    # the next read does not show it as waiting; a second send is a new row that waits again
    pair.daily()
    assert not [x for x in pair.sent() if x["name"] == app]
    assert set(pair.store.methods) == {"GET"}
    pair.store.withdraw(app, "1.0.0")
    pair.store.send(data, app, "1.0.0", sent_at="2026-12-11T08:00:00Z")
    pair.daily()
    again = pair.one_sent(app)
    assert again["id"] != row["id"] and again["state"] == "waiting" and again["package"]


def test_r74_5_leaving_one_changes_nothing(pair):
    app = _unique("sent-left")
    _sent_version(pair, app)
    pair.daily()
    before = pair.one_sent(app)
    pair.daily()
    pair.daily()
    assert pair.one_sent(app) == before and pair.wanted_row(app) is None


# ---------------------------------------------------------------------------------------------- (6) withdrawn
def test_r74_6_a_version_withdrawn_before_the_read_stops_being_offered_and_its_copy_goes(pair):
    app = _unique("sent-wd")
    _sent_version(pair, app)
    pair.daily()
    sha = pair.one_sent(app)["package"]["sha256"]
    pair.store.withdraw(app, "1.0.0")
    pair.daily()
    assert not [x for x in pair.sent() if x["name"] == app]
    assert pair.package(app, "1.0.0") is None
    assert S.prune_sent(pair.host()) == [sha]


@pytest.mark.parametrize("how, words", [("withdrawn", "LabLynx withdrew"), ("unreachable", "could not be reached")])
def test_r74_6_after_approve_and_before_the_host_acts_it_reads_the_store_again(pair, how, words):
    app = _unique("sent-late")
    _sent_version(pair, app)
    pair.daily()
    assert pair.approve(pair.one_sent(app)).status_code == 200
    if how == "withdrawn":
        pair.store.withdraw(app, "1.0.0")
    else:
        pair.store.down = True
    have, _w = pair.install(app)
    assert have is None, "nothing changes"
    assert not any(row[0] == "service" and app in str(row) for row in pair.server.ran)
    last = next(r for r in pair.admin("GET", "/api/v2/oap/reported").json() if r["app"] == app)
    assert last["result"] == "refused" and last["step"] == "store" and words in last["reason"], last


# ---------------------------------------------------------------------------------------------- (7) the record
def test_r74_7_every_step_is_in_the_audit_log_with_name_version_sender_time_and_administrator(pair):
    a, b, c = _unique("sent-aud-a"), _unique("sent-aud-b"), _unique("sent-aud-c")
    _sent_version(pair, a)
    _sent_version(pair, b)
    _sent_version(pair, c)
    pair.daily()
    pair.approve(pair.one_sent(a))
    pair.decline(pair.one_sent(b))
    pair.store.withdraw(c, "1.0.0")
    pair.daily()
    events = pair.audit()
    for name, cats in ((a, {"store.sent.found", "store.sent.fetched", "store.sent.approved"}), (b, {"store.sent.found", "store.sent.fetched", "store.sent.declined"}),
                       (c, {"store.sent.found", "store.sent.fetched", "store.sent.withdrawn"})):
        mine = [e for e in events if (e.get("detail") or {}).get("name") == name]
        assert cats <= {e["category"] for e in mine}, (name, [e["category"] for e in mine])
        for e in mine:
            d = e["detail"]
            assert d["version"] == "1.0.0" and d["sent_by"] == WHO and d["sent_at"].startswith("2026-12-09"), e
    approved = next(e for e in events if e["category"] == "store.sent.approved" and e["detail"]["name"] == a)
    declined = next(e for e in events if e["category"] == "store.sent.declined" and e["detail"]["name"] == b)
    assert approved["detail"]["approved_by"] and declined["detail"]["declined_by"]


# ---------------------------------------------------------------------------------------------- (8) nothing reaches in
def test_r74_8_the_platform_opens_no_connection_and_the_host_reports_nothing_to_the_store(pair, no_outbound):
    app = _unique("sent-quiet")
    _sent_version(pair, app)
    pair.daily()
    pair.decline(pair.one_sent(app))
    pair.daily()
    assert no_outbound == []
    assert set(pair.store.methods) == {"GET"} and all(u.startswith(STORE + "/v1/packages") for u in pair.store.asked)
