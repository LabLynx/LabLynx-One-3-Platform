# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Picking a version from LabLynx's private package store, end to end.

A site administrator asks on
the record; LabLynx OAP Host reads the request with its key for the record, reaches the store with its own key for the store,
checks each version's seal on the server, and answers. A version picked is fetched, checked and handed in as exactly the bytes
it checked; it is then an ordinary package, approved and installed through the record as an uploaded one is, and nothing is
installed without that approval.

The real platform on a scratch database (the client, world and host_key fixtures) and the real Host in a temporary folder. The
Host's calls to the API are carried to the platform's real routes with the Host's own key; the store is the stand-in of
test_host_store.py, answering the store's three read routes. Nothing here reaches a live installation or the real store.
"""
import hashlib
import io
import json
import os
import tarfile
import urllib.error
import urllib.parse

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from host_stand_in import Server
from oap_host import store as S
from test_host_store import HOST_KEY, STORE, Answer, SC
from test_packages_api import PACKAGES, WANTED, host_key  # noqa: F401  (host_key is a fixture)

STORE_ROUTE = "/api/v2/oap/store"
REQUESTS = STORE_ROUTE + "/requests"


class Store:
    """The store's three read routes, for any package name, with the Host's key for the store."""

    def __init__(self):
        self.packages, self.records, self.listed, self.extra, self.asked = {}, {}, {}, {}, []

    def put(self, data, name, version, listed_sha=None, record=True, **extra):
        self.packages[(name, version)] = data
        self.listed[(name, version)] = listed_sha or hashlib.sha256(data).hexdigest()
        self.extra[(name, version)] = extra
        if record:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                raw = tar.extractfile("manifest.json").read()
            self.records[(name, version)] = {"manifest_sha256": hashlib.sha256(raw).hexdigest(), "commit": "0" * 40}

    def open(self, req, timeout):
        self.asked.append(req.full_url)
        if req.headers.get("Authorization") != "Bearer " + HOST_KEY:
            raise SC.bad_key(req.full_url)
        parts = urllib.parse.urlsplit(req.full_url).path.split("/")[1:]
        if parts == ["v1", "packages"]:
            rows = [dict(SC.row(n, v, self.packages[(n, v)], has_record=(n, v) in self.records, sha256=self.listed[(n, v)]), **self.extra[(n, v)])
                    for n, v in self.packages]
            return SC.listing(rows)
        key = tuple(parts[2:4])
        if len(parts) == 4 and key in self.packages:
            return SC.download(self.packages[key])
        if len(parts) == 5 and parts[4] == "record" and key in self.records:
            return SC.record_answer(self.records[key])
        raise SC.no_version(req.full_url)


class Pair:
    """The platform and the Host. The Host's calls go to the platform's real routes with its own key."""

    def __init__(self, client, world, host_key, tmp_path):  # noqa: F811
        self.client, self.world, self.key = client, world, host_key
        self.server = Server(tmp_path, store={"api_base": STORE, "key_file": "etc/oap-host/host.key"})
        self.store = Store()
        self.calls = []

    def sealed(self, name, version, key=None, change_file=False, **manifest):
        """A package sealed by the server's publisher key (or key), kept only in the store, never in the Host's folder."""
        p = self.server.seal(version, app=name, **manifest)
        with open(p.path, "rb") as fh:
            data = fh.read()
        os.unlink(p.path)
        if key is not None or change_file:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                members = {m.name: tar.extractfile(m).read() for m in tar}
            if key is not None:
                seal = json.loads(members["seal.json"])
                import base64
                seal["signature"] = base64.b64encode(key.sign(members["manifest.json"])).decode()
                members["seal.json"] = json.dumps(seal).encode()
            if change_file:
                members["files/server/app.py"] = b"print('changed after sealing')\n"
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as tar:
                for n, d in members.items():
                    info = tarfile.TarInfo(n)
                    info.size = len(d)
                    tar.addfile(info, io.BytesIO(d))
            data = out.getvalue()
        return data, p.manifest

    def host(self):
        h = self.server.host()
        h.call = self.call
        return h

    def call(self, method, route, body=None, raw=None, timeout=30):
        """The Host's call, on the platform's real route with the Host's own key, answering as urllib does."""
        self.calls.append((method, route))
        content = raw.read() if raw is not None else None
        headers = {"Authorization": self.key, "Content-Type": "application/octet-stream" if raw is not None else "application/json"}
        r = self.client.request(method, "/api/v2" + route, content=content if raw is not None else (None if body is None else json.dumps(body)),
                                headers=headers)
        if r.status_code >= 400:
            raise urllib.error.HTTPError(route, r.status_code, r.text, {}, io.BytesIO(r.content))
        return Answer(r.content)

    def serve(self):
        h = self.host()
        n = S.serve(h, opener=self.store.open)
        return n

    def admin(self, method, path, **kw):
        return self.client.request(method, path, headers=self.world.h("sys"), **kw)

    def view(self):
        r = self.admin("GET", STORE_ROUTE)
        assert r.status_code == 200, r.text
        return r.json()

    def ask(self, **body):
        return self.admin("POST", REQUESTS, json=body)

    def package(self, name, version):
        return next((p for p in self.admin("GET", PACKAGES).json() if p["name"] == name and p["version"] == version), None)


def _unique(prefix, _n=[0]):
    _n[0] += 1
    return "%s-%d-%d" % (prefix, os.getpid() % 10000, _n[0])


@pytest.fixture
def pair(client, world, host_key, tmp_path):  # noqa: F811
    return Pair(client, world, host_key, tmp_path)


def journal(server):
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if '"store"' in line]


def test_list_pick_fetch_approve_install_on_exactly_the_bytes_the_host_checked(pair):
    app = _unique("store-app")
    one, manifest = pair.sealed(app, "1.0.0", permissions=["api:entries.read"])
    two, _m = pair.sealed(app, "1.1.0", permissions=["api:entries.read"])
    pair.store.put(one, app, "1.0.0", released_at="2026-11-10", size=len(one))
    pair.store.put(two, app, "1.1.0", released_at="2026-11-15")

    # the administrator asks what the store offers; the Host answers with its own key, each seal checked on this server
    r = pair.ask(kind="list")
    assert r.status_code == 201 and r.json()["state"] == "waiting", r.text
    assert pair.view()["list_request"]["state"] == "waiting" and pair.view()["packages"] == []
    assert pair.serve() == 1
    view = pair.view()
    assert view["list_request"]["state"] == "done" and view["read_at"]
    rows = {(x["name"], x["version"]): x for x in view["packages"] if x["name"] == app}
    assert set(rows) == {(app, "1.0.0"), (app, "1.1.0")}
    first = rows[(app, "1.0.0")]
    assert first["seal"] == "verified" and first["released"] == "2026-11-10" and first["size"] == len(one)
    assert rows[(app, "1.1.0")]["size"] == len(two), "a size the store does not list is the size the Host measured"
    assert all(u.startswith(STORE + "/v1/packages") for u in pair.store.asked)
    assert not os.listdir(pair.server.path("var/lib/oap-host/store")), "judging a seal keeps nothing"
    assert pair.package(app, "1.0.0") is None, "reading the store adds no package"

    # the administrator picks 1.0.0; the Host fetches, checks and hands in exactly those bytes
    r = pair.ask(kind="fetch", name=app, version="1.0.0")
    assert r.status_code == 201 and r.json()["state"] == "waiting", r.text
    assert pair.serve() == 1
    fetched = next(f for f in pair.view()["fetches"] if f["name"] == app)
    assert fetched["state"] == "done" and fetched["sha256"] == hashlib.sha256(one).hexdigest()
    pkg = pair.package(app, "1.0.0")
    assert pkg["sha256"] == hashlib.sha256(one).hexdigest() and pkg["approval"] is None
    assert pkg["from_store"]["requested_by"] and pkg["from_store"]["fetched_at"]
    assert pair.admin("GET", "%s/%d/archive" % (PACKAGES, pkg["id"])).content == one

    # nothing is installed without the administrator's approval
    r = pair.admin("PUT", "%s/%s" % (WANTED, app), json={"package_id": pkg["id"]})
    assert r.status_code == 409 and "api:entries.read" in r.text, r.text
    assert pair.admin("POST", "%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"], "asks": pkg["asks"]}).status_code == 200
    assert pair.admin("PUT", "%s/%s" % (WANTED, app), json={"package_id": pkg["id"]}).status_code == 200

    # the Host installs from the record, and the bytes it installs are the ones it checked and handed in
    row = next(w for w in pair.client.get(WANTED, headers={"Authorization": pair.key}).json() if w["app"] == app)
    assert row["sha256"] == hashlib.sha256(one).hexdigest() and row["approval"]
    h = pair.host()
    h.keys[app] = row.get("app_key") or "the-applications-key"
    h.consider(row)
    assert pair.server.host().state["apps"][app]["version"] == "1.0.0"
    assert ("GET", "/oap/packages/%d/archive" % pkg["id"]) not in pair.calls, "the Host used the copy it checked, not a second download"

    # the audit log carries the request, the list and the fetch
    events = pair.admin("GET", "/api/v2/oap/audit", params={"limit": 200}).json()["events"]
    cats = [e["category"] for e in events if e["category"].startswith("store.")]
    assert {"store.request", "store.list", "store.fetch"} <= set(cats)


def test_the_host_installs_nothing_from_the_store_without_an_approval_on_the_record(pair):
    """A record row naming a store package nobody approved, as a stolen key or a fault would make it: the Host refuses."""
    app = _unique("store-unapproved")
    data, manifest = pair.sealed(app, "1.0.0", permissions=["api:entries.read"])
    pair.store.put(data, app, "1.0.0")
    pair.ask(kind="list")
    pair.serve()
    pair.ask(kind="fetch", name=app, version="1.0.0")
    pair.serve()
    pkg = pair.package(app, "1.0.0")
    assert pkg and pkg["approval"] is None
    unapproved = pair.server.entry(type("P", (), {"sha": pkg["sha256"], "manifest": manifest})(), approval=None, approved_permissions=[],
                                   package_id=pkg["id"], requested_at="2026-11-16")
    h = pair.host()
    h.keys[app] = "the-applications-key"
    h.consider(unapproved)
    assert app not in pair.server.host().state["apps"], "the Host installed a package nobody approved"
    assert not any(r[0] == "service" and r[1] == "start" and app in str(r) for r in pair.server.ran)


def test_an_update_from_the_store_is_offered_as_newer_and_goes_through_approval(pair):
    app = _unique("store-upd")
    one, _m = pair.sealed(app, "1.0.0")
    two, _m = pair.sealed(app, "2.0.0")
    pair.store.put(one, app, "1.0.0")
    pair.store.put(two, app, "2.0.0")
    for version in ("1.0.0",):
        pair.ask(kind="list")
        pair.serve()
        pair.ask(kind="fetch", name=app, version=version)
        pair.serve()
        pkg = pair.package(app, version)
        pair.admin("POST", "%s/%d/approve" % (PACKAGES, pkg["id"]), json={"permissions": pkg["permissions"], "asks": pkg["asks"]})
        pair.admin("PUT", "%s/%s" % (WANTED, app), json={"package_id": pkg["id"]})
        row = next(w for w in pair.client.get(WANTED, headers={"Authorization": pair.key}).json() if w["app"] == app)
        h = pair.host()
        h.keys[app] = row.get("app_key") or "the-applications-key"
        h.consider(row)
    pair.ask(kind="list")
    pair.serve()
    rows = {x["version"]: x for x in pair.view()["packages"] if x["name"] == app}
    assert rows["2.0.0"]["installed"] == "1.0.0" and rows["2.0.0"]["newer"] is True and rows["1.0.0"]["newer"] is False
    pair.ask(kind="fetch", name=app, version="2.0.0")
    pair.serve()
    pkg = pair.package(app, "2.0.0")
    assert pkg and pkg["approval"] is None and pkg["sha256"] == hashlib.sha256(two).hexdigest()


@pytest.mark.parametrize("fault, words", [
    ("stranger", "the seal does not match"),
    ("changed", "changed after sealing"),
    ("checksum", "not the one the store lists"),
])
def test_a_bad_seal_or_checksum_is_shown_on_the_list_refused_on_a_fetch_and_nothing_is_kept(pair, fault, words):
    app = _unique("store-bad")
    if fault == "stranger":
        data, _m = pair.sealed(app, "1.0.0", key=Ed25519PrivateKey.generate())
        pair.store.put(data, app, "1.0.0")
    elif fault == "changed":
        data, _m = pair.sealed(app, "1.0.0", change_file=True)
        pair.store.put(data, app, "1.0.0")
    else:
        data, _m = pair.sealed(app, "1.0.0")
        pair.store.put(data, app, "1.0.0", listed_sha="a" * 64)
    pair.ask(kind="list")
    pair.serve()
    row = next(x for x in pair.view()["packages"] if x["name"] == app)
    assert row["seal"] == "refused" and words in row["seal_reason"], row

    # the screen offers no fetch of a refused version, and the route refuses one with the reason
    r = pair.ask(kind="fetch", name=app, version="1.0.0")
    assert r.status_code == 422 and words in r.text, r.text

    # and if the store changes between the list and the fetch, the Host refuses it and the request says why
    good, _m = pair.sealed(app, "1.0.1")
    pair.store.put(good, app, "1.0.1")
    pair.ask(kind="list")
    pair.serve()
    pair.ask(kind="fetch", name=app, version="1.0.1")
    if fault == "stranger":
        bad, _m = pair.sealed(app, "1.0.1", key=Ed25519PrivateKey.generate())
    elif fault == "changed":
        bad, _m = pair.sealed(app, "1.0.1", change_file=True)
    else:
        bad = good
    pair.store.put(bad, app, "1.0.1", listed_sha="b" * 64 if fault == "checksum" else None)
    pair.serve()
    fetch = next(f for f in pair.view()["fetches"] if f["name"] == app and f["version"] == "1.0.1")
    assert fetch["state"] == "refused" and words in fetch["reason"], fetch
    assert pair.package(app, "1.0.1") is None
    store_folder = pair.server.path("var/lib/oap-host/store")
    assert not os.path.isdir(store_folder) or not os.listdir(store_folder)
    assert journal(pair.server)[-1]["result"] == "refused"


def test_a_fetch_names_a_version_the_last_list_offered(pair):
    app = _unique("store-none")
    r = pair.ask(kind="fetch", name=app, version="9.9.9")
    assert r.status_code == 422 and "did not list" in r.text
    assert pair.ask(kind="nothing").status_code == 422
    assert pair.ask(kind="fetch", name="Not A Name", version="1").status_code == 422


def test_the_same_request_while_one_waits_is_that_one(pair):
    a = pair.ask(kind="list").json()
    b = pair.ask(kind="list").json()
    assert a["id"] == b["id"]
    pair.serve()


def test_a_hand_in_must_be_the_version_asked_for_and_the_bytes_the_host_checked(pair):
    app = _unique("store-hand")
    data, _m = pair.sealed(app, "1.0.0")
    other, _m = pair.sealed(app, "1.0.1")
    pair.store.put(data, app, "1.0.0")
    pair.store.put(other, app, "1.0.1")
    pair.ask(kind="list")
    pair.serve()
    rid = pair.ask(kind="fetch", name=app, version="1.0.0").json()["id"]
    h = {"Authorization": pair.key, "Content-Type": "application/octet-stream"}
    # another version's bytes
    r = pair.client.post("%s/%d/package" % (REQUESTS, rid), params={"sha256": hashlib.sha256(other).hexdigest()}, content=other, headers=h)
    assert r.status_code == 422 and "not %s 1.0.0" % app in r.text
    assert next(f for f in pair.view()["fetches"] if f["id"] == rid)["state"] == "refused"
    assert pair.package(app, "1.0.1") is None
    # bytes other than the ones the Host says it checked
    rid = pair.ask(kind="fetch", name=app, version="1.0.0").json()["id"]
    r = pair.client.post("%s/%d/package" % (REQUESTS, rid), params={"sha256": "c" * 64}, content=data, headers=h)
    assert r.status_code == 422 and "not the ones" in r.text and pair.package(app, "1.0.0") is None
    # an answered request takes no second answer
    r = pair.client.post("%s/%d/package" % (REQUESTS, rid), params={"sha256": hashlib.sha256(data).hexdigest()}, content=data, headers=h)
    assert r.status_code == 409


def test_only_the_host_answers_and_only_an_administrator_asks(pair):
    rid = pair.ask(kind="list").json()["id"]
    admin = pair.world.h("sys")
    for path, body in (("%s/%d/listing" % (REQUESTS, rid), {"packages": []}), ("%s/%d/refusal" % (REQUESTS, rid), {"reason": "no"})):
        assert pair.client.post(path, json=body, headers=admin).status_code == 403
        assert pair.client.post(path, json=body).status_code == 401
    assert pair.client.post(REQUESTS, json={"kind": "list"}, headers={"Authorization": pair.key}).status_code == 403
    assert pair.client.get(STORE_ROUTE, headers={"Authorization": pair.key}).status_code == 403
    for who in ("admin", "alice", "bea"):
        assert pair.client.post(REQUESTS, json={"kind": "list"}, headers=pair.world.h(who)).status_code == 403, who
    # the Host's key still approves, wants and installs nothing
    assert pair.client.put("%s/anything" % WANTED, json={"package_id": 1}, headers={"Authorization": pair.key}).status_code == 403
    pair.serve()


def test_a_host_without_store_settings_answers_with_the_reason(client, world, host_key, tmp_path):  # noqa: F811
    pair = Pair(client, world, host_key, tmp_path)
    pair.server = Server(tmp_path / "bare")
    rid = pair.ask(kind="list").json()["id"]
    pair.serve()
    latest = pair.view()["list_request"]
    assert latest["id"] == rid and latest["state"] == "refused" and "no package store" in latest["reason"]
