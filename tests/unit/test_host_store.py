# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host and LabLynx's private package store.

The store is stood in by an opener that answers the store's three read routes (GET /v1/packages, one version's
bytes, its build record). No network, no real key: the Host's key is the stand-in server's own throwaway file. Every
seal here is made in memory, by the stand-in server's publisher key or by a stranger's.
"""
import base64
import hashlib
import io
import json
import os
import tarfile
import urllib.error
import urllib.parse
import urllib.request

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import store_contract as SC  # noqa: E402  (the store's contract: what each answer carries)
from host_stand_in import APP, SERVER_FILES, Package, Server
from oap_host import package as pkg
from oap_host import store as S
from oap_host.package import Refused

STORE = "https://lablynxone-api.example"
HOST_KEY = "the-hosts-key"                      # what host_stand_in writes as the Host's key file


def sealed(server, version="1.0.0", key=None, files=None, drop_seal=False, change_file=False):
    """(bytes, manifest) of a package sealed by the server's publisher key, or by key when given."""
    files = dict(SERVER_FILES if files is None else files)
    manifest = {"format": 1, "kind": "application", "name": APP, "version": version, "publisher": "Test Publisher",
                "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": [], "health": "/healthz",
                "files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}
    raw = json.dumps(manifest, sort_keys=True).encode()
    sk = key or server.sk
    seal = {"format": 1, "publisher": "Test Publisher", "key_id": server.key_id, "algorithm": "ed25519",
            "signature": base64.b64encode(sk.sign(raw)).decode()}
    if change_file:
        files["server/app.py"] = b"print('changed after sealing')\n"
    members = [("manifest.json", raw)] + ([] if drop_seal else [("seal.json", json.dumps(seal).encode())])
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in members + [("files/" + n, d) for n, d in sorted(files.items())]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue(), manifest


Answer = SC.Answer


class StandInStore:
    def __init__(self):
        self.packages, self.records, self.sha_listed, self.asked = {}, {}, {}, []

    def put(self, data, version="1.0.0", record=True, listed_sha=None):
        self.packages[(APP, version)] = data
        self.sha_listed[(APP, version)] = listed_sha if listed_sha is not None else hashlib.sha256(data).hexdigest()
        if record:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                raw = tar.extractfile("manifest.json").read()
            self.records[(APP, version)] = {"manifest_sha256": hashlib.sha256(raw).hexdigest(), "commit": "0" * 40}

    def open(self, req, timeout):
        self.asked.append((req.full_url, dict(req.header_items())))
        if req.headers.get("Authorization") != "Bearer " + HOST_KEY:
            raise SC.bad_key(req.full_url)
        parts = urllib.parse.urlsplit(req.full_url).path.split("/")[1:]
        if parts == ["v1", "packages"]:
            rows = [SC.row(n, v, self.packages[(n, v)], has_record=(n, v) in self.records, sha256=self.sha_listed[(n, v)]) for n, v in self.packages]
            return SC.listing(rows)
        key = tuple(parts[2:4])
        if len(parts) == 4 and key in self.packages:
            return SC.download(self.packages[key])
        if len(parts) == 5 and parts[4] == "record" and key in self.records:
            return SC.record_answer(self.records[key])
        raise SC.no_version(req.full_url)


@pytest.fixture
def world(tmp_path):
    server = Server(tmp_path, store={"api_base": STORE, "key_file": "etc/oap-host/host.key"})
    return server, StandInStore()


def nothing_kept(server):
    folder = server.path("var/lib/oap-host/store")
    packages = server.path("var/lib/oap-host/packages")
    return (not os.path.isdir(folder) or not os.listdir(folder)) and (not os.path.isdir(packages) or not os.listdir(packages))


def journal(server):
    with open(server.path("var/lib/oap-host/journal.jsonl"), encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if '"store"' in line]


def test_the_host_lists_the_store_with_its_own_key_and_marks_what_is_newer(world):
    server, store = world
    server.install(server.seal("1.0.0"))
    store.put(sealed(server, "1.0.0")[0])
    store.put(sealed(server, "1.1.0")[0], "1.1.0")
    rows = S.listing(server.host(), opener=store.open)
    assert [(r["version"], r["installed"], r["newer"]) for r in rows] == [("1.0.0", "1.0.0", False), ("1.1.0", "1.0.0", True)]
    assert all(h.get("Authorization") == "Bearer " + HOST_KEY for _u, h in store.asked)
    assert all(u.startswith(STORE + "/v1/packages") and HOST_KEY not in u for u, _h in store.asked)


def test_a_fetch_checks_the_seal_here_keeps_the_package_and_an_approved_install_uses_it(world):
    server, store = world
    data, manifest = sealed(server)
    store.put(data)
    got = S.fetch(server.host(), APP, "1.0.0", opener=store.open)
    sha = hashlib.sha256(data).hexdigest()
    assert got["sha256"] == sha and got["build_record"] and got["kind"] == "application"
    cache = server.path("var/lib/oap-host/packages/%s.oappkg" % sha)
    with open(cache, "rb") as fh:
        assert fh.read() == data
    assert journal(server)[-1]["result"] == "ok"
    # the administrator's approved install, from the record, uses these very bytes: the Host never asks the API for them
    h = server.install(Package(sha, cache, manifest))
    assert h.state["apps"][APP]["version"] == "1.0.0"
    assert any(r[0] == "service" and r[1] == "start" for r in server.ran)


def test_an_update_from_the_store_goes_through_the_record_like_any_update(world):
    server, store = world
    server.install(server.seal("1.0.0"))
    data, manifest = sealed(server, "1.1.0")
    store.put(data, "1.1.0")
    got = S.fetch(server.host(), APP, "1.1.0", opener=store.open)
    h = server.host()
    h.consider(server.entry(Package(got["sha256"], got["path"], manifest), action="update", requested_at="2026-11-16"))
    assert server.host().state["apps"][APP]["version"] == "1.1.0"


@pytest.mark.parametrize("bad, words", [
    ({"key": "stranger"}, "the seal does not match"),
    ({"drop_seal": True}, "unsealed"),
    ({"change_file": True}, "changed after sealing"),
])
def test_a_bad_seal_from_the_store_is_refused_and_nothing_is_kept(world, bad, words):
    server, store = world
    if bad.get("key") == "stranger":
        bad = {"key": Ed25519PrivateKey.generate()}
    store.put(sealed(server, **bad)[0])
    with pytest.raises(Refused) as e:
        S.fetch(server.host(), APP, "1.0.0", opener=store.open)
    assert words in e.value.reason, e.value.reason
    assert nothing_kept(server)
    assert journal(server)[-1]["result"] == "refused" and words in journal(server)[-1]["reason"]


def test_bytes_that_are_not_the_ones_the_store_lists_are_refused(world):
    server, store = world
    store.put(sealed(server)[0], listed_sha="a" * 64)
    with pytest.raises(Refused) as e:
        S.fetch(server.host(), APP, "1.0.0", opener=store.open)
    assert "not the one the store lists" in e.value.reason and nothing_kept(server)


def test_a_build_record_naming_another_manifest_is_refused(world):
    server, store = world
    store.put(sealed(server)[0])
    store.records[(APP, "1.0.0")]["manifest_sha256"] = "b" * 64
    with pytest.raises(Refused) as e:
        S.fetch(server.host(), APP, "1.0.0", opener=store.open)
    assert "build record" in e.value.reason and nothing_kept(server)


def test_a_version_the_store_does_not_list_or_a_wrong_key_is_refused(world):
    server, store = world
    with pytest.raises(Refused) as e:
        S.fetch(server.host(), APP, "2.0.0", opener=store.open)
    assert "does not list" in e.value.reason
    with open(server.path("etc/oap-host/host.key"), "w") as fh:
        fh.write("another-key")
    with pytest.raises(Refused) as e:
        S.listing(server.host(), opener=store.open)
    assert "refused this server's key (401)" in e.value.reason


def test_the_store_must_be_https_and_named_in_the_settings(tmp_path):
    server = Server(tmp_path, store={"api_base": "http://plain.example", "key_file": "etc/oap-host/host.key"})
    with pytest.raises(Refused) as e:
        S.store_of(server.host())
    assert "https" in e.value.reason
    bare = Server(tmp_path / "bare")
    with pytest.raises(Refused) as e:
        S.store_of(bare.host())
    assert "no package store" in e.value.reason


def test_without_its_own_store_settings_the_host_uses_its_lablynxone_api_settings(tmp_path):
    server = Server(tmp_path)
    h = server.host()
    h.conf["swarm"] = {"api_base": STORE, "key_file": "etc/oap-host/host.key"}
    st = S.store_of(h)
    assert st.base == STORE and st.key == HOST_KEY


def test_the_key_never_follows_a_redirect():
    st = S.Store(STORE, HOST_KEY)
    handler = next(h for h in st.open.__self__.handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None


def test_the_stand_in_answers_as_the_stores_contract_does(world):
    """The stand-in is held to oap/tests/store_contract.py (the store owner's confirmation, and what the real store answered to read-only
    GETs on 2026-11-18): rows carry every field, errors are {"detail": words} as JSON, a key it does not accept is 401 with
    WWW-Authenticate: Bearer, and a download carries X-Content-SHA256."""
    server, store = world
    store.packages[(APP, "1.0.0")] = b"bytes"
    store.sha_listed[(APP, "1.0.0")] = hashlib.sha256(b"bytes").hexdigest()
    client = S.Store(STORE, HOST_KEY, store.open)
    listed = json.loads(client._get("/v1/packages").read())["packages"]
    assert tuple(listed[0]) == SC.ROW_FIELDS and listed[0]["size"] == 5 and listed[0]["has_record"] is False
    got = client._get("/v1/packages/%s/1.0.0" % APP)
    assert got.headers["X-Content-SHA256"] == hashlib.sha256(b"bytes").hexdigest()
    for key, path, code, detail in ((HOST_KEY + "x", "/v1/packages", 401, "not a valid key"),
                                    (HOST_KEY, "/v1/packages/%s/9.9.9" % APP, 404, "no such package version"),
                                    (HOST_KEY, "/v1/packages/%s/9.9.9/record" % APP, 404, "no such package version")):
        try:
            store.open(urllib.request.Request(STORE + path, headers={"Authorization": "Bearer " + key}), 5)
        except urllib.error.HTTPError as e:
            assert e.code == code and json.loads(e.read()) == {"detail": detail} and e.headers["Content-Type"] == "application/json"
            assert (e.headers.get("WWW-Authenticate") == "Bearer") == (code == 401)
        else:
            raise AssertionError("the stand-in did not refuse")


# ------------------------------------------------------------------ a version sent by LabLynx (#111 R74)
class MarkedStore(StandInStore):
    """The stand-in, with some rows marked as sent to this installation by LabLynx; down makes it unreachable."""

    def __init__(self):
        super().__init__()
        self.marks, self.down = {}, False

    def open(self, req, timeout):
        if self.down:
            raise urllib.error.URLError("the store is down")
        answer = super().open(req, timeout)
        if urllib.parse.urlsplit(req.full_url).path == "/v1/packages":
            rows = json.loads(answer.read())["packages"]
            return SC.listing([dict(r, **self.marks.get(r["version"], {})) for r in rows])
        return answer


SENT_MARK = {"sent_by": "Pat Sender (LabLynx)", "sent_at": "2026-12-09T10:00:00Z"}


def test_r74_the_checked_listing_passes_the_mark_through_and_judges_a_sent_version_first(tmp_path):
    server = Server(tmp_path, store={"api_base": STORE, "key_file": "etc/oap-host/host.key"})
    store = MarkedStore()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        store.put(sealed(server, v)[0], v)
    store.marks["1.0.0"] = SENT_MARK
    rows = {r["version"]: r for r in S.checked_listing(server.host(), opener=store.open, most=0)}
    assert rows["1.0.0"]["sent_by"] == SENT_MARK["sent_by"] and rows["1.0.0"]["sent_at"] == SENT_MARK["sent_at"]
    assert rows["1.0.0"]["seal"] == "verified" and rows["1.0.0"]["kind"] == "application", "a sent version is judged even past the limit"
    assert "sent_by" not in rows["1.1.0"] and rows["1.1.0"]["seal"] == "unchecked"
    assert [r["version"] for r in S.sent_rows(list(rows.values()))] == ["1.0.0"]


def test_r74_confirm_sent_passes_only_while_the_store_still_sends_it(tmp_path):
    server = Server(tmp_path, store={"api_base": STORE, "key_file": "etc/oap-host/host.key"})
    store = MarkedStore()
    store.put(sealed(server, "1.0.0")[0])
    store.marks["1.0.0"] = SENT_MARK
    S.confirm_sent(server.host(), APP, "1.0.0", opener=store.open)
    assert journal(server)[-1] == dict(journal(server)[-1], store="confirm", result="ok")
    del store.marks["1.0.0"]                       # still in the store, no longer sent to this installation
    with pytest.raises(Refused) as e:
        S.confirm_sent(server.host(), APP, "1.0.0", opener=store.open)
    assert e.value.step == "store" and "LabLynx withdrew" in e.value.reason
    with pytest.raises(Refused) as e:
        S.confirm_sent(server.host(), APP, "2.0.0", opener=store.open)
    assert "LabLynx withdrew" in e.value.reason
    store.marks["1.0.0"] = SENT_MARK
    store.down = True
    with pytest.raises(Refused) as e:
        S.confirm_sent(server.host(), APP, "1.0.0", opener=store.open)
    assert "could not be reached" in e.value.reason and "nothing was changed" in e.value.reason


def test_r74_a_host_with_no_store_settings_makes_no_daily_read(tmp_path):
    server = Server(tmp_path)
    assert server.host().store_configured() is False
    assert Server(tmp_path / "with", store={"api_base": STORE, "key_file": "etc/oap-host/host.key"}).host().store_configured() is True
