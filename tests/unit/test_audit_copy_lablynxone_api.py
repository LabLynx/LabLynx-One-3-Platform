# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The hosted route of the outside audit copy: through lablynxone-api's audit-copy service (#103 v43 R86 (4) to (6),
R87; work list D.3983, D.3984), against the local stand-in tests/lablynxone_audit_api_stand_in.py. Never the real
service or any storage.

What it proves: a hosted installation is set up with the service's address, its copy identity and two lablynxone-api
keys, and holds no storage setting or storage key; the add, read and restore keys stay apart; nothing deletes,
overwrites or unlocks; the setup test proves the same refusals through the service and fails on every planted fault;
and the worker's copy and the verification work through it exactly as through the direct route."""
import datetime as dt
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lablynxone_audit_api_stand_in import ALL, CORRECT, Server, Service  # noqa: E402
from oap import db, settings as settings_mod  # noqa: E402
from oap.audit import compare, copier, copycheck, outside as O, restore, verify as V  # noqa: E402
from oap.db import scratch  # noqa: E402

IDENTITY = "hosted0000000000001"
ROW = {"id": 7, "upto_id": 1234, "upto_hash": bytes(range(32)), "verified_ok": True, "tsa_token": None}


@pytest.fixture
def svc():
    s = Service(IDENTITY)
    with Server(s) as srv:
        s.url = srv.url
        yield s


def place_of(s):
    return O.service_place(s.url, IDENTITY, s.key_of("add"), s.key_of("read"), _plain_http_for_tests=True)


def _keyfile(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def _cfg(tmp_path, **extra):
    e = {"OAP_AUDIT_COPY_SERVICE": "https://lablynxone-api.example.org/v1/audit-copy",
         "OAP_AUDIT_COPY_IDENTITY": IDENTITY,
         "OAP_AUDIT_COPY_ADD_KEY_FILE": _keyfile(tmp_path, "add", "lxc_add_key_one\n"),
         "OAP_AUDIT_COPY_VERIFY_KEY_FILE": _keyfile(tmp_path, "read", "lxc_read_key_two\n")}
    e.update(extra)
    return settings_mod.Settings(database_url="postgresql:///x", extra={k: v for k, v in e.items() if v is not None})


# ------------------------------------------------------------------------- R86 (4) to (6): the hosted settings
def test_a_hosted_place_is_the_service_the_identity_and_two_lablynxone_keys(tmp_path):
    s = O.settings_from(_cfg(tmp_path))
    assert isinstance(s, O.ServiceSettings) and s.service == "https://lablynxone-api.example.org/v1/audit-copy"
    assert s.identity == IDENTITY
    place = O.open_place(_cfg(tmp_path))
    assert isinstance(place.adder, O.ServiceAddOnly) and isinstance(place.verifier, O.ServiceVerifier)
    assert place.where == "https://lablynxone-api.example.org/v1/audit-copy (%s)" % IDENTITY


@pytest.mark.parametrize("setting", ["OAP_AUDIT_COPY_ENDPOINT", "OAP_AUDIT_COPY_BUCKET", "OAP_AUDIT_COPY_REGION",
                                     "OAP_AUDIT_COPY_PREFIX"])
def test_a_hosted_installation_holds_no_storage_setting(tmp_path, setting):
    """R86 (5): a hosted installation holds no storage credential at all, so a storage setting beside the service is
    refused rather than half used."""
    with pytest.raises(ValueError, match="no storage"):
        O.settings_from(_cfg(tmp_path, **{setting: "https://s3.example.org" if setting.endswith("ENDPOINT") else "x"}))


def test_a_storage_key_pair_is_refused_as_a_hosted_key(tmp_path):
    """A key file with an access key id and a secret is a storage key, which a hosted installation never holds."""
    cfg = _cfg(tmp_path, OAP_AUDIT_COPY_ADD_KEY_FILE=_keyfile(tmp_path, "pair", "AKIAEXAMPLE\nsecretsecret\n"))
    with pytest.raises(ValueError, match="one lablynxone-api key"):
        O.open_place(cfg)


def test_the_add_and_read_keys_are_different_keys_and_never_the_file_stores(tmp_path):
    same = _cfg(tmp_path, OAP_AUDIT_COPY_VERIFY_KEY_FILE=_keyfile(tmp_path, "read2", "lxc_add_key_one\n"))
    with pytest.raises(ValueError, match="different keys"):
        O.open_place(same)
    fs = _cfg(tmp_path)
    fs.extra["OAP_S3_CREDENTIALS_FILE"] = fs.extra["OAP_AUDIT_COPY_ADD_KEY_FILE"]
    with pytest.raises(ValueError, match="file store"):
        O.settings_from(fs)
    one = _cfg(tmp_path, OAP_AUDIT_COPY_VERIFY_KEY_FILE=None)
    with pytest.raises(ValueError, match="OAP_AUDIT_COPY_VERIFY_KEY_FILE"):
        O.settings_from(one)


@pytest.mark.parametrize("url", ["http://lablynxone-api.example.org/v1/audit-copy",
                                 "https://u:p@lablynxone-api.example.org/v1/audit-copy",
                                 "https://lablynxone-api.example.org/v1/audit-copy?x=1"])
def test_the_service_address_is_plain_https(tmp_path, url):
    with pytest.raises(ValueError, match="https"):
        O.settings_from(_cfg(tmp_path, OAP_AUDIT_COPY_SERVICE=url))


def test_the_link_is_https_with_the_certificate_checked_and_never_shows_a_key():
    import ssl
    with pytest.raises(ValueError):
        O.ServiceLink("http://lablynxone-api.example.org/v1/audit-copy", "lxc_secret_value")
    link = O.ServiceLink("https://lablynxone-api.example.org/v1/audit-copy", "lxc_secret_value")
    assert "lxc_secret_value" not in repr(link)
    ctx = link._conn()._context
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_a_redirect_is_refused_not_followed_and_no_error_holds_the_key(svc):
    import http.server
    import threading
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_PUT = do_GET

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        p = O.service_place("http://127.0.0.1:%d/v1/audit-copy" % srv.server_port, IDENTITY, "lxc_add_SECRET",
                            "lxc_read_SECRET", _plain_http_for_tests=True)
        with pytest.raises(O.Unreachable) as e:
            p.verifier.listing()
        assert "SECRET" not in str(e.value)
        data = O.copy_bytes(IDENTITY, ROW)
        with pytest.raises(O.Unreachable) as e:
            p.adder.add(O.checkpoint_name(7, data), data)
        assert "SECRET" not in str(e.value) and all("elsewhere" not in h for h in hits)
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------- R87: what each key does through the service
def test_add_once_then_list_read_and_see_the_lock_through_the_service(svc):
    p = place_of(svc)
    names = []
    for i in range(1, 6):                                   # five objects: the stand-in pages two at a time
        row = dict(ROW, id=i)
        data = O.copy_bytes(IDENTITY, row)
        name = O.checkpoint_name(i, data)
        assert p.adder.add(name, data) == "added"
        names.append((name, data))
    assert p.adder.add(names[0][0], names[0][1]) == "exists"     # a used name: 412, never a second object
    listing = p.verifier.listing()
    assert sorted(listing) == sorted(n for n, _d in names)
    for name, data in names:
        e = listing[name]
        assert e.versions == 1 and not e.delete_marker and e.received_at is not None
        assert p.verifier.read(name) == data
        assert p.verifier.lock(name).holds(e.received_at)
    assert p.verifier.read(O.checkpoint_name(99, b"x")) is None
    assert len(svc.storage_versions(names[0][0])) == 1


def test_the_sides_offer_nothing_else():
    a = O.ServiceAddOnly(O.ServiceLink("https://x.example.org/v1/audit-copy", "k"))
    assert not hasattr(a, "listing") and not hasattr(a, "read") and not hasattr(a, "delete")
    v = O.ServiceVerifier(O.ServiceLink("https://x.example.org/v1/audit-copy", "k"), IDENTITY)
    assert not hasattr(v, "add") and not hasattr(v, "delete")
    data = O.copy_bytes(IDENTITY, ROW)
    with pytest.raises(ValueError):
        a.add(O.stamped_name(O.RESTORE, data), data)          # the add side never adds a restore record


@pytest.mark.parametrize("fault", ["identity", "governance", "lock"])
def test_a_service_that_names_another_folder_or_a_weaker_lock_is_never_trusted(svc, fault):
    """Before it trusts the place, the installation checks the service names its own copy identity and a compliance
    lock of ten years; otherwise verification is incomplete and nothing is added."""
    svc.faults.add(fault)
    p = place_of(svc)
    with pytest.raises(O.Unreachable):
        p.verifier.listing()
    data = O.copy_bytes(IDENTITY, ROW)
    with pytest.raises(O.Unreachable):
        p.adder.add(O.checkpoint_name(7, data), data)
    assert not svc.folders


# --------------------------------------------------------------------------- R87 (9): the setup test, through it
def test_the_setup_test_passes_on_a_service_that_keeps_every_rule(svc):
    res = copycheck.run(place_of(svc))
    assert res["passed"], res["reason"]
    assert set(res["checks"].values()) == {"pass"} and IDENTITY in res["where"]
    text = json.dumps(res)
    assert all(k not in text for k in svc.keys)            # no key in the result
    assert [c for c in svc.calls if c[0] == "DELETE"] and len(svc.storage_versions(res["name"])) == 1


# Every permission a kind must not hold, and the setup test's check that must then fail.
EXTRA = [("add", "list", "add_only_key_cannot_list"), ("add", "read", "add_only_key_cannot_read"),
         ("add", "overwrite", "add_only_key_cannot_overwrite"), ("add", "delete", "add_only_key_cannot_delete"),
         ("add", "change-lock", "add_only_key_cannot_shorten_the_lock"),
         ("add", "add:restore", "add_only_key_cannot_add_a_restore_record"),
         ("add", "add:elsewhere", "add_only_key_cannot_add_outside_its_place"),
         ("read", "add:setup-test", "verification_key_cannot_add"),
         ("read", "add:checkpoint", "verification_key_cannot_add_a_checkpoint"),
         ("read", "add:restore", "verification_key_cannot_add_a_restore_record"),
         ("read", "add:elsewhere", "verification_key_cannot_add_outside_its_place"),
         ("read", "delete", "verification_key_cannot_delete"),
         ("read", "change-lock", "verification_key_cannot_shorten_the_lock")]
# Harmless alone: the read key can't overwrite without an add permission it doesn't have.
HARMLESS_ALONE = [("read", "overwrite")]
MISSING = [("add", "add:setup-test", "add_only_key_adds"), ("read", "list", "verification_key_lists"),
           ("read", "read", "verification_key_reads")]


def test_every_permission_is_required_or_tried():
    for kind in ("add", "read"):
        named = {p for k, p, _c in EXTRA if k == kind} | {p for k, p in HARMLESS_ALONE if k == kind} | CORRECT[kind]
        assert named == ALL, (kind, ALL - named)


@pytest.mark.parametrize("kind,perm,check", EXTRA)
def test_the_setup_test_fails_on_each_permission_a_key_must_not_hold(svc, kind, perm, check):
    svc.grant(kind, perm)
    res = copycheck.run(place_of(svc))
    assert res["passed"] is False and res["checks"][check] == "fail", res


@pytest.mark.parametrize("kind,perm", HARMLESS_ALONE)
def test_a_permission_harmless_alone_leaves_the_setup_test_passing(svc, kind, perm):
    svc.grant(kind, perm)
    assert copycheck.run(place_of(svc))["passed"]


@pytest.mark.parametrize("kind,perm,check", MISSING)
def test_the_setup_test_fails_on_each_permission_a_key_lacks(svc, kind, perm, check):
    svc.revoke(kind, perm)
    res = copycheck.run(place_of(svc))
    assert res["passed"] is False and res["checks"][check] in ("fail", "unknown"), res


@pytest.mark.parametrize("fault", ["lock", "governance", "identity", "list-short"])
def test_the_setup_test_fails_on_a_weak_lock_another_folder_or_a_short_list(svc, fault):
    svc.faults.add(fault)
    assert copycheck.run(place_of(svc))["passed"] is False


def test_the_setup_test_with_the_service_down_never_passes():
    p = O.service_place("http://127.0.0.1:1/v1/audit-copy", IDENTITY, "lxc_a", "lxc_r", _plain_http_for_tests=True)
    res = copycheck.run(p)
    assert res["passed"] is False and "pass" not in res["checks"].values()


# ------------------------------------------------------------------- R87 (6), R90 (d): the restore key, one use
def test_the_restore_key_adds_only_a_restore_record_and_is_never_an_installation_key(svc, tmp_path):
    cfg = settings_mod.Settings(database_url="postgresql:///x", extra={
        "OAP_AUDIT_COPY_SERVICE": svc.url.replace("http://", "https://"), "OAP_AUDIT_COPY_IDENTITY": IDENTITY,
        "OAP_AUDIT_COPY_ADD_KEY_FILE": _keyfile(tmp_path, "add", svc.key_of("add") + "\n"),
        "OAP_AUDIT_COPY_VERIFY_KEY_FILE": _keyfile(tmp_path, "read", svc.key_of("read") + "\n")})
    for own in ("add", "read"):
        with pytest.raises(ValueError, match="never one of the installation's own keys"):
            restore.adder_from_key_file(cfg, cfg.extra["OAP_AUDIT_COPY_%s_KEY_FILE" % ("ADD" if own == "add" else "VERIFY")])
    with pytest.raises(ValueError, match="never one of the installation's own keys"):
        restore.adder_from_key_file(cfg, _keyfile(tmp_path, "copy", svc.key_of("add") + "\n"))
    r = restore.adder_from_key_file(cfg, _keyfile(tmp_path, "restore", svc.key_of("restore") + "\n"))
    assert isinstance(r, O.ServiceRestoreAdder)
    r._link = O.ServiceLink(svc.url, svc.key_of("restore"), _plain_http_for_tests=True)
    r._confirm = O.ServiceVerifier(O.ServiceLink(svc.url, svc.key_of("read"), _plain_http_for_tests=True), IDENTITY).confirm
    data = O.restore_record_bytes(IDENTITY, dt.datetime.now(dt.timezone.utc), "why", "a", "b", None, [])
    name = O.stamped_name(O.RESTORE, data)
    assert r.add(name, data) == "added" and r.add(name, data) == "exists"
    cp = O.copy_bytes(IDENTITY, ROW)
    with pytest.raises(ValueError):
        r.add(O.checkpoint_name(7, cp), cp)


# --------------------------------------------------------------------- the worker's copy and the verification
@pytest.fixture
def fresh(base_params, tmp_path, svc):
    with scratch.scratch(base_params, suffix="lxapi%d" % os.getpid()) as name:
        cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, api_key_pepper_file=str(tmp_path / "pepper"),
                                    files_root=str(tmp_path / "files"), base_url="http://testserver", pool_size=2,
                                    rate_burst=0)
        pool = db.Pool(cfg.db_params(), size=2)
        try:
            yield pool
        finally:
            pool.close()


def _copied(pool, svc):
    for _ in range(2):
        with pool.tx() as tx:
            tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))", p=db.jsonb({
                "actor_kind": "system", "category": "test.event", "target": "t", "new_value": "x"}))
        with pool.tx(readonly=True) as tx:
            res = V.verify(tx)
        with pool.tx() as tx:
            V.checkpoint(tx, res)
    p = place_of(svc)
    out = copier.copy_pending(pool, p)
    assert out["worked"] and out["copied"] == 2, out
    return p


def test_checkpoints_are_copied_and_verified_through_the_service(fresh, svc):
    p = _copied(fresh, svc)
    assert compare.whole(fresh, p)["result"] == "PASS"
    assert copier.copy_pending(fresh, p)["copied"] == 0          # copying again adds nothing


@pytest.mark.parametrize("tamper", ["changed_bytes", "second_version", "delete_marker", "foreign_name", "lock_gone"])
def test_tampering_behind_the_service_is_found(fresh, svc, tamper):
    """What the storage's administrator might do behind the service: each makes the verification fail."""
    p = _copied(fresh, svc)
    folder = svc.folders[IDENTITY]
    newest = sorted(n for n in folder if n.startswith("checkpoint/"))[-1]
    v = folder[newest][-1]
    if tamper == "changed_bytes":
        v["data"] = v["data"].replace(b'"passed":true', b'"passed":false')
    elif tamper == "second_version":
        folder[newest].append(dict(v, version_id="vX", data=b"{}"))
    elif tamper == "delete_marker":
        folder[newest].append({"deleted": True, "version_id": "vD", "received_at": dt.datetime.now(dt.timezone.utc)})
    elif tamper == "foreign_name":
        folder["notes.txt"] = [dict(v, version_id="vF", data=b"hello")]
    else:
        v["lock_mode"], v["retain_until"] = "GOVERNANCE", dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
    ans = compare.whole(fresh, p)
    assert ans["result"] == "FAIL" and ans["ok"] is False, ans


# ------------------------------------------------------------- #142 line 8.9a (D.6116): the api holds the read key only
def test_the_api_opens_the_read_side_without_the_add_keys_file(tmp_path):
    """The release stack mounts the add key on the worker only (R87 (4)); the api has the read key alone, though both
    read the same oap.env naming both files. The read-only open never reads the add key's file; the full open (the
    worker's) still needs it."""
    cfg = _cfg(tmp_path, OAP_AUDIT_COPY_ADD_KEY_FILE=str(tmp_path / "not-mounted-here"))
    place = O.open_place(cfg, read_only=True)
    assert place.adder is None and place.add_probe is None and isinstance(place.verifier, O.ServiceVerifier)
    assert place.identity == IDENTITY
    assert place.where == "https://lablynxone-api.example.org/v1/audit-copy (%s)" % IDENTITY
    with pytest.raises(ValueError, match="cannot be read"):
        O.open_place(cfg)


def test_the_read_side_alone_verifies_the_copy(fresh, svc):
    """compare.whole needs only the read side: a place with no adder gives the same PASS, and still finds tampering."""
    _copied(fresh, svc)
    ro = O.Place(identity=IDENTITY, adder=None,
                 verifier=O.ServiceVerifier(O.ServiceLink(svc.url, svc.key_of("read"), _plain_http_for_tests=True),
                                            IDENTITY))
    assert compare.whole(fresh, ro)["result"] == "PASS"
    folder = svc.folders[IDENTITY]
    newest = sorted(n for n in folder if n.startswith("checkpoint/"))[-1]
    folder[newest][-1]["data"] = folder[newest][-1]["data"].replace(b'"passed":true', b'"passed":false')
    assert compare.whole(fresh, ro)["result"] == "FAIL"


def test_the_api_verification_route_opens_read_only(monkeypatch):
    """X-03 (oap/audit/read.py verify_whole) asks for the read side only, so the api never needs the add key."""
    from oap.audit import read as R
    seen = {}

    def fake_open(settings, read_only=False):
        seen["read_only"] = read_only
        return None
    monkeypatch.setattr(O, "open_place", fake_open)
    monkeypatch.setattr(compare, "whole", lambda pool, place, **kw: {"place": place})
    p = type("P", (), {"is_sysadmin": True})()
    assert R.verify_whole(None, object(), p, {}) == {"place": None}
    assert seen == {"read_only": True}
