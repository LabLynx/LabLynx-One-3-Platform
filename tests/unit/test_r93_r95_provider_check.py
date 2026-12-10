# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R93 (3): a sign-in provider is turned on, or its certificate, address or identifier changed, only with a check
of those exact values in the same request; R95 (7): a site administrator reads whether each provider's multi-factor
values are listed, not listed or unknown, never the confirmation."""
import datetime as dt
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from oap import settings as settings_mod
from oap.main import create_app

CERT = "MIIBcertificateForR93A=="          # base64 text standing in for a certificate's DER
OTHER = "MIIBanotherCertificateA="
LISTED, UNLISTED = "https://idp.listed.example/r93", "https://idp.unlisted.example/r93"


def _fp(x):
    """The platform's one fingerprint form (work list D.4601): the SHA-256 of the certificate's DER."""
    import base64
    return hashlib.sha256(base64.b64decode("".join(x.split()))).hexdigest()


def _col(x):
    """What oap.idp_certs.sha256 holds: a hash of the stored text, which no check compares with a fingerprint."""
    return hashlib.sha256("".join(x.split()).encode()).hexdigest()


@pytest.fixture(scope="module")
def record_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("setup") / "setup-record.json"
    path.write_text(json.dumps({"installation": "r93-test", "providers": [
        {"entityid": LISTED, "mfa_values": [{"value": "http://schemas.example/mfa", "meaning": "more than one factor"}],
         "mfa_confirmation": "PROVIDER-LETTER-SECRET-REF"},
        {"entityid": UNLISTED, "mfa_values": []}]}))
    return str(path)


@pytest.fixture(scope="module")
def release(cfg, record_file, world):
    c = settings_mod.Settings(**{**cfg.__dict__, "extra": dict(cfg.extra, OAP_SETUP_RECORD_FILE=record_file)})
    # The tests' database account is a superuser; the start check of #103 R103 has its own tests (test_r103_audit_account.py).
    from unittest import mock
    with mock.patch("oap.db.audit_account.start_check", lambda pool, cfg: []):
        with TestClient(create_app(c)) as client:
            yield client


def _check(**over):
    c = {"way": "fingerprint", "confirmed_by": "checker@example.com",
         "confirmed_at": dt.datetime.now(dt.timezone.utc).isoformat(), "fingerprint": _fp(CERT)}
    c.update(over)
    return c


def _provider(entityid, check=None, enabled=1, certs=(CERT,)):
    body = {"name": "R93 " + entityid, "entityid": entityid, "email_attr": "mail", "enabled": enabled,
            "certs": list(certs), "endpoints": [{"location": "https://idp.example.invalid/sso", "binding": 0}]}
    if check is not None:
        body["check"] = check
    return body


@pytest.mark.parametrize("check,why", [
    (None, "needs a check"),
    (_check(way="email"), "check.way"),
    (_check(confirmed_by="sys@example.com"), "can't be the one making the change"),
    (_check(confirmed_at=(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=40)).isoformat()), "too old"),
    (_check(fingerprint=_fp(OTHER)), "for other values"),
    (_check(way="signed_metadata"), "certificate_route"),
])
def test_turning_on_a_provider_without_a_good_check_is_refused_and_changes_nothing(release, world, pool, check, why):
    r = release.post("/api/v2/idps", json=_provider(LISTED, check), headers=world.h("sys"))
    assert r.status_code in (400, 403) and why in r.text, r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.idps WHERE entityid = :e", e=LISTED) == 0


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): this test asserted a refusal
# the platform no longer makes, and now asserts the provider is turned on.
def test_a_provider_whose_multi_factor_values_arent_listed_can_be_turned_on(release, world, pool):
    r = release.post("/api/v2/idps", json=_provider(UNLISTED, _check()), headers=world.h("sys"))
    assert r.status_code == 201, r.text
    with pool.tx() as tx:                                    # leave the module's later tests the state they expect
        tx.run("DELETE FROM oap.idps WHERE entityid = :e", e=UNLISTED)


def test_a_good_check_turns_it_on_is_audited_names_it_for_first_sign_ins_and_a_new_cert_needs_a_new_check(
        release, world, pool):
    r = release.post("/api/v2/idps", json=_provider(LISTED, _check(way="signed_metadata", certificate_route="courier")),
                     headers=world.h("sys"))
    assert r.status_code == 201, r.text
    iid = int(r.headers["location"].rsplit("/", 1)[1])
    one = release.get("/api/v2/idps/%d" % iid, headers=world.h("sys")).json()
    assert one["enabled"] == 1 and one["first_sign_in"] == 1 and one["mfa_values"] == "listed"
    with pool.tx(readonly=True) as tx:
        row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'idp.check' ORDER BY id DESC LIMIT 1")
    assert row["detail"]["way"] == "signed_metadata" and row["detail"]["fingerprint"] == _fp(CERT)
    # a new certificate without a check of it is refused, and the old one stays in use
    assert release.patch("/api/v2/idps/%d" % iid, json={"certs": [OTHER]}, headers=world.h("sys")).status_code == 403
    assert release.patch("/api/v2/idps/%d" % iid, json={"certs": [OTHER], "check": _check()},
                         headers=world.h("sys")).status_code == 403                     # a check of the old values
    with pool.tx(readonly=True) as tx:
        assert [r["sha256"] for r in tx.all("SELECT sha256 FROM oap.idp_certs WHERE idp_id = :i", i=iid)] == [_col(CERT)]
    ok = release.patch("/api/v2/idps/%d" % iid, json={"certs": [OTHER], "check": _check(fingerprint=_fp(OTHER))},
                       headers=world.h("sys"))
    assert ok.status_code == 200, ok.text
    # a change that touches none of the checked values needs no check
    assert release.patch("/api/v2/idps/%d" % iid, json={"name": "R93 renamed"}, headers=world.h("sys")).status_code == 200


def test_the_read_says_listed_not_listed_or_unknown_and_never_the_confirmation(release, client, world):
    rows = release.get("/api/v2/idps", headers=world.h("sys")).json()
    assert all(r["mfa_values"] in ("listed", "not_listed") for r in rows)
    assert "PROVIDER-LETTER-SECRET-REF" not in json.dumps(rows)
    # an installation with no setup record (a demonstration or a test) answers unknown, and its rules don't change
    assert all(r["mfa_values"] == "unknown" for r in client.get("/api/v2/idps", headers=world.h("sys")).json())


# ---------------------------------------------------------- R93 (3): refreshes and start add nothing unchecked
from oap import start  # noqa: E402
from oap.people import idp_refresh as IR  # noqa: E402
from oap.audit.writer import Actor  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def _setup_record_checked_elsewhere():
    """This file tests another requirement with a short setup record; the record's completeness and the start-up
    refusal are tested in test_r93_handover.py (#103 R93 (2), (5))."""
    from oap.people import handover
    mp = pytest.MonkeyPatch()
    mp.setattr(handover, "start_check", lambda cfg: None)
    yield
    mp.undo()


def test_a_refresh_bringing_an_enabled_provider_unchecked_values_is_refused_whole(pool):
    with pool.tx() as tx:
        sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES ('https://md.r93.test/x', true) RETURNING id")
        iid = tx.val("INSERT INTO oap.idps (name, entityid, enabled, source_id, email_attr) VALUES "
                     "('R93 src', 'https://idp.r93src.test', true, :s, 'mail') RETURNING id", s=sid)
        tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, 0, :x, :h)", i=iid, x=CERT,
               h=_col(CERT))
        tx.run("INSERT INTO oap.idp_endpoints (idp_id, is_slo, binding, location) VALUES (:i, false, 0, 'https://a/sso')",
               i=iid)
    pv = {"entityid": "https://idp.r93src.test", "name": "R93 src", "certs": [(0, OTHER)],
          "endpoints": [(False, 0, "https://a/sso")]}
    sysact = Actor(kind="system")
    with pytest.raises(Exception, match="haven't been checked"):
        with pool.tx() as tx:
            IR.apply(tx, sysact, sid, [pv], verified=True, checked_only=True)
    with pool.tx(readonly=True) as tx:
        assert [r["x509"] for r in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i", i=iid)] == [CERT]
    with pool.tx() as tx:                              # the same values refresh as before
        IR.apply(tx, sysact, sid, [dict(pv, certs=[(0, CERT)])], verified=True, checked_only=True)
    with pool.tx() as tx:                              # and an installation with no setup record keeps today's rule
        IR.apply(tx, sysact, sid, [pv], verified=True, checked_only=False)
        assert [r["x509"] for r in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i", i=iid)] == [OTHER]
        tx.run("DELETE FROM oap.idps WHERE id = :i", i=iid)
        tx.run("DELETE FROM oap.idp_sources WHERE id = :s", s=sid)


def test_with_a_setup_record_start_turns_no_provider_on(pool, cfg, record_file):
    called = []
    real = start.sign_in_provider
    start.sign_in_provider = lambda *a, **k: called.append(1) or [99]
    try:
        with_record = settings_mod.Settings(idp_metadata_url="https://md.r93.test/one",
                                            extra={"OAP_SETUP_RECORD_FILE": record_file})
        done = start.run(with_record, pool, lambda: b"x" * 32)
        assert called == [] and done.get("sign_in_provider") in ([], None)
        start.run(settings_mod.Settings(idp_metadata_url="https://md.r93.test/one"), pool, lambda: b"x" * 32)
        assert called == [1]
    finally:
        start.sign_in_provider = real
