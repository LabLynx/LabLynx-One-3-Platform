# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R110: other outside connections are declared, encrypted and checked; on a release installation anything less is
refused unless it is a listed, complete exception; the database takes none; the kept list matches the code."""
import json
import os
import subprocess
import sys

import pytest

from oap import connections, mail
from oap.files import s3
from oap.people import idp_refresh
from oap.signing import tsa
from oap.audit import outside

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def release(monkeypatch):
    monkeypatch.setattr(connections, "_release", True)


@pytest.fixture
def listed(monkeypatch):
    def put(rows):
        monkeypatch.setattr(connections, "exceptions", lambda: [r for r in rows if True])
    return put


def good_mail(**kw):
    c = {"host": "mail.example.org", "port": 465, "encryption": "ssl", "verify": True, "username": "", "password": None,
         "mail_from": "a@b.c"}
    c.update(kw)
    return c


def test_off_a_release_installation_nothing_changes(monkeypatch):
    monkeypatch.setattr(connections, "_release", False)
    mail._release_rule(good_mail(encryption="", verify=False))
    s3.S3Store("http://s3.local:9000", "b", "r", "a", "s", verify_tls=False)


def test_mail_plain_or_unchecked_is_refused_on_a_release_installation(release):
    mail._release_rule(good_mail())
    mail._release_rule(good_mail(encryption="tls"))
    for bad in ({"encryption": ""}, {"encryption": "none"}, {"verify": False}, {"encryption": "tls", "verify": False}):
        with pytest.raises(mail.MailRefused):
            mail._release_rule(good_mail(**bad))
    with pytest.raises(mail.MailRefused):
        mail.send(good_mail(encryption="none"), None)      # refused before a socket is opened


def test_file_storage_plain_or_unchecked_is_refused(release):
    s3.S3Store("https://s3.example.org", "b", "r", "a", "s")
    for url, verify in (("http://s3.example.org", True), ("https://s3.example.org", False)):
        with pytest.raises(connections.ConnectionRefused):
            s3.S3Store(url, "b", "r", "a", "s", verify_tls=verify)


def test_timestamp_authority_metadata_source_and_audit_copy_need_https(release):
    with pytest.raises(tsa.TSAError, match="R110"):
        tsa.fetch("http://tsa.example.org/ts", b"x" * 32)
    with pytest.raises(idp_refresh.RefreshError, match="R110"):
        idp_refresh.fetch("http://idp.example.org/metadata", allow_http=True)
    with pytest.raises(connections.ConnectionRefused):
        outside._Link("http://copy.example.org", "b", "r", "base/", "a", "s", _plain_http_for_tests=True)


def test_a_complete_exception_allows_one_connection_only(release, listed):
    ok = {"connection": "email", "rule": "relay inside the hospital", "proof": "tests/x::y", "approved_by": "John Jones",
          "approved_on": "2026-12-03"}
    listed([ok])
    mail._release_rule(good_mail(encryption=""))
    with pytest.raises(connections.ConnectionRefused):
        s3.S3Store("http://s3.example.org", "b", "r", "a", "s")


def test_exceptions_missing_a_part_or_for_the_database_are_not_exceptions(monkeypatch, tmp_path):
    full = {"connection": "email", "rule": "r", "proof": "p", "approved_by": "J", "approved_on": "d"}
    rows = [dict(full, rule=""), dict(full, proof=" "), dict(full, approved_by=""), dict(full, approved_on=None),
            dict(full, connection="database"), dict(full, connection="nothing"), "x"]
    f = tmp_path / "e.json"
    f.write_text(json.dumps({"exceptions": rows}))
    monkeypatch.setattr(connections, "EXCEPTIONS_FILE", str(f))
    assert connections.exceptions() == []
    f.write_text(json.dumps({"exceptions": [full]}))
    assert connections.exceptions() == [full]


def test_none_is_listed_as_shipped():
    assert connections.exceptions() == []
    assert connections.BY_ID["database"]["exception_allowed"] is False


def test_configure_reads_the_installation_kind(monkeypatch):
    from types import SimpleNamespace
    assert connections.configure(SimpleNamespace(extra={"OAP_SETUP_RECORD_FILE": "/x"})) is True
    assert connections.configure(SimpleNamespace(extra={})) is False


def test_the_kept_list_matches_the_code_and_every_connection_module_is_in_it():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "outside_connections.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_a_module_that_opens_a_connection_and_is_not_listed_is_found(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import outside_connections as oc
    monkeypatch.setattr(connections, "CONNECTIONS", tuple(c for c in connections.CONNECTIONS if c["id"] != "email"))
    assert "oap/mail.py" in oc.unlisted()
