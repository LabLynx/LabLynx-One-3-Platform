# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Three things an install decides for itself: the version it answers, where its mail goes and how far
its session cookie reaches."""
import pytest

import oap
from oap import mail, settings as settings_mod
from oap.auth import sessions


def test_the_version_is_the_stamped_one_where_an_install_stamped_it(tmp_path):
    stamp = tmp_path / "INSTALLED_VERSION"
    assert oap.read_installed_version(str(stamp)) == oap.__version__
    stamp.write_text("0.1.0+abc1234def56\n")
    assert oap.read_installed_version(str(stamp)) == "0.1.0+abc1234def56"
    stamp.write_text("\n")
    assert oap.read_installed_version(str(stamp)) == oap.__version__


def test_info_answers_the_running_version(client, world, monkeypatch):
    monkeypatch.setattr("oap.people.service.RUNNING_VERSION", "0.1.0+abc1234def56")
    assert client.get("/api/v2/info", headers=world.h("alice")).json()["oap_version"] == "0.1.0+abc1234def56"


class Rows:
    """The stored mail settings of a site that names a real mail server, with a sealed password."""

    def all(self, *_a, **_k):
        stored = {"smtp_address": "smtp.example.net", "smtp_port": "587", "smtp_encryption": "tls",
                  "smtp_username": "someone", "mail_from": "site@example.net"}
        return [{"name": k, "value": v, "is_secret": False} for k, v in stored.items()] + \
            [{"name": "smtp_password", "value": None, "is_secret": True}]


def test_a_catcher_outranks_every_stored_mail_setting():
    got = mail.settings(Rows(), settings_mod.Settings(mail_catcher="localhost:8000"))
    assert (got["host"], got["port"], got["encryption"], got["username"], got["password"]) == ("localhost", 8000, "", "", None)
    assert got["mail_from"] == "site@example.net"


def test_without_a_catcher_the_stored_settings_stand():
    with pytest.raises(mail.MailNotConfigured):            # the sealed password needs the process settings' key
        mail.settings(Rows())


@pytest.mark.parametrize("bad", ("smtp.example.net:25", "192.0.2.5:25", "localhost", "localhost:smtp", ":25"))
def test_a_catcher_must_be_on_this_machine(tmp_path, bad):
    env = tmp_path / "x.env"
    env.write_text("OAP_MAIL_CATCHER=%s\n" % bad)
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


def test_the_cookie_path_defaults_to_the_site_and_an_install_can_name_its_own(tmp_path):
    assert sessions.cookie_path(settings_mod.Settings()) == "/"
    env = tmp_path / "x.env"
    env.write_text("OAP_SESSION_COOKIE_PATH=/somewhere\nOAP_MAIL_CATCHER=localhost:8000\n")
    got = settings_mod.load(env_file=str(env))
    assert sessions.cookie_path(got) == "/somewhere" and got.mail_catcher == "localhost:8000"
