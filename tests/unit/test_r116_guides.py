# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Customers are told how to keep email addresses and accounts safe (#103 R116 (1), (3)), and the guides never say that
this, or binding, removes the risk of matching accounts by email address (R76, C37: the finding stays open). Reads the
two guides only; touches no live system."""
import os
import re

DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "docs")


def _read(name):
    with open(os.path.join(DOCS, name), encoding="utf-8") as fh:
        return re.sub(r"\s+", " ", fh.read())


def test_both_guides_say_the_two_things_in_plain_words():
    for name in ("admin-guide.md", "install-guide.md"):
        text = _read(name)
        assert "never give an email address that belonged to one person to a different person" in text.lower(), name
        assert re.search(r"turn off a person's account in LabLynx\.One 3 (\(archive it\) )?when that person leaves",
                         text, re.I), name


def test_the_install_guide_has_the_handover_record_of_telling_the_contact():
    text = _read("install-guide.md")
    assert "Write in the setup record the contact's name, the date and that they were told" in text


def test_neither_guide_says_the_risk_is_removed_closed_or_accepted():
    for name in ("admin-guide.md", "install-guide.md"):
        text = _read(name).lower()
        assert "doesn't remove" in text or "does not remove" in text or "doesn't remove it" in text, name
        for claim in ("removes the risk", "eliminates the risk", "risk is accepted", "finding is closed",
                      "closes the risk", "fully protects"):
            assert claim not in text, (name, claim)


def test_the_admin_guide_says_who_approves_and_what_an_end_date_means():
    text = _read("admin-guide.md")
    assert "Only a site administrator approves an account" in text
    assert "nobody can do either for their own account" in text
    assert "the end of that day in the installation's time zone" in text
    assert "told only that they can't sign in, never which reason" in text


def test_the_install_guide_says_what_the_handover_check_does_and_does_not_check():
    text = _read("install-guide.md")
    assert "refuses to hand over an installation whose record doesn't say so" in text
    assert "oap handover-check" in text and "`told_email_rules`" in text
