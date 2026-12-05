# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.1272: a marker added to a page to return to goes into the page's query, before any #fragment, never inside it."""
import pytest

from oap.auth import saml


@pytest.mark.parametrize("page, want", [
    ("/one", "/one?sso=none"),
    ("/one?a=1", "/one?a=1&sso=none"),
    ("/one#/team/4", "/one?sso=none#/team/4"),
    ("/one?a=1#/x?y=2", "/one?a=1&sso=none#/x?y=2"),
    ("/one#", "/one?sso=none#"),
    ("", "?sso=none"),
])
def test_the_marker_goes_before_the_fragment(page, want):
    assert saml._with_marker(page, "sso", "none") == want


def test_the_fragment_is_kept_whole():
    got = saml._with_marker("/a#b#c", "k", "v w")
    assert got == "/a?k=v+w#b#c"
