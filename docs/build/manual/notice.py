# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The copyright and license notice every LabLynx OAP guide carries, written once. The year is the release
record's, never the clock. The guides are licensed CC BY 4.0, as the rest of the Platform's documentation is."""
import html as _html
import re

COMPANY = "LabLynx, Inc."
KIND_CC_BY = "cc-by"
CC_BY_URL = "https://creativecommons.org/licenses/by/4.0/"
CC_BY_STATEMENT = ("Licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0). " + CC_BY_URL)


def copyright_line(year):
    if not re.match(r"^\d{4}$", str(year)):
        raise ValueError("a notice's year is four digits, not %r" % (year,))
    return "Copyright \u00a9 %s %s" % (year, COMPANY)


def html(kind, year):
    """The whole notice as HTML: the copyright sentence, then the license statement."""
    if kind != KIND_CC_BY:
        raise ValueError("a guide's notice is %s, not %r" % (KIND_CC_BY, kind))
    c = _html.escape(copyright_line(year)).replace("\u00a9", "&copy;")
    return '<span class="doc-notice" data-notice="%s">%s</span>' % (kind, c + ". " + _html.escape(CC_BY_STATEMENT))


def year_of(date):
    """The year of a YYYY-MM-DD date."""
    m = re.match(r"^(\d{4})-\d{2}-\d{2}$", str(date or ""))
    if not m:
        raise ValueError("a source date is written YYYY-MM-DD, not %r" % (date,))
    return m.group(1)
