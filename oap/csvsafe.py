# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""CSV the platform writes, safe to open in a spreadsheet.

A record's title, its main text, a tag, an extra field's value or a person's name is text somebody typed. A cell of it
that begins with =, +, -, @, a tab or a carriage return is read by Excel and LibreOffice as a formula when the file is
opened. Every text cell that starts so is written with a leading apostrophe (OWASP, CSV injection), which a
spreadsheet shows as the text itself. A plain number such as -4.5 or +3 is left as it is, so numbers stay numbers.

    w = csvsafe.writer(buf, lineterminator="\\n")      # in place of csv.writer: every cell passes through cell()"""
import csv
import re

_LEAD = ("=", "+", "-", "@", "\t", "\r")
_NUMBER = re.compile(r"[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?")


def cell(v):
    if not isinstance(v, str) or not v.startswith(_LEAD) or _NUMBER.fullmatch(v):
        return v
    return "'" + v


class _Writer:
    def __init__(self, w):
        self._w = w

    def writerow(self, row):
        return self._w.writerow([cell(v) for v in row])

    def writerows(self, rows):
        for r in rows:
            self.writerow(r)

    @property
    def dialect(self):
        return self._w.dialect


def writer(f, *a, **kw):
    return _Writer(csv.writer(f, *a, **kw))
