# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Named positions and alignments the writer accepts. Plain strings work everywhere too."""
from enum import Enum


class _Named(str, Enum):
    @classmethod
    def coerce(cls, value):
        if isinstance(value, cls):
            return value
        if isinstance(value, Enum):
            value = value.name
        return cls[str(value).upper()]


class XPos(_Named):
    LEFT = "LEFT"          # where the cell started
    RIGHT = "RIGHT"        # where the cell ended
    START = "START"        # where the text started
    END = "END"            # where the text ended
    WCONT = "WCONT"        # where the text ended, ready to continue
    CENTER = "CENTER"      # the middle of the cell
    LMARGIN = "LMARGIN"    # the left margin
    RMARGIN = "RMARGIN"    # the right margin


class YPos(_Named):
    TOP = "TOP"            # the top of the cell
    LAST = "LAST"          # the top of the last line
    NEXT = "NEXT"          # below the cell
    TMARGIN = "TMARGIN"    # the top margin
    BMARGIN = "BMARGIN"    # the bottom margin


class Align(_Named):
    L = "L"
    C = "C"
    R = "R"
    J = "J"
    X = "X"

    @classmethod
    def coerce(cls, value):
        if isinstance(value, cls):
            return value
        v = str(getattr(value, "value", value) or "L").upper()
        return {"LEFT": cls.L, "CENTER": cls.C, "RIGHT": cls.R, "JUSTIFY": cls.J}.get(v) or cls[v]


class MethodReturnValue(_Named):
    PAGE_BREAK = "PAGE_BREAK"
    LINES = "LINES"
    HEIGHT = "HEIGHT"


class TableCellFillMode(_Named):
    NONE = "NONE"
    ALL = "ALL"
    ROWS = "ROWS"
    COLUMNS = "COLUMNS"
