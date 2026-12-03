# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx OAP's own calculated-field evaluator (#9 R25, R24, R26, R77; #103 R117, R91 (3)).

A formula is the `[fx: ...]` token in an extra field's description (#9 R44, R56). This module reads one and works it
out over a record's metadata. It is LabLynx OAP's own code (#9 R87 (1)): it shares no file with any application's page.
What keeps the two in step is #9 R81's set of worked examples, docs/design/calculated-fields-examples.json, which
this evaluator passes in full (tests/unit/test_calculated_fields_evaluator.py) and any other engine must pass too.

SAFETY. A formula is text a person typed, so it is only ever read by the small parser below: nothing is handed to
eval, exec, compile, a template engine or the database, and no name in a formula reaches Python's attributes. Every
cost is bounded: a formula is at most MAX_FORMULA characters (#9 R50) and MAX_TOKENS pieces, brackets and minus signs
nest at most MAX_DEPTH deep, a record has at most MAX_FIELDS fields and MAX_FORMULAS formulas, decimal places are at
most MAX_DP, joined text is at most MAX_TEXT characters, and a whole record is worked out within TIME_BUDGET seconds.
Past any of these the formula is refused with a plain reason (Broken), never partly applied (#9 R51).

THE RULES (each from #9; where #9 is silent the choice is named and kept the same as the 2.x page's):
  R24  Nothing entered in the record yet: every result is 'not started' (value null, no inputs).
  R25  After that, a result that depends on a field with no value has no number: 'missing', naming every such input.
       A blank is never zero; a zero typed is a zero. A calculated input with no number (missing, 'no numbers',
       'not started', or "Error, Div/0" in a number field) counts as having no value and is named (R77).
  R26  Dividing by zero gives exactly "Error, Div/0".
  R77  In a total, average, minimum or maximum, a filled-in entry that is not a number is left out and counted; a
       blank entry makes the result missing; when every entry is left out the average is "Error, Div/0" and the
       total, minimum and maximum are 'no numbers'.
  R35, R36, R37, R67  Units within a family are brought to the unit the formula's first input of that family uses;
       an unknown unit is not converted; molar is never converted into mass per volume.
  R63  The answer is written to the token's decimal places (JavaScript's toFixed: half away from zero on the exact
       binary value); with none it is written as JavaScript writes a number.
Choices where #9 says nothing (kept as the 2.x page decided, so the two agree): a filled-in text that is not a number
used in arithmetic reads as JavaScript's parseFloat reads it (its leading number, else 0); an answer that is not
finite shows "Error, Div/0". One choice differs from the 2.x page: two dates are compared by their dates (the 2.x
page compared every date as 0).
"""
import math
import re
import time
from datetime import date, datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal

# ---------------------------------------------------------------------------------------------- limits
MAX_FORMULA = 400          # #9 R50: characters in a formula's expression
MAX_TOKENS = 200           # pieces in one expression
MAX_DEPTH = 32             # brackets, minus signs, rounds and conditions inside one another
MAX_FIELDS = 2000          # extra fields on one record
MAX_FORMULAS = 500         # calculated fields on one record
MAX_DP = 20                # decimal places, in a token or a round
MAX_TEXT = 10000           # characters of joined text
MAX_DAYS = 3650000         # days added to or taken from a date
TIME_BUDGET = 2.0          # seconds to work out one record

DIV0 = "Error, Div/0"                      # #9 R26, exactly
MISSING_WORDS = "Missing value"            # #9 R25, the same words in every output
NO_NUMBERS_WORDS = "No numbers to use"     # #9 R77

NOT_STARTED, MISSING, NO_NUMBERS, UNAVAILABLE = "not started", "missing", "no numbers", "unavailable"
STATES = (NOT_STARTED, MISSING, NO_NUMBERS, UNAVAILABLE)
RESULT_KEYS = ("value", "state", "inputs", "left_out", "entries")

TOKEN = re.compile(r"\[fx:\s*([^\]]*)\]")
OPEN_TOKEN = re.compile(r"\[fx:[^\]]*$")
USED = re.compile(r"\[fx-used:\s*([^\]]*)\]")
_USED_PARTS = re.compile(r"^(.+?)\s*=\s*(.+?)\s+on\s+(\d{4}-\d{2}-\d{2})$")
_DP = re.compile(r"(?:^|,)\s*(\d+)\s*dp$")
LINK_TYPES = ("items", "experiments")
OPERATOR_CHARS = '+-*/()<>=,"'


class Broken(Exception):
    """A formula that can't be read or worked out, with why in plain words (#9 R20, R51). Never partly applied."""


class _OutOfTime(Exception):
    pass


# ---------------------------------------------------------------------------------------------- answers
class R:
    """One answer. kind: number | text | date | missing | div0 | no numbers | not started | unavailable | nocopy."""
    __slots__ = ("kind", "value", "inputs", "left_out", "entries", "dp")

    def __init__(self, kind, value=None, inputs=(), left_out=0, entries=0):
        self.kind, self.value, self.inputs, self.left_out, self.entries = kind, value, list(inputs), left_out, entries
        self.dp = None

    @property
    def stops(self):
        return self.kind in ("missing", "div0", "unavailable", "nocopy")

    def __repr__(self):
        return "R(%s, %r, %r)" % (self.kind, self.value, self.inputs)


def _missing(*names):
    out = []
    for n in names:
        if n not in out:
            out.append(n)
    return R("missing", inputs=out)


def _first_stop(*rs):
    """Of several answers that stop a formula: unavailable before a missing copy before missing (with every input it
    names) before "Error, Div/0". None when none stops."""
    for k in ("unavailable", "nocopy"):
        for r in rs:
            if r.kind == k:
                return r
    names = [n for r in rs if r.kind == "missing" for n in r.inputs]
    if names:
        return _missing(*names)
    for r in rs:
        if r.kind == "div0":
            return r
    return None


# ---------------------------------------------------------------------------------------------- JavaScript numbers
def js_str(x):
    """A number written as JavaScript's String(x) writes it (shortest round trip, its own switch to exponents)."""
    if x != x:
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    d = Decimal(repr(abs(x))).normalize()
    t = d.as_tuple()
    digits = "".join(map(str, t.digits))
    k = len(digits)
    n = k + t.exponent
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        s = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + s


def to_fixed(x, dp):
    """JavaScript's x.toFixed(dp): the exact binary value rounded half up on its size, the sign kept for a negative."""
    if abs(x) >= 1e21:
        return js_str(x)
    q = Decimal(abs(x)).quantize(Decimal(1).scaleb(-dp), rounding=ROUND_HALF_UP)
    return ("-" if x < 0 else "") + ("{:.%df}" % dp).format(q)


def js_round(x):
    """JavaScript's Math.round: the nearest whole number, a half going up."""
    f = math.floor(x)
    return float(f + 1 if x - f >= 0.5 else f)


_PARSE_FLOAT = re.compile(r"^[+-]?(Infinity|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?)")
_NUMERIC = re.compile(r"^[+-]?(\d+([.,]\d*)?|[.,]\d+)([eE][+-]?\d+)?$")
_HTML_NUMBER = re.compile(r"^-?(\d+(\.\d+)?|\.\d+)([eE][+-]?\d+)?$")
_LINKED_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")


def as_number(raw):
    """JavaScript's parseFloat of the text with its first decimal comma made a point; 0 where that gives nothing."""
    if raw is None:
        return 0.0
    if isinstance(raw, bool):
        raw = str(raw).lower()
    if isinstance(raw, (int, float)):
        return float(raw) if math.isfinite(raw) or isinstance(raw, float) else 0.0
    m = _PARSE_FLOAT.match(str(raw).strip().replace(",", ".", 1))
    if not m:
        return 0.0
    s = m.group(0)
    if s.lstrip("+-") == "Infinity":
        return -math.inf if s.startswith("-") else math.inf
    try:
        return float(s)
    except (ValueError, OverflowError):
        return 0.0


def is_numeric(raw):
    return bool(_NUMERIC.match(str(raw).strip()))


DAY_MS = 86400000.0
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def as_date(raw):
    """Milliseconds since 1970 (UTC) for a date (YYYY-MM-DD) or an ISO date and time, else None."""
    if raw is None:
        return None
    t = str(raw).strip()
    if not t:
        return None
    try:
        if len(t) <= 10:
            if not re.match(r"^\d{4}(-\d{2}(-\d{2})?)?$", t):
                return None
            parts = [int(x) for x in t.split("-")] + [1, 1]
            d = datetime(parts[0], parts[1], parts[2], tzinfo=timezone.utc)
        else:
            d = datetime.fromisoformat(t.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None
    return (d - _EPOCH).total_seconds() * 1000.0


def iso_date(ms):
    try:
        return (_EPOCH + timedelta(milliseconds=ms)).date().isoformat()
    except (OverflowError, ValueError):
        raise Broken("the date is outside the calendar")


def box_value(field):
    """What the record's field holds as a value, read as an application's input box reads it: a number field holds only a
    number, a date field only a real date, a checkbox only 'on'."""
    v = field.get("value") if isinstance(field, dict) else None
    v = "" if v is None else (v if isinstance(v, str) else (str(v).lower() if isinstance(v, bool)
                                                           else js_str(float(v)) if isinstance(v, (int, float))
                                                           else ""))
    t = field.get("type") if isinstance(field, dict) else None
    if t == "checkbox":
        return "on" if v == "on" else ""
    if t == "number":
        return v if _HTML_NUMBER.match(v) else ""
    if t == "date":
        m = re.match(r"^(\d{4,})-(\d{2})-(\d{2})$", v)
        if not m:
            return ""
        try:
            date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return ""
        return v
    return v


def kind_of_type(t):
    if t == "number":
        return "number"
    if t in ("date", "datetime-local"):
        return "date"
    if t in ("text", "select", "email", "url"):
        return "text"
    return "unknown"


# ---------------------------------------------------------------------------------------------- units (#9 R35, R67)
def _unit_table():
    exact, folded, clash = {}, {}, set()

    def tight(n):
        return re.sub(r"\s+", "", str(n).strip()).replace("μ", "µ")

    def key(n):
        return re.sub(r"\s+", "", str(n).strip().lower()).replace("µ", "u").replace("μ", "u")

    def add(family, rows):
        for names, factor, offset in rows:
            info = (family, factor, offset, names[0])
            for n in names:
                exact[tight(n)] = info
                f = key(n)
                if f in folded and (folded[f][0] != family or folded[f][1] != factor):
                    clash.add(f)
                elif f not in folded:
                    folded[f] = info
    add("mass", [(["ng", "nanogram", "nanograms"], 1e-9, 0), (["µg", "ug", "mcg", "microgram", "micrograms"], 1e-6, 0),
                 (["mg", "milligram", "milligrams"], 1e-3, 0), (["g", "gram", "grams"], 1, 0),
                 (["kg", "kilogram", "kilograms"], 1e3, 0)])
    add("volume", [(["µL", "ul", "microlitre", "microliter", "microlitres", "microliters"], 1e-6, 0),
                   (["mL", "millilitre", "milliliter", "millilitres", "milliliters", "cc"], 1e-3, 0),
                   (["L", "litre", "liter", "litres", "liters"], 1, 0)])
    add("length", [(["µm", "micrometre", "micrometer", "micrometres", "micrometers", "micron", "microns"], 1e-6, 0),
                   (["mm", "millimetre", "millimeter", "millimetres", "millimeters"], 1e-3, 0),
                   (["cm", "centimetre", "centimeter", "centimetres", "centimeters"], 1e-2, 0),
                   (["m", "metre", "meter", "metres", "meters"], 1, 0), (["in", "inch", "inches", '"'], 0.0254, 0)])
    add("area", [(["mm²", "mm2", "sqmm"], 1e-6, 0), (["cm²", "cm2", "sqcm"], 1e-4, 0),
                 (["in²", "in2", "sqin"], 0.00064516, 0)])
    add("time", [(["s", "sec", "secs", "second", "seconds"], 1, 0), (["min", "mins", "minute", "minutes"], 60, 0),
                 (["h", "hr", "hrs", "hour", "hours"], 3600, 0), (["d", "day", "days"], 86400, 0)])
    add("temperature", [(["K", "kelvin"], 1, 0), (["°C", "c", "celsius", "centigrade", "degc"], 1, 273.15),
                        (["°F", "f", "fahrenheit", "degf"], 5 / 9, 255.372222222)])
    add("concentration", [(["µg/mL", "ug/ml", "mcg/ml"], 1e-3, 0), (["mg/mL", "mg/ml"], 1, 0), (["g/L", "g/l"], 1, 0),
                          (["mg/L", "mg/l"], 1e-3, 0)])
    # #9 R36: molar is a family of its own, never converted into mass per volume
    add("molar", [(["nM", "nm", "nanomolar"], 1e-9, 0), (["µM", "um", "micromolar"], 1e-6, 0),
                  (["mM", "mm_molar", "millimolar"], 1e-3, 0), (["M", "molar"], 1, 0)])
    add("force", [(["N", "newton", "newtons"], 1, 0), (["kN", "kilonewton", "kilonewtons"], 1e3, 0),
                  (["lbf", "poundforce"], 4.4482216153, 0)])
    add("pressure", [(["Pa", "pascal", "pascals"], 1, 0), (["kPa"], 1e3, 0),
                     (["MPa", "megapascal", "megapascals"], 1e6, 0), (["GPa"], 1e9, 0), (["psi"], 6894.757293, 0)])
    return exact, folded, clash


_EXACT, _FOLDED, _CLASH = _unit_table()


def unit_key(u):
    return re.sub(r"\s+", "", str("" if u is None else u).strip().lower()).replace("µ", "u").replace("μ", "u")


def unit_info(u):
    raw = re.sub(r"\s+", "", str("" if u is None else u).strip()).replace("μ", "µ")
    if not raw:
        return None
    if raw in _EXACT:
        return _EXACT[raw]
    alt = raw.replace("µ", "u")
    if alt != raw and alt in _EXACT:
        return _EXACT[alt]
    f = unit_key(u)
    if f in _CLASH:
        return None
    return _FOLDED.get(f)


def convert(value, frm, to):
    a, b = unit_info(frm), unit_info(to)
    if not a or not b or a[0] != b[0]:
        return None
    if a == b:
        return value
    base = value * a[1] + a[2]
    return (base - b[2]) / b[1]


# ---------------------------------------------------------------------------------------------- reading a token
def read_token(description):
    """(expression, unit, dp) of a field's formula, None for a field with none; Broken for a damaged one (#9 R51)."""
    text = description if isinstance(description, str) else ""
    m = TOKEN.search(text)
    if not m:
        if OPEN_TOKEN.search(text):
            raise Broken("the formula is missing its closing bracket ]")
        return None
    inner = m.group(1).strip()
    if "[" in inner:
        raise Broken("the formula is missing its closing bracket ]")
    if not inner:
        raise Broken("the formula is empty")
    expr, unit, dp = inner, "", None
    arrow = inner.rfind("->")
    if arrow >= 0:
        expr = inner[:arrow].strip()
        tail = inner[arrow + 2:].strip()
        dm = _DP.search(tail)
        if dm:
            dp = int(dm.group(1)) if len(dm.group(1)) <= 3 else MAX_DP + 1
            tail = tail[:dm.start()].strip()
        unit = re.sub(r"^,\s*", "", tail).strip()
    if not expr:
        raise Broken("the formula has no expression")
    if dp is not None and dp > MAX_DP:
        raise Broken("a formula gives at most %d decimal places" % MAX_DP)
    return expr, unit, dp


def read_used(description):
    """[(what, value, on)] of every [fx-used: ...] token in a description (#9 R57)."""
    out = []
    for m in USED.finditer(description if isinstance(description, str) else ""):
        t = _USED_PARTS.match(m.group(1).strip())
        if t:
            out.append((t.group(1), t.group(2), t.group(3)))
    return out


# ---------------------------------------------------------------------------------------------- the formula language
def _lex(expr, known):
    out, i, n = [], 0, len(expr)
    while i < n:
        if len(out) > MAX_TOKENS:
            raise Broken("this formula has more than %d parts, which is as many as one can have" % MAX_TOKENS)
        c = expr[i]
        if c in " \t":
            i += 1
            continue
        if c in "[]":
            raise Broken("a field name cannot contain a square bracket")
        if c == '"':
            j = expr.find('"', i + 1)
            if j < 0:
                raise Broken("a piece of text is missing its closing quote")
            out.append(("str", expr[i + 1:j]))
            i = j + 1
            continue
        hit = None
        for name in known:
            if expr.startswith(name, i):
                after = expr[i + len(name):].lstrip(" \t")
                if after == "" or after[0] in OPERATOR_CHARS or after.startswith("!="):
                    hit = name
                    break
        if hit:
            out.append(("name", hit))
            i += len(hit)
            continue
        two = expr[i:i + 2]
        if two in (">=", "<=", "!="):
            out.append(("cmp", two))
            i += 2
            continue
        if c in "+*/()-,":
            out.append((c, None))
            i += 1
            continue
        if c in "><=":
            out.append(("amb", c))
            i += 1
            continue
        m = re.match(r"\d+(\.\d+)?", expr[i:])
        if m:
            out.append(("num", float(m.group(0))))
            i += len(m.group(0))
            continue
        k = i
        while k < n:
            d = expr[k]
            if d == "-":
                joined = k > i and expr[k - 1] not in " \t" and k + 1 < n and expr[k + 1] not in " \t"
                if not joined:
                    break
                k += 1
                continue
            if d in '+*/()<>=,"[]' or expr.startswith("!=", k):
                break
            k += 1
        word = expr[i:k].strip()
        if not word:
            raise Broken("there is something here that is not a field, a number or an operator")
        out.append(("name", word))
        i = k
    if len(out) > MAX_TOKENS:
        raise Broken("this formula has more than %d parts, which is as many as one can have" % MAX_TOKENS)
    return out


class _Parser:
    def __init__(self, ts, linky=True):
        self.ts, self.linky = ts, linky

    def tk(self, at):
        return self.ts[at] if at < len(self.ts) else (None, None)

    def operand(self, at):
        t, v = self.tk(at)
        if t is None:
            raise Broken("the formula stops before it is finished")
        if t == "num":
            return ("num", v), at + 1
        if t == "str":
            return ("str", v), at + 1
        if t != "name":
            raise Broken("expected a field, a number or a piece of text")
        node, i = ("field", v), at + 1
        while self.linky and self.tk(i) == ("amb", ">") and self.tk(i + 1)[0] == "name":
            via = node[2] if node[0] == "link" else node[1]
            node = ("link", via, self.tk(i + 1)[1])
            i += 2
        return node, i

    def sum(self, at, depth):
        node, i = self.product(at, depth)
        while self.tk(i)[0] in ("+", "-"):
            op = self.tk(i)[0]
            rhs, i = self.product(i + 1, depth)
            node = ("op", op, node, rhs)
        return node, i

    def product(self, at, depth):
        node, i = self.atom(at, depth)
        while self.tk(i)[0] in ("*", "/"):
            op = self.tk(i)[0]
            rhs, i = self.atom(i + 1, depth)
            node = ("op", op, node, rhs)
        return node, i

    def atom(self, at, depth):
        if depth > MAX_DEPTH:
            raise Broken("brackets and minus signs nest more than %d deep, which is as deep as they can go" % MAX_DEPTH)
        t = self.tk(at)[0]
        if t == "(":
            inner, i = self.sum(at + 1, depth + 1)
            if self.tk(i)[0] != ")":
                raise Broken("a bracket is never closed")
            return ("group", inner), i + 1
        if t == "-":
            inner, i = self.atom(at + 1, depth + 1)
            return ("neg", inner), i
        return self.operand(at)


_AGG_GROUP = re.compile(r'^(total|average|minimum|maximum)\s+of\s+group\s+"([^"]*)"$', re.I)
_AGG = re.compile(r"^(total|average|minimum|maximum)\s+of\s+(.+)$", re.I | re.S)
_ROUND = re.compile(r"^round\s+(.+?)\s+to\s+(\d+)\s*dp$", re.I | re.S)
_DAYS = re.compile(r"^days\s+from\s+(.+?)\s+to\s+(.+)$", re.I | re.S)
_SHIFT = re.compile(r"^(.+?)\s+(plus|minus)\s+(.+?)\s+days$", re.I | re.S)
_IF = re.compile(r"^if\s+(.+?)\s+then\s+(.+?)\s+else\s+(.+)$", re.I | re.S)


def parse(expr, fields, depth=0):
    """The formula's tree. fields: {name: field} of the record (the names are what the lexer recognizes)."""
    text = str(expr or "").strip()
    if not text:
        raise Broken("the formula is empty")
    if len(text) > MAX_FORMULA:
        raise Broken("this formula is longer than %d characters, which is as long as one can be" % MAX_FORMULA)
    if depth > MAX_DEPTH:
        raise Broken("the formula nests more than %d deep, which is as deep as it can go" % MAX_DEPTH)
    low = text.lower()
    if low.startswith(("total", "average", "minimum", "maximum")):
        g = _AGG_GROUP.match(text)
        if g:
            if not g.group(2):
                raise Broken("the group has no name")
            return ("agg", g.group(1).lower(), "group", g.group(2))
        f = _AGG.match(text)
        if f and not f.group(2).startswith("group "):
            parts = [x.strip() for x in f.group(2).split(",") if x.strip()]
            if len(parts) < 2:
                raise Broken("choose at least two fields to work across")
            for x in parts:
                if re.search(r'[\[\]"]', x) or (re.search(r"[()]", x) and x not in fields):
                    raise Broken('"%s" is not a plain field name' % x)
            return ("agg", f.group(1).lower(), "fields", tuple(parts))
    if low.startswith("round") and low.endswith("dp"):
        rd = _ROUND.match(text)
        if rd:
            if len(rd.group(2)) > 3 or int(rd.group(2)) > MAX_DP:
                raise Broken("a formula rounds to at most %d decimal places" % MAX_DP)
            return ("round", parse(rd.group(1), fields, depth + 1), int(rd.group(2)))
    if low.startswith("days"):
        dd = _DAYS.match(text)
        if dd:
            return ("days", parse(dd.group(1), fields, depth + 1), parse(dd.group(2), fields, depth + 1))
    if low.endswith("days"):
        ds = _SHIFT.match(text)
        if ds:
            return ("shift", parse(ds.group(1), fields, depth + 1), ds.group(2).lower(),
                    parse(ds.group(3), fields, depth + 1))
    if low.startswith("if"):
        cond = _IF.match(text)
        if cond:
            return ("if", _parse_compare(cond.group(1), fields), parse(cond.group(2), fields, depth + 1),
                    parse(cond.group(3), fields, depth + 1))
    ts = _lex(text, _known(fields))
    node, at = _Parser(ts).sum(0, depth)
    if at != len(ts):
        raise Broken("there is something after the end of the formula")
    return node


def _known(fields):
    return sorted((n for n in fields if n), key=len, reverse=True)


def _is_link(name, fields):
    f = fields.get(name)
    return isinstance(f, dict) and f.get("type") in LINK_TYPES


def _parse_compare(text, fields):
    ts = _lex(text, _known(fields))
    cut, op = -1, None
    for i, (t, v) in enumerate(ts):
        if t == "cmp":
            cut, op = i, v
            break
    if cut < 0:
        for j, (t, v) in enumerate(ts):
            if t == "amb":
                if v == ">" and j > 0 and ts[j - 1][0] == "name" and _is_link(ts[j - 1][1], fields):
                    continue
                cut, op = j, v
                break
    if cut < 0:
        raise Broken("this condition does not compare anything")
    left, right = ts[:cut], ts[cut + 1:]
    ln, la = _Parser(left).sum(0, 0)
    rn, ra = _Parser(right).sum(0, 0)
    if la != len(left) or ra != len(right):
        raise Broken("there is something after the end of the formula")
    return (op, ln, rn)


def refs(node, out=None):
    """The field names a formula reads on its own record, in reading order (a linked value reads its link field)."""
    out = [] if out is None else out
    k = node[0]
    if k == "field":
        out.append(node[1])
    elif k == "link":
        out.append(node[1])
    elif k in ("group", "neg"):
        refs(node[1], out)
    elif k == "round":
        refs(node[1], out)
    elif k == "op":
        refs(node[2], out)
        refs(node[3], out)
    elif k == "days":
        refs(node[1], out)
        refs(node[2], out)
    elif k == "shift":
        refs(node[1], out)
        refs(node[3], out)
    elif k == "if":
        refs(node[1][1], out)
        refs(node[1][2], out)
        refs(node[2], out)
        refs(node[3], out)
    elif k == "agg" and node[2] == "fields":
        out.extend(node[3])
    return out


def _reference_units(node, unit_of, seen):
    """Which unit each family is worked in: the one its first input uses, walked in the 2.x page's order."""
    k = node[0]
    if k == "field":
        info = unit_info(unit_of(node[1]))
        if info and info[0] not in seen:
            seen[info[0]] = unit_of(node[1])
        return seen
    # the page walks of, l, r, from, to, days, then, else, and the condition last
    if k in ("group", "neg", "round"):
        kids = [node[1]]
    elif k == "days":
        kids = [node[1], node[2]]
    elif k == "shift":
        kids = [node[1], node[3]]
    elif k in ("op", "if"):
        kids = [node[2], node[3]]
    else:
        kids = []
    for c in kids:
        _reference_units(c, unit_of, seen)
    if k == "if":
        _reference_units(node[1][1], unit_of, seen)
        _reference_units(node[1][2], unit_of, seen)
    if k == "agg" and node[2] == "fields":
        for f in node[3]:
            _reference_units(("field", f), unit_of, seen)
    return seen


# ---------------------------------------------------------------------------------------------- working it out
class _Ctx:
    def __init__(self, fields, groups, values, linked, deadline):
        self.fields, self.groups, self.values, self.linked, self.deadline = fields, groups, values, linked, deadline
        self.ref = {}
        self.steps = 0

    def tick(self):
        self.steps += 1
        if self.steps & 31 == 0 and time.monotonic() > self.deadline:
            raise _OutOfTime()

    def unit(self, name):
        f = self.fields.get(name)
        return (f.get("unit") or "") if isinstance(f, dict) and isinstance(f.get("unit"), str) else ""

    def type(self, name):
        f = self.fields.get(name)
        return f.get("type") if isinstance(f, dict) else "number"


def _field(name, ctx):
    """A field's value as a formula reads it, or missing naming it (#9 R25, R77)."""
    raw = ctx.values.get(name)
    if isinstance(raw, R):                     # a calculated field with no number: never read as one (#9 R77)
        return raw if raw.kind in ("unavailable", "nocopy") else _missing(name)
    if raw is None or str(raw).strip() == "":
        return _missing(name)                  # #9 R25: a blank is never zero
    kind = kind_of_type(ctx.type(name))
    if kind == "date":
        d = as_date(raw)
        return R("date", d) if d is not None else _missing(name)
    if kind == "text":
        return R("text", str(raw))
    return _units(name, as_number(raw), ctx)


def _units(name, num, ctx):
    mine = ctx.unit(name)
    info = unit_info(mine)
    if info and ctx.ref.get(info[0]) and unit_key(ctx.ref[info[0]]) != unit_key(mine):
        moved = convert(num, mine, ctx.ref[info[0]])
        if moved is not None:
            num = moved
    return R("number", num)


def _show(r):
    if r.kind == "date":
        return iso_date(r.value)
    if r.kind == "number":
        return js_str(r.value)
    return "" if r.value is None else str(r.value)


def _num(r):
    if r.kind == "number":
        return r.value
    if r.kind == "date":
        return 0.0                              # as the page reads a date as a number
    return as_number(r.value)


def _text(s):
    if len(s) > MAX_TEXT:
        raise Broken("the joined text is longer than %d characters" % MAX_TEXT)
    return R("text", s)


def ev(node, ctx):
    ctx.tick()
    k = node[0]
    if k == "num":
        return R("number", node[1])
    if k == "str":
        return R("text", node[1])
    if k == "field":
        return _field(node[1], ctx)
    if k == "link":
        got = ctx.linked(node[1], node[2]) if ctx.linked else None
        if got is UNAVAILABLE:
            return R("unavailable")
        if got is None:
            return R("nocopy", inputs=["%s > %s" % (node[1], node[2])])
        raw = str(got).strip()
        if not raw:
            return _missing("%s > %s" % (node[1], node[2]))
        return R("number", float(raw)) if _LINKED_NUMBER.match(raw) else R("text", raw)
    if k == "group":
        return ev(node[1], ctx)
    if k == "neg":
        i = ev(node[1], ctx)
        if i.stops:
            return i
        return R("number", -_num(i))
    if k == "op":
        left, right = ev(node[2], ctx), ev(node[3], ctx)
        stop = _first_stop(left, right)
        if stop:
            return stop
        if node[1] == "+" and (left.kind == "text" or right.kind == "text"):
            return _text(_show(left) + _show(right))      # #9 R33
        a, b = _num(left), _num(right)
        op = node[1]
        if op == "+":
            return R("number", a + b)
        if op == "-":
            return R("number", a - b)
        if op == "*":
            return R("number", a * b)
        if b == 0:
            return R("div0", DIV0)                         # #9 R26
        try:
            return R("number", a / b)
        except OverflowError:
            return R("number", math.copysign(math.inf, a) * math.copysign(1.0, b))
    if k == "round":
        v = ev(node[1], ctx)
        if v.stops:
            return v
        f = 10.0 ** node[2]
        x = _num(v) * f
        return R("number", js_round(x) / f if math.isfinite(x) else x / f)
    if k == "agg":
        return _aggregate(node, ctx)
    if k == "days":
        f1, t1 = ev(node[1], ctx), ev(node[2], ctx)
        stop = _first_stop(f1, t1)
        if stop:
            return stop
        d1 = f1.value if f1.kind == "date" else as_date(_show(f1))
        d2 = t1.value if t1.kind == "date" else as_date(_show(t1))
        if d1 is None or d2 is None:
            return _missing(*((refs(node[1]) if d1 is None else []) + (refs(node[2]) if d2 is None else [])))
        return R("number", js_round((d2 - d1) / DAY_MS))
    if k == "shift":
        base, by = ev(node[1], ctx), ev(node[3], ctx)
        stop = _first_stop(base, by)
        if stop:
            return stop
        d = base.value if base.kind == "date" else as_date(_show(base))
        if d is None:
            return _missing(*refs(node[1]))
        n = _num(by) * (-1 if node[2] == "minus" else 1)
        if not math.isfinite(n) or abs(n) > MAX_DAYS:
            raise Broken("a date moves at most %d days" % MAX_DAYS)
        out = d + n * DAY_MS
        iso_date(out)                                       # refused if outside the calendar
        return R("date", out)
    if k == "if":
        op, ln, rn = node[1]
        lc, rc = ev(ln, ctx), ev(rn, ctx)
        stop = _first_stop(lc, rc)
        if stop:
            return stop
        return ev(node[2] if _compare(lc, rc, op) else node[3], ctx)
    raise Broken("the formula cannot be read")


def _compare(left, right, op):
    if left.kind == "text" or right.kind == "text":
        a, b = _show(left), _show(right)
    else:
        a, b = _num(left) if left.kind != "date" else left.value, _num(right) if right.kind != "date" else right.value
    if op == ">=":
        return a >= b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == "<":
        return a < b
    if op == "!=":
        return a != b
    return a == b


def _aggregate(node, ctx):
    """#9 R15, R16, R77."""
    fn = node[1]
    names = ctx.groups.get(node[3], []) if node[2] == "group" else list(node[3])
    nums, left, blanks, stops = [], 0, [], []
    for name in names:
        ctx.tick()
        got = _field(name, ctx)
        if got.kind == "missing":
            blanks.extend(got.inputs)
            continue
        if got.stops:
            stops.append(got)
            continue
        if got.kind == "text" and not is_numeric(got.value):
            left += 1
            continue
        nums.append(_num(got) if got.kind != "text" else as_number(got.value))
    if stops:
        return _first_stop(*stops)
    if blanks:
        return _missing(*blanks)                # #9 R77: a blank entry is never counted as zero
    if not nums:
        if left:
            if fn == "average":
                return R("div0", DIV0, left_out=left, entries=len(names))
            return R("no numbers", left_out=left, entries=len(names))
        return R("number", 0.0)
    if fn in ("total", "average"):
        s = 0.0
        for x in nums:                          # left to right, as the page adds (not Python's compensated sum)
            s = s + x
        out = s if fn == "total" else s / len(nums)
    elif fn == "minimum":
        out = min(nums)
    else:
        out = max(nums)
    return R("number", out, left_out=left, entries=len(names) if left else 0)


# ---------------------------------------------------------------------------------------------- one record
def fields_of(meta):
    f = meta.get("extra_fields") if isinstance(meta, dict) else None
    return f if isinstance(f, dict) else {}


def groups_of(meta, fields):
    """{group name: [the numeric, non-calculated fields in it]} (#9 R16; a total never counts itself)."""
    g = meta.get("lablynx") if isinstance(meta, dict) else None
    g = g.get("extra_fields_groups") if isinstance(g, dict) else None
    by_id = {}
    for name, f in fields.items():
        if isinstance(f, dict) and f.get("group_id") is not None:
            by_id.setdefault(str(f.get("group_id")), []).append(name)
    out = {}
    for grp in g if isinstance(g, list) else []:
        if isinstance(grp, dict) and isinstance(grp.get("name"), str) and grp.get("name"):
            members = by_id.get(str(grp.get("id")), [])
            out[grp["name"]] = [n for n in _in_order(fields, members)
                                if fields[n].get("type") == "number" and not formula_of(fields[n])]
    return out


def _in_order(fields, names):
    def pos(n):
        p = fields[n].get("position") if isinstance(fields[n], dict) else None
        return p if isinstance(p, (int, float)) and not isinstance(p, bool) else 9999
    return sorted(names, key=pos)


def formula_of(field):
    d = field.get("description") if isinstance(field, dict) else None
    return isinstance(d, str) and ("[fx:" in d)


def frozen_copies(meta):
    """{"Via > Field": value} from every fx-used token on the record (#9 R39, R52, R57): the value's first word."""
    out = {}
    for f in fields_of(meta).values():
        if isinstance(f, dict):
            for what, value, _on in read_used(f.get("description")):
                out.setdefault(what.strip(), str(value).split(" ")[0])
    return out


def saved_result(field):
    """What a formula reads from a calculated field: its value as the box shows it, or an R when it has no number."""
    if not isinstance(field, dict):
        return ""
    st = field.get("state")
    if st in STATES:
        return R(st)
    if field.get("value") == DIV0:
        return R("div0", DIV0)
    return box_value(field)


def work_out(meta, entered=True, linked=None, only=None, now=None):
    """Work out the calculated fields of one record's metadata. Returns {name: R or Broken}: for every calculated field
    when only is None, else for those named in only (the others keep their saved answers and are read as inputs).
    entered: whether any value has been entered in the record (#9 R24). linked(via, field) gives a linked value:
    its text, UNAVAILABLE, or None when there is no copy of it."""
    fields = fields_of(meta)
    if len(fields) > MAX_FIELDS:
        raise Broken("a record has at most %d fields" % MAX_FIELDS)
    deadline = (now if now is not None else time.monotonic()) + TIME_BUDGET
    calc = [n for n in _in_order(fields, list(fields)) if formula_of(fields[n])]
    if len(calc) > MAX_FORMULAS:
        raise Broken("a record has at most %d calculated fields" % MAX_FORMULAS)
    want = [n for n in calc if only is None or n in only]
    groups = groups_of(meta, fields)
    values = {}
    for n, f in fields.items():
        if n in want:
            continue
        values[n] = saved_result(f) if formula_of(f) else box_value(f)
    parsed, out = {}, {}
    for n in want:
        try:
            tok = read_token(fields[n].get("description"))
            if tok is None:
                raise Broken("the formula cannot be read")
            node = parse(tok[0], fields)
            missing = [r for r in refs(node) if r not in fields]
            if missing:
                raise Broken("it reads %s, and this record has no field of that name"
                             % " and ".join("“%s”" % m for m in dict.fromkeys(missing)))
            parsed[n] = (node, tok)
        except Broken as ex:
            out[n] = ex
    deps = {}
    for n, (node, _tok) in parsed.items():
        names = set(refs(node))
        if node[0] == "agg" and node[2] == "group":
            names.update(groups.get(node[3], []))
        deps[n] = [d for d in names if d in parsed]
    order, state = [], {}

    def visit(n, path):
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            ring = path[path.index(n):] + [n]
            raise Broken("it depends on itself through %s" % " → ".join(ring))
        state[n] = 1
        for d in deps[n]:
            visit(d, path + [n])
        state[n] = 2
        order.append(n)
    for n in list(parsed):
        if state.get(n) is None:
            try:
                visit(n, [])
            except Broken as ex:
                for m in [x for x, s in state.items() if s == 1]:
                    out[m] = ex
                    state[m] = 2
                    parsed.pop(m, None)
    for n in order:
        if n not in parsed:
            continue
        node, tok = parsed[n]
        if any(isinstance(out.get(d), Broken) for d in deps[n]):
            out[n] = Broken("it reads a calculated field that cannot be worked out")
            values[n] = R("nocopy")
            continue
        if not entered:
            out[n] = R("not started")
            values[n] = out[n]
            continue
        ctx = _Ctx(fields, groups, values, linked, deadline)
        try:
            ctx.ref = _reference_units(node, ctx.unit, {})
            r = ev(node, ctx)
            if r.kind == "number" and not math.isfinite(r.value):
                r = R("div0", DIV0, left_out=r.left_out, entries=r.entries)
            r.dp = tok[2]
            if r.kind == "nocopy":
                raise Broken("a linked value it needs has no copy on this record")
            out[n] = r
            as_saved = dict(fields[n])
            put(as_saved, answer(r))
            values[n] = saved_result(as_saved)      # the next formula reads this answer as it is stored
        except _OutOfTime:
            raise Broken("the record took longer than %g seconds to work out" % TIME_BUDGET)
        except Broken as ex:
            out[n] = ex
            values[n] = R("nocopy")
        except (ArithmeticError, ValueError, RecursionError):
            out[n] = Broken("the formula cannot be worked out")
            values[n] = R("nocopy")
    return out


def answer(r):
    """The keys a field holds for an answer (#9 R24, R25, R26, R77 and #103 R91 (3)): value, and for an answer with no
    number its state (with the inputs for 'missing'); left_out and entries when entries were left out."""
    if r.kind == "number":
        out = {"value": js_str(r.value) if r.dp is None else to_fixed(r.value, r.dp)}
    elif r.kind == "text":
        out = {"value": r.value}
    elif r.kind == "date":
        out = {"value": iso_date(r.value)}
    elif r.kind == "div0":
        out = {"value": DIV0}
    elif r.kind == "missing":
        return {"value": None, "state": MISSING, "inputs": list(r.inputs)}
    elif r.kind == "not started":
        return {"value": None, "state": NOT_STARTED}
    elif r.kind == "no numbers":
        out = {"value": None, "state": NO_NUMBERS}
    elif r.kind == "unavailable":
        return {"value": None, "state": UNAVAILABLE}
    else:
        raise Broken("there is no answer to store")
    if r.left_out:
        out["left_out"], out["entries"] = r.left_out, r.entries
    return out


def put(field, ans):
    """Write an answer into a field (a dict), clearing what an earlier answer left."""
    for k in RESULT_KEYS:
        field.pop(k, None)
    field.update(ans)
    if "value" not in field:
        field["value"] = None


def words(field):
    """What an output (a PDF, a printable copy, an export) shows for a field with no number (#9 R25, R77), or None
    for a field that has a value to show. 'not started' shows nothing (#9 R24)."""
    if not isinstance(field, dict):
        return None
    st = field.get("state")
    if st == MISSING:
        names = [str(n) for n in field.get("inputs") or [] if isinstance(n, str)]
        return MISSING_WORDS + (": " + ", ".join(names) if names else "")
    if st == NO_NUMBERS:
        n, of = field.get("left_out"), field.get("entries")
        return NO_NUMBERS_WORDS + (" (%s of %s entries left out)" % (n, of) if n else "")
    if st == NOT_STARTED:
        return ""
    return None
