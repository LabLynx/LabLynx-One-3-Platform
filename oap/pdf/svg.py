# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""SVG drawn as PDF vector art, for laboratory logos and icon glyphs.

The static subset of SVG 1.1 that marks are made of: <svg> with viewBox and
preserveAspectRatio, <g>, <path> (every command, arcs included), <rect> (with rounded
corners), <circle>, <ellipse>, <line>, <polyline>, <polygon>, <use>, <defs> and <symbol>,
presentation attributes, style="" declarations and <style> rules by class, id and element.
Fill, stroke, their opacities, fill-rule, stroke-width, line caps, joins, miter limits and
dashes, and transform="" in all its forms. Gradients print as their first stop's color.
Text, embedded images, clipping and filters are not drawn.

Coordinates: the art is drawn in its own user space, placed on the page with one transform,
so a stroke width or a radius means what the file says it means.
"""
import math
import re
import xml.etree.ElementTree as ET

from .fonts import FPDFException

NS = "{http://www.w3.org/2000/svg}"
XLINK = "{http://www.w3.org/1999/xlink}"
UNITS_PT = {"": 1.0, "px": 0.75, "pt": 1.0, "pc": 12.0, "mm": 72 / 25.4, "cm": 72 / 2.54,
            "in": 72.0}
NAMED = {
    "black": (0, 0, 0), "white": (255, 255, 255), "red": (255, 0, 0), "green": (0, 128, 0),
    "blue": (0, 0, 255), "yellow": (255, 255, 0), "orange": (255, 165, 0),
    "gray": (128, 128, 128), "grey": (128, 128, 128), "silver": (192, 192, 192),
    "navy": (0, 0, 128), "purple": (128, 0, 128), "maroon": (128, 0, 0), "lime": (0, 255, 0),
    "teal": (0, 128, 128), "aqua": (0, 255, 255), "cyan": (0, 255, 255),
    "fuchsia": (255, 0, 255), "magenta": (255, 0, 255), "olive": (128, 128, 0),
    "darkblue": (0, 0, 139), "darkgreen": (0, 100, 0), "darkred": (139, 0, 0),
    "darkgray": (169, 169, 169), "darkgrey": (169, 169, 169), "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211), "gold": (255, 215, 0), "brown": (165, 42, 42),
    "pink": (255, 192, 203), "steelblue": (70, 130, 180), "skyblue": (135, 206, 235),
    "royalblue": (65, 105, 225), "dodgerblue": (30, 144, 255), "crimson": (220, 20, 60),
    "tomato": (255, 99, 71), "coral": (255, 127, 80), "indigo": (75, 0, 130),
    "violet": (238, 130, 238), "tan": (210, 180, 140), "khaki": (240, 230, 140),
    "forestgreen": (34, 139, 34), "seagreen": (46, 139, 87), "slategray": (112, 128, 144),
    "slategrey": (112, 128, 144), "dimgray": (105, 105, 105), "whitesmoke": (245, 245, 245),
    "darkorange": (255, 140, 0), "firebrick": (178, 34, 34), "midnightblue": (25, 25, 112),
    "lightblue": (173, 216, 230), "lightgreen": (144, 238, 144),
}
INHERITED = ("fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity",
             "stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray",
             "stroke-dashoffset", "visibility", "color")
NUM = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")

# The most elements one drawing may draw, <use> expansions counted each time they are followed. A <use> may name a
# group that holds several <use> of itself, so without a total the work grows as branches^depth; past this budget the
# rest of the drawing is left out. A MathJax formula draws a few
# hundred; a logo a few thousand.
MAX_ELEMENTS = 50000


def _tag(el):
    t = el.tag
    return t.split("}", 1)[1] if "}" in t else t


def _length(v, default=None, ref=None):
    if v is None:
        return default
    m = re.match(r"\s*([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)\s*([a-z%]*)", str(v))
    if not m:
        return default
    n, unit = float(m.group(1)), m.group(2)
    if unit == "%":
        return n / 100.0 * ref if ref is not None else default
    return n * UNITS_PT.get(unit, 1.0)


def _num(v, default=0.0):
    if v is None:
        return default
    m = NUM.search(str(v))
    return float(m.group(0)) if m else default


def _color(v, current=(0, 0, 0), grads=None):
    """(r, g, b) for an SVG paint, or None for no paint."""
    if v is None:
        return None
    v = v.strip()
    lv = v.lower()
    if lv in ("none", "transparent", ""):
        return None
    if lv == "currentcolor":
        return current
    if lv.startswith("url("):
        m = re.match(r"url\(\s*#([^)\s]+)\s*\)\s*(.*)", v)
        if m and grads and m.group(1) in grads:
            return grads[m.group(1)]
        if m and m.group(2):
            return _color(m.group(2), current, grads)
        return None
    if lv.startswith("#"):
        h = lv[1:]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h[:3])
        try:
            return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            return None
    if lv.startswith("rgb"):
        parts = re.findall(r"[-+]?\d*\.?\d+%?", lv)[:3]
        out = []
        for p in parts:
            out.append(float(p[:-1]) * 2.55 if p.endswith("%") else float(p))
        return tuple(max(0, min(255, int(round(c)))) for c in out) if len(out) == 3 else None
    return NAMED.get(lv, (0, 0, 0))


def _matmul(a, b):
    """a then b: points are transformed by a first."""
    a0, a1, a2, a3, a4, a5 = a
    b0, b1, b2, b3, b4, b5 = b
    return (a0 * b0 + a1 * b2, a0 * b1 + a1 * b3, a2 * b0 + a3 * b2, a2 * b1 + a3 * b3,
            a4 * b0 + a5 * b2 + b4, a4 * b1 + a5 * b3 + b5)


def _transform(text):
    """An SVG transform list as one matrix (a, b, c, d, e, f)."""
    m = (1, 0, 0, 1, 0, 0)
    for name, args in re.findall(r"([a-zA-Z]+)\s*\(([^)]*)\)", text or ""):
        v = [float(x) for x in NUM.findall(args)]
        name = name.lower()
        if name == "matrix" and len(v) == 6:
            t = tuple(v)
        elif name == "translate":
            t = (1, 0, 0, 1, v[0] if v else 0, v[1] if len(v) > 1 else 0)
        elif name == "scale":
            sx = v[0] if v else 1
            t = (sx, 0, 0, v[1] if len(v) > 1 else sx, 0, 0)
        elif name == "rotate":
            a = math.radians(v[0] if v else 0)
            ca, sa = math.cos(a), math.sin(a)
            t = (ca, sa, -sa, ca, 0, 0)
            if len(v) == 3:
                cx, cy = v[1], v[2]
                t = _matmul(_matmul((1, 0, 0, 1, -cx, -cy), t), (1, 0, 0, 1, cx, cy))
        elif name == "skewx":
            t = (1, 0, math.tan(math.radians(v[0] if v else 0)), 1, 0, 0)
        elif name == "skewy":
            t = (1, math.tan(math.radians(v[0] if v else 0)), 0, 1, 0, 0)
        else:
            continue
        m = _matmul(t, m)
    return m


def _fmt(v):
    s = ("%.4f" % v).rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


# ---------------------------------------------------------------------------- path data

def _path_ops(d):
    """SVG path data as absolute segments: ('M', x, y) ('L', x, y) ('C', x1..y) ('Z',)."""
    toks = re.findall(r"[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?",
                      d or "")
    out = []
    i = 0
    cmd = None
    cx = cy = sx = sy = 0.0
    last_c = None          # last cubic control point, for S
    last_q = None          # last quadratic control point, for T

    def nums(n):
        nonlocal i
        vals = []
        for _ in range(n):
            if i >= len(toks) or toks[i].isalpha():
                raise ValueError("short path")
            vals.append(float(toks[i]))
            i += 1
        return vals

    def flags():
        # arc flags may be written run together ("a1 1 0 00 1 1")
        nonlocal i
        t = toks[i]
        if t in ("0", "1"):
            i += 1
            return int(t)
        if t[0] in "01":
            toks[i] = t[1:]
            return int(t[0])
        raise ValueError("bad arc flag")

    while i < len(toks):
        if toks[i].isalpha():
            cmd = toks[i]
            i += 1
            if cmd in "Zz":
                out.append(("Z",))
                cx, cy = sx, sy
                last_c = last_q = None
                continue
        elif cmd is None:
            break
        rel = cmd.islower()
        c = cmd.upper()
        try:
            if c == "M":
                x, y = nums(2)
                if rel:
                    x, y = cx + x, cy + y
                out.append(("M", x, y))
                cx, cy, sx, sy = x, y, x, y
                cmd = "l" if rel else "L"
                last_c = last_q = None
            elif c == "L":
                x, y = nums(2)
                if rel:
                    x, y = cx + x, cy + y
                out.append(("L", x, y))
                cx, cy = x, y
                last_c = last_q = None
            elif c == "H":
                x, = nums(1)
                cx = cx + x if rel else x
                out.append(("L", cx, cy))
                last_c = last_q = None
            elif c == "V":
                y, = nums(1)
                cy = cy + y if rel else y
                out.append(("L", cx, cy))
                last_c = last_q = None
            elif c == "C":
                x1, y1, x2, y2, x, y = nums(6)
                if rel:
                    x1, y1, x2, y2, x, y = (cx + x1, cy + y1, cx + x2, cy + y2, cx + x, cy + y)
                out.append(("C", x1, y1, x2, y2, x, y))
                last_c, last_q = (x2, y2), None
                cx, cy = x, y
            elif c == "S":
                x2, y2, x, y = nums(4)
                if rel:
                    x2, y2, x, y = cx + x2, cy + y2, cx + x, cy + y
                x1, y1 = (2 * cx - last_c[0], 2 * cy - last_c[1]) if last_c else (cx, cy)
                out.append(("C", x1, y1, x2, y2, x, y))
                last_c, last_q = (x2, y2), None
                cx, cy = x, y
            elif c == "Q":
                qx, qy, x, y = nums(4)
                if rel:
                    qx, qy, x, y = cx + qx, cy + qy, cx + x, cy + y
                out.append(_quad(cx, cy, qx, qy, x, y))
                last_q, last_c = (qx, qy), None
                cx, cy = x, y
            elif c == "T":
                x, y = nums(2)
                if rel:
                    x, y = cx + x, cy + y
                qx, qy = (2 * cx - last_q[0], 2 * cy - last_q[1]) if last_q else (cx, cy)
                out.append(_quad(cx, cy, qx, qy, x, y))
                last_q, last_c = (qx, qy), None
                cx, cy = x, y
            elif c == "A":
                rx, ry, rot = nums(3)
                large = flags()
                sweep = flags()
                x, y = nums(2)
                if rel:
                    x, y = cx + x, cy + y
                out += _arc(cx, cy, rx, ry, rot, large, sweep, x, y)
                cx, cy = x, y
                last_c = last_q = None
            else:
                i += 1
        except (ValueError, IndexError):
            break
    return out


_PATH_CHARS = re.compile(r"^[\sMmLlHhVvCcSsQqTtAaZz0-9eE+\-.,]*$")
_ARGS = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "A": 7, "Z": 0}


def _check_path(d):
    if not _PATH_CHARS.match(d):
        raise FPDFException("Unparseable SVG path data")
    toks = re.findall(r"[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", d)
    rest = re.sub(r"[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", "", d)
    if rest.strip(" \t\r\n,"):
        raise FPDFException("Unparseable SVG path data")
    i, cmd = 0, None
    while i < len(toks):
        if toks[i].isalpha():
            cmd = toks[i].upper()
            i += 1
            if cmd == "Z":
                continue
        elif cmd is None or cmd == "Z":
            raise FPDFException("Unparseable SVG path data")
        n = _ARGS[cmd]
        args = toks[i:i + n]
        if len(args) < n or any(a.isalpha() for a in args):
            if cmd == "A" and args and not any(a.isalpha() for a in args):
                return                      # arc flags written together; drawn as far as read
            raise FPDFException("Unparseable SVG path data")
        i += n


def _quad(x0, y0, qx, qy, x, y):
    return ("C", x0 + 2 / 3 * (qx - x0), y0 + 2 / 3 * (qy - y0),
            x + 2 / 3 * (qx - x), y + 2 / 3 * (qy - y), x, y)


def _arc(x1, y1, rx, ry, phi_deg, large, sweep, x2, y2):
    """An elliptical arc as cubic Beziers (SVG 1.1 implementation notes, F.6.5)."""
    if (x1, y1) == (x2, y2):
        return []
    rx, ry = abs(rx), abs(ry)
    if rx == 0 or ry == 0:
        return [("L", x2, y2)]
    phi = math.radians(phi_deg % 360)
    cp, sp = math.cos(phi), math.sin(phi)
    dx, dy = (x1 - x2) / 2.0, (y1 - y2) / 2.0
    x1p = cp * dx + sp * dy
    y1p = -sp * dx + cp * dy
    lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry)
    if lam > 1:
        s = math.sqrt(lam)
        rx, ry = rx * s, ry * s
    num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p
    den = rx * rx * y1p * y1p + ry * ry * x1p * x1p
    coef = math.sqrt(max(0.0, num / den)) if den else 0.0
    if large == sweep:
        coef = -coef
    cxp = coef * rx * y1p / ry
    cyp = -coef * ry * x1p / rx
    cx = cp * cxp - sp * cyp + (x1 + x2) / 2.0
    cy = sp * cxp + cp * cyp + (y1 + y2) / 2.0

    def ang(ux, uy, vx, vy):
        a = math.atan2(ux * vy - uy * vx, ux * vx + uy * vy)
        return a
    t1 = ang(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
    dt = ang((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
    if not sweep and dt > 0:
        dt -= 2 * math.pi
    elif sweep and dt < 0:
        dt += 2 * math.pi
    n = max(1, int(math.ceil(abs(dt) / (math.pi / 2) - 1e-9)))
    step = dt / n
    out = []
    alpha = 4.0 / 3.0 * math.tan(step / 4.0)
    t = t1
    for _ in range(n):
        c1, s1 = math.cos(t), math.sin(t)
        c2, s2 = math.cos(t + step), math.sin(t + step)
        p1 = (c1 - alpha * s1, s1 + alpha * c1)
        p2 = (c2 + alpha * s2, s2 - alpha * c2)
        p3 = (c2, s2)

        def pt(p):
            ex, ey = p[0] * rx, p[1] * ry
            return (cp * ex - sp * ey + cx, sp * ex + cp * ey + cy)
        a, b, c = pt(p1), pt(p2), pt(p3)
        out.append(("C", a[0], a[1], b[0], b[1], c[0], c[1]))
        t += step
    out[-1] = out[-1][:5] + (x2, y2)                    # land exactly on the end point
    return out


def _ellipse_ops(cx, cy, rx, ry):
    k = 4.0 * (math.sqrt(2) - 1) / 3.0
    lx, ly = rx * k, ry * k
    return [("M", cx + rx, cy),
            ("C", cx + rx, cy + ly, cx + lx, cy + ry, cx, cy + ry),
            ("C", cx - lx, cy + ry, cx - rx, cy + ly, cx - rx, cy),
            ("C", cx - rx, cy - ly, cx - lx, cy - ry, cx, cy - ry),
            ("C", cx + lx, cy - ry, cx + rx, cy - ly, cx + rx, cy),
            ("Z",)]


def _rect_ops(x, y, w, h, rx, ry):
    if rx <= 0 and ry <= 0:
        return [("M", x, y), ("L", x + w, y), ("L", x + w, y + h), ("L", x, y + h), ("Z",)]
    rx = min(rx if rx > 0 else ry, w / 2)
    ry = min(ry if ry > 0 else rx, h / 2)
    k = 4.0 * (math.sqrt(2) - 1) / 3.0
    return [("M", x + rx, y), ("L", x + w - rx, y),
            ("C", x + w - rx + rx * k, y, x + w, y + ry - ry * k, x + w, y + ry),
            ("L", x + w, y + h - ry),
            ("C", x + w, y + h - ry + ry * k, x + w - rx + rx * k, y + h, x + w - rx, y + h),
            ("L", x + rx, y + h),
            ("C", x + rx - rx * k, y + h, x, y + h - ry + ry * k, x, y + h - ry),
            ("L", x, y + ry),
            ("C", x, y + ry - ry * k, x + rx - rx * k, y, x + rx, y),
            ("Z",)]


def _points(text):
    v = [float(n) for n in NUM.findall(text or "")]
    return list(zip(v[0::2], v[1::2]))


# ---------------------------------------------------------------------------- CSS

def _css_rules(root):
    rules = []
    for st in root.iter():
        if _tag(st) != "style" or not st.text:
            continue
        css = re.sub(r"/\*.*?\*/", "", st.text, flags=re.S)
        for sel, body in re.findall(r"([^{}]+)\{([^}]*)\}", css):
            decl = _declarations(body)
            for one in sel.split(","):
                one = one.strip()
                if one:
                    rules.append((one, decl))
    return rules


def _declarations(text):
    out = {}
    for part in (text or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().lower()] = v.strip().replace("!important", "").strip()
    return out


def _matches(sel, el):
    tag = _tag(el)
    classes = (el.get("class") or "").split()
    m = re.fullmatch(r"([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)", sel)
    if not m:
        return False
    if m.group(1) and m.group(1) != tag and m.group(1) != "*":
        return False
    for kind, name in re.findall(r"([.#])([\w-]+)", m.group(2) or ""):
        if kind == "." and name not in classes:
            return False
        if kind == "#" and el.get("id") != name:
            return False
    return bool(m.group(1) or m.group(2))


# ---------------------------------------------------------------------------- the object

class SVGObject:
    """A parsed SVG, ready to draw onto a page."""

    def __init__(self, svg_text):
        if isinstance(svg_text, bytes):
            svg_text = svg_text.decode("utf-8", "replace")
        try:
            self.root = ET.fromstring(svg_text.strip().encode("utf-8"))
        except ET.ParseError as exc:
            raise FPDFException("Unparseable SVG: %s" % exc) from None
        if _tag(self.root) != "svg":
            raise FPDFException("Not an SVG document")
        self.ids = {el.get("id"): el for el in self.root.iter() if el.get("id")}
        self.css = _css_rules(self.root)
        self.grads = self._gradients()
        vb = [float(v) for v in NUM.findall(self.root.get("viewBox") or "")]
        self.viewbox = tuple(vb) if len(vb) == 4 and vb[2] > 0 and vb[3] > 0 else None
        self.width = _length(self.root.get("width"), None,
                             self.viewbox[2] if self.viewbox else None)
        self.height = _length(self.root.get("height"), None,
                              self.viewbox[3] if self.viewbox else None)
        if self.width is None and self.height is None and self.viewbox is None:
            raise FPDFException("SVG has neither a size nor a viewBox")
        self.preserve = (self.root.get("preserveAspectRatio") or "xMidYMid meet").split()
        # path data that is not path data makes the whole file unusable, rather than half a
        # drawing: a caller choosing among logos then passes this one over
        for el in self.root.iter():
            if _tag(el) == "path" and el.get("d") is not None:
                _check_path(el.get("d"))

    @classmethod
    def from_file(cls, filename, *_a, encoding="utf-8", **_k):
        with open(filename, "rb") as fh:
            return cls(fh.read().decode(encoding, "replace"))

    def _gradients(self):
        out = {}
        for el in self.root.iter():
            if _tag(el) in ("linearGradient", "radialGradient") and el.get("id"):
                for stop in el:
                    if _tag(stop) == "stop":
                        decl = _declarations(stop.get("style"))
                        col = _color(decl.get("stop-color") or stop.get("stop-color")
                                     or "black")
                        if col is not None:
                            out[el.get("id")] = col
                        break
        return out

    def natural_size(self):
        """Width and height in points."""
        w, h = self.width, self.height
        if self.viewbox:
            vw, vh = self.viewbox[2], self.viewbox[3]
            if w is None and h is None:
                w, h = vw, vh
            elif w is None:
                w = h * vw / vh
            elif h is None:
                h = w * vh / vw
        return w, h

    # -- placing

    def draw_to_page(self, pdf, x=None, y=None, debug_stream=None):
        """Draw at its own size (points) with its top-left corner at (x, y)."""
        w, h = self.natural_size()
        x = pdf.x if x is None else x
        y = pdf.y if y is None else y
        self.draw_into(pdf, x, y, w / pdf.k, h / pdf.k)

    def draw_into(self, pdf, x, y, w, h):
        """Draw scaled into the box (x, y, w, h), in the document's units."""
        k = pdf.k
        page = (k, 0, 0, -k, 0, pdf.h * k)                  # document units, top-down
        if self.viewbox:
            vx, vy, vw, vh = self.viewbox
            sx, sy = w / vw, h / vh
            align = self.preserve[0] if self.preserve else "xMidYMid"
            if align != "none":
                slice_ = len(self.preserve) > 1 and self.preserve[1] == "slice"
                s = max(sx, sy) if slice_ else min(sx, sy)
                ex, ey = w - vw * s, h - vh * s
                ax = 0 if "xMin" in align else (1 if "xMax" in align else 0.5)
                ay = 0 if "YMin" in align else (1 if "YMax" in align else 0.5)
                place = (s, 0, 0, s, x + ex * ax - vx * s, y + ey * ay - vy * s)
            else:
                place = (sx, 0, 0, sy, x - vx * sx, y - vy * sy)
        else:
            nw, nh = self.natural_size()
            sx, sy = w / (nw or 1), h / (nh or 1)
            place = (sx, 0, 0, sy, x, y)
        ops = ["q %s cm" % " ".join(_fmt(v) for v in page),
               "q %s cm" % " ".join(_fmt(v) for v in place)]
        self._ops = ops
        self._pdf = pdf
        self._viewports = [self.viewbox[2:] if self.viewbox else self.natural_size()]
        self._drawn = 0
        self.truncated = False
        style = {"fill": "black", "stroke": "none", "stroke-width": "1", "color": "black"}
        self._group(self.root, style, depth=0)
        ops.append("Q Q")
        pdf._out(" ".join(ops) if len(ops) < 3 else "\n".join(ops))

    # -- drawing

    def _style(self, el, parent):
        st = {k: v for k, v in parent.items() if k in INHERITED}
        for key, val in el.attrib.items():
            if "}" in key:
                continue
            st[key] = val
        for sel, decl in self.css:
            if _matches(sel, el):
                st.update(decl)
        st.update(_declarations(el.get("style")))
        return st

    def _group(self, el, parent_style, depth):
        if depth > 40:
            return
        for child in el:
            self._element(child, parent_style, depth + 1)

    def _element(self, el, parent_style, depth):
        self._drawn += 1
        if self._drawn > MAX_ELEMENTS:          # the budget is spent; draw nothing more
            self.truncated = True
            return
        tag = _tag(el)
        if tag in ("defs", "style", "title", "desc", "metadata", "clipPath", "mask",
                   "linearGradient", "radialGradient", "symbol", "pattern", "marker",
                   "filter", "text", "image", "foreignObject"):
            return
        st = self._style(el, parent_style)
        if st.get("display") == "none" or st.get("visibility") in ("hidden", "collapse"):
            return
        tr = _transform(st.get("transform") if "transform" in el.attrib or
                        "transform" in _declarations(el.get("style")) else None)
        opacity = _num(st.get("opacity"), 1.0) if "opacity" in el.attrib or \
            "opacity" in _declarations(el.get("style")) else 1.0
        ops = self._ops
        pushed = tr != (1, 0, 0, 1, 0, 0) or opacity < 1 or (tag == "svg" and depth > 0)
        if pushed:
            ops.append("q")
            if tr != (1, 0, 0, 1, 0, 0):
                ops.append("%s cm" % " ".join(_fmt(v) for v in tr))
        st = dict(st)
        st["_opacity"] = parent_style.get("_opacity", 1.0) * opacity
        if tag in ("g", "svg", "a", "switch"):
            nested = tag == "svg" and depth > 0
            if nested:
                self._nested_viewport(el)
            self._group(el, st, depth)
            if nested:
                self._viewports.pop()
        elif tag == "use":
            ref = (el.get(XLINK + "href") or el.get("href") or "").lstrip("#")
            target = self.ids.get(ref)
            if target is not None and depth < 30:
                x, y = _num(el.get("x")), _num(el.get("y"))
                ops.append("q 1 0 0 1 %s %s cm" % (_fmt(x), _fmt(y)))
                if _tag(target) == "symbol":
                    self._group(target, st, depth)
                else:
                    self._element(target, st, depth + 1)
                ops.append("Q")
        else:
            segs = self._shape(tag, el)
            if segs:
                self._paint(segs, st, tag)
        if pushed:
            ops.append("Q")

    def _nested_viewport(self, el):
        """An <svg> inside the drawing: a new viewport at x, y of width by height (each 100% of the
        one around it when not given), its viewBox mapped into it as preserveAspectRatio says.
        Nothing is clipped to it (MathJax's numbered equations draw outside a one-unit viewBox on
        purpose). Pushes the viewport, which the caller pops."""
        pw, ph = self._viewports[-1] if self._viewports else (0, 0)
        x, y = _length(el.get("x"), 0.0, pw), _length(el.get("y"), 0.0, ph)
        w, h = _length(el.get("width"), pw, pw), _length(el.get("height"), ph, ph)
        vb = [float(v) for v in NUM.findall(el.get("viewBox") or "")]
        if len(vb) == 4 and vb[2] > 0 and vb[3] > 0 and w and h:
            vx, vy, vw, vh = vb
            sx, sy = w / vw, h / vh
            preserve = (el.get("preserveAspectRatio") or "xMidYMid meet").split()
            align = preserve[0]
            if align != "none":
                s = max(sx, sy) if len(preserve) > 1 and preserve[1] == "slice" else min(sx, sy)
                ex, ey = w - vw * s, h - vh * s
                ax = 0 if "xMin" in align else (1 if "xMax" in align else 0.5)
                ay = 0 if "YMin" in align else (1 if "YMax" in align else 0.5)
                m = (s, 0, 0, s, x + ex * ax - vx * s, y + ey * ay - vy * s)
            else:
                m = (sx, 0, 0, sy, x - vx * sx, y - vy * sy)
            self._ops.append("%s cm" % " ".join(_fmt(v) for v in m))
            self._viewports.append((vw, vh))
        else:
            if x or y:
                self._ops.append("1 0 0 1 %s %s cm" % (_fmt(x), _fmt(y)))
            self._viewports.append((w, h))

    def _shape(self, tag, el):
        g = el.get
        if tag == "path":
            return _path_ops(g("d"))
        if tag == "rect":
            w, h = _num(g("width")), _num(g("height"))
            if w <= 0 or h <= 0:
                return None
            return _rect_ops(_num(g("x")), _num(g("y")), w, h, _num(g("rx"), 0),
                             _num(g("ry"), 0))
        if tag == "circle":
            r = _num(g("r"))
            return _ellipse_ops(_num(g("cx")), _num(g("cy")), r, r) if r > 0 else None
        if tag == "ellipse":
            rx, ry = _num(g("rx")), _num(g("ry"))
            return _ellipse_ops(_num(g("cx")), _num(g("cy")), rx, ry) if rx > 0 and ry > 0 \
                else None
        if tag == "line":
            return [("M", _num(g("x1")), _num(g("y1"))), ("L", _num(g("x2")), _num(g("y2")))]
        if tag in ("polyline", "polygon"):
            pts = _points(g("points"))
            if not pts:
                return None
            segs = [("M",) + pts[0]] + [("L",) + p for p in pts[1:]]
            if tag == "polygon":
                segs.append(("Z",))
            return segs
        return None

    def _paint(self, segs, st, tag):
        ops = self._ops
        fill = _color(st.get("fill", "black"), _color(st.get("color", "black")) or (0, 0, 0),
                      self.grads)
        if tag == "line":
            fill = None                                  # a line has no inside to fill
        stroke = _color(st.get("stroke", "none"), _color(st.get("color", "black")) or (0, 0, 0),
                        self.grads)
        sw = _num(st.get("stroke-width"), 1.0)
        if stroke is not None and sw <= 0:
            stroke = None
        if fill is None and stroke is None:
            return
        op_alpha = st.get("_opacity", 1.0)
        fa = _num(st.get("fill-opacity"), 1.0) * op_alpha
        sa = _num(st.get("stroke-opacity"), 1.0) * op_alpha
        body = []
        if fa < 1 or sa < 1:
            body.append("/%s gs" % self._pdf._gstate(fa, sa))
        if fill is not None:
            body.append("%.4f %.4f %.4f rg" % tuple(c / 255.0 for c in fill))
        if stroke is not None:
            body.append("%.4f %.4f %.4f RG" % tuple(c / 255.0 for c in stroke))
            body.append("%s w" % _fmt(sw))
            cap = {"butt": 0, "round": 1, "square": 2}.get(st.get("stroke-linecap", "butt"), 0)
            join = {"miter": 0, "round": 1, "bevel": 2}.get(st.get("stroke-linejoin", "miter"),
                                                           0)
            body.append("%d J %d j" % (cap, join))
            if st.get("stroke-miterlimit"):
                body.append("%s M" % _fmt(max(1.0, _num(st.get("stroke-miterlimit"), 4.0))))
            dash = st.get("stroke-dasharray")
            if dash and dash.strip() != "none":
                vals = [float(v) for v in NUM.findall(dash)]
                if vals and any(vals):
                    if len(vals) % 2:
                        vals = vals * 2
                    body.append("[%s] %s d" % (" ".join(_fmt(v) for v in vals),
                                               _fmt(_num(st.get("stroke-dashoffset"), 0))))
        for s in segs:
            if s[0] == "M":
                body.append("%s %s m" % (_fmt(s[1]), _fmt(s[2])))
            elif s[0] == "L":
                body.append("%s %s l" % (_fmt(s[1]), _fmt(s[2])))
            elif s[0] == "C":
                body.append("%s c" % " ".join(_fmt(v) for v in s[1:]))
            else:
                body.append("h")
        evenodd = st.get("fill-rule", "nonzero") == "evenodd"
        if fill is not None and stroke is not None:
            body.append("B*" if evenodd else "B")
        elif fill is not None:
            body.append("f*" if evenodd else "f")
        else:
            body.append("S")
        ops.append("q " + " ".join(body) + " Q")
