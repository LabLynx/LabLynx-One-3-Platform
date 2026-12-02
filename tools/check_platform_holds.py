#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Work held back from a release, taken out of and checked on the Platform's code (D.1750, D.1860, #123 R20).

check_boundary.py keeps a held-back project's LabLynx.One files out of a develop refresh. The
Platform (oap/) never rides a refresh: every lablynxone-api and lablynxone-worker image copies it
whole, so a held-back project's Platform half would go out in the next Platform release unless
something takes it out and refuses it. This is both. A held_back entry in deploy-repo/boundary.json
names its Platform half under "platform":

  paths      its own files (patterns relative to the Platform root). A release has none of them.
  endpoints  its catalog IDs (X-32, ...). A release's documentation lists none of them: an entry of
             a JSON list with that "id" (docs/design/endpoints.json, docs/api-contract.json, the
             qualification steps) and a Markdown table row whose first cell is that ID are taken out.
  dormant    files of the project that a release still carries, each with the reason (a migration:
             the runner refuses a migration numbered below one already applied, so a release that
             skipped it could never take it later). Never refused.

Its hooks in the Platform's shared files carry the hold's "marker" (lxnum-123 for #123), the same
word its LabLynx.One lines carry:

  a line with the marker alone           taken out (a Python or SQL comment, or <!-- marker --> in Markdown)
  <marker>: begin ... <marker>: end      the lines between are taken out
  <marker>: begin ... <marker>: instead  ... <marker>: end
                                         the lines before `instead` are taken out, and each line after it,
                                         written as `#> code` (Python) or `--> code` (SQL), becomes `code`
                                         at the same indent: what the shared file says without the project.

    python3 deploy-repo/ci/check_platform_holds.py [PLATFORM_ROOT] [--boundary FILE] [--strip] [--version N.N.N]

Without --strip it only checks: exit 0 when nothing held is present (no held file, no marker line, no
held endpoint); 1 with each project and place listed when something is. With --strip it first takes
the held work out of PLATFORM_ROOT, IN PLACE, and then checks; so it is only ever run on a copy (the
release image's /opt/lablynx/oap, the release dry run's scratch copy), never on the workspace. With --version
it also refuses a tree whose own version (PLATFORM_ROOT/oap/__init__.py, the one source) is not that number, so a
release image is never labelled with a version its code does not say (D.1862).

build/api/Dockerfile and build/worker/Dockerfile run it with --strip when PLATFORM_RELEASE is set, so
a release image carries no held work. A demo-site build (no PLATFORM_RELEASE) keeps everything: that
is where held work is shown. PLATFORM_ROOT defaults to oap/ beside this repository.
"""
import argparse
import fnmatch
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TEXT = (".py", ".sql", ".md", ".txt", ".toml", ".json", ".js", ".html", ".css", ".sh", ".cfg", ".ini", ".yml", ".yaml")
SKIP_DIRS = ("__pycache__", ".git", "node_modules", ".pytest_cache")


class Broken(Exception):
    """A marker region that is not well formed: refused rather than guessed."""


def held(boundary):
    """{project: hold} for every hold with a Platform half: name, marker, paths, endpoints, dormant."""
    out = {}
    for num, hb in (boundary.get("held_back") or {}).items():
        plat = hb.get("platform") or {}
        if plat.get("paths") or plat.get("endpoints"):
            out[num] = {"name": hb.get("name") or "", "marker": hb.get("marker") or "",
                        "paths": list(plat.get("paths") or []), "endpoints": list(plat.get("endpoints") or []),
                        "dormant": [d if isinstance(d, str) else d.get("path") for d in (plat.get("dormant") or [])]}
    return out


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            yield full, os.path.relpath(full, root).replace(os.sep, "/")


def present(root, pats, dormant=()):
    return [rel for _full, rel in walk(root) if any(fnmatch.fnmatch(rel, p) for p in pats) and rel not in dormant]


def _role(line, marker):
    """'begin', 'instead', 'end', 'line' (the marker alone on a line to take out) or None."""
    if marker not in line:
        return None
    m = re.search(re.escape(marker) + r":\s*(begin|instead|end)\b", line)
    return m.group(1) if m else "line"


INSTEAD = re.compile(r"^(\s*)(?:#>|-->) ?(.*)$")


def strip_text(text, marker, where="?"):
    """The text with the marker's lines and regions taken out (see the module's docstring); refuses a broken region."""
    out, state, n = [], None, 0          # state: None outside, 'held' in a region's first half, 'instead' in its second
    for i, line in enumerate(text.splitlines(keepends=True), 1):
        role = _role(line, marker)
        if role == "begin":
            if state is not None:
                raise Broken("%s:%d: a %s region opens inside another" % (where, i, marker))
            state, n = "held", n + 1
        elif role == "instead":
            if state != "held":
                raise Broken("%s:%d: %s: instead outside a region" % (where, i, marker))
            state = "instead"
        elif role == "end":
            if state is None:
                raise Broken("%s:%d: %s: end with no begin" % (where, i, marker))
            state = None
        elif role == "line":
            if state is not None:
                raise Broken("%s:%d: a lone %s line inside a region" % (where, i, marker))
            n += 1
        elif state == "instead":
            m = INSTEAD.match(line.rstrip("\n"))
            if not m:
                raise Broken("%s:%d: a line after %s: instead is not written as '#> code' or '--> code'" % (where, i, marker))
            out.append(m.group(1) + m.group(2) + ("\n" if line.endswith("\n") else ""))
        elif state is None:
            out.append(line)
    if state is not None:
        raise Broken("%s: a %s region is never closed" % (where, marker))
    return "".join(out), n


def strip_endpoints_json(data, ids):
    """A JSON value with every list entry whose "id" is a held endpoint (or names one, PLT-EP-<id>) taken out, at any depth;
    a dict key that is a held ID goes too. Returns (value, how many taken out)."""
    gone = 0

    def held_id(v):
        return isinstance(v, str) and (v in ids or any(v.endswith("-" + i) and v.startswith("PLT-EP-") for i in ids))

    def go(o):
        nonlocal gone
        if isinstance(o, list):
            keep = []
            for v in o:
                if isinstance(v, dict) and held_id(v.get("id")):
                    gone += 1
                    continue
                keep.append(go(v))
            return keep
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if k in ids:
                    gone += 1
                    continue
                out[k] = go(v)
            return out
        return o
    return go(data), gone


def md_row_ids(line):
    m = re.match(r"^\|\s*([A-Z]+-\d+)\s*\|", line)
    return m.group(1) if m else None


def strip(root, holds):
    """Take every hold's Platform half out of the tree at root, in place. Returns what was done, as lines."""
    done = []
    for num, h in sorted(holds.items()):
        for rel in present(root, h["paths"], h["dormant"]):
            os.remove(os.path.join(root, rel))
            done.append("#%s: removed %s" % (num, rel))
        ids = set(h["endpoints"])
        for full, rel in list(walk(root)):
            if not rel.endswith(TEXT):
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            new, n = text, 0
            if h["marker"] and h["marker"] in text:
                new, n = strip_text(text, h["marker"], rel)
            if ids and rel.endswith(".json") and any(i in new for i in ids):
                try:
                    data = json.loads(new)
                except ValueError:
                    data = None
                if data is not None:
                    data, k = strip_endpoints_json(data, ids)
                    if k:
                        new, n = json.dumps(data, indent=1, ensure_ascii=False) + "\n", n + k
            if ids and rel.endswith(".md"):
                lines = new.splitlines(keepends=True)
                keep = [l for l in lines if md_row_ids(l) not in ids]
                if len(keep) != len(lines):
                    new, n = "".join(keep), n + len(lines) - len(keep)
            if new != text:
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(new)
                done.append("#%s: %d place(s) taken out of %s" % (num, n, rel))
    return done


def breaches(root, holds):
    out = []
    for num, h in sorted(holds.items()):
        for rel in present(root, h["paths"], h["dormant"]):
            out.append("project #%s's Platform file is present: %s (%s)" % (num, rel, h["name"]))
        ids = set(h["endpoints"])
        for full, rel in walk(root):
            if not rel.endswith(TEXT):
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
            except (UnicodeDecodeError, OSError):
                continue
            for i, line in enumerate(lines, 1):
                if h["marker"] and h["marker"] in line:
                    out.append("project #%s's hook is present: %s:%d carries %s" % (num, rel, i, h["marker"]))
                    break
            if ids and rel.endswith(".md"):
                rows = [md_row_ids(l) for l in lines if md_row_ids(l) in ids]
                if rows:
                    out.append("project #%s's endpoints are documented: %s lists %s" % (num, rel, ", ".join(rows[:3])))
            if ids and rel.endswith(".json"):
                text = "\n".join(lines)
                if any(i in text for i in ids):
                    try:
                        _d, k = strip_endpoints_json(json.loads(text), ids)
                    except ValueError:
                        k = 0
                    if k:
                        out.append("project #%s's endpoints are documented: %s has %d entr(ies) for them" % (num, rel, k))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("root", nargs="?", default=os.path.join(ROOT, "oap"))
    ap.add_argument("--boundary", default=os.path.join(ROOT, "deploy-repo", "boundary.json"))
    ap.add_argument("--strip", action="store_true", help="take the held work out of ROOT in place first (a copy only)")
    ap.add_argument("--version", default="", help="the release's version: refused unless the tree's own version is this")
    a = ap.parse_args(argv)
    if a.version:
        try:
            with open(os.path.join(a.root, "oap", "__init__.py"), encoding="utf-8") as fh:
                m = re.search(r'^__version__\s*=\s*"([^"]+)"', fh.read(), re.M)
        except OSError:
            m = None
        own = m.group(1) if m else None
        if own != a.version:
            print("NOT RELEASABLE: this is built as Platform %s, but the code's own version (oap/__init__.py) is %s. Set the "
                  "version with scripts/eln-oap-version.py --set, commit, and build that commit." % (a.version, own))
            return 1
    with open(a.boundary, encoding="utf-8") as fh:
        holds = held(json.load(fh))
    if a.strip:
        if os.path.realpath(a.root) == os.path.realpath(os.path.join(ROOT, "oap")):
            print("Not stripped: --strip changes the folder in place, and this is the workspace's own oap/. Run it on a copy.")
            return 2
        try:
            for line in strip(a.root, holds):
                print("stripped " + line)
        except Broken as e:
            print("NOT RELEASABLE: a held region is not well formed, so nothing can be taken out safely: %s" % e)
            return 1
    found = breaches(a.root, holds)
    if found:
        print("NOT RELEASABLE: the Platform carries work held back until John names its release.")
        for b in found:
            print("  " + b)
        print("Take the held work out of this release's Platform code (--strip, on a copy), or have John lift the hold "
              "(boundary.json held_back), then build again.")
        return 1
    print("ok: no held-back project's Platform files, hooks or endpoints are present (%d hold(s) with a Platform half checked)"
          % len(holds))
    return 0


if __name__ == "__main__":
    sys.exit(main())
