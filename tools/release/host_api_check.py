#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads the Host's source files; no database, network, image engine or server)
"""#111 R71: THE HOST WORKS WHILE LABLYNX OAP IS DOWN. "A Host step that needs the API to finish or undo an update is
refused when the release is built." (work list D.4528)

    python3 tools/release/host_api_check.py [REPO]

Reads the Host's update procedure (host/oap_host/stack_update.py: every step that finishes or undoes an update) and
refuses, naming each finding:
  * a network library imported anywhere in it (urllib, http, requests, httpx, socket, ssl, ...);
  * a string in it that names the API's address or a network call (api:<port>, /oap/api, /v1/, /v2/, /readyz,
    /healthz, urlopen, ...), outside the one place ALLOWED names with its reason;
  * a name it takes from another of the Host's modules that is not on REVIEWED;
  * a REVIEWED name that reaches, through the functions of its own module it calls, a network library, urlopen, the
    Host's call to LabLynx OAP (.call(...)) or the API's address.
The update's own commands run in one-off tasks from the platform's images (oap.cli platform-step, migrate,
audit-verify): none of them asks the running API. Docstrings are not read. Exit 0 when nothing is found.
tools/release/oap_release_check.py refuses the release, and the build of the first test-sealed copy, on any finding."""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
UPDATE = os.path.join("host", "oap_host", "stack_update.py")
HOST_PACKAGE = os.path.join("host", "oap_host")
NETWORK = ("urllib", "http", "requests", "httpx", "socket", "ssl", "aiohttp", "websocket", "websockets", "ftplib",
           "smtplib", "xmlrpc")
REACHES = re.compile(r"\bapi:\d+|/oap/api\b|/v[12]/|/readyz\b|/healthz\b|:8710\b|\burlopen\b|\burllib\b|\bhttp\.client\b|"
                     r"\brequests\.(?:get|post|put|delete|request)\b|\bhttpx\b")
# The one place the update names the API's address, and why that is not "needing the API to finish or undo".
ALLOWED = {
    "SwarmDriver.health": "the readiness check of the API image the update has itself just started (check while closed, and "
                    "the earlier API after a rollback; R68 (6), (7)), run inside a one-off task of that image: it checks "
                    "the update's own result and needs no LabLynx OAP that was running before the update",
}
# What the update takes from the Host's other modules, each read here for what it reaches.
REVIEWED = {"sealed_list": ("_checked", "body_fingerprint"), "package": ("Refused",)}


def _docstrings(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                out.add(id(first.value))
    return out


def _qualnames(tree):
    """{id(node): 'Class.function'} for every node inside a function or class."""
    out = {}

    def walk(node, names):
        for child in ast.iter_child_nodes(node):
            here = names + [child.name] if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) else names
            out[id(child)] = ".".join(here)
            walk(child, here)
    walk(tree, [])
    return out


def _network_import(node):
    if isinstance(node, ast.Import):
        hit = [a.name for a in node.names if a.name.split(".")[0] in NETWORK]
    elif isinstance(node, ast.ImportFrom) and not node.level:
        hit = [node.module] if (node.module or "").split(".")[0] in NETWORK else []
    else:
        hit = []
    return hit


def _host_imports(tree):
    """{alias: module} for the Host's own modules the file imports, and [(module, name, line)] taken by name."""
    aliases, names = {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level and not mod:                       # from . import sealed_list as SL
                for a in node.names:
                    aliases[a.asname or a.name] = a.name
            elif node.level or mod.startswith("oap_host"):   # from .sealed_list import x / from oap_host.x import y
                base = mod.split(".")[-1] if mod else ""
                if mod == "oap_host":
                    for a in node.names:
                        aliases[a.asname or a.name] = a.name
                else:
                    names += [(base, a.name, node.lineno) for a in node.names]
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name.startswith("oap_host."):
                    aliases[a.asname or a.name] = a.name.split(".")[-1]
    return aliases, names


def _reached(tree, start):
    """The top-level functions of one module reached from `start` by calling them by name; [] when it is not there."""
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    if start in classes:                 # a class (such as an exception) is read whole
        return [(start, classes[start])]
    if start not in funcs:
        return []
    seen, todo = [], [start]
    while todo:
        f = todo.pop(0)
        if f in seen:
            continue
        seen.append(f)
        for node in ast.walk(funcs[f]):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in funcs:
                todo.append(node.func.id)
    return [(f, funcs[f]) for f in seen]


def _reaches_api(fn, docs):
    for node in ast.walk(fn):
        hit = _network_import(node)
        if hit:
            return "imports %s" % ", ".join(hit)
        if isinstance(node, ast.Attribute) and node.attr in ("urlopen", "call") and not (
                isinstance(node.value, ast.Name) and node.value.id in ("subprocess",)):
            return "calls .%s(...)" % node.attr
        if isinstance(node, ast.Name) and node.id == "urlopen":
            return "calls urlopen"
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs and REACHES.search(node.value):
            return "names %r" % REACHES.search(node.value).group(0)
    return ""


def _parse(path):
    with open(path, encoding="utf-8") as fh:
        return ast.parse(fh.read(), filename=path)


def refusals(repo=REPO):
    out = []
    path = os.path.join(repo, UPDATE)
    try:
        tree = _parse(path)
    except (OSError, SyntaxError) as ex:
        return ["%s can't be read: %s" % (UPDATE, type(ex).__name__)]
    docs, qual = _docstrings(tree), _qualnames(tree)
    for node in ast.walk(tree):
        hit = _network_import(node)
        if hit:
            out.append("%s:%d imports %s: the update procedure may not reach the network (%s)"
                       % (UPDATE, node.lineno, ", ".join(hit), qual.get(id(node)) or "module level"))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            hits = sorted(set(REACHES.findall(node.value)))
            where = qual.get(id(node)) or "module level"
            if hits and where not in ALLOWED:
                out.append("%s:%d %s names %s: a step that needs LabLynx OAP's API to finish or undo an update"
                           % (UPDATE, node.lineno, where, ", ".join(hits)))
    aliases, by_name = _host_imports(tree)
    used = list(by_name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            used.append((aliases[node.value.id], node.attr, node.lineno))
    for mod, name, line in sorted(set(used)):
        if name not in REVIEWED.get(mod, ()):
            out.append("%s:%d uses %s.%s, which is not reviewed for #111 R71 (host_api_check.py REVIEWED)"
                       % (UPDATE, line, mod, name))
            continue
        mpath = os.path.join(repo, HOST_PACKAGE, mod + ".py")
        try:
            mtree = _parse(mpath)
        except (OSError, SyntaxError) as ex:
            out.append("%s.py can't be read: %s" % (mod, type(ex).__name__))
            continue
        reached = _reached(mtree, name)
        if not reached:
            out.append("%s.%s is not a function or class of %s.py, so what it reaches can't be read" % (mod, name, mod))
        mdocs = _docstrings(mtree)
        for fname, fn in reached:
            why = _reaches_api(fn, mdocs)
            if why:
                out.append("%s.%s, which the update uses, reaches LabLynx OAP through %s (%s)" % (mod, name, fname, why))
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    found = refusals(argv[0] if argv else REPO)
    for r in found:
        print("refused: " + r)
    print("#111 R71 (the Host finishes or undoes an update without LabLynx OAP's API): %s"
          % ("PASS" if not found else "REFUSED (%d)" % len(found)))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
