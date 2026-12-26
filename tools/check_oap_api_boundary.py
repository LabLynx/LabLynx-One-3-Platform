#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Charter's API boundary, checked on LabLynx.One's code (Charter Edition 1 draft, Articles 6.1,
6.2 and 6.4; #103 R7, A4; Status row 410).

    python3 scripts/check_oap_api_boundary.py --report          every finding by file and line; exit 0
    python3 scripts/check_oap_api_boundary.py --report --json F also writes the findings to F
    python3 scripts/check_oap_api_boundary.py --strict          exit 1 on any violation (for later; not wired)
    python3 scripts/check_oap_api_boundary.py --self-test       plants each seam case and proves the rule's answer;
                                                                changes no file
    python3 scripts/check_oap_api_boundary.py --all             also scan the workspace's own tooling
                                                                (scripts/, deploy-repo/, docs/build/)
    python3 scripts/check_oap_api_boundary.py --program DIR --strict
                                                                a browser program that reaches the platform only
                                                                through the published API (#110 R2): exit 1 on
                                                                any call outside the contract, or on no calls

THE RULE. LabLynx.One reaches the platform (its folder oap/) only through the platform's published
API. Its code never imports the platform's code, never opens a PostgreSQL connection, never names the
platform's database (lablynx_one) or its socket, and never touches the platform's files on disk.

WHAT IS SCANNED. Every file git tracks under eln-ai-studio/ and eln-admin/ (LabLynx.One: the backend,
the widgets, the New UI, the panels), at the working tree's content. --all adds the workspace's own
tooling, reported apart: tooling that starts or tests the platform on a scratch database is the
platform's harness, not LabLynx.One, and is listed so John can see it, not counted as a breach. LabLynx.One's
own tests are the same harness: a file in a tests/ folder that the release does not ship (read from
deploy-repo/boundary.json: outside every included area, excluded or on the never list) starts the platform to
test the application end to end, so its lines are listed apart too (task 785). A test that would ship, and any
file outside a tests/ folder, is never excused this way.

WHAT COUNTS AS A VIOLATION, each reported by file and line:
  import-platform-code   a Python import of the oap package, a sys.path entry naming oap/, or a
                         JavaScript import or require of a path inside oap/
  postgres-driver        an import of psycopg, psycopg2, pg8000, asyncpg or sqlalchemy's postgres
                         dialect, or a JavaScript import or require of 'pg' or 'postgres'
  database-name          the platform's database named in code: lablynx_one as a word, a postgresql://
                         address, or dbname=/database= naming it
  database-socket        the PostgreSQL socket (/var/run/postgresql, /run/postgresql) or a psql command
  platform-files         the platform's file store or settings on disk (/var/lib/oap, /etc/oap). An application's
                         OWN data folder, /var/lib/oap-apps/<app> (the Host gives it to the app as OAP_APP_DATA), is
                         not the platform's and is not this finding: a sealed workbook's command steps read it
                         (D.3055), and before D.3083 the pattern's \b took the hyphen as the end of "oap"

THE READING SEAM'S PLATFORM HALF must use HTTP. A *_oap.py (but a test) reaches the platform through an
HTTP client (httpx, urllib) or not at all, and carries none of the above. Most hold the client themselves:
entriesread_oap.py, entriesapi_oap.py and oneui_oap.py. A file with no client of its own is fine when it
has no way out of the process either: mirror_oap.py reads through entriesread_oap.py and keeps the answers
in a SQLite file of LabLynx.One's own, and uot_oap.py holds SQLite tables and calls the platform not at all
(Status rows 569, 608: the name *_oap.py says which position a file serves, not that it makes calls). A file
with no HTTP client and some other way out (a raw socket, a subprocess, ctypes) is the violation
(seam-without-http): that is a back door to the platform the patterns above would not see.

INFORMATIONAL, NOT A VIOLATION. LabLynx.One files that read the 2.x product's MySQL database directly (db,
pymysql): allowed for 2.x today, and due to move behind the platform's API by milestone M4 (#103 R7,
R50). They are counted so the M4 half of A4 has a number.

A PROGRAM (--program DIR; #110 R2, A2). A set of static browser files on the platform's side of the
line, such as LabLynx OAP Admin in oap/admin, has one more rule: every call it makes is a route in the
published contract, oap/docs/design/endpoints.json, which the running platform's route table is checked
against elsewhere. The scan reads the .js, .mjs and .html files and finds each path under api/v2/ or
auth/saml/, written in full, through a constant that ends in api/v2 (`${API}/users`, API + '/users'), or
as a path handed to a wrapper with its method (call('PATCH', '/users/' + id), api.get('/users')).
A {kind} or {lookup} in the contract counts only for its real values, so a made-up path does not pass
as a kind. A call the scan cannot read (a computed first segment, WebSocket, EventSource, sendBeacon,
XMLHttpRequest) is a finding, not a pass: write the path out. Findings:
  outside-contract       a path no contract route has
  wrong-method           a contract path called with a method it does not have
  call-not-checkable     a call this scan cannot read
  other-site             an address on another site in the code
and the five kinds above. A wrapper that takes a path this scan does not recognize is caught by the
second half of the proof, the recording of every request a real browser makes on the program's screens
(scripts/check_oap_admin_ui.mjs), which is judged against the same contract with route_in_contract().

It changes no file it scans and writes nothing except the --json file it is asked for. It is not
wired into any deploy gate or hook.
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRODUCT_ROOTS = ("eln-ai-studio", "eln-admin")
TOOLING_ROOTS = ("scripts", "deploy-repo", "docs/build", ".claude/hooks")
TEXT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".json", ".html", ".conf", ".service", ".env",
            ".ini", ".toml", ".cfg", ".yml", ".yaml", ".txt", ".sql")
SKIP_PARTS = ("node_modules", "/vendor/", ".min.js", "/generated/")

# The package is oap (R3, step 2 of R13).
PY_IMPORT_OCC = re.compile(r"^\s*(?:from\s+oap(?:\.[\w.]+)?\s+import\b|import\s+oap(?:\.[\w.]+)?\b)")
SYS_PATH_OCC = re.compile(r"sys\.path\.(?:insert|append)\(.*['\"/]oap['\"/)]")
JS_IMPORT_OCC = re.compile(r"""(?:require\(|from\s+|import\(\s*)['"][^'"]*(?:^|/)oap/(?:oap|tests)/""")
PY_PG = re.compile(r"^\s*(?:from|import)\s+(psycopg2?|pg8000|asyncpg)\b|create_engine\(\s*['\"]postgres")
JS_PG = re.compile(r"""(?:require\(|from\s+|import\(\s*)['"](pg|postgres|pg-promise)['"]""")
DB_NAME = re.compile(r"\blablynx_one\b|postgres(?:ql)?://|\b(?:dbname|database)\s*=\s*['\"]?lablynx_one")
DB_SOCKET = re.compile(r"/(?:var/)?run/postgresql|(?:^|[\s'\"\[,(])psql(?:\s|['\"])")
# /var/lib/oap-apps is the applications' own data (D.3083); /var/lib/oap, /var/lib/oap-host, /etc/oap... stay findings
PLATFORM_FILES = re.compile(r"/var/lib/oap(?!-apps\b)\b|/etc/oap\b")
ELAB_DIRECT = re.compile(r"^\s*(?:import\s+(?:db|pymysql)\b|from\s+(?:db|pymysql)(?:\.[\w.]+)?\s+import\b)")
HTTP_CLIENT = re.compile(r"^\s*(?:import\s+(?:httpx|urllib\.request|requests)\b|from\s+(?:httpx|urllib|requests)\b)")
# ways out of the process other than an HTTP client: what a seam file with no client of its own must not have
OTHER_WAY_OUT = re.compile(r"^\s*(?:(?:import|from)\s+(?:socket|ssl|subprocess|ctypes|http\.client|aiohttp|websockets?|ftplib|telnetlib)\b"
                           r"|from\s+http\s+import\s+client\b)|\bos\.(?:system|popen|exec\w+|spawn\w+)\(|\bopen_connection\(")
COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")


def tracked(roots):
    r = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "--"] + list(roots), capture_output=True)
    return [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]


def wanted(path):
    if not path.endswith(TEXT_EXT) and os.path.basename(path) not in ("Dockerfile",):
        return False
    return not any(s in "/" + path for s in SKIP_PARTS)


def read_lines(path):
    try:
        with open(os.path.join(REPO, path), encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return None


def scan_file(path):
    """([finding], elab_direct_lines, has_http) for one file."""
    lines = read_lines(path)
    if lines is None:
        return [], [], False
    out, elab, http = [], [], False
    is_py = path.endswith(".py")
    is_js = path.endswith((".js", ".mjs", ".cjs", ".ts"))
    for n, line in enumerate(lines, 1):
        code_line = not COMMENT.match(line)
        if is_py and HTTP_CLIENT.match(line):
            http = True
        if is_py and code_line and ELAB_DIRECT.match(line):
            elab.append(n)
        kinds = []
        if is_py and (PY_IMPORT_OCC.match(line) or (code_line and SYS_PATH_OCC.search(line))):
            kinds.append("import-platform-code")
        if is_js and code_line and JS_IMPORT_OCC.search(line):
            kinds.append("import-platform-code")
        if (is_py and PY_PG.search(line)) or (is_js and code_line and JS_PG.search(line)):
            kinds.append("postgres-driver")
        if DB_NAME.search(line):
            kinds.append("database-name")
        if DB_SOCKET.search(line):
            kinds.append("database-socket")
        if PLATFORM_FILES.search(line):
            kinds.append("platform-files")
        for k in kinds:
            out.append({"file": path, "line": n, "kind": k, "text": line.strip()[:160]})
    return out, elab, http


BOUNDARY_FILE = os.path.join(REPO, "deploy-repo", "boundary.json")


def ships(path, boundary=None):
    """Whether the release carries this file, by deploy-repo/boundary.json's include, exclude and never."""
    if boundary is None:
        with open(BOUNDARY_FILE, encoding="utf-8") as fh:
            boundary = json.load(fh)
    if not any(path == i or (i.endswith("/") and path.startswith(i)) for i in boundary["include"]):
        return False
    if any(fnmatch.fnmatch(path, pat) for pat in boundary["exclude"]):
        return False
    return not any(path.startswith(n) for n in boundary["never"])


def is_harness(path, boundary=None):
    """A LabLynx.One test that never ships: it starts the platform to test the application. Its findings are
    listed apart, not counted (task 785)."""
    return "/tests/" in "/" + path and not ships(path, boundary)


def other_ways_out(lines):
    """Line numbers where a seam file with no HTTP client of its own could still leave the process."""
    return [n for n, line in enumerate(lines, 1) if not COMMENT.match(line) and OTHER_WAY_OUT.search(line)]


def scan(roots):
    findings, elab_files, seam = [], {}, []
    for path in tracked(roots):
        if not wanted(path):
            continue
        f, elab, http = scan_file(path)
        findings.extend(f)
        if elab:
            elab_files[path] = elab
        base = os.path.basename(path)
        if path.endswith("_oap.py") and path.startswith("eln-ai-studio/") and "/tests/" not in path:
            out = [] if http else other_ways_out(read_lines(path) or [])
            seam.append({"file": path, "http": http, "other_ways_out": out})
            for n in out:
                findings.append({"file": path, "line": n, "kind": "seam-without-http",
                                 "text": "no HTTP client, and a way out of the process that is not one"})
    return findings, elab_files, seam


def summarize(findings):
    by_kind, by_file = {}, {}
    for f in findings:
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
        by_file[f["file"]] = by_file.get(f["file"], 0) + 1
    return by_kind, by_file


# ---------------------------------------------------------------------- a program (#110 R2, A2)
CONTRACT_FILE = os.path.join(REPO, "oap", "docs", "design", "endpoints.json")
CONTRACT_VALUES = {"{kind}": ("experiments", "items", "experiments_templates", "items_types", "entries"),
                   "{lookup}": ("experiments_status", "items_status", "experiments_categories",
                                "resources_categories", "entries_status", "items_categories")}
PROGRAM_EXT = (".js", ".mjs", ".html", ".htm")
LITERAL = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\\n])*)\1""")
API_PATH = re.compile(r"(?:^|[^A-Za-z0-9_])(/?(?:api/v2(?:/|$)|auth/saml/)\S*)")
BASE_CONST = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=[^;\n]*api/v2/?['\"`]")
METHOD_NEAR = re.compile(r"method\s*:\s*['\"`](GET|POST|PATCH|PUT|DELETE)['\"`]", re.I)
METHOD_BEFORE = re.compile(r"(?:\.(get|post|patch|put|delete)\s*\(\s*|['\"`](GET|POST|PATCH|PUT|DELETE)['\"`]\s*,\s*)$", re.I)
WRAPPED = re.compile(r"(?:\.(?:get|post|patch|put|delete)\s*\(\s*|['\"`](?:GET|POST|PATCH|PUT|DELETE)['\"`]\s*,\s*)$", re.I)
CANNOT_READ = re.compile(r"\bnew\s+(?:WebSocket|EventSource|XMLHttpRequest)\b|\bsendBeacon\s*\(|\bimportScripts\s*\(")
OTHER_SITE = re.compile(r"(?<![\w.])(?:https?:)?//[A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}")
NAMESPACE = re.compile(r"//(?:www\.)?w3\.org$")


def contract():
    """[(METHOD, path)] of the published contract, a {kind} or {lookup} spelled out for each real value."""
    with open(CONTRACT_FILE, encoding="utf-8") as fh:
        entries = json.load(fh)
    out = []
    for e in entries:
        paths = [e["path"]]
        for name, values in CONTRACT_VALUES.items():
            paths = [p.replace(name, v) for p in paths for v in values] if name in e["path"] else paths
        for m in re.split(r"[ /|,]+", e["method"]):
            out.extend((m.upper(), p) for p in paths if m)
    return out


def _segments(path):
    path = re.sub(r"\$\{[^}]*\}", "{}", path.split("?")[0].split("#")[0])
    return [s for s in path.strip("/").split("/") if s]


def _same(have, want):
    """Do two paths' segments agree? A {name} in the contract, or {} in the program, stands for one segment."""
    if len(have) != len(want):
        return False
    return all(a == b or (b.startswith("{") and b.endswith("}")) or a == "{}" for a, b in zip(have, want))


def route_in_contract(method, path, routes=None):
    """'ok', 'wrong-method' or 'outside-contract' for one call. path starts at api/v2 or auth/saml."""
    have = _segments(path)
    paths = [m for m, p in (routes if routes is not None else contract()) if _same(have, _segments(p))]
    if not paths:
        return "outside-contract"
    return "ok" if method is None or method.upper() in paths else "wrong-method"


def _call_method(text, start, end):
    near = METHOD_NEAR.search(text[end:end + 200].split(";")[0])
    if near:
        return near.group(1).upper()
    before = METHOD_BEFORE.search(text[max(0, start - 40):start])
    if before:
        return (before.group(1) or before.group(2)).upper()
    if re.search(r"\bfetch\s*\(\s*$", text[max(0, start - 20):start]):
        return "GET"
    return None


def _without_comments(text):
    """Comments blanked with their line breaks kept, so a line number still means the file's line."""
    text = re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    text = re.sub(r"(?<![:'\"`\w])/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


def scan_program(root):
    """(findings, calls): calls is every API call read from the files, as {file, line, method, path}."""
    routes, findings, calls = contract(), [], []
    root = os.path.abspath(root)
    for folder, _dirs, names in sorted(os.walk(root)):
        for name in sorted(names):
            full = os.path.join(folder, name)
            rel = os.path.relpath(full, root)
            if not name.endswith(PROGRAM_EXT) or ".min." in name:
                if name.endswith((".py", ".php", ".sh", ".sql", ".css", ".json")):
                    findings.extend(dict(f, file=rel) for f in scan_file(full)[0])
                continue
            findings.extend(dict(f, file=rel) for f in scan_file(full)[0])
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = _without_comments(fh.read())

            def line_of(pos):
                return text.count("\n", 0, pos) + 1

            def finding(pos, kind, what):
                findings.append({"file": rel, "line": line_of(pos), "kind": kind, "text": what[:160]})

            bases = set(BASE_CONST.findall(text))
            for m in CANNOT_READ.finditer(text):
                finding(m.start(), "call-not-checkable", m.group(0))
            for m in OTHER_SITE.finditer(text):
                if not NAMESPACE.search(m.group(0)):
                    finding(m.start(), "other-site", m.group(0))
            for m in LITERAL.finditer(text):
                body = m.group(2)
                for b in bases:
                    body = body.replace("${%s}" % b, "/api/v2")
                glued = re.search(r"\b(%s)\s*\+\s*$" % "|".join(re.escape(b) for b in bases), text[:m.start()]) if bases else None
                if glued or (body.startswith("/") and WRAPPED.search(text[max(0, m.start() - 40):m.start()])):
                    body = "/api/v2/" + body.lstrip("/")
                if re.match(r"\s*\+", text[m.end():m.end() + 8]) and body.endswith("/"):
                    body += "${joined}"                      # '/users/' + id: one more segment
                found = API_PATH.search(body)
                if not found:
                    continue
                path = found.group(1)
                segs = _segments(path)
                if segs[:2] == ["api", "v2"] and len(segs) == 2:
                    continue                                 # the base itself, not a call
                if len(segs) > 2 and segs[2] == "{}":
                    finding(m.start(), "call-not-checkable", path)
                    continue
                path = re.sub(r"(?<=[A-Za-z0-9_])\$\{[^}]*\}", "", path)     # /users${query}: the query string
                method = _call_method(text, m.start(), m.end())
                verdict = route_in_contract(method, path, routes)
                calls.append({"file": rel, "line": line_of(m.start()), "method": method, "path": path})
                if verdict != "ok":
                    finding(m.start(), verdict, "%s %s" % (method or "any method", path))
    return findings, calls


def program_main(a):
    if not os.path.isdir(a.program):
        print("Program: %s is not a folder" % a.program)
        return 1
    findings, calls = scan_program(a.program)
    print("API boundary (#110 R2): %d call(s) read in %s, %d finding(s)" % (len(calls), a.program, len(findings)))
    for f in findings:
        print("  %s:%d  [%s]  %s" % (f["file"], f["line"], f["kind"], f["text"]))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"violations": findings, "calls": calls}, fh, indent=1)
    return 1 if a.strict and (findings or not calls) else 0


def self_test():
    """The seam rule's four answers, on planted text; nothing is written."""
    cases = [("SQLite and another seam file, as mirror_oap.py is", ["import sqlite3", "import entriesread_oap as oap"], False),
             ("a raw socket", ["import sqlite3", "import socket"], True),
             ("a subprocess", ["from subprocess import run"], True),
             ("a word in a comment", ["# never import socket here", "# import subprocess"], False)]
    bad = 0
    for what, lines, want in cases:
        got = bool(other_ways_out(lines))
        bad += got != want
        print("  %s  %s: %s" % ("ok  " if got == want else "FAIL", what, "refused" if got else "passes"))
    planted = {"include": ["eln-ai-studio/services/api/", "eln-ai-studio/ai-chat/"],
               "exclude": ["eln-ai-studio/services/api/tests/*"], "never": ["eln-admin/demo-queue/"]}
    harness = [("a test the release excludes", "eln-ai-studio/services/api/tests/test_x.py", True),
               ("a test outside every included area", "eln-admin/tests/x.js", True),
               ("a test in a folder the release ships", "eln-ai-studio/ai-chat/tests/x.js", False),
               ("the backend's own code", "eln-ai-studio/services/api/oaprelease.py", False),
               ("a file merely named like a test", "eln-ai-studio/services/api/tests_helper.py", False),
               ("a file never shipped but not a test", "eln-admin/demo-queue/run.py", False)]
    for what, path, want in harness:
        got = is_harness(path, planted)
        bad += got != want
        print("  %s  %s: %s" % ("ok  " if got == want else "FAIL", what, "listed apart" if got else "counted"))
    # D.3083: the platform's store is a finding; an application's own data folder is not
    files = [("the platform's file store", "d = open('/var/lib/oap/files/x')", True),
             ("the platform's settings", "cat /etc/oap/oap.env", True),
             ("the Host's own store", "ls /var/lib/oap-host", True),
             ("an application's own data folder", "ls -la /var/lib/oap-apps/sampleapp | grep -i retained", False),
             ("an application's own data folder, bare", "du -s /var/lib/oap-apps", False)]
    for what, line, want in files:
        got = bool(PLATFORM_FILES.search(line))
        bad += got != want
        print("  %s  %s: %s" % ("ok  " if got == want else "FAIL", what, "platform-files" if got else "passes"))
    total = len(cases) + len(harness) + len(files)
    print("%d passed, %d failed" % (total - bad, bad))
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", action="store_true", help="list findings and exit 0 (the default)")
    ap.add_argument("--strict", action="store_true", help="exit 1 when LabLynx.One has any violation")
    ap.add_argument("--all", action="store_true", help="also scan the workspace's tooling, reported apart")
    ap.add_argument("--json", metavar="FILE", help="write the findings to FILE")
    ap.add_argument("--program", metavar="DIR", help="check a browser program's calls against the published contract")
    ap.add_argument("--self-test", action="store_true", help="prove the seam rule on planted text; changes no file")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.program:
        return program_main(a)

    findings, elab_files, seam = scan(PRODUCT_ROOTS)
    harness = [f for f in findings if is_harness(f["file"])]
    findings = [f for f in findings if not is_harness(f["file"])]
    by_kind, by_file = summarize(findings)
    print("API boundary (Charter 6.1, 6.4): LabLynx.One code in %s" % ", ".join(PRODUCT_ROOTS))
    if not findings:
        print("  zero violations: no platform import, no PostgreSQL driver, no database name or socket, "
              "no platform files on disk")
    else:
        print("  %d violation(s)" % len(findings))
        for k, v in sorted(by_kind.items()):
            print("    %-22s %d" % (k, v))
        for f in findings:
            print("  %s:%d  [%s]  %s" % (f["file"], f["line"], f["kind"], f["text"]))
    if harness:
        print("LabLynx.One's tests (start the platform to test the application; never shipped; listed, "
              "not counted): %d line(s)" % len(harness))
        for f in harness:
            print("  %s:%d  [%s]  %s" % (f["file"], f["line"], f["kind"], f["text"]))
    print("Reading seam, platform half (HTTP, or no way out of the process at all):")
    for s in seam:
        print("  %-55s %s" % (s["file"], "HTTP client: yes" if s["http"] else
                              "another way out: line %s" % s["other_ways_out"] if s["other_ways_out"] else
                              "no HTTP client, and no way out of its own"))
    if not seam:
        print("  no *_oap.py file found")
    print("Informational: LabLynx.One files reading the 2.x product's database directly (db, pymysql), due to move "
          "by M4: %d file(s)" % len(elab_files))
    for p in sorted(elab_files):
        print("  %s (line %s)" % (p, ", ".join(str(n) for n in elab_files[p][:5])))

    tooling = []
    if a.all:
        tooling, _e, _s = scan(TOOLING_ROOTS)
        tk, tf = summarize(tooling)
        print("Workspace tooling (not LabLynx.One; reported, never a violation): %d line(s)" % len(tooling))
        for k, v in sorted(tk.items()):
            print("    %-22s %d" % (k, v))
        for p, v in sorted(tf.items(), key=lambda kv: -kv[1])[:15]:
            print("    %4d  %s" % (v, p))

    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"violations": findings, "by_kind": by_kind, "by_file": by_file, "seam": seam,
                       "elab_direct_readers": elab_files, "tooling": tooling, "tests": harness}, fh, indent=1)
    if a.strict and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
