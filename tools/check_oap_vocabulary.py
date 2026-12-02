#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Charter's vocabulary rule, checked on the platform's own surface and on the workspace's
human-readable surface (Charter Edition 1 draft, Articles 4.2, 4.3, 7.1 and 7.5; Status row 410;
project #107 R1, R2 and R12).

    python3 scripts/check_oap_vocabulary.py --report            counts by kind, by area and by file; exit 0
    python3 scripts/check_oap_vocabulary.py --report --lines    every finding by file and line too
    python3 scripts/check_oap_vocabulary.py --report --lines --kind retired-name --area screens
                                                                only those findings' lines
    python3 scripts/check_oap_vocabulary.py --report --json F   also writes everything to F
    python3 scripts/check_oap_vocabulary.py --self-test         plants each kind of finding and proves it is
                                                                caught; changes no file
    python3 scripts/check_oap_vocabulary.py --strict --published  exit 1 on any finding in what a publish sends:
                                                                the public tree and the platform's own routes
                                                                (Charter 16.4; the publish tool runs it)
    python3 scripts/check_oap_vocabulary.py --strict            exit 1 on any finding (for after the
                                                                terminology pass; not wired anywhere)
    python3 scripts/check_oap_vocabulary.py --elabftw-only [--lines] [--area A] [--strict]
                                                                only #130's rule: the name eLabFTW in the 3.x scope
                                                                (vocabulary-allowed.json, section elabftw_3x); its
                                                                --strict exits 1 on any finding there whatever the mode

#130 (John Jones, 2026-11-20): every run also reads the 3.x scope for the name eLabFTW, in any case or spelling, a
shared file with its @2x-only regions taken out as the package build seals it, and reports it by area as text to
reword, identifier or attribution. The section's mode is "report" until the cleanup lands: then these findings count
toward --strict, and toward --strict --published for the areas marked published. Allowed places and allowed tokens
(the Compatibility API's wire names) each carry a reason; one without stops the check (exit 2).

#130 v2 (John Jones, 2026-11-26: "the word elabftw is totally expunged from all documentation and code everywhere in
3.x"): the section allows no place and no token, and a file's or folder's NAME in the scope is read as well as its
text (kind file-name), binary files included. 2.x's own names live in migration-2x/, outside every 3.x tree. The
self-test plants the name in every area of the real scope and proves each one is found, so one occurrence anywhere
refuses --strict, which the ship hook runs before every deploy.

REPORT, NOT REFUSE. Until the terminology pass (project #107, Charter 7.6) finishes, the platform's
identifiers still carry the retired name (the services occ-*, the /occ/ address; the folder and
package are oap since step 2, the schema since step 4, the session cookie and the platform's own API
paths since step 5), so this lists what the pass
still has to change. It is not wired into any deploy gate or hook (R13 step 8 does that), and it
changes no file it scans.

WHAT IS SCANNED, four views:
  workspace   every file git tracks under oap/ (code, migrations, tests, docs, deploy), at the
              working tree's content, named by its path inside oap/
  public      the public repository's tree exactly as the publish tool lays it out from HEAD
              (deploy-repo/oap-public/publish.json: oap/ mapped to the root, minus its exclude
              list, plus the public overlay), so held-back files are not counted there
  routes      the platform's route table, read from the application FastAPI builds (the same table
              the OpenAPI document comes from), when the platform's virtual environment is present
  surface     every other text file git tracks in the workspace: the manuals (sources and what they
              build), the release notes in waiting, the other documents, the screens, the backend's
              messages, the scripts, the deployment files and the public repository's own files,
              each counted by AREA (#107 R12 groundwork). Retired names and identifiers, and R1's
              name rules; not the notebook words, which are LabLynx.One's own words outside the
              platform (Charter 7.4).

THE KINDS:
  notebook-word/<where>     experiment(s) or resource(s) on the platform's own surface, outside the
                            Compatibility API and not labeled; <where> is data-model (SQL), code,
                            tests, docs or deploy
  notebook-word/elab-facing the same words in the parts that face eLabFTW (the 2.x importer and sync,
                            the parity suite, the endpoint catalog and its records) that carry no label
  application-word/<where>  LabLynx.One's words (booking(s), bookable, compound(s), storage unit(s);
                            Charter 7.4, #107 R9) on the platform, outside the Compatibility API and
                            not labeled
  label/no-reason           an 'oap-vocabulary:' label with an unknown name or without a reason
  label/misplaced           a whole-file label below the file's first 20 lines
  label/unclosed-block      a 'begin' with no 'end' (or a second 'begin' inside a block)
  label/end-without-begin   an 'end' with no 'begin'
  api-path/notebook-word    one of the platform's OWN routes (outside the Compatibility API) whose path
                            carries a notebook word
  api-path/notebook-kind-param  one of the platform's own routes addressed by {kind} (or {kind:kind}),
                            whose values are the notebook kinds (experiments, items, their templates);
                            the own convertor {kind:ownkind} takes the platform's names (#107 D.1382)
  api-path/retired          one of the platform's own routes whose path carries 'occ'
  retired-name              'LabLynx.One Open Core CMS', 'Open Core CMS', 'OCC' or 'OCP' (Article 4.3)
  retired-identifier        'occ' as a name in code, paths, services and the schema (the package occ,
                            occ.<table>, /occ/, occ-api, occ_session ...): the same retired name, in the
                            form the terminology pass has to rename with care
  name/oap-alone            'OAP' with no 'LabLynx' in front of it (#107 R1, Charter 4.2)
  name/first-mention        a document (.md or .html) whose first mention of the platform is
                            'LabLynx OAP' rather than 'LabLynx Open Application Platform' (#107 R1)
  name/lablynx-app          'LabLynx.app' (and with it 'LabLynx.app Platform' and 'LabLynx.app Studio') in
                            a screen, a backend message, a manual or its source, the release notes in
                            waiting, a specification draft, a README or the public repository's own
                            files: the name is retired (Charter 4.3, 7.7; #117 R23). What it named is
                            LabLynx.One Studio. Not a finding in a sentence that names it as the retired or
                            former name, quoted as the name a check refuses, nor in the private repository's
                            name LabLynx/LabLynx.app
  name/oap-as-product       'LabLynx OAP' as the Platform's product name where LabLynx sells or delivers
                            it and that can be told by the file: the Products tab, its records, its
                            provenance document and exports and their manual chapter (PRODUCT_PLACES).
                            There the product is LabLynx.One Platform (OAP); 'LabLynx OAP' is accepted
                            only as LabLynx OAP Admin or LabLynx OAP Host, in quotation marks in a
                            document (the name talked about), or in a sentence naming the public repository or the
                            open-source project (#117 R23, A19). Elsewhere the
                            check cannot tell the product from the project by the words alone, so it
                            does not try

THE PRODUCT NAME (#117 R2, R23; Charter 4.1, 4.2): 'LabLynx.One Platform' is the Platform's name
wherever LabLynx sells or delivers it (John, 2026-11-06, #117 v4 R2: no '(OAP)' in the product name). The
older 'LabLynx.One Platform (OAP)' still passes: its 'OAP' is not 'OAP' alone, since 'LabLynx' leads the name.

ALLOWED PLACES (#107 R2, R12): docs/charter/vocabulary-allowed.json lists the places the retired names
may stay (transcripts, the project store's exports, approved specifications reproduced in the manuals,
filed test documents, the Charter's own editions, later the R6 and R7 redirects), each with its
reason. A file in an allowed place is counted as allowed, not scanned for findings. An entry without a
reason stops the check (exit 2): an allowance nobody can explain is one somebody gave up on.

ALLOWED, counted but not findings: notebook and application words inside the Compatibility API
(oap/api/v2/, the routes under /api/v2 other than /api/v2/oap and /api/v2/occ, and /app/download.php), on any line
that says 'Compatibility API' (a clearly labeled place), and in labeled files and blocks (below).
Generic English ('resource limits', 'system resources', resources.json, the web's Cross-Origin-Resource-Policy header, PDF syntax such as
/Resources) is not the notebook word and is counted as excluded.

LABELS (#107 R8, R9; Charter 7.5): code that faces eLabFTW or serves the Compatibility API says so:
    # oap-vocabulary: <label> - <reason>            in a file's first 20 lines: the whole file
    # oap-vocabulary: begin <label> - <reason>      a block, closed by
    # oap-vocabulary: end
(any comment syntax; the reason is required). <label> is compatibility-api or elab-facing, which
cover both kinds of word; application-facing, which covers LabLynx.One's words only; or record-kind,
which covers both kinds of word in code that holds or compares the stored record kind codes until the
Charter 7.3 amendment names the kinds (John, Status row 422, D.1380). Any label but application-facing
never covers a line naming one of the platform's own routes
(/api/v2/oap/, and /api/v2/occ/ before #107 step 5). A data file that cannot carry a comment (JSON, CSV) is labeled in
the allowed-places file's 'labeled_data' list, with its reason; an entry for any other kind of file,
or without a label or reason, stops the check (exit 2).
"""
import argparse
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from oap_paths import DEV_PY as VENV_PY  # noqa: E402
ALLOWED_FILE = os.path.join(REPO, "docs", "charter", "vocabulary-allowed.json")

NOTEBOOK = re.compile(r"experiments?|resources?", re.I)
GENERIC = re.compile(r"Cross-Origin-Resource-Policy|resources?[ _-](?:limit|usage|use\b|ceiling|quota)|(?:system|server|machine|cpu|memory)"
                     r"\s+resources?|resources\.json|ResourceWarning|resource-?intensive|"
                     r"\bresource\s+(?:exhaustion|consumption)|"
                     # PDF syntax the PDF writer has to spell (ISO 32000: /Resources, findresource,
                     # defineresource): the file format's words, not the notebook's
                     r"/Resources\b|\b(?:find|define)resource\b|Cross-Origin-Resource-Policy|"
                     # the measuring script of the platform's memory (oap/docs/resources.json)
                     r"oap_resources\.py", re.I)
LABELED = re.compile(r"compatibility api", re.I)
# Charter 7.4, #107 R9: LabLynx.One's application words. 'storage' alone is generic (file storage); the
# application word is the storage unit.
APPLICATION = re.compile(r"book(?:ing|ings|able)|(?<![A-Za-z])compounds?(?![A-Za-z])|storage[ _-]?units?", re.I)
# #107 R8, R9 (Charter 7.5): the label a file or block carries when it faces eLabFTW or LabLynx.One.
#   oap-vocabulary: <label> - <reason>           in the first LABEL_HEAD lines: the whole file
#   oap-vocabulary: begin <label> - <reason>     ...   oap-vocabulary: end      a block
# <label> is one of LABELS; the reason (at least 10 characters after a dash, an em dash or a colon) is
# required: a label nobody can explain is not a label, and the line it stands on is a finding.
LABELS = ("compatibility-api", "elab-facing", "application-facing", "record-kind")
LABEL_MARK = re.compile(r"oap-vocabulary:\s*(.*)")
LABEL_BODY = re.compile(r"(begin\s+)?(%s)\s*[-\u2014:]\s*(.*)" % "|".join(LABELS))
LABEL_HEAD = 20
# A compatibility-api or elab-facing label never covers a line that names one of the platform's own
# routes: those are the platform's voice even inside a file that otherwise tests the Compatibility API.
OWN_ROUTE = re.compile(r"/api/v2/(?:occ|oap)/")
RETIRED_PHRASE = re.compile(r"LabLynx\.One Open Core CMS|Open Core CMS|\bOCC\b|\bOCP\b")
RETIRED_IDENT = re.compile(r"(?<![A-Za-z0-9])occ(?![A-Za-z])")
# The two request headers #103 R65 approved are a wire name a caller sends, and cannot carry 'LabLynx' in front of them.
OAP_ALONE = re.compile(r"\bOAP\b(?!-(?:Act-For|Act-Team|App-Session|Wanted-Stamp)\b)")
PLATFORM_NAME = re.compile(r"LabLynx\s+(?:OAP\b|Open\s+Application\s+Platform)")
# #117 R2, R23 (Charter 4.1): the product name, whose 'OAP' is led by 'LabLynx.One Platform'.
PRODUCT_LEAD = re.compile(r"LabLynx\.One\s+Platform$")
# #117 R23 (Charter 4.3, 7.7): the retired name of LabLynx.One Studio. The private repository
# LabLynx/LabLynx.app keeps its real name. A sentence that names it as the retired or former name may.
APP_NAME = re.compile(r"(?<![/\w])LabLynx\.app(?![\w-])")
APP_RETIRED_CONTEXT = re.compile(r"retir|former|was called|renam|old name|no longer", re.I)
# Where 'LabLynx.app' is refused: the person-facing areas, by AREAS name, and every README.
APP_NAME_AREAS = ("screens", "backend messages", "manuals (built)", "manual sources", "release notes in waiting",
                  "specification drafts", "public repository files")
# #117 R23, A19: where LabLynx sells or delivers the Platform and the file says so, the Products tab, its
# records, its provenance document and exports (written by these modules) and their manual chapter.
PRODUCT_PLACES = ("eln-ai-studio/services/api/products.py", "eln-ai-studio/services/api/productsinventory.py",
                  "eln-ai-studio/services/api/productsbom.py", "eln-ai-studio/services/api/producttrace.py",
                  "eln-ai-studio/services/api/routers/products.py", "scripts/chat_tools/producttool.py",
                  "docs/build/products_chapter.py", "docs/devops-docs/products.html", "eln-admin/index.html")
OAP_PRODUCT = re.compile(r"LabLynx OAP(?!\s+(?:Admin|Host)\b)")
OAP_PROJECT_CONTEXT = re.compile(r"repositor|open[- ]source|Open Application Platform|AGPL|LabLynx-OAP", re.I)
# A name in quotation marks is a name talked about, not a name used ("refuses 'LabLynx OAP' as a product name").
QUOTES = ("'", '"', "\u2018", "\u2019", "\u201c", "\u201d", "&#x27;", "&#39;", "&quot;")
SENTENCE_END = re.compile(r"[.!?][\"')\]]*(?:\s|<)")
DOC_EXT = (".md", ".html")
TEXT_EXT = (".py", ".sql", ".md", ".json", ".txt", ".toml", ".cfg", ".ini", ".service", ".slice", ".conf",
            ".example", ".sh", ".yml", ".yaml", ".html", ".js", ".csv")

ELAB_FACING_PREFIX = ("oap/sync/", "tests/parity/", "docs/parity/", "tests/integration/")
ELAB_FACING_FILES = ("docs/design/mapping.json", "docs/design/endpoints.json", "docs/design/divergences.json",
                     "docs/design/traceability.json", "docs/migration-and-sync.md", "docs/migration-runs.json",
                     "docs/sync-lag.json", "docs/endpoint-coverage.json", "tests/unit/test_migrate_2x.py",
                     "tests/coverage_report.py")

# The surface view's areas, first match wins (workspace paths).
AREAS = (
    ("manuals (built)", ("docs/app-docs/", "docs/devops-docs/", "docs/eln-app-docs.html")),
    ("manual sources", ("docs/build/",)),
    ("release notes in waiting", ("docs/pending-changes.md", "unreleased.json")),
    ("working records", ("docs/worklist.md", "docs/loose-ends.md", "docs/status.md")),
    ("specification drafts", ("docs/spec-drafts/",)),
    ("public repository files", ("deploy-repo/oap-public/",)),
    ("other documents", ("docs/",)),
    ("screens", ("eln-ai-studio/ai-chat/", "eln-admin/", "plugins/")),
    ("backend messages", ("eln-ai-studio/",)),
    ("scripts and checks", ("scripts/",)),
    ("deployment", ("deploy-repo/", "sales-deploy/", "deploy/", "install/", ".github/")),
)


def area_of(path):
    for name, prefixes in AREAS:
        if path.startswith(prefixes):
            return name
    return "workspace files"


def _glob_re(pattern):
    out = "".join("[^/]*" if ch == "*" else re.escape(ch) for ch in pattern)
    return re.compile("^" + out + ("" if pattern.endswith("/") else "$"))


def load_allowed(path=ALLOWED_FILE):
    """[(place, [compiled path patterns])] from the allowed-places file. SystemExit(2) when an entry has
    no reason or the file cannot be read: the allowances are part of what the check proves."""
    def stop(msg):
        print("check_oap_vocabulary: " + msg, file=sys.stderr)
        raise SystemExit(2)
    try:
        cfg = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as ex:
        stop("the allowed-places file cannot be read (%s): %s" % (path, ex))
    out = []
    for ent in cfg.get("allowed", []):
        if not str(ent.get("reason") or "").strip():
            stop("allowed place %r has no reason (%s)" % (ent.get("place"), path))
        if ent.get("active", True) is False:
            continue
        out.append((ent.get("place") or "?", [_glob_re(p) for p in ent.get("paths") or []]))
    return out


ALLOWED = []
MASKS = []


def load_masks(path=ALLOWED_FILE):
    """[([compiled path patterns], text)]: one exact approved sentence that a built document reproduces. The
    document stays scanned; only that sentence is passed over. SystemExit(2) for an entry without a reason."""
    out = []
    for ent in json.load(open(path, encoding="utf-8")).get("masks", []):
        if not str(ent.get("reason") or "").strip() or not ent.get("text"):
            print("check_oap_vocabulary: a mask has no reason or no text (%s)" % path, file=sys.stderr)
            raise SystemExit(2)
        out.append(([_glob_re(p) for p in ent.get("paths") or []], ent["text"]))
    return out


def masked(line, where):
    """The line with any approved sentence allowed at this path taken out."""
    for pats, text in MASKS:
        if text in line and where and any(p.match(where) for p in pats):
            line = line.replace(text, "")
    return line


def masked_text(text, where):
    """The whole text with any approved text allowed at this path blanked out, same length and same
    lines, so the name rule (R1) passes over a mask exactly as the retired-name rule does (#117, 2026-11-02;
    the product name 'LabLynx.One Platform (OAP)' was masked so until #117 R23 made it part of the rule)."""
    for pats, t in MASKS:
        if where and t in text and any(p.match(where) for p in pats):
            text = text.replace(t, re.sub(r"[^\n]", " ", t))
    return text


def allowed_place(path):
    """The allowed place a workspace path sits in, or None."""
    for place, pats in ALLOWED:
        if any(p.match(path) for p in pats):
            return place
    return None


def parse_label(line):
    """('file' | 'begin' | 'end' | 'bad', label or None) for a line carrying the vocabulary label, else
    None. 'bad' is a label with an unknown name or without a reason."""
    m = LABEL_MARK.search(line)
    if not m:
        return None
    rest = re.sub(r"\s*(?:-->|\*/|#}|\"\s*,?)\s*$", "", m.group(1).strip())
    if re.match(r"end\b", rest):
        return ("end", None)
    b = LABEL_BODY.match(rest)
    if not b or len(b.group(3).strip()) < 10:
        return ("bad", None)
    return ("begin" if b.group(1) else "file", b.group(2))


def labeled_lines(lines):
    """({line number: label}, [(line number, problem kind)]): which lines a file's labels cover, and the
    label lines that do not count (no reason, unknown name, a block never closed, an end with no begin)."""
    cover, problems, label, start = {}, [], None, 0
    for n, line in enumerate(lines, 1):
        got = parse_label(line)
        if got is None:
            if label:
                cover[n] = label
            continue
        what, name = got
        if what == "bad":
            problems.append((n, "label/no-reason"))
        elif what == "file":
            if n <= LABEL_HEAD and not label:
                cover.update({i: name for i in range(1, len(lines) + 1)})
                return cover, problems
            problems.append((n, "label/misplaced"))
        elif what == "begin":
            if label:
                problems.append((n, "label/unclosed-block"))
            label, start = name, n
            cover[n] = name
        elif label:
            cover[n] = label
            label = None
        else:
            problems.append((n, "label/end-without-begin"))
    if label:
        problems.append((start, "label/unclosed-block"))
    return cover, problems


LABELED_DATA = []


def load_labeled_data(path=ALLOWED_FILE):
    """[(label, [compiled path patterns])] for data files that cannot carry a comment (JSON, CSV): their
    label is kept in the allowed-places file instead, each with its reason. SystemExit(2) for an entry
    without a reason or a label, or one that names a file that could carry the label itself."""
    def stop(msg):
        print("check_oap_vocabulary: " + msg, file=sys.stderr)
        raise SystemExit(2)
    try:
        cfg = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as ex:
        stop("the allowed-places file cannot be read (%s): %s" % (path, ex))
    out = []
    for ent in cfg.get("labeled_data", []):
        if not str(ent.get("reason") or "").strip():
            stop("labeled data %r has no reason (%s)" % (ent.get("paths"), path))
        if ent.get("label") not in LABELS:
            stop("labeled data %r has no known label (%s)" % (ent.get("paths"), path))
        for p in ent.get("paths") or []:
            if not p.endswith((".json", ".csv")):
                stop("labeled data %r can carry its own label; label it in the file (%s)" % (p, path))
        out.append((ent["label"], [_glob_re(p) for p in ent.get("paths") or []]))
    return out


def data_label(path):
    for label, pats in LABELED_DATA:
        if any(p.match(path) for p in pats):
            return label
    return None


def zone(pub):
    """Where a path inside the platform sits: compat-api, elab-facing, or the own-surface kind."""
    if pub.startswith("oap/api/v2/"):
        return "compat-api"
    if pub.startswith(ELAB_FACING_PREFIX) or pub in ELAB_FACING_FILES:
        return "elab-facing"
    if pub.endswith(".sql"):
        return "data-model"
    if pub.startswith("tests/"):
        return "tests"
    if pub.startswith("deploy/"):
        return "deploy"
    if pub.endswith((".md", ".json", ".txt")) or pub.startswith("docs/") or pub in ("LICENSE",):
        return "docs"
    return "code"


def sentence_at(text, start, end, reach=300):
    """The sentence a match stands in, markup and line breaks taken out: from the last sentence end
    before it to the next one after it, at most `reach` characters either way."""
    head = text[max(0, start - reach):start]
    ends = list(SENTENCE_END.finditer(head))
    head = head[ends[-1].end():] if ends else head
    tail = text[end:end + reach]
    m = SENTENCE_END.search(tail)
    tail = tail[:m.start() + 1] if m else tail
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", head + text[start:end] + tail))


def quoted(text, start, end):
    """Whether the name at text[start:end] stands in quotation marks."""
    return text[:start].endswith(QUOTES) and text[end:].startswith(QUOTES)


def app_name_refused(where):
    """Whether 'LabLynx.app' is refused in this workspace path (#117 R23)."""
    return bool(where) and (area_of(where) in APP_NAME_AREAS or os.path.basename(where).upper().startswith("README"))


def name_findings(text, is_doc, where=None):
    """[(line number, kind)] for R1: 'OAP' with no 'LabLynx' in front (markup, quotes and line breaks
    between the two are allowed; 'LabLynx.One Platform (OAP)' is the product's name, #117 R23), and a
    document whose first mention of the platform is the short name; and for #117 R23, the retired name
    LabLynx.app where it is refused and 'LabLynx OAP' as the product name in the Products places."""
    out = []
    line_of = lambda pos: text.count("\n", 0, pos) + 1  # noqa: E731
    for m in OAP_ALONE.finditer(text):
        before = re.sub(r"<[^>]*>", "", text[max(0, m.start() - 80):m.start()])
        before = re.sub(r"[\s\"'+(-]+$", "", before)       # a hyphen too: the repository LabLynx/LabLynx-OAP
        if not (before.endswith(("LabLynx", "LABLYNX"))             # a capitalized heading says the same name
                or PRODUCT_LEAD.search(re.sub(r"\s+", " ", before))):
            out.append((line_of(m.start()), "name/oap-alone"))
    if is_doc:
        m = PLATFORM_NAME.search(text)
        if m and "Open" not in m.group(0):
            out.append((line_of(m.start()), "name/first-mention"))
    if app_name_refused(where):
        for m in APP_NAME.finditer(text):
            said = sentence_at(text, m.start(), m.end())
            if APP_RETIRED_CONTEXT.search(said) or (quoted(text, m.start(), m.end()) and re.search(r"refus", said)):
                continue                      # named as the retired name, or quoted as the name a check refuses
            out.append((line_of(m.start()), "name/lablynx-app"))
    if where in PRODUCT_PLACES:
        for m in OAP_PRODUCT.finditer(text):
            # quoted in a document is the name talked about; quoted in code is a string the code uses
            if not (OAP_PROJECT_CONTEXT.search(sentence_at(text, m.start(), m.end()))
                    or (where.endswith(DOC_EXT) and quoted(text, m.start(), m.end()))):
                out.append((line_of(m.start()), "name/oap-as-product"))
    return out


def record(tally, lines_out, pub, n, k, line, area=""):
    tally["kinds"][k] = tally["kinds"].get(k, 0) + 1
    per = tally["files"].setdefault(pub, {})
    per[k] = per.get(k, 0) + 1
    if lines_out is not None:
        lines_out.append({"file": pub, "line": n, "kind": k, "text": line.strip()[:160], "area": area})


def scan_text(pub, text, tally, lines_out, notebook=True, names=False, where=None, area=""):
    """Count one file's findings. `where` is its workspace path, checked against the allowed places."""
    place = allowed_place(where) if where else None
    if place:
        tally["allowed_places"][place] = tally["allowed_places"].get(place, 0) + 1
        return
    z = zone(pub)
    lines = text.splitlines()
    if names:
        for n, k in name_findings(masked_text(text, where), pub.endswith(DOC_EXT), where):
            record(tally, lines_out, pub, n, k, lines[n - 1] if 0 < n <= len(lines) else "", area)
    cover, problems = labeled_lines(lines) if notebook else ({}, [])
    whole = data_label(where) if (notebook and where) else None
    for n, k in problems:
        record(tally, lines_out, pub, n, k, lines[n - 1], area)
    for n, line in enumerate(lines, 1):
        kinds = []
        label = whole or cover.get(n)
        if label and label != "application-facing" and OWN_ROUTE.search(line):
            label = None
        for word, pat, kind in (("notebook", NOTEBOOK, "notebook-word/"), ("application", APPLICATION,
                                                                            "application-word/")):
            if not (notebook and pat.search(line)):
                continue
            if word == "notebook" and not NOTEBOOK.search(GENERIC.sub("", line)):
                tally["excluded_generic"] += 1
            elif z == "compat-api":
                tally["allowed_compat_api"] += 1
            elif label and (word == "application" or label != "application-facing"):
                tally["labeled"][label] = tally["labeled"].get(label, 0) + 1
            elif LABELED.search(line):
                tally["allowed_labeled"] += 1
            else:
                kinds.append(kind + ("elab-facing" if z == "elab-facing" else z))
        checked = masked(line, where)
        if RETIRED_PHRASE.search(checked):
            kinds.append("retired-name")
        if RETIRED_IDENT.search(checked):
            kinds.append("retired-identifier")
        for k in kinds:
            record(tally, lines_out, pub, n, k, line, area)


def new_tally():
    return {"kinds": {}, "files": {}, "allowed_compat_api": 0, "allowed_labeled": 0, "excluded_generic": 0,
            "files_scanned": 0, "allowed_places": {}, "labeled": {}}


def workspace_view(lines_out):
    t = new_tally()
    r = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "--", "oap"], capture_output=True)
    for path in [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]:
        pub = path[len("oap/"):]
        if not (pub.endswith(TEXT_EXT) or os.path.basename(pub) in ("LICENSE", "README")):
            continue
        try:
            text = open(os.path.join(REPO, path), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        t["files_scanned"] += 1
        scan_text(pub, text, t, lines_out, where=path, area="platform (oap/)")
    return t


def surface_view(lines_out):
    """Every other text file git tracks (everything but oap/), by area: retired names and identifiers,
    and R1's name rules. Binary files (pictures, built .docx workbooks) are skipped."""
    t = new_tally()
    t["areas"] = {}
    r = subprocess.run(["git", "-C", REPO, "ls-files", "-z"], capture_output=True)
    for path in [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]:
        if path.startswith("oap/"):
            continue
        full = os.path.join(REPO, path)
        try:
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            data = open(full, "rb").read()
        except OSError:
            continue
        if b"\0" in data[:8192] or path.endswith((".docx", ".xlsx", ".pdf", ".zip")):
            continue
        t["files_scanned"] += 1
        area = area_of(path)
        before = dict(t["kinds"])
        scan_text(path, data.decode("utf-8", "replace"), t, lines_out, notebook=False, names=True, where=path,
                  area=area)
        a = t["areas"].setdefault(area, {})
        for k, v in t["kinds"].items():
            if v - before.get(k, 0):
                a[k] = a.get(k, 0) + v - before.get(k, 0)
    return t


def proposed_files(ref="HEAD"):
    """{public path: (mode, bytes, workspace path)} from git at ref, laid out by the publish configuration
    (deploy-repo/oap-public/publish.json): the source folder mapped to the root, minus its exclude list,
    then the overlay, which replaces a file of the same name. The same rule the publish tool applies; read
    here without running or importing that tool, which nothing but a person may start."""
    cfg = json.load(open(os.path.join(REPO, "deploy-repo", "oap-public", "publish.json"), encoding="utf-8"))
    src, over, excl = cfg["source"], cfg["overlay"], cfg.get("exclude", [])

    def excluded(pub):
        return any(pub == e or (e.endswith("/") and pub.startswith(e)) for e in excl)

    r = subprocess.run(["git", "-C", REPO, "ls-tree", "-r", "-z", ref, "--", src.rstrip("/"), over.rstrip("/")],
                       capture_output=True, check=True)
    out = {}
    for ent in r.stdout.decode("utf-8", "replace").split("\0"):
        if not ent:
            continue
        meta, path = ent.split("\t", 1)
        mode, typ, sha = meta.split()
        if typ != "blob":
            continue
        if path.startswith(over):
            pub = path[len(over):]
        elif path.startswith(src):
            pub = path[len(src):]
            if excluded(pub) or pub in out:
                continue
        else:
            continue
        data = subprocess.run(["git", "-C", REPO, "cat-file", "blob", sha], capture_output=True, check=True).stdout
        out[pub] = (mode, data, path)
    return out


def public_view():
    """The public tree as the publish configuration lays it out from HEAD, or (None, why)."""
    try:
        files = proposed_files("HEAD")
    except Exception as ex:  # noqa: BLE001 - reported
        return None, "the public tree could not be read (%s)" % ex
    t = new_tally()
    for pub, (mode, data, path) in sorted(files.items()):
        if mode == "120000" or b"\0" in data[:4096]:
            continue
        t["files_scanned"] += 1
        scan_text(pub, data.decode("utf-8", "replace"), t, None, names=True, where=path)
    return t, None


# ------------------------------------------------------------------ eLabFTW out of 3.x (project #130)
# John Jones, 2026-11-20: "I do not want elabftw to be in any records or documentation in the public github and
# not in our documentation for 3.x". The name is refused, in any case and spelling, in the 3.x scope that
# vocabulary-allowed.json's section elabftw_3x lists (#130 R3, R8), reading a shared file with its @2x-only regions
# taken out, as the package build does (#130 R5). Its allowed places and allowed tokens each carry a reason. The
# section's 'mode' is "report" until the cleanup lands; "strict" makes --strict count these findings (and
# --strict --published count those in the areas marked published).
ELABFTW = re.compile(r"e[-_ ]?lab[-_ ]?ftw", re.I)
ELAB_CANON = re.compile(r"(?<![\w./@-])eLabFTW(?:'s|’s)?(?![\w/@-]|\.(?=\w))")
ELAB_ATTRIB = re.compile(r"copyright|licen[cs]e|AGPL|attribut|contains no .{0,40}code|copied or adapted", re.I)
ELAB_KINDS = ("elabftw/text", "elabftw/identifier", "elabftw/attribution", "elabftw/file-name")
# the build's own markers (scripts/one_package_build.py, TWO_X_*); kept equal by the self-test
TWO_X_PY = re.compile(r"^[ \t]*# @2x-only\b[^\n]*\n.*?^[ \t]*# @/2x-only\b[^\n]*(?:\n|\Z)", re.S | re.M)
TWO_X_JS = re.compile(r"/\*@2x-only@\*/.*?/\*@/2x-only@\*/", re.S)
TWO_X_HTML = re.compile(r"<!--@2x-only@-->.*?<!--@/2x-only@-->", re.S)
PACKAGE_SNIPPET = r"""
import json, sys, os, io, contextlib
sys.path.insert(0, os.path.join(sys.argv[1], "scripts"))
with contextlib.redirect_stdout(io.StringIO()):
    import one_package_build as B
    b = B.boundary(); sync = B.sync_module()
    src = B.source_files(worktree=True)
    files = B.select(src, b, sync); B.strip(files, b, sync)
    pkg, origin = B.layout(files, b)
print(json.dumps(sorted(set(origin.values()))))
"""


def load_elabftw(path=ALLOWED_FILE):
    """The elabftw_3x section: {mode, scope: [(area, [patterns], sections, package, published)], allowed:
    [(place, [patterns])], tokens: [(token, [patterns])]}. SystemExit(2) on an entry without a reason, an
    unknown mode, or a scope entry with nothing to scan."""
    def stop(msg):
        print("check_oap_vocabulary: elabftw_3x: " + msg, file=sys.stderr)
        raise SystemExit(2)
    try:
        cfg = json.load(open(path, encoding="utf-8")).get("elabftw_3x")
    except (OSError, ValueError) as ex:
        stop("the allowed-places file cannot be read (%s): %s" % (path, ex))
    if not cfg:
        return None
    if cfg.get("mode") not in ("report", "strict"):
        stop("mode must be report or strict, not %r" % cfg.get("mode"))
    out = {"mode": cfg["mode"], "scope": [], "allowed": [], "tokens": []}
    for ent in cfg.get("scope") or []:
        if not ent.get("area") or not (ent.get("paths") or ent.get("package_sources")):
            stop("a scope entry needs an area and paths or package_sources: %r" % ent)
        out["scope"].append((ent["area"], [_glob_re(p) for p in ent.get("paths") or []], ent.get("sections") or [],
                             bool(ent.get("package_sources")), bool(ent.get("published"))))
    for ent in cfg.get("allowed") or []:
        if not str(ent.get("reason") or "").strip():
            stop("allowed place %r has no reason" % ent.get("place"))
        out["allowed"].append((ent.get("place") or "?", [_glob_re(p) for p in ent.get("paths") or []]))
    for ent in cfg.get("tokens") or []:
        if not str(ent.get("reason") or "").strip() or not ent.get("token"):
            stop("allowed token %r has no reason or no token" % ent.get("token"))
        out["tokens"].append((ent["token"], ([_glob_re(p) for p in ent["paths"]] if ent.get("paths") else [re.compile("")])))
    return out


def strip_2x(path, text):
    """The text with its @2x-only regions blanked, every line keeping its number (#130 R5)."""
    if "@2x-only" not in text:
        return text
    blank = lambda m: "\n" * m.group(0).count("\n")  # noqa: E731
    if path.endswith(".py"):
        return TWO_X_PY.sub(blank, text)
    return TWO_X_HTML.sub(blank, TWO_X_JS.sub(blank, text))


def in_sections(text, sections):
    """Only the lines inside the named sections (each {from, until}: exact heading lines; from absent = the top),
    every other line blanked so numbers stay."""
    if not sections:
        return text
    lines = text.split("\n")
    keep = [False] * len(lines)
    for sec in sections:
        on = sec.get("from") is None
        for i, line in enumerate(lines):
            if not on and line.strip() == sec.get("from"):
                on = True
            elif on and sec.get("until") and line.strip() == sec["until"]:
                break
            if on:
                keep[i] = True
    return "\n".join(line if k else "" for line, k in zip(lines, keep))


def package_sources():
    """(sorted workspace paths the core and app packages seal, None) or (None, why): the package build's own
    selection, read from the working tree, never building anything."""
    py = VENV_PY if os.path.exists(VENV_PY) else "/opt/lablynx/venvs/eln-ai/bin/python"
    if not os.path.exists(py):
        return None, "no Python with the backend's libraries (%s)" % py
    try:
        r = subprocess.run([py, "-c", PACKAGE_SNIPPET, REPO], capture_output=True, text=True, timeout=300, cwd=REPO)
        if r.returncode:
            return None, (r.stderr or r.stdout).strip().splitlines()[-1][:200] if (r.stderr or r.stdout) else "failed"
        return json.loads(r.stdout.strip().splitlines()[-1]), None
    except (OSError, ValueError, subprocess.SubprocessError, IndexError) as ex:
        return None, str(ex)[:200]


def elab_kind(line, m):
    """text (the name as prose), identifier (part of a name, key, path or setting) or attribution."""
    if ELAB_ATTRIB.search(line):
        return "elabftw/attribution"
    s, e = m.span()
    if line[s:e] == "eLabFTW" and ELAB_CANON.match(line, s):
        return "elabftw/text"
    return "elabftw/identifier"


def elab_scan(path, text, cfg, t, lines_out, area):
    """Count one file's findings in the 3.x scope."""
    for place, pats in cfg["allowed"]:
        if any(p.match(path) for p in pats):
            t["allowed_places"][place] = t["allowed_places"].get(place, 0) + 1
            return
    toks = [tok for tok, pats in cfg["tokens"] if any(p.match(path) for p in pats)]
    a = t["areas"].setdefault(area, {})
    for n, line in enumerate(text.split("\n"), 1):
        checked = line
        for tok in toks:
            if tok in checked:
                t["allowed_tokens"][tok] = t["allowed_tokens"].get(tok, 0) + 1
                checked = checked.replace(tok, " " * len(tok))
        m = ELABFTW.search(checked)
        if m:
            k = elab_kind(checked, m)
            record(t, lines_out, path, n, k, line, area)
            a[k] = a.get(k, 0) + 1


def elab_name(path, cfg, t, lines_out, area):
    """A file's or folder's name in the scope that holds the name (#130 v2), whatever the file holds."""
    if not ELABFTW.search(path):
        return 0
    for _place, pats in cfg["allowed"]:
        if any(p.match(path) for p in pats):
            return 0
    record(t, lines_out, path, 0, "elabftw/file-name", path, area)
    a = t["areas"].setdefault(area, {})
    a["elabftw/file-name"] = a.get("elabftw/file-name", 0) + 1
    return 1


def elabftw_view(lines_out, cfg, pkg=None):
    """The 3.x scope (#130 R3) by area, first area wins. `pkg` is (package sources, why not read)."""
    t = new_tally()
    t.update({"areas": {}, "allowed_tokens": {}, "unread": [], "published_findings": 0, "file_area": {}})
    tracked = [p for p in subprocess.run(["git", "-C", REPO, "ls-files", "-z"], capture_output=True)
               .stdout.decode("utf-8", "replace").split("\0") if p]
    if pkg is None and any(s[3] for s in cfg["scope"]):
        pkg = package_sources()
    sources, why = pkg if pkg else (None, None)
    if why:
        t["unread"].append("3.x package sources: " + why)
    seen = set()
    for area, pats, sections, package, published in cfg["scope"]:
        files = [p for p in tracked if any(x.match(p) for x in pats)]
        if package:
            files += [p for p in (sources or []) if p in set(tracked)]
        for path in files:
            if path in seen:
                continue
            seen.add(path)
            full = os.path.join(REPO, path)
            if not os.path.lexists(full):
                continue
            t["file_area"][path] = area
            before = sum(t["kinds"].values())
            named = elab_name(path, cfg, t, lines_out, area)        # #130 v2: names too, binary files included
            if published:
                t["published_findings"] += named
            try:
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                data = open(full, "rb").read()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                continue
            t["files_scanned"] += 1
            before = sum(t["kinds"].values())
            text = in_sections(strip_2x(path, data.decode("utf-8", "replace")), sections)
            elab_scan(path, text, cfg, t, lines_out, area)
            if published:
                t["published_findings"] += sum(t["kinds"].values()) - before
    return t


ROUTES_SNIPPET = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1]); os.environ["OAP_NO_AUTOAPP"] = "1"
from oap import settings
from oap.main import create_app
app = create_app(settings.Settings(api_key_pepper_file="/nonexistent"))
out = set()
for path, ops in app.openapi()["paths"].items():
    for m in ops:
        out.add((m.upper(), path))
def flat(routes):
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:          # an included router keeps its routes inside
            yield from flat(inner.routes)
        else:
            yield r
for r in flat(app.routes):
    p = getattr(r, "path", None)
    for m in getattr(r, "methods", None) or ():
        if p and m not in ("HEAD", "OPTIONS"):
            out.add((m, p))
print(json.dumps(sorted(out)))
"""


def route_table():
    """[(method, path)] from the platform's own application, or (None, why)."""
    if not os.access(VENV_PY, os.X_OK):
        return None, "the platform's virtual environment is missing (%s)" % VENV_PY
    r = subprocess.run([VENV_PY, "-c", ROUTES_SNIPPET, os.path.join(REPO, "oap")], capture_output=True,
                       text=True, timeout=120, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if r.returncode != 0:
        return None, "the route table could not be built: " + (r.stderr.strip().splitlines() or ["?"])[-1]
    return [tuple(x) for x in json.loads(r.stdout)], None


def is_compat_route(path):
    own = path.startswith(("/api/v2/occ", "/api/v2/oap"))
    return (path.startswith("/api/v2/") and not own) or path == "/app/download.php"


def route_findings(routes):
    # The OpenAPI document writes a route's path without its convertors ({kind:ownkind} as {kind});
    # the router keeps them. Each route is counted once, in the OpenAPI form; a {kind} whose router
    # form uses the platform's own convertor (its own kind names, #107 D.1382) is noted for below.
    own_conv = {(m, re.sub(r"\{(\w+):ownkind\}", r"{\1}", p)) for m, p in routes if ":ownkind}" in p}
    plain = sorted({(m, re.sub(r"\{(\w+):\w+\}", r"{\1}", p)) for m, p in routes})
    own, compat, out = [], [], []
    for m, p in plain:
        (compat if is_compat_route(p) else own).append((m, p))
    for m, p in own:
        if (m, p) in own_conv:
            continue
        bare = re.sub(r"\{[^}]*\}", "", p)
        if NOTEBOOK.search(bare):
            out.append({"route": "%s %s" % (m, p), "kind": "api-path/notebook-word"})
        # {kind} or {kind:kind} takes the stored kind codes (experiments, items ...); the platform's own
        # convertor {...:ownkind} takes its own names (entries, items ...; #107 D.1382) and is not a finding.
        if re.search(r"\{kind(?::kind)?\}", p):
            out.append({"route": "%s %s" % (m, p), "kind": "api-path/notebook-kind-param"})
        if RETIRED_IDENT.search(bare):
            out.append({"route": "%s %s" % (m, p), "kind": "api-path/retired"})
    return own, compat, out


def print_tally(title, t, top):
    print("%s: %d file(s) scanned" % (title, t["files_scanned"]))
    total = sum(t["kinds"].values())
    print("  findings (lines): %d" % total)
    for k, v in sorted(t["kinds"].items()):
        print("    %-30s %d" % (k, v))
    print("  allowed: %d inside the Compatibility API, %d on lines labeled 'Compatibility API'; "
          "%d generic-English lines excluded" % (t["allowed_compat_api"], t["allowed_labeled"], t["excluded_generic"]))
    if t.get("labeled"):
        print("  labeled (oap-vocabulary: <label>, #107 R8 R9), lines covered: " +
              ", ".join("%s %d" % kv for kv in sorted(t["labeled"].items())))
    if t["allowed_places"]:
        print("  allowed places (docs/charter/vocabulary-allowed.json), files not scanned for findings:")
        for place, n in sorted(t["allowed_places"].items()):
            print("    %5d  %s" % (n, place))
    if t.get("areas"):
        kinds = sorted({k for a in t["areas"].values() for k in a})
        print("  by area:")
        print("    %-28s %s" % ("", "  ".join("%14s" % k[-14:] for k in kinds)))
        for area, ks in sorted(t["areas"].items(), key=lambda kv: -sum(kv[1].values())):
            print("    %-28s %s" % (area, "  ".join("%14d" % ks.get(k, 0) for k in kinds)))
    ranked = sorted(t["files"].items(), key=lambda kv: -sum(kv[1].values()))[:top]
    if ranked:
        print("  top files:")
        for f, ks in ranked:
            print("    %5d  %-48s %s" % (sum(ks.values()), f, ", ".join("%s %d" % kv for kv in sorted(ks.items()))))


def self_test():
    """The check's own bites (no repository file is touched): each kind it claims to find is planted in
    a text and must be found; an allowed place must be skipped; an allowance without a reason must stop
    the check. Exit 0 only when every bite is caught."""
    import tempfile
    fails = []

    def expect(cond, what):
        print("  %s  %s" % ("ok  " if cond else "FAIL", what))
        if not cond:
            fails.append(what)

    def kinds_of(path, text, names=True, notebook=False):
        t = new_tally()
        scan_text(path, text, t, None, notebook=notebook, names=names, where=path)
        return t
    saved = list(ALLOWED)
    try:
        ALLOWED[:] = [("planted", [_glob_re("records/"), _glob_re("specs/v*.json")])]
        expect("retired-name" in kinds_of("x.md", "The OCC answers.")["kinds"], "a retired name is found")
        expect("retired-name" in kinds_of("x.md", "the Open Core CMS")["kinds"], "the long retired name is found")
        expect("retired-identifier" in kinds_of("x.py", "import occ.cli")["kinds"], "the identifier occ is found")
        expect(not kinds_of("x.md", "LabLynx Open Application Platform, then LabLynx OAP.")["kinds"],
               "R1's names at first mention and after are not findings")
        expect("name/oap-alone" in kinds_of("x.md", "LabLynx Open Application Platform, then OAP.")["kinds"],
               "'OAP' alone is found")
        expect(not kinds_of("x.py", "ACT = 'X-OAP-Act-For', 'X-OAP-Act-Team'")["kinds"], "R65's two header names are not 'OAP' alone")
        expect(not kinds_of("x.py", "S = 'X-OAP-App-Session'")["kinds"], "R74's header name is not 'OAP' alone")
        expect(not kinds_of("x.py", "STAMP = 'X-OAP-Wanted-Stamp'")["kinds"], "the long-held wanted read's header name (#111 R52) is not 'OAP' alone")
        expect("name/oap-alone" in kinds_of("x.py", "ACT = 'X-OAP-Something'")["kinds"], "another header with 'OAP' in it is found")
        expect(not kinds_of("x.md", "LabLynx Open Application Platform, <b>LabLynx</b>\n  OAP")["kinds"],
               "'LabLynx' before 'OAP' across markup and a line break is accepted")
        expect(not kinds_of("x.md", "LabLynx Open Application Platform, at LabLynx/LabLynx-OAP.git")["kinds"],
               "the repository's own name is not 'OAP' alone")
        expect("name/first-mention" in kinds_of("x.html", "<p>LabLynx OAP, later LabLynx Open Application "
                                                "Platform.</p>")["kinds"], "a short first mention in a document is found")
        expect("name/first-mention" not in kinds_of("x.py", "'LabLynx OAP'")["kinds"],
               "the first-mention rule applies to documents only")
        # #117 R23 (Charter 4.1 to 4.3, 7.7): the product name, the retired LabLynx.app, and LabLynx OAP
        # as the product where the file can tell (task 691).
        expect(not kinds_of("x.md", "LabLynx Open Application Platform. The product is LabLynx.One Platform (OAP).")["kinds"],
               "the product name LabLynx.One Platform (OAP) passes the name rule")
        expect(not kinds_of("x.md", "LabLynx Open Application Platform. The product is LabLynx.One Platform.")["kinds"],
               "the product name LabLynx.One Platform, without (OAP), passes the name rule (#117 v4 R2)")
        expect(not kinds_of("eln-ai-studio/services/api/products.py", "PLATFORM_NAME = 'LabLynx.One Platform'")["kinds"],
               "the product name LabLynx.One Platform in a Products file is accepted (#117 v4 R2)")
        expect(not kinds_of("docs/x.html", "<b>LabLynx.One Platform</b>\n  (OAP)")["kinds"],
               "the product name across markup and a line break is accepted")
        expect("name/oap-alone" in kinds_of("x.md", "LabLynx Open Application Platform. The One Platform (OAP).")["kinds"],
               "a name that only looks like the product's is still 'OAP' alone")
        for path, area in (("eln-admin/index.html", "a screen"), ("eln-ai-studio/ai-chat/w.js", "a widget"),
                           ("eln-ai-studio/services/api/m.py", "a backend message"),
                           ("docs/app-docs/x.html", "a built manual"), ("docs/build/x_chapter.py", "a manual source"),
                           ("docs/pending-changes.md", "the release notes in waiting"),
                           ("docs/spec-drafts/v3.json", "a specification draft"), ("tools/README.md", "a README"),
                           ("deploy-repo/oap-public/README.md", "the public repository's files")):
            expect("name/lablynx-app" in kinds_of(path, "Sign in to LabLynx.app.")["kinds"],
                   "LabLynx.app is refused in %s" % area)
        expect("name/lablynx-app" in kinds_of("eln-admin/index.html", "LabLynx.app Platform and LabLynx.app Studio")["kinds"],
               "the old next names LabLynx.app Platform and LabLynx.app Studio are refused")
        expect("name/lablynx-app" in kinds_of("docs/app-docs/x.html", "LabLynx.app's list of accounts")["kinds"],
               "the possessive LabLynx.app's is refused")
        expect(not kinds_of("docs/app-docs/x.html", "LabLynx.One Studio was called LabLynx.app until 2026-11-02.")["kinds"],
               "a sentence naming LabLynx.app as the former name is accepted")
        expect(not kinds_of("docs/pending-changes.md", "The LabLynx.app name is retired. Sign in to LabLynx.One Studio.")["kinds"],
               "a sentence saying the name is retired is accepted")
        expect("name/lablynx-app" in kinds_of("docs/app-docs/x.html", "The old name is gone. Sign in to LabLynx.app.")["kinds"],
               "the retired-name allowance holds for its own sentence only")
        expect(not kinds_of("docs/devops-docs/x.html", "The check refuses &#x27;LabLynx.app&#x27; in screens.")["kinds"],
               "LabLynx.app quoted as the name a check refuses is accepted")
        expect("name/lablynx-app" in kinds_of("docs/devops-docs/x.html", "Open 'LabLynx.app' from the menu.")["kinds"],
               "quotation marks alone do not excuse LabLynx.app")
        expect(not kinds_of("docs/apps/x.md", "the private repository LabLynx/LabLynx.app")["kinds"] and
               not kinds_of("eln-admin/index.html", "at www.lablynx.app and lablynx-app-109")["kinds"],
               "the private repository's name, the address and identifiers are not the product name")
        expect(not kinds_of("docs/decisions/x.md", "LabLynx.app serves at www.lablynx.app.")["kinds"] and
               not kinds_of("scripts/x.py", "'LabLynx.app'")["kinds"],
               "LabLynx.app outside the refused areas (records, decisions, scripts) is not refused")
        prod = "eln-ai-studio/services/api/products.py"
        expect("name/oap-as-product" in kinds_of(prod, "PLATFORM = 'LabLynx OAP'  # the product")["kinds"],
               "LabLynx OAP as the product name in a Products file is refused")
        expect(not kinds_of(prod, "The Platform is published in a public repository (the LabLynx Open Application "
                                  "Platform, \"\n  \"LabLynx OAP). What LabLynx sells is support.")["kinds"],
               "LabLynx OAP naming the public repository in a Products file is accepted, across a line break")
        expect(not kinds_of("docs/devops-docs/products.html", "<p>LabLynx Open Application Platform.</p>"
                                                       "<p>Where &#x27;LabLynx OAP&#x27; survives is settled.</p>")["kinds"],
               "LabLynx OAP in quotation marks in a Products document, the name talked about, is accepted")
        expect("name/oap-as-product" in kinds_of(prod, "NAME = 'LabLynx OAP'")["kinds"],
               "but a quoted string in Products code is a name the code uses, and is refused")
        expect(not kinds_of(prod, "('platform.admin', 'LabLynx OAP Admin') and LabLynx OAP Host")["kinds"],
               "LabLynx OAP Admin and LabLynx OAP Host, the parts' names, are accepted in a Products file")
        expect(not kinds_of("eln-ai-studio/ai-chat/w.js", "the record is LabLynx OAP's")["kinds"],
               "outside the Products places LabLynx OAP is not judged (product and project cannot be told apart)")
        t = kinds_of("records/old.md", "The OCC answered.")
        expect(not t["kinds"] and t["allowed_places"].get("planted") == 1, "a file in an allowed folder is skipped")
        expect(not kinds_of("specs/v3.json", "OCC")["kinds"], "a '*' pattern allows within one path segment")
        expect(bool(kinds_of("specs/x/v3.json", "OCC")["kinds"]), "a '*' pattern does not cross a '/'")
        expect("notebook-word/code" in kinds_of("x.py", "def list_experiments():", names=False,
                                                 notebook=True)["kinds"], "a notebook word on the platform is found")
        nb = lambda path, text: kinds_of(path, text, names=False, notebook=True)  # noqa: E731
        lab = "# oap-vocabulary: elab-facing - reads eLabFTW's tables by their own names\n"
        t = nb("x.py", lab + "def list_experiments():\n")
        expect(not t["kinds"] and t["labeled"].get("elab-facing") == 1,
               "a file label in the file's head covers a notebook word (#107 R8)")
        t = nb("x.py", "\n" * LABEL_HEAD + lab + "def list_experiments():\n")
        expect("label/misplaced" in t["kinds"] and "notebook-word/code" in t["kinds"],
               "a file label below the head covers nothing and is itself a finding")
        t = nb("x.py", "# oap-vocabulary: elab-facing\ndef list_experiments():\n")
        expect("label/no-reason" in t["kinds"] and "notebook-word/code" in t["kinds"],
               "a label without a reason covers nothing and is itself a finding")
        t = nb("x.py", "# oap-vocabulary: notebook-ish - a made-up label name here\nx = 'experiments'\n")
        expect("label/no-reason" in t["kinds"] and "notebook-word/code" in t["kinds"],
               "a label with an unknown name covers nothing")
        blk = ("a = 1\n# oap-vocabulary: begin compatibility-api - the Compatibility API's field names\n"
               "x = 'experiments_links'\n# oap-vocabulary: end\ny = 'experiments'\n")
        t = nb("x.py", blk)
        expect(t["kinds"].get("notebook-word/code") == 1 and t["labeled"].get("compatibility-api") == 1,
               "a block label covers its lines and nothing after its end")
        t = nb("x.py", "# oap-vocabulary: begin elab-facing - eLabFTW's own table names\nx = 'experiments'\n")
        expect("label/unclosed-block" in t["kinds"], "a block never closed is a finding")
        expect("label/end-without-begin" in nb("x.py", "# oap-vocabulary: end\n")["kinds"],
               "an end with no begin is a finding")
        t = nb("tests/unit/t.py", "# oap-vocabulary: compatibility-api - tests the Compatibility API\n"
               "client.get('/api/v2/experiments/1')\nclient.post('/api/v2/occ/experiments/1/notes')\n")
        expect(t["kinds"].get("notebook-word/tests") == 1,
               "a Compatibility API label never covers a line naming one of the platform's own routes")
        t = nb("x.py", "# oap-vocabulary: record-kind - the stored kind codes wait on Charter 7.3\n"
               "if kind.code == 'experiments': pass\nclass Kind: bookable: bool\n")
        expect(not t["kinds"] and t["labeled"].get("record-kind") == 2,
               "a record-kind label covers the stored kind codes and the columns beside them (D.1380)")
        t = nb("x.py", "# oap-vocabulary: record-kind - the stored kind codes wait on Charter 7.3\n"
               "client.post('/api/v2/oap/experiments/1/notes')\n")
        expect(t["kinds"].get("notebook-word/code") == 1, "a record-kind label never covers a line naming an own route")
        expect("application-word/code" in nb("x.py", "def list_compounds():\n")["kinds"],
               "an application word (compound) on the platform is found (#107 R9)")
        expect("application-word/code" in nb("x.py", "class Booking: pass\n")["kinds"] and
               "application-word/code" in nb("x.py", "SELECT * FROM storage_units\n")["kinds"],
               "bookings and storage units are found")
        expect(not nb("x.py", "files go to object storage\n")["kinds"], "'storage' alone is generic English")
        t = nb("x.py", "# oap-vocabulary: application-facing - LabLynx.One's inventory, served for it\n"
               "def list_compounds():\ndef list_experiments():\n")
        expect(t["kinds"] == {"notebook-word/code": 1},
               "an application-facing label covers application words, not notebook words")
        expect(not nb("x.py", "'/Resources << /Font' and 'findresource'\n")["kinds"],
               "PDF syntax (/Resources, findresource) is not the notebook word")
        sent = "Nothing is stored in eLabFTW or in the OCC."
        MASKS[:] = [([_glob_re("d/m.html")], sent)]
        expect(not kinds_of("d/m.html", sent)["kinds"], "an approved sentence masked at its path is passed over")
        expect("retired-name" in kinds_of("d/m.html", sent + " The OCC answers.")["kinds"],
               "a mask passes over that sentence only, not the rest of the line")
        expect("retired-name" in kinds_of("d/n.html", sent)["kinds"], "a mask holds only at its own paths")
        name = "Another Platform (OAP)"         # a name a real file must carry; the product's own is a rule now
        MASKS[:] = [([_glob_re("d/m.py")], name)]
        expect(not kinds_of("d/m.py", "x = '%s'\n" % name)["kinds"], "a masked name is passed over by the name rule at its path")
        expect("name/oap-alone" in kinds_of("d/m.py", "x = '%s', then OAP alone\n" % name)["kinds"],
               "the name rule still finds OAP alone beside a masked name")
        expect("name/oap-alone" in kinds_of("d/n.py", "x = '%s'\n" % name)["kinds"], "a name mask holds only at its own paths")
        MASKS[:] = []
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "allowed.json")
            for ent, what in (({"label": "elab-facing", "paths": ["a.json"], "reason": ""}, "without a reason"),
                              ({"label": "nope", "paths": ["a.json"], "reason": "r"}, "with an unknown label"),
                              ({"label": "elab-facing", "paths": ["a.py"], "reason": "r"},
                               "for a file that can carry its own label")):
                json.dump({"labeled_data": [ent]}, open(bad, "w"))
                try:
                    load_labeled_data(bad)
                    stopped = False
                except SystemExit as ex:
                    stopped = ex.code == 2
                expect(stopped, "a labeled data entry %s stops the check (exit 2)" % what)
            json.dump({"labeled_data": [{"label": "elab-facing", "paths": ["d/m.json"], "reason": "eLabFTW's"}]},
                      open(bad, "w"))
            saved_data = list(LABELED_DATA)
            LABELED_DATA[:] = load_labeled_data(bad)
            try:
                expect(not nb("d/m.json", '{"experiments": 1}')["kinds"],
                       "a data file labeled in the allowed-places file is covered")
            finally:
                LABELED_DATA[:] = saved_data
            expect(isinstance(load_labeled_data(), list), "the real labeled data entries load, each with a reason")
            bad = os.path.join(d, "allowed.json")
            json.dump({"allowed": [{"place": "x", "paths": ["a/"], "reason": " "}]}, open(bad, "w"))
            try:
                load_allowed(bad)
                stopped = False
            except SystemExit as ex:
                stopped = ex.code == 2
            expect(stopped, "an allowed place without a reason stops the check (exit 2)")
            json.dump({"allowed": [{"place": "x", "paths": ["a/"], "reason": "r", "active": False}]}, open(bad, "w"))
            expect(load_allowed(bad) == [], "an inactive allowance (a redirect not built yet) allows nothing")
        real = load_allowed()
        expect(len(real) >= 6, "the real allowed-places file loads, every entry with a reason (%d active)" % len(real))
        elab_bites(expect)
    finally:
        ALLOWED[:] = saved
    print("self-test: %d bite(s) missed" % len(fails))
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--self-test", action="store_true", help="plant each kind of finding and prove it is caught")
    ap.add_argument("--report", action="store_true", help="list findings and exit 0 (the default)")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any finding")
    ap.add_argument("--published", action="store_true",
                    help="with --strict: count only what a publish sends (the public tree and the own routes)")
    ap.add_argument("--lines", action="store_true", help="print every finding by file and line")
    ap.add_argument("--kind", help="with --lines: only findings whose kind starts with this")
    ap.add_argument("--area", help="with --lines: only findings in an area whose name starts with this")
    ap.add_argument("--top", type=int, default=15, help="how many files to list per view")
    ap.add_argument("--json", metavar="FILE", help="write everything to FILE")
    ap.add_argument("--elabftw-only", action="store_true",
                    help="only the 3.x scope's eLabFTW rule (#130); with --strict, exit 1 on any finding there "
                         "whatever the section's mode")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.elabftw_only:
        return elabftw_main(a)

    ALLOWED[:] = load_allowed()
    LABELED_DATA[:] = load_labeled_data()
    MASKS[:] = load_masks()
    lines = []
    ws = workspace_view(lines)
    print("Vocabulary (Charter 4.2, 4.3, 7.1, 7.5): REPORT ONLY; the terminology pass (7.6, project #107) "
          "is not finished.")
    print_tally("workspace oap/", ws, a.top)
    sf = surface_view(lines)
    print_tally("workspace surface (every other tracked text file)", sf, a.top)
    pub, why = public_view()
    if pub is None:
        print("public tree: not read: " + why)
    else:
        print_tally("public repository tree (as the publish tool lays it out from HEAD)", pub, a.top)
    routes, rwhy = route_table()
    rfind, own, compat = [], [], []
    if routes is None:
        print("routes: not read: " + rwhy)
    else:
        own, compat, rfind = route_findings(routes)
        print("routes: %d in the Compatibility API, %d the platform's own; findings on own routes: %d"
              % (len(compat), len(own), len(rfind)))
        kinds = {}
        for f in rfind:
            kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
        for k, v in sorted(kinds.items()):
            print("    %-30s %d" % (k, v))
        for f in rfind[:40]:
            print("    [%s] %s" % (f["kind"], f["route"]))
    if a.lines:
        for f in lines:
            if a.kind and not f["kind"].startswith(a.kind):
                continue
            if a.area and not f["area"].startswith(a.area):
                continue
            print("  %s:%d  [%s]  %s" % (f["file"], f["line"], f["kind"], f["text"]))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"workspace": ws, "surface": sf, "public": pub,
                       "routes": {"own": own, "compat_count": len(compat), "findings": rfind},
                       "lines": lines}, fh, indent=1)
    total = sum(ws["kinds"].values()) + sum(sf["kinds"].values()) + len(rfind)
    if a.published:                 # Charter 16.4's gate: what goes public, not the workspace's own files
        total = len(rfind)
    if pub is not None:             # what is published counts: R2 names the public repository itself
        total += sum(pub["kinds"].values())
    # #130 R8: the eLabFTW rule counts toward --strict only once its section says strict
    ecfg = load_elabftw()
    el = None
    if ecfg:
        el = elabftw_view(lines, ecfg)
        print_elabftw(el, ecfg, a.top)
        if ecfg["mode"] == "strict":
            total += el["published_findings"] if a.published else sum(el["kinds"].values())
    if a.json and el is not None:
        doc = json.load(open(a.json, encoding="utf-8"))
        doc["elabftw_3x"] = el
        doc["lines"] = lines
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1)
    if a.strict:
        unread = [name for name, got in (("public tree", pub), ("routes", routes)) if got is None]
        if el is not None and ecfg["mode"] == "strict" and el["unread"]:
            unread += el["unread"]
        print("strict: %d finding(s)%s" % (total, "; not read: " + ", ".join(unread) if unread else ""))
        # a view that could not be read proves nothing, so strict never passes without it
        if total or unread:
            return 1
    return 0


def elab_bites(expect):
    """#130 A1: the eLabFTW rule's own bites, on planted text; no repository file is read but the real section."""
    import tempfile
    cfg = {"mode": "report", "scope": [], "allowed": [("planted attribution", [_glob_re("keep/")])],
           "tokens": [("elabftw_version", [re.compile("")])]}

    def scan(path, text, area="planted"):
        t = new_tally()
        t.update({"areas": {}, "allowed_tokens": {}})
        elab_scan(path, in_sections(strip_2x(path, text), []), cfg, t, None, area)
        return t["kinds"]
    for spelled in ("eLabFTW", "elabftw", "ELABFTW", "eLabftw", "eLab FTW", "e-lab-ftw"):
        expect(scan("x.md", "Works with %s today." % spelled), "'%s' is found" % spelled)
    expect("elabftw/text" in scan("x.md", "It mirrors eLabFTW's API."), "the name in prose is text to reword")
    expect("elabftw/identifier" in scan("x.py", "x = cfg.elabftw_base"), "the name inside an identifier is an identifier")
    expect("elabftw/attribution" in scan("x.md", "It contains no eLabFTW code."), "a provenance line is attribution")
    expect(not scan("keep/NOTICE", "Copyright eLabFTW"), "an allowed place is not scanned")
    expect(not scan("x.py", "info['elabftw_version'] = v"), "an allowed token (the wire field) is passed over")
    expect(not scan("x.py", "a = 1\n# @2x-only\nURL = 'eLabFTW'\n# @/2x-only\nb = 2\n"),
           "a Python @2x-only region is not read")
    expect(not scan("x.js", "a(); /*@2x-only@*/ say('eLabFTW'); /*@/2x-only@*/ b();"), "a JavaScript @2x-only region is not read")
    expect(not scan("x.html", "<p>One</p><!--@2x-only@--><p>eLabFTW</p><!--@/2x-only@-->"), "an HTML @2x-only region is not read")
    sec = in_sections("top eLabFTW\n## Two\nmid eLabFTW\n## Three\nend eLabFTW", [{"until": "## Two"}])
    expect(sec.count("eLabFTW") == 1 and len(sec.split("\n")) == 5, "a section rule keeps only its lines, numbered as before")
    import one_package_build as B
    expect((B.TWO_X_PY.pattern, B.TWO_X_JS.pattern, B.TWO_X_HTML.pattern) == (TWO_X_PY.pattern, TWO_X_JS.pattern, TWO_X_HTML.pattern),
           "the @2x-only markers are the package build's own")
    with tempfile.TemporaryDirectory() as d:
        bad = os.path.join(d, "a.json")
        for what, sec in (("an allowance without a reason", {"mode": "report", "allowed": [{"place": "x", "paths": ["a"]}]}),
                          ("a token without a reason", {"mode": "report", "tokens": [{"token": "elabftw_x"}]}),
                          ("an unknown mode", {"mode": "loose"}),
                          ("a scope entry with nothing to scan", {"mode": "report", "scope": [{"area": "x"}]})):
            json.dump({"elabftw_3x": sec}, open(bad, "w"))
            try:
                load_elabftw(bad)
                stopped = False
            except SystemExit as ex:
                stopped = ex.code == 2
            expect(stopped, "%s stops the check (exit 2)" % what)
    real = load_elabftw()
    expect(bool(real and real["scope"]), "the real elabftw_3x section loads, every allowance with a reason (mode %s)"
           % (real or {}).get("mode"))
    # #130 v2: nothing allowed, names read too, and a planted occurrence in ANY area of the real scope refuses --strict
    expect(real and real["mode"] == "strict" and not real["allowed"] and not real["tokens"],
           "the real section is strict and allows no place and no token (#130 v2)")
    t = new_tally()
    t.update({"areas": {}, "allowed_tokens": {}})
    expect(elab_name("docs/app-docs-3/site/planted-elabftw.html", real or cfg, t, None, "planted") == 1
           and "elabftw/file-name" in t["kinds"], "a file named with it is a finding (file-name)")
    expect(elab_name("oap/ELabFTW-kit/readme.md", real or cfg, t, None, "planted") == 1, "so is a folder named with it")
    expect(not elab_name("oap/docs/plain.md", real or cfg, t, None, "planted"), "a plain name is not")
    missed = []
    for area, pats, _sections, package, _published in (real or {"scope": []})["scope"]:
        where = [p.pattern.lstrip("^").rstrip("$").replace("\\", "") for p in pats] or (["eln-ai-studio/ai-chat/"] if package else [])
        for w in where:
            path = w + "planted.txt" if w.endswith("/") else w
            t = new_tally()
            t.update({"areas": {}, "allowed_tokens": {}})
            elab_scan(path, "A planted elabftw, alone on its line.\n", real, t, None, area)
            if not sum(t["kinds"].values()):
                missed.append(path)
    expect(not missed and len((real or {"scope": []})["scope"]) >= 9,
           "one planted occurrence is a finding in every area of the real scope, so --strict (the ship hook's gate) "
           "refuses it%s" % (": missed in " + ", ".join(missed) if missed else ""))


def print_elabftw(t, cfg, top):
    print("eLabFTW in the 3.x scope (#130; vocabulary-allowed.json elabftw_3x, mode %s%s): %d file(s) scanned"
          % (cfg["mode"], ", REPORT ONLY" if cfg["mode"] == "report" else "", t["files_scanned"]))
    print("  findings (lines): %d (in published areas: %d)" % (sum(t["kinds"].values()), t["published_findings"]))
    for k, v in sorted(t["kinds"].items()):
        print("    %-30s %d" % (k, v))
    for why in t["unread"]:
        print("  not read: " + why)
    if t["allowed_places"]:
        print("  allowed places, files not scanned:")
        for place, n in sorted(t["allowed_places"].items()):
            print("    %5d  %s" % (n, place))
    if t["allowed_tokens"]:
        print("  allowed tokens, lines passed over: " + ", ".join("%s %d" % kv for kv in sorted(t["allowed_tokens"].items())))
    if t["areas"]:
        print("  by area (files with findings / lines):")
        for area, ks in sorted(t["areas"].items(), key=lambda kv: -sum(kv[1].values())):
            nf = sum(1 for f, ar in t["file_area"].items() if ar == area and f in t["files"])
            print("    %-44s %4d files %6d lines   %s" % (area, nf, sum(ks.values()),
                                                       ", ".join("%s %d" % (k.split("/")[1], v) for k, v in sorted(ks.items()))))
    ranked = sorted(t["files"].items(), key=lambda kv: -sum(kv[1].values()))[:top]
    if ranked:
        print("  top files:")
        for f, ks in ranked:
            print("    %5d  %s" % (sum(ks.values()), f))


def elabftw_main(a):
    """--elabftw-only: the #130 view alone (quick; for the cleanup's helpers)."""
    cfg = load_elabftw()
    if not cfg:
        print("check_oap_vocabulary: no elabftw_3x section in %s" % ALLOWED_FILE, file=sys.stderr)
        return 2
    lines = []
    t = elabftw_view(lines, cfg)
    print_elabftw(t, cfg, a.top)
    if a.lines:
        for f in lines:
            if a.kind and not f["kind"].startswith(a.kind):
                continue
            if a.area and not f["area"].startswith(a.area):
                continue
            print("  %s:%d  [%s]  %s" % (f["file"], f["line"], f["kind"], f["text"]))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"elabftw_3x": t, "lines": lines}, fh, indent=1)
    if a.strict:
        total = t["published_findings"] if a.published else sum(t["kinds"].values())
        print("strict (eLabFTW, 3.x scope): %d finding(s)%s" % (total, "; not read: " + "; ".join(t["unread"])
                                                                if t["unread"] else ""))
        return 1 if (total or t["unread"]) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
