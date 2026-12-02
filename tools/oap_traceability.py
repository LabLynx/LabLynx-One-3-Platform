#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads and writes files in this repository only)
"""docs/design/traceability.json: each requirement of #103 in the release, the checks that prove it, and what it still
owes (#103 R31 Appendix D, R54), made from build/oap-1.0.0-requirements.json so the two never disagree.

    python3 tools/oap_traceability.py --write     write the file
    python3 tools/oap_traceability.py --check     exit 1 when the file isn't what the map gives now

The capability list and the direct database readers of Appendix D and E belong to the product built on LabLynx OAP,
in that product's own repository; this public repository traces LabLynx OAP's own requirements only."""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP = os.path.join(REPO, "build", "oap-1.0.0-requirements.json")
OUT = os.path.join(REPO, "docs", "design", "traceability.json")


def build():
    with open(MAP, encoding="utf-8") as fh:
        rmap = json.load(fh)
    rows = []
    for req, spec in rmap["in_release"].items():
        state = "left out" if req in rmap.get("left_out", {}) else (
            "owes" if spec.get("owed_to_steps") else "checked" if spec.get("checks") else
            "partial" if spec.get("partial") else "no checks yet")
        rows.append({"requirement": "#103 " + req, "state": state, "checks": spec.get("checks") or [],
                     "partial": spec.get("partial") or [], "owed": spec.get("owed_to_steps") or [],
                     "still_owed": spec.get("still_owed") or ""})
    return {"_what": "LabLynx OAP %s: each #103 requirement in the release and the checks that prove it (made by "
                     "tools/oap_traceability.py from build/oap-1.0.0-requirements.json). Licensed AGPL-3.0-only with "
                     "this repository. Copyright (c) 2026 LabLynx, Inc." % rmap["version"], "requirements": rows}


def text():
    return json.dumps(build(), indent=1, ensure_ascii=False) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--write"]:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(text())
        return 0
    if argv == ["--check"]:
        try:
            with open(OUT, encoding="utf-8") as fh:
                same = fh.read() == text()
        except OSError:
            same = False
        print("traceability.json is current" if same else "traceability.json is stale: run --write")
        return 0 if same else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
