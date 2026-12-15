#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# TARGETS: none (reads this repository and builds the API in memory; no database, network or server)
"""The public copy of the API reference: a static site folder (docs/api/) for any plain web host, such as GitHub Pages.

    python3 tools/oap_public_api_docs.py --write     write docs/api/ (the page, its start script, openapi.json and the
                                                     bundled Swagger UI with its pin)
    python3 tools/oap_public_api_docs.py --check     exit 1 when docs/api/ differs from what --write would make

openapi.json is the description app.openapi() gives, the same one a signed-in person reads at
/api/v2/oap/api-docs/openapi.json, with each operation's meaning from oap/apidocs/operations.json laid over it. Nothing
is added or removed, except that the version label is 3.0.3: the bundled Swagger UI cannot show a 3.1.x label. The page loads Swagger UI from files beside it (the same pinned files the signed-in page uses) and
nothing from outside, and "Try it out" is switched off: the copy is not tied to any server. Run it with an interpreter
that has the Platform's requirements installed (requirements.txt); it needs no database. Regenerate whenever
oap/apidocs/operations.json or a route changes."""
import argparse
import filecmp
import json
import os
import shutil
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
OUT = os.path.join(REPO, "docs", "api")
SRC = os.path.join(REPO, "oap", "apidocs")
UI = "swagger-ui-4.15.5"
OPENAPI_LABEL = "3.0.3"

INDEX = """<!doctype html>
<html lang="en">
<head>
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) 2026 LabLynx, Inc. -->
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>LabLynx OAP API reference</title>
<link rel="icon" type="image/png" href="swagger-ui-4.15.5/favicon-32x32.png">
<link rel="stylesheet" href="swagger-ui-4.15.5/swagger-ui.css">
</head>
<body>
<p style="font:14px sans-serif;margin:16px;max-width:60em">A public, read-only copy of the LabLynx OAP API reference, made from the Platform's code.
It is not connected to any server, so "Try it out" is off. The exact reference for the Platform you run is served by that Platform at <code>/api/v2/oap/api-docs</code> after you sign in.
The description is also here as <a href="openapi.json">openapi.json</a>.</p>
<div id="swagger-ui"></div>
<p style="font:12px sans-serif;margin:16px">Swagger UI is Apache-2.0 licensed; its notice is at <a href="swagger-ui-4.15.5/LICENSE">swagger-ui-4.15.5/LICENSE</a>.</p>
<script src="swagger-ui-4.15.5/swagger-ui-bundle.js"></script>
<script src="init.js"></script>
</body>
</html>
"""

INIT = """// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Starts the bundled Swagger UI on the public copy of the API reference. "Try it out" is off (no method may be submitted):
// the copy belongs to no server, and the page makes no request but the one for openapi.json beside it.
window.onload = function () {
  window.ui = SwaggerUIBundle({
    url: "openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    docExpansion: "list",
    tagsSorter: "alpha",
    persistAuthorization: false,
    supportedSubmitMethods: []
  });
};
"""


def description():
    from oap.main import create_app
    app = create_app()
    # Swagger UI 4.15.5 refuses a definition labeled 3.1.x ("does not specify a valid version field"), and FastAPI's
    # default label is 3.1.0. The page can show the definition only under a 3.0 label, so the copy carries that
    # label; every path, operation and word is the one app.openapi() gives.
    app.openapi_version = OPENAPI_LABEL
    app.openapi_schema = None
    return json.dumps(app.openapi(), indent=1, ensure_ascii=False) + "\n"


def files():
    """{relative path: bytes} for everything docs/api/ holds apart from the Swagger UI folder."""
    pin = json.load(open(os.path.join(SRC, "vendor.json"), encoding="utf-8"))
    pin["_what"] = ("Swagger UI, copied unchanged from oap/apidocs/" + UI + " for the public copy of the API reference "
                    "(docs/api/). Apache-2.0; the license text is " + UI + "/LICENSE. tools/oap_public_api_docs.py --write makes this copy.")
    return {
        "index.html": INDEX.encode(),
        "init.js": INIT.encode(),
        "openapi.json": description().encode("utf-8"),
        "vendor.json": (json.dumps(pin, indent=1) + "\n").encode(),
        ".nojekyll": b"",
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args()
    want = files()
    bad = []
    for rel, data in want.items():
        path = os.path.join(OUT, rel)
        if a.write:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
        elif not os.path.isfile(path) or open(path, "rb").read() != data:
            bad.append(rel)
    src, dst = os.path.join(SRC, UI), os.path.join(OUT, UI)
    if a.write:
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst)
    else:
        cmp = filecmp.dircmp(src, dst) if os.path.isdir(dst) else None
        if cmp is None or cmp.left_only or cmp.right_only or cmp.diff_files:
            bad.append(UI + "/")
    if bad:
        print("docs/api/ is out of date: " + ", ".join(bad) + " (run tools/oap_public_api_docs.py --write)")
        return 1
    print("docs/api/ written." if a.write else "docs/api/ is current.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
