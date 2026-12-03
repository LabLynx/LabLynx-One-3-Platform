# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The API reference: a Swagger page for signed-in people (X-160 to X-162).

GET /api/v2/oap/api-docs                  the page (X-160). Its path is the one the product's "?" menu links to.
GET /api/v2/oap/api-docs/openapi.json     the OpenAPI description with each operation's meaning (X-161)
GET /api/v2/oap/api-docs/assets/{name}    the page's own files: Swagger UI, its style, its start script and its license (X-162)

All three answer 401 to anyone not signed in (a session or a key), as every route does, and make no change and return no
record. The page loads nothing from outside: Swagger UI is bundled (oap/apidocs/swagger-ui-4.15.5, Apache-2.0, pinned by
sha256 in oap/apidocs/vendor.json) and the page's policy allows only this server."""
import os

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from ... import apidocs, errors
from ..deps import Ctx, ctx, lock_open

router = APIRouter(prefix="/api/v2/oap/api-docs", tags=["api_docs"])

SWAGGER = os.path.join(apidocs.HERE, "swagger-ui-4.15.5")
ASSETS = {
    "swagger-ui-bundle.js": (SWAGGER, "text/javascript; charset=utf-8"),
    "swagger-ui.css": (SWAGGER, "text/css; charset=utf-8"),
    "favicon-32x32.png": (SWAGGER, "image/png"),
    "LICENSE": (SWAGGER, "text/plain; charset=utf-8"),
    "init.js": (apidocs.HERE, "text/javascript; charset=utf-8"),
}
# Only this server: no script of the page's own but the two files, no frame around it, no request elsewhere.
PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
HEADERS = {"X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store", "Content-Security-Policy": PAGE_CSP}

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LabLynx OAP API reference</title>
<link rel="icon" type="image/png" href="api-docs/assets/favicon-32x32.png">
<link rel="stylesheet" href="api-docs/assets/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<p style="font:12px sans-serif;margin:16px">Swagger UI is Apache-2.0 licensed; its notice is at <a href="api-docs/assets/LICENSE">api-docs/assets/LICENSE</a>.</p>
<script src="api-docs/assets/swagger-ui-bundle.js"></script>
<script src="api-docs/assets/init.js"></script>
</body>
</html>
"""


@router.get("", summary="The API reference page (signed-in people only)")
@lock_open
def page(request: Request, c: Ctx = Depends(ctx)):
    # The page's links are relative to its own address (.../oap/api-docs), so it works under any root path.
    return HTMLResponse(PAGE, headers=HEADERS)


@router.get("/openapi.json", summary="The OpenAPI description with what each operation means (signed-in people only)")
@lock_open
def description(request: Request, c: Ctx = Depends(ctx)):
    return JSONResponse(request.app.openapi(), headers={"Cache-Control": "private, no-store"})


@router.get("/assets/{name}", summary="A file of the API reference page (signed-in people only)")
@lock_open
def asset(name: str, c: Ctx = Depends(ctx)):
    where = ASSETS.get(name)
    if where is None:
        raise errors.not_found("There is no such file.")
    with open(os.path.join(where[0], name), "rb") as fh:
        body = fh.read()
    return Response(body, media_type=where[1], headers={**HEADERS, "Cache-Control": "private, max-age=3600"})
