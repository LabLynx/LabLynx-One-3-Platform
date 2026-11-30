# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A request body is capped before it is read.

The upload and import routes compare a file with the site's upload limit (upload_max_size, 100 MB when unset), but
only after the multipart parser has spooled the whole body to temporary storage, so a signed-in person could send
any amount and have it written to disk first. This refuses a form POST, PUT or PATCH with 413 as soon as its declared
length, or the bytes that have actually arrived, pass the limit plus room for the multipart envelope. The limit is
read from the site settings at most once a minute.

The sign-in routes under /auth/ (the SAML assertion consumer and logout service, the sign-in hand-over) take form
posts from anyone, before any sign-in, and never a file: their body is capped at AUTH_CAP (1 MB, room for a SAML
message at the 256 KB XML limit once base64 and form encoding have grown it), before any of it is read or decoded
(security code review of the 0.3.0 test copy, round 2, F-006)."""
import json
import time

from starlette.exceptions import HTTPException as StarletteHTTPException

ENVELOPE = 1024 * 1024
FORMS = (b"multipart/form-data", b"application/x-www-form-urlencoded")     # what the form parser spools whole
TTL = 60
AUTH_PREFIX = "/auth/"
AUTH_CAP = 1024 * 1024


class TooLarge(StarletteHTTPException):
    """An HTTP error, so FastAPI's body parsing passes it on as a 413 rather than as a malformed body."""

    def __init__(self, cap):
        super().__init__(413, _why(cap))


class BodyCap:
    def __init__(self, app, limit):
        self.app = app
        self.limit = limit          # a function answering the site's upload limit in bytes
        self._cached = (0.0, None)

    def cap(self):
        at, n = self._cached
        if n is None or time.monotonic() - at > TTL:
            n = int(self.limit())
            self._cached = (time.monotonic(), n)
        return n + ENVELOPE

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") not in ("POST", "PUT", "PATCH"):
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        if not headers.get(b"content-type", b"").lower().startswith(FORMS):
            return await self.app(scope, receive, send)      # a route reading its own stream keeps its own limit
        cap = AUTH_CAP if _route(scope).startswith(AUTH_PREFIX) else self.cap()
        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > cap:
            return await _refuse(send, cap)
        seen = {"n": 0}

        async def counted():
            message = await receive()
            if message.get("type") == "http.request":
                seen["n"] += len(message.get("body") or b"")
                if seen["n"] > cap:
                    raise TooLarge(cap)
            return message
        await self.app(scope, counted, send)


def _route(scope):
    """The path under the application's root path."""
    path, root = scope.get("path") or "", scope.get("root_path") or ""
    return path[len(root):] if root and path.startswith(root) else path


def _why(cap):
    if cap == AUTH_CAP:
        return "The request is too large: a sign-in form accepts up to %d bytes." % AUTH_CAP
    return "The request is too large: the site accepts files up to %d bytes." % (cap - ENVELOPE)


async def _refuse(send, cap):
    body = json.dumps({"code": 413, "message": "The request is too large.",
                       "description": _why(cap).split(": ", 1)[1].capitalize()}).encode()
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
