# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The package store's contract, in one place, for every stand-in of the store. Test tooling: never shipped.

The store is LabLynx's private package store at lablynxone-api. Its contract is the store owner's (their confirmation of
2026-11-16, "all five confirmed"), checked on 2026-11-18 against the real store with read-only GETs. Each line below says
which of the two it comes from, so a stand-in that drifts can be put right from here and not from memory:

  CONFIRMED BY THE STORE'S OWNER
    - Bearer key on /publish and on /v1.
    - PUT /publish/packages/{name}/{version}: the body is the raw package bytes, header X-Content-SHA256 (the package's
      SHA-256, 64 hex); answers 201. A repeat PUT of an existing version answers 409 {"detail": "...", "sha256": "<stored>"}
      with sha256 at the top level. Names are [a-z0-9-], versions [0-9A-Za-z.+_-], at most 300 MB.
    - PUT /publish/packages/{name}/{version}/record: a JSON object, once (409 after).
    - GET /v1/packages: {"packages": [rows]}, a row is name, version, sha256, size, published_at, has_record.
    - GET /v1/packages/{name}/{version}: the bytes, with the header X-Content-SHA256. .../record: the build record.
    - The Studio's list key (lxf-servers.key) lists packages and reads records but cannot download.
  SEEN ON THE REAL STORE, 2026-11-18 (GET only, with the Studio's list key)
    - Every answer that is JSON says content-type: application/json; errors are {"detail": "<words>"}.
    - A key it does not accept: 401 {"detail": "not a valid key"} with WWW-Authenticate: Bearer. (A download with the list key
      is this 401, not a 403.)
    - GET /v1/packages/{name} for a package it does not hold: 404 {"detail": "no such package"}.
    - GET .../{version}/record for a version it does not hold: 404 {"detail": "no such package version"}.
    - An empty store lists {"packages": []}.
  ASSUMED (the words or the code the real store uses are not known; a stand-in says so and a check never leans on the words)
    - A package PUT without the header, or with a malformed one: 422 (seen 2026-11-18, 'header X-Content-SHA256: the package's
      sha256, 64 hex'). A header that does not match the bytes: 422 (the code is assumed).
    - A record PUT before its package exists: 404. A record that is not a JSON object: 422. A name or version outside the
      patterns: 422. Over 300 MB: 413. A download of a version it does not hold: 404 "no such package version".
    - published_at is an ISO 8601 time with Z.
"""
import email.message
import hashlib
import io
import json
import re
import urllib.error

NAME = re.compile(r"^[a-z0-9-]+\Z")
VERSION = re.compile(r"^[0-9A-Za-z.+_-]+\Z")
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
MAX_PACKAGE = 300 * 1024 * 1024
PUBLISHED_AT = "2026-11-18T12:00:00Z"
ROW_FIELDS = ("name", "version", "sha256", "size", "published_at", "has_record")


class Answer(io.BytesIO):
    """What urllib hands back for a 2xx: a body, a status and the headers."""

    def __init__(self, data=b"", status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = email.message.Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getheader(self, name, default=None):
        return self.headers.get(name, default)


def refuse(url, code, detail, **top):
    """The store's refusal: HTTP status and {"detail": words, ...top-level fields}, JSON, as FastAPI-style APIs answer."""
    hdrs = email.message.Message()
    hdrs["Content-Type"] = "application/json"
    if code == 401:
        hdrs["WWW-Authenticate"] = "Bearer"
    return urllib.error.HTTPError(url, code, detail, hdrs, io.BytesIO(json.dumps(dict({"detail": detail}, **top)).encode()))


def bad_key(url):
    return refuse(url, 401, "not a valid key")


def no_package(url):
    return refuse(url, 404, "no such package")


def no_version(url):
    return refuse(url, 404, "no such package version")


def row(name, version, data, has_record=True, published_at=PUBLISHED_AT, sha256=None):
    """A GET /v1/packages row: every field the store gives. sha256 may be overridden to make a list that lies."""
    return {"name": name, "version": version, "sha256": sha256 or hashlib.sha256(data).hexdigest(), "size": len(data),
            "published_at": published_at, "has_record": bool(has_record)}


def listing(rows):
    return Answer(json.dumps({"packages": rows}).encode(), headers={"Content-Type": "application/json"})


def download(data):
    return Answer(data, headers={"Content-Type": "application/octet-stream", "X-Content-SHA256": hashlib.sha256(data).hexdigest()})


def record_answer(rec):
    return Answer(json.dumps(rec).encode(), headers={"Content-Type": "application/json"})


def publish_put(req, store, body=None):
    """The write side. store has .packages {(name, version): bytes} and .records {(name, version): dict}. Returns an Answer or
    raises what the store raises; the caller has already checked the bearer key. body is what was sent (when the caller
    already read it from req.data, a file object that can be read once)."""
    url = req.full_url
    parts = url.split("?")[0].split("/")
    i = parts.index("publish")
    name, version = parts[i + 2], parts[i + 3]
    is_record = len(parts) > i + 4 and parts[i + 4] == "record"
    if not NAME.match(name) or not VERSION.match(version):
        raise refuse(url, 422, "name or version is not allowed")
    key = (name, version)
    if body is None:
        body = req.data.read() if hasattr(req.data, "read") else (req.data or b"")
    if len(body) > MAX_PACKAGE:
        raise refuse(url, 413, "too large")
    if is_record:
        if key not in store.packages:
            raise no_version(url)
        try:
            rec = json.loads(body)
        except ValueError:
            rec = None
        if not isinstance(rec, dict):
            raise refuse(url, 422, "the record is a JSON object")
        if key in store.records:
            raise refuse(url, 409, "a record for this version already exists")
        store.records[key] = rec
        return Answer(b"{}", status=201, headers={"Content-Type": "application/json"})
    said = {k.lower(): v for k, v in req.header_items()}.get("x-content-sha256")
    if not (isinstance(said, str) and SHA256.match(said)):
        raise refuse(url, 422, "header X-Content-SHA256: the package's sha256, 64 hex")
    if said != hashlib.sha256(body).hexdigest():
        raise refuse(url, 422, "X-Content-SHA256 does not match the body")
    if key in store.packages:
        raise refuse(url, 409, "this version already exists", sha256=hashlib.sha256(store.packages[key]).hexdigest())
    store.packages[key] = body
    return Answer(json.dumps({"sha256": said}).encode(), status=201, headers={"Content-Type": "application/json"})
