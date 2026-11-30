# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabLynx's private package store, as the Host reads it.

Sealed LabLynx.One packages (the core and each app) are kept, with their build records, in a private store that Dev/Ops
runs at lablynxone-api. A Host lists and downloads from it with the key it already holds for lablynxone-api, read-only
on the store; no client needs GitHub, and the store needs no trust of its own, because the seal is what is trusted:

    GET {api_base}/v1/packages                              {"packages": [{"name", "version", ...}, ...]}
    GET {api_base}/v1/packages/{name}/{version}             the sealed package's bytes
    GET {api_base}/v1/packages/{name}/{version}/record      its build record (JSON)

What a fetch does, in order, and nothing is kept unless every step holds:
  1. downloads the package into the Host's own folder (var/lib/oap-host/store/), never following a redirect, so the key
     goes to the store's address and nowhere else;
  2. checks the bytes against the SHA-256 the store lists for that version, when it lists one;
  3. checks the seal on THIS server against the publisher file (publishers.json, which no API route and no store
     reaches), exactly as an install does (Host.verify): an unsealed, altered or unknown-publisher package is refused,
     deleted and reported;
  4. checks the manifest names the package and version asked for, and, when the store has its build record, that the
     manifest's fingerprint is the recorded one;
  5. keeps the verified package in the Host's package folder under its SHA-256, so the install or update an
     administrator approves in LabLynx OAP Admin uses these very bytes, and checks the seal again there as always.

Fetching changes nothing that runs: installing and updating stay in LabLynx OAP Admin, by an administrator's approval,
and the Host does them through its record as before. A fetch is journaled.

Settings: "store" in host.json, {"api_base": ..., "key_file": ...}; without it, the Swarm driver's api_base and key_file,
which are lablynxone-api's and the Host's own key.
"""
import hashlib
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request

from . import package as pkg
from .package import Refused

TIMEOUT = 120
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
MAX_RECORD = 4 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):
        return None                     # the key goes to the store's address in the settings and nowhere else


class Store:
    """The store's three read routes, with the Host's key as a bearer token. Every failure is Refused("store", why)."""

    def __init__(self, api_base, key, opener=None):
        if not str(api_base or "").startswith("https://"):
            raise Refused("store", "the package store's address must be https")
        self.base, self.key = api_base.rstrip("/"), key
        self.open = opener or urllib.request.build_opener(_NoRedirect).open

    def _get(self, rest):
        req = urllib.request.Request(self.base + rest, method="GET", headers={"Authorization": "Bearer " + self.key,
                                                                             "Accept": "application/json, application/octet-stream"})
        try:
            return self.open(req, timeout=TIMEOUT)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise Refused("store", "the store has no %s" % (rest[len("/v1/packages"):].lstrip("/") or "package list"))
            if e.code in (401, 403):
                raise Refused("store", "the store refused this server's key (%d)" % e.code)
            raise Refused("store", "the store answered %d" % e.code)
        except (OSError, ValueError) as e:
            raise Refused("store", "the store could not be reached: %s" % type(e).__name__)

    def _json(self, rest):
        with self._get(rest) as answer:
            text = answer.read(MAX_RECORD + 1)
        if len(text) > MAX_RECORD:
            raise Refused("store", "the store's answer is too large")
        try:
            return json.loads(text)
        except ValueError:
            raise Refused("store", "the store's answer is not JSON")

    def packages(self):
        """[{"name", "version", "sha256"?, ...}] for every package the store lists. Rows without a name and version are
        left out."""
        got = self._json("/v1/packages")
        rows = got.get("packages") if isinstance(got, dict) else None
        if not isinstance(rows, list):
            raise Refused("store", "the store's list is not {\"packages\": [...]}")
        return [r for r in rows if isinstance(r, dict) and pkg.NAME.match(str(r.get("name") or ""))
                and pkg.VERSION.match(str(r.get("version") or ""))]

    def record(self, name, version):
        """The build record the store keeps for this version, or None when it keeps none."""
        try:
            got = self._json("/v1/packages/%s/%s/record" % (_q(name), _q(version)))
        except Refused as e:
            if "has no" in e.reason:
                return None
            raise
        return got if isinstance(got, dict) else None

    def download(self, name, version, dest):
        """The package's bytes into dest (written beside it, then renamed). Its SHA-256 and size."""
        h, size = hashlib.sha256(), 0
        tmp = dest + ".part"
        try:
            with self._get("/v1/packages/%s/%s" % (_q(name), _q(version))) as answer, open(tmp, "wb") as fh:
                while True:
                    chunk = answer.read(pkg.CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > pkg.MAX_BYTES:
                        raise Refused("store", "the package is too large")
                    h.update(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as e:
            _gone(tmp)
            raise Refused("store", "the package did not arrive whole: %s" % type(e).__name__)
        except Refused:
            _gone(tmp)
            raise
        os.replace(tmp, dest)
        return h.hexdigest(), size


def _q(text):
    return urllib.parse.quote(str(text), safe="")


def _gone(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def store_of(host, opener=None):
    """The store as this Host reaches it: host.json's "store", else the Swarm driver's lablynxone-api settings."""
    st = host.conf.get("store") if isinstance(host.conf.get("store"), dict) else {}
    sw = host.conf.get("swarm") if isinstance(host.conf.get("swarm"), dict) else {}
    base, key_file = st.get("api_base") or sw.get("api_base"), st.get("key_file") or sw.get("key_file")
    if not base or not key_file:
        raise Refused("store", "this Host's settings name no package store (\"store\" in host.json, or the Swarm driver's api_base and key_file)")
    try:
        with open(host.path(key_file), encoding="utf-8") as fh:
            key = fh.read().strip()
    except OSError:
        raise Refused("store", "this Host's key for the store cannot be read")
    if not key:
        raise Refused("store", "this Host's key file for the store is empty")
    return Store(base, key, opener)


def installed(host):
    """{name: version} the Host runs now, from its own state."""
    out = {}
    for name, row in (host.state.get("apps") or {}).items():
        if isinstance(row, dict) and row.get("version"):
            out[name] = row["version"]
    return out


def listing(host, opener=None):
    """What the store offers, each row marked with what this server runs and whether it is newer."""
    have = installed(host)
    rows = []
    for r in store_of(host, opener).packages():
        mine = have.get(r["name"])
        rows.append(dict(r, installed=mine, newer=bool(mine) and pkg.parts(r["version"]) > pkg.parts(mine)))
    return sorted(rows, key=lambda r: (r["name"], pkg.parts(r["version"])))


def _check(host, store, name, version, listed, path):
    """Download one listed version into path and check it: the store's checksum, the seal on this server, the manifest's
    name and version, and the build record's fingerprint. (manifest, record, sha, size); Refused, with path gone, otherwise."""
    try:
        sha, size = store.download(name, version, path)
        want = str(listed.get("sha256") or "").lower()
        if want and (not SHA256.match(want) or want != sha):
            raise Refused("store", "the package that arrived is not the one the store lists")
        manifest = host.verify(path)                 # the seal, against this server's publisher file
        if manifest.get("name") != name or manifest.get("version") != version:
            raise Refused("seal", "the sealed manifest is %s %s, not %s %s" % (manifest.get("name"), manifest.get("version"), name, version))
        record = store.record(name, version)
        recorded = (record or {}).get("manifest_sha256") or (record or {}).get("manifest_fingerprint")
        if recorded and recorded != pkg.fingerprint(pkg.read_archive(path)[0]):
            raise Refused("store", "the package's manifest is not the one its build record names")
    except Refused:
        _gone(path)
        raise
    return manifest, record, sha, size


def fetch(host, name, version, out=None, opener=None):
    """Download one version from the store and keep it only when it passes the seal check on this server. Answers what
    was kept; Refused, with nothing kept, otherwise. Every outcome is journaled."""
    if not pkg.NAME.match(str(name or "")) or not pkg.VERSION.match(str(version or "")):
        raise Refused("store", "that is not a package's name and version")
    folder = host.path("var/lib/oap-host/store")
    path = os.path.join(folder, "%s-%s.oappkg" % (name, version))
    try:
        store = store_of(host, opener)
        listed = next((r for r in store.packages() if r["name"] == name and r["version"] == version), None)
        if listed is None:
            raise Refused("store", "the store does not list %s %s" % (name, version))
        os.makedirs(folder, exist_ok=True)
        manifest, record, sha, size = _check(host, store, name, version, listed, path)
    except Refused as e:
        host.write_journal({"store": "fetch", "app": name, "version": version, "result": "refused", "step": e.step, "reason": e.reason})
        raise
    cache = host.path("var/lib/oap-host/packages/%s.oappkg" % sha)
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    if not os.path.exists(cache):
        shutil.copyfile(path, cache + ".tmp")
        os.replace(cache + ".tmp", cache)
    if out:
        shutil.copyfile(path, out)
    host.write_journal({"store": "fetch", "app": name, "version": version, "result": "ok", "sha256": sha, "size": size,
                        "kind": manifest.get("kind"), "build_record": bool(record)})
    return {"name": name, "version": version, "kind": manifest.get("kind"), "sha256": sha, "size": size,
            "path": path, "build_record": bool(record), "copied_to": out}


# ------------------------------------------------------------------ an administrator's requests
# The Host answers what a site administrator asked on LabLynx OAP Admin's Applications screen. It reads the waiting requests
# on the API with its key for the record, reaches the store with its key for the store, and hands back only the listing and
# the checked bytes: it approves, wants and installs nothing here.
RELEASED = ("released_at", "released", "release_date", "published_at", "created_at", "date")
JUDGE_MOST = 12             # versions whose seal one list request checks; the rest say "not checked yet" until the next


def _seal_key(row):
    return "%s %s %s" % (row["name"], row["version"], str(row.get("sha256") or "").lower())


def judge(host, store, row):
    """Whether one listed version's seal verifies on this server, by downloading it, checking it as a fetch does, and keeping
    nothing. {seal: verified|refused, seal_reason?, size, sha256}."""
    folder = host.path("var/lib/oap-host/store")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "judge-%s-%s.oappkg" % (row["name"], row["version"]))
    try:
        manifest, _record, sha, size = _check(host, store, row["name"], row["version"], row, path)
    except Refused as e:
        return {"seal": "refused", "seal_reason": "%s: %s" % (e.step, e.reason)}
    finally:
        _gone(path)
    return {"seal": "verified", "size": size, "sha256": sha, "kind": manifest.get("kind")}


def checked_listing(host, opener=None, most=JUDGE_MOST):
    """What the store offers, each row with what this server runs and whether its seal verifies here. A verdict is kept in the
    Host's state for the bytes it was about, so a version is downloaded to be judged once; newest versions are judged first."""
    store = store_of(host, opener)
    have = installed(host)
    seals = host.state.setdefault("store_seals", {})
    rows = []
    for r in store.packages():
        mine = have.get(r["name"])
        released = next((str(r[k]) for k in RELEASED if r.get(k)), None)
        size = r.get("size") if isinstance(r.get("size"), int) and not isinstance(r.get("size"), bool) else None
        rows.append(dict(name=r["name"], version=r["version"], sha256=r.get("sha256"), released=released, size=size, kind=r.get("kind"),
                         installed=mine, newer=bool(mine) and pkg.parts(r["version"]) > pkg.parts(mine), _listed=r))
    judged = 0
    for row in sorted(rows, key=lambda x: pkg.parts(x["version"]), reverse=True):
        verdict = seals.get(_seal_key(row))
        if verdict is None and judged < most:
            judged += 1
            verdict = judge(host, store, row["_listed"])
            seals[_seal_key(row)] = verdict
        if verdict is None:
            row["seal"] = "unchecked"
        else:
            row.update(seal=verdict["seal"], seal_reason=verdict.get("seal_reason"),
                       size=row["size"] if row["size"] is not None else verdict.get("size"), kind=row["kind"] or verdict.get("kind"))
    for row in rows:
        row.pop("_listed")
    return sorted(rows, key=lambda r: (r["name"], pkg.parts(r["version"])))


def _answer(host, route, body=None, raw=None):
    with host.call("POST", "/oap/store/requests/%s" % route, body, raw=raw, timeout=TIMEOUT) as answer:
        return json.loads(answer.read() or b"null")


def serve(host, opener=None):
    """Answer every request an administrator left on the record: read the store, or fetch one version, check it and hand in
    exactly those bytes. A refusal is answered with its step and reason. Nothing here approves, wants or installs anything:
    the package handed in waits for an administrator's approval like an uploaded one. Answers how many were answered."""
    try:
        with host.call("GET", "/oap/store/requests") as answer:
            asked = json.loads(answer.read())
    except urllib.error.HTTPError as e:
        if e.code not in (404, 405):        # a platform from before store requests has no such route, and nothing is asked of it
            print("the requests to the package store could not be read (%d)" % e.code, file=sys.stderr)
        return 0
    except Exception as e:  # noqa: BLE001 - the API away or an answer that is not JSON: the next pass asks again
        print("the requests to the package store could not be read: %s" % e, file=sys.stderr)
        return 0
    done = 0
    for req in asked if isinstance(asked, list) else []:
        if not isinstance(req, dict) or not isinstance(req.get("id"), int) or req.get("kind") not in ("list", "fetch"):
            continue
        rid = req["id"]
        try:
            if req["kind"] == "list":
                rows = checked_listing(host, opener)
                host.save()
                host.write_journal({"store": "list", "request": rid, "result": "ok", "versions": len(rows),
                                    "refused": [r["name"] + " " + r["version"] for r in rows if r["seal"] == "refused"]})
                _answer(host, "%d/listing" % rid, {"packages": rows})
            else:
                got = fetch(host, req.get("name"), req.get("version"), opener=opener)
                try:
                    with open(got["path"], "rb") as fh:
                        _answer(host, "%d/package?sha256=%s" % (rid, got["sha256"]), raw=fh)
                finally:
                    _gone(got["path"])     # the checked copy stays in the Host's package folder under its SHA-256
        except Refused as e:
            if req["kind"] == "list":
                host.write_journal({"store": "list", "request": rid, "result": "refused", "step": e.step, "reason": e.reason})
            try:
                _answer(host, "%d/refusal" % rid, {"step": e.step, "reason": e.reason})
            except urllib.error.HTTPError as again:
                print("the refusal of request %d was not taken (%d)" % (rid, again.code), file=sys.stderr)
        except urllib.error.HTTPError as e:
            print("request %d to the package store: the platform answered %d: %s" % (rid, e.code, _platform_reason(e)), file=sys.stderr)
        except Exception as e:  # noqa: BLE001 - the API went away mid-answer: the request stays waiting and the next pass answers it
            print("request %d to the package store waits for the next pass: %s" % (rid, e), file=sys.stderr)
            break
        done += 1
    return done


def _platform_reason(e):
    try:
        return json.loads(e.read() or b"{}").get("message") or ""
    except (ValueError, OSError, AttributeError):
        return ""
