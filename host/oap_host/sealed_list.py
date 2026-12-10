# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Host's checked list of the installation's two sealed records (#111 R4, R67 (1) (c), R73 (4); #103 R115 (3)).

Every installation of 3 has two sealed records: LabLynx OAP's release record ('oap', #111 R67 (1) (a)) and 3's stack
record ('stack', (b)). The pair that is active sits in the Host's records folder (host.json "records_dir", by default
etc/oap-host/records), each as two files: <kind>.json, the record's exact bytes, and <kind>.seal.json, its seal. The
approved setup puts the first pair there before the first start (#103 R93 (12)); a later record becomes active only as
#111 R73 (4) says. No API route reaches the folder.

On every pass the Host checks both records and reports to LabLynx OAP, which uses only what is reported and never a
license answer (PUT /api/v2/oap/sealed-records/checked-list, PKG-37):

  * THE SEAL. A record is sealed in format 2, as a package is (package.py): the signature is over the statement the
    Host builds itself from the record's own name and version and the SHA-256 of its exact bytes. The publisher's entry
    must say "records": true; a publisher that may seal only packages can't seal a record.
  * THE RECORD. Each is the kind its file name says, with its own name, and the stack record's active state names this
    OAP record by its fingerprint and LabLynx OAP's version as this OAP record's.
  * THE APPROVAL. LabLynx OAP holds the approvals (the setup record's for the first pair, #103 R93 (12); the route's two
    site administrators for a later record, R115 (3)), and refuses a list whose fingerprints aren't approved there, so a
    record copied into the folder without an approval lists nothing.

THE LIST is the exact list of the active state (#111 R73 (4)): Core and Entries each by name, version, manifest
fingerprint and the permissions 3's stack record allows it, and LabLynx OAP by its version. The active state is the one
state of the stack record whose active pair is exactly these two records; a record with none, or more than one, lists
nothing. Anything that fails is refused before anything is reported, the reason is kept in the Host's status, and the
list LabLynx OAP holds stays as it was. A list is reported again only when it changes.
"""
import base64
import hashlib
import json
import os
import sys

from . import package as pkg
from .package import Refused

KINDS = ("oap", "stack")
NAMES = {"oap": "lablynx-oap", "stack": "lablynx-one-stack"}
RECORD_KINDS = {"oap": "lablynx-oap-release-record", "stack": "lablynx-one-3-stack-record"}
PLATFORM = "lablynx-oap"              # LabLynx OAP's own package name (the platform's packages/manifest.py PLATFORM)
THIS_RECORD = "this record"           # a record can't hold its own fingerprint (#111 R73 (1))
ROUTE = "/oap/sealed-records/checked-list"
MAX_RECORD = 4 * 1024 * 1024


def _read(path, most=MAX_RECORD):
    with open(path, "rb") as fh:
        raw = fh.read(most + 1)
    if len(raw) > most:
        raise Refused("records", "%s is larger than a sealed record may be" % os.path.basename(path))
    return raw


def check_record(kind, raw, seal_raw, publishers):
    """The record of kind, read from its exact bytes, once its seal holds; or Refused."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        record = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise Refused("records", "the %s record can't be read" % kind)
    if not isinstance(record, dict):
        raise Refused("records", "the %s record can't be read" % kind)
    if record.get("kind") != RECORD_KINDS[kind] or record.get("name") != NAMES[kind]:
        raise Refused("records", "the file for the %s record holds another kind of record" % kind)
    try:
        seal = json.loads(seal_raw)
    except (ValueError, UnicodeDecodeError):
        raise Refused("records", "the seal of the %s record can't be read" % kind)
    if not isinstance(seal, dict) or set(seal) != set(pkg.SEAL_KEYS) or seal.get("format") != 2 \
            or seal.get("algorithm") != "ed25519":
        raise Refused("records", "the %s record isn't sealed in format 2, the way LabLynx OAP Host checks a record" % kind)
    entry = publishers.get(seal.get("key_id"))
    if entry is None:
        raise Refused("records", "the %s record is sealed by an unknown publisher" % kind)
    if entry.get("records") is not True:
        raise Refused("records", "the publisher that sealed the %s record may not seal records" % kind)
    statement = pkg.statement(record.get("name"), record.get("version"), pkg.fingerprint(raw))
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key"])).verify(
            base64.b64decode(seal.get("signature") or "", validate=True), statement)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        raise Refused("records", "the seal does not match the %s record" % kind)
    return record


def _active_state(stack, oap_fp):
    states = stack.get("allowed_states")
    if not isinstance(states, list):
        raise Refused("records", "the stack record lists no allowed states")
    active = [s for s in states if isinstance(s, dict) and s.get("state") == "complete"
              and s.get("active_records") == {"oap": oap_fp, "stack": THIS_RECORD}]
    if len(active) != 1:
        raise Refused("records", "the stack record doesn't name exactly one complete state whose active pair is these two "
                                 "records")
    return active[0]


def checked_list(oap_raw, oap, stack_raw, stack):
    """The report for two records whose seals hold: {records: {oap, stack}, list: [...]}; or Refused."""
    oap_fp, stack_fp = pkg.fingerprint(oap_raw), pkg.fingerprint(stack_raw)
    state = _active_state(stack, oap_fp)
    versions, prints = state.get("versions") or {}, state.get("packages") or {}
    if versions.get("oap") != oap.get("version"):
        raise Refused("records", "the stack record's active state names LabLynx OAP %s, not this OAP record's %s"
                      % (versions.get("oap"), oap.get("version")))
    if not any(isinstance(o, dict) and o.get("version") == oap.get("version") and o.get("release_record_fingerprint") == oap_fp
               for o in stack.get("oap") or []):
        raise Refused("records", "the stack record wasn't tested with this OAP record")
    out = [{"app": PLATFORM, "version": oap["version"], "manifest_fingerprint": None, "permissions": []}]
    packages = stack.get("packages") or {}
    if not isinstance(prints, dict) or not prints or set(prints) != set(packages) or not set(prints) <= set(versions):
        raise Refused("records", "the stack record's active state doesn't name exactly the packages the record holds")
    for item in sorted(prints):        # Core's and Entries' own keys in 3's stack record (#111 R67 (1) (b))
        p = packages.get(item)
        if not isinstance(p, dict):
            raise Refused("records", "the stack record has no %s package" % item)
        if p.get("version") != versions.get(item) or p.get("manifest_fingerprint") != prints.get(item):
            raise Refused("records", "the stack record's %s package isn't the one its active state names" % item)
        perms = p.get("permissions")
        if not isinstance(perms, list) or not all(isinstance(x, str) and pkg.PERMISSION.match(x) for x in perms):
            raise Refused("records", "the stack record doesn't list the %s package's permissions" % item)
        if not (isinstance(p.get("name"), str) and pkg.NAME.match(p["name"]) and p["name"] != PLATFORM):
            raise Refused("records", "the stack record's %s package has no good name" % item)
        out.append({"app": p["name"], "version": p["version"], "manifest_fingerprint": p["manifest_fingerprint"],
                    "permissions": sorted(set(perms))})
    if len({e["app"] for e in out}) != len(out):
        raise Refused("records", "the stack record names one package twice")
    return {"records": {"oap": oap_fp, "stack": stack_fp}, "list": sorted(out, key=lambda e: e["app"])}


def from_folder(folder, publishers):
    """The report from the two records in folder; or Refused."""
    return _checked(folder, publishers)[0]


def _checked(folder, publishers):
    """(the report, the stack record) from the two records in folder; or Refused."""
    raws, records = {}, {}
    for kind in KINDS:
        try:
            raws[kind] = _read(os.path.join(folder, kind + ".json"))
            seal_raw = _read(os.path.join(folder, kind + ".seal.json"), 64 * 1024)
        except FileNotFoundError:
            raise Refused("records", "the %s record or its seal is missing from the records folder" % kind)
        records[kind] = check_record(kind, raws[kind], seal_raw, publishers)
    return checked_list(raws["oap"], records["oap"], raws["stack"], records["stack"]), records["stack"]


LATER = "later"                       # records_dir/later/<fingerprint>/: later records the Host checked, not active yet
LATER_ROUTE = "/oap/sealed-records"


def check_handed_in(row, publishers):
    """A later record handed in through the route (#103 R115 (3); #111 R67 (1) (c)), as GET /api/v2/oap/sealed-records
    answers it: (its exact bytes, its seal's exact bytes) once its approval, its matching fingerprint and its seal hold;
    or Refused. The bytes must be exactly the fingerprint a different site administrator approved (the route's own rule),
    and the seal is checked as the first pair's is (check_record): format 2, by a publisher that may seal records."""
    kind = row.get("kind")
    if kind not in KINDS:
        raise Refused("records", "a record handed in is neither an OAP release record nor a stack record")
    if row.get("approved_by") is None:
        raise Refused("records", "the record isn't approved")
    try:
        raw = base64.b64decode(row.get("record") or "", validate=True)
    except (ValueError, TypeError):
        raise Refused("records", "the record's bytes can't be read")
    if not raw or len(raw) > MAX_RECORD:
        raise Refused("records", "the record is empty or larger than a sealed record may be")
    if pkg.fingerprint(raw) != row.get("fingerprint"):
        raise Refused("records", "the record's bytes aren't the fingerprint that was approved")
    if not row.get("seal"):
        raise Refused("records", "the record was handed in without its seal; hand it in again with its seal")
    try:
        seal_raw = base64.b64decode(row["seal"], validate=True)
    except (ValueError, TypeError):
        raise Refused("records", "the record's seal can't be read")
    if len(seal_raw) > 64 * 1024:
        raise Refused("records", "the record's seal is larger than a seal may be")
    check_record(kind, raw, seal_raw, publishers)
    return raw, seal_raw


def _write_exact(path, raw):
    tmp = path + ".part"
    with open(tmp, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def listed_digests(stack):
    """Every image digest 3's stack record lists: its own images and those of each allowed state (#111 R67 (1) (d))."""
    out = set()
    for e in (stack.get("images") or {}).values():
        if isinstance(e, dict) and isinstance(e.get("digest"), str):
            out.add(e["digest"])
    for s in stack.get("allowed_states") or []:
        for e in ((s.get("images") or {}).values() if isinstance(s, dict) else ()):
            if isinstance(e, dict) and isinstance(e.get("digest"), str):
                out.add(e["digest"])
    return out


def body_fingerprint(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class SealedList:
    """The Host's side: check the folder on each pass and report the list when it changes."""

    def __init__(self, host):
        self.host = host

    def folder(self):
        return self.host.path(self.host.conf.get("records_dir") or "etc/oap-host/records")

    def state(self):
        return self.host.state.setdefault("sealed_list", {})

    def report(self):
        """Check and report. Returns the report sent, or None (nothing to report, nothing changed, or refused)."""
        st = self.state()
        if not os.path.isdir(self.folder()):
            st.update(result="none", reason="no records folder")
            return None
        try:
            body = from_folder(self.folder(), self.host.publishers())
        except Refused as e:
            st.update(result="refused", reason=e.reason)
            return None
        fp = body_fingerprint(body)
        if st.get("reported") == fp:
            return None
        import urllib.error
        try:
            with self.host.call("PUT", ROUTE, body) as answer:
                answer.read()
        except urllib.error.HTTPError as e:
            st.update(result="refused", reason="LabLynx OAP answered %d to the checked list" % e.code)
            print("the checked list of the sealed records was refused: %s" % st["reason"], file=sys.stderr)
            return None
        st.update(result="reported", reason="", reported=fp, records=body["records"])
        return body

    # ------------------------------------------------------- later records handed in (#103 R115 (3); work list D.4151)
    def later_folder(self, fingerprint):
        return os.path.join(self.folder(), LATER, fingerprint)

    def check_later(self):
        """Each later record a site administrator handed in and a different one approved, and that the Host has not
        reported on: check its approval, its matching fingerprint and its seal (check_handed_in); keep a checked one's
        two files in records_dir/later/<fingerprint>/ (<kind>.json and <kind>.seal.json, its exact bytes), where it waits,
        not active, until an update makes it the active one (#111 R73 (3), (4)); then report 'checked', or 'refused'
        with the reason (PKG-36). Returns what was reported. A record is kept before it is reported, so a report that
        doesn't arrive is made again on the next pass and finds the same files."""
        import urllib.error
        with self.host.call("GET", LATER_ROUTE) as answer:
            rows = json.loads(answer.read() or b"[]")
        done, st = [], self.state()
        for row in sorted((r for r in rows if isinstance(r, dict) and r.get("state") == "approved"),
                          key=lambda r: r.get("id") or 0):
            try:
                raw, seal_raw = check_handed_in(row, self.host.publishers())
            except Refused as e:
                body = {"fingerprint": row.get("fingerprint"), "result": "refused", "reason": e.reason[:500]}
            else:
                where = self.later_folder(row["fingerprint"])
                os.makedirs(where, mode=0o750, exist_ok=True)
                _write_exact(os.path.join(where, row["kind"] + ".json"), raw)
                _write_exact(os.path.join(where, row["kind"] + ".seal.json"), seal_raw)
                body = {"fingerprint": row["fingerprint"], "result": "checked"}
            try:
                with self.host.call("POST", "%s/%d/check" % (LATER_ROUTE, row["id"]), body) as answer:
                    answer.read()
            except urllib.error.HTTPError as e:
                st["later"] = {"result": "refused", "reason": "LabLynx OAP answered %d to the check of record %s"
                                                              % (e.code, row.get("id"))}
                print("a later sealed record's check was refused: %s" % st["later"]["reason"], file=sys.stderr)
                continue
            done.append({"id": row["id"], "fingerprint": row.get("fingerprint"), "result": body["result"]})
        if done:
            st["later"] = {"result": "reported", "reason": "", "records": done}
        return done

    # ------------------------------------------------------------------ at install (#111 R67 (1) (d); work list D.4152)
    def _active(self):
        """(the checked list, the stack record), or None on a server with no records folder (no installation of 3);
        Refused when the folder is there and its records don't hold, so nothing is installed against them."""
        if not os.path.isdir(self.folder()):
            return None
        try:
            return _checked(self.folder(), self.host.publishers())
        except Refused as e:
            raise Refused("records", "the installation's sealed records can't be checked, so nothing is installed: %s"
                          % e.reason)

    def check_package(self, app, version, manifest_raw):
        """manifest_raw: the sealed manifest's bytes, or a function giving them (read only when the list names app). A package the checked list names installs only at the listed version with the exact listed manifest
        fingerprint (the SHA-256 of the sealed manifest's bytes). An application the list doesn't name isn't part of a
        state (#111 R73 (1)) and is judged by the record and its seal alone."""
        active = self._active()
        if active is None:
            return
        listed = {e["app"]: e for e in active[0]["list"]}
        e = listed.get(app)
        if e is None or app == PLATFORM:
            return
        if e["version"] != version:
            raise Refused("records", "the sealed records list %s %s, not %s" % (app, e["version"], version))
        fp = pkg.fingerprint(manifest_raw() if callable(manifest_raw) else manifest_raw)
        if fp != e["manifest_fingerprint"]:
            raise Refused("records", "the sealed manifest of %s %s is not the one the sealed records list (%s, not %s)"
                          % (app, version, fp, e["manifest_fingerprint"]))

    def check_image(self, image):
        """Under the Swarm driver, an image runs only by a digest 3's stack record lists."""
        active = self._active()
        if active is None:
            return
        digest = str(image or "").rpartition("@")[2]
        if digest not in listed_digests(active[1]):
            raise Refused("records", "the image %s is not one the sealed records list by digest" % image)

    def status(self):
        st = self.state()
        return {k: st.get(k) for k in ("result", "reason", "records", "later")}
