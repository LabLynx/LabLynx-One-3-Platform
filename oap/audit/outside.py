# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The copy of audit checkpoints kept outside the database (#103 R86, R87).

Whoever owns the database can change it and its own checkpoints, so each checkpoint row is also written, once, to a
place the database owner cannot change: object storage that locks every object as it arrives, for ten years.

WHAT A COPY IS (R86 (2), (3)). One small object made only from one oap.audit_checkpoints row and the installation's
copy identity (a random value that names no customer):

    {"checkpoint_id":7,"copy_identity":"...","format":1,"hash":"<64 hex>","passed":true,"tsa_token":"<base64>"|null,
     "upto_id":1234}

as JSON with sorted keys and no spaces, so the same row always gives the same bytes. Its name is
checkpoint/<id, 12 digits>-<SHA-256 of the bytes>, so a list of names alone shows a checkpoint that was changed,
removed or added. A setup-test object (R87 (9)) is setup-test/<UTC time>-<SHA-256>, and a restore record (R90 (d))
restore/<UTC time>-<SHA-256>. Every name sits under <prefix><copy identity>/ in the bucket.

WHERE IT IS (R86 (4) to (6)). Process settings only, never the database, its backups or an API route:

    OAP_AUDIT_COPY_ENDPOINT=https://...        https only; the certificate is always checked; redirects are refused
    OAP_AUDIT_COPY_BUCKET=...
    OAP_AUDIT_COPY_REGION=us-east-1
    OAP_AUDIT_COPY_PREFIX=                     optional
    OAP_AUDIT_COPY_IDENTITY=<random, 16 to 64 of [A-Za-z0-9_-]>
    OAP_AUDIT_COPY_ADD_KEY_FILE=/etc/oap/audit-copy-add.credentials        the worker's add-only key (R87 (4))
    OAP_AUDIT_COPY_VERIFY_KEY_FILE=/etc/oap/audit-copy-verify.credentials  list and read only (R87 (5))

Each key file holds two lines, the access key id and the secret, like the file store's. That is the DIRECT route,
for a customer's own server, whose storage the customer provides (R87 (10)).

THE HOSTED ROUTE (#103 v43 R86 (4), (5), R87; work list D.3983). A hosted installation reaches its place only through
lablynxone-api's audit-copy service, which picks the installation's folder from the key, and holds no storage setting
or storage key at all:

    OAP_AUDIT_COPY_SERVICE=https://lablynxone-api.../v1/audit-copy   https only; certificate checked; no redirect
    OAP_AUDIT_COPY_IDENTITY=<the folder's copy identity>
    OAP_AUDIT_COPY_ADD_KEY_FILE=...     one line: the add key (add a checkpoint or setup-test object, nothing else)
    OAP_AUDIT_COPY_VERIFY_KEY_FILE=...  one line: the read key (list and read its folder, nothing else)

A storage setting beside the service, or a key file holding a storage key pair, is refused. Before anything is added or
trusted, GET /place must name this copy identity and a compliance lock of at least ten years (ServiceSettings,
ServiceLink and the Service* sides below; the calls are the interface agreed with lablynxone-api's owner, and
tests/lablynxone_audit_api_stand_in.py speaks the same calls).

On either route the restore key (R87 (6)) is never a setting: `oap audit-restore-record` is handed it for one use (on
the hosted route, a third lablynxone-api key, of kind restore). The place is refused when it is the file store's
place, or a key is the file store's key (R86 (5)). No key appears in a log line, an answer or an error.

The add-only side can only add a name that is absent (If-None-Match: *) with a compliance lock for ten years; it has
no list, read or delete. The verification side can only list (with versions and deletion marks) and read. The
storage itself enforces what each key may do; this code also never offers the other operations on either side.
"""
import base64
import datetime as dt
import hashlib
import http.client
import json
import re
import ssl
from dataclasses import dataclass, field
from urllib.parse import quote, urlparse

FORMAT = 1
LOCK_YEARS = 10
LOCK_MODE = "COMPLIANCE"
TIMEOUT_S = 20

CHECKPOINT = "checkpoint"
SETUP_TEST = "setup-test"
RESTORE = "restore"
_NAME_RE = re.compile(r"^(checkpoint)/(\d{12})-([0-9a-f]{64})$|^(setup-test|restore)/(\d{8}T\d{6}Z)-([0-9a-f]{64})$")
_IDENTITY_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def _local(tag):
    """An element's name without its namespace: S3-compatible stores do not all write the namespace the same way."""
    return tag.rsplit("}", 1)[-1]


def _child(el, name):
    for c in el:
        if _local(c.tag) == name:
            return c.text
    return None


class CopyError(Exception):
    """A storage step that did not work. Its text never holds a key."""


class Unreachable(CopyError):
    """The place can't be reached, refused a key, or answered something that can't be trusted as complete."""


# --------------------------------------------------------------------------------------------- the objects
def _dump(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def copy_bytes(identity, row):
    """The exact bytes of one checkpoint row's copy. row: id, upto_id, upto_hash (bytes), verified_ok, tsa_token."""
    token = row.get("tsa_token")
    return _dump({"format": FORMAT, "copy_identity": identity, "checkpoint_id": int(row["id"]),
                  "upto_id": int(row["upto_id"]), "hash": bytes(row["upto_hash"]).hex(),
                  "passed": bool(row["verified_ok"]),
                  "tsa_token": base64.b64encode(bytes(token)).decode("ascii") if token else None})


def checkpoint_name(checkpoint_id, data):
    if int(checkpoint_id) < 1 or int(checkpoint_id) > 999999999999:
        raise ValueError("a checkpoint id is 1 to 12 digits")
    return "%s/%012d-%s" % (CHECKPOINT, int(checkpoint_id), hashlib.sha256(data).hexdigest())


def stamped_name(kind, data, at=None):
    if kind not in (SETUP_TEST, RESTORE):
        raise ValueError("a stamped name is a setup test or a restore record")
    at = (at or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    return "%s/%s-%s" % (kind, at.strftime("%Y%m%dT%H%M%SZ"), hashlib.sha256(data).hexdigest())


def parse_name(name):
    """(kind, checkpoint id or time text, sha hex), or None for a name no copy may have."""
    m = _NAME_RE.match(name or "")
    if not m:
        return None
    if m.group(1):
        return CHECKPOINT, int(m.group(2)), m.group(3)
    return m.group(4), m.group(5), m.group(6)


def name_matches_bytes(name, data):
    p = parse_name(name)
    return p is not None and hashlib.sha256(data).hexdigest() == p[2]


def setup_test_bytes(identity, at):
    return _dump({"format": FORMAT, "copy_identity": identity, "setup_test": True,
                  "at": at.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})


def restore_record_bytes(identity, at, reason, approved_by, done_by, kept_checkpoint_id, set_aside):
    """A restore record (R90 (d)): who approved and did the restore of an older database, why, the newest checkpoint
    kept (or None), and every copy it sets aside by exact name."""
    return _dump({"format": FORMAT, "copy_identity": identity, "restore": True,
                  "at": at.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "reason": reason,
                  "approved_by": approved_by, "done_by": done_by, "kept_checkpoint_id": kept_checkpoint_id,
                  "set_aside": sorted(set_aside)})


def lock_until(at):
    """When a lock that starts at `at` ends: ten years on, the same day and time (Feb 29 becomes Feb 28)."""
    try:
        return at.replace(year=at.year + LOCK_YEARS)
    except ValueError:
        return at.replace(year=at.year + LOCK_YEARS, day=28)


@dataclass
class Entry:
    """One name in the place, from the verification key's list."""
    name: str
    versions: int = 1
    delete_marker: bool = False
    received_at: dt.datetime = None


@dataclass
class Lock:
    mode: str = None
    until: dt.datetime = None

    def holds(self, received_at, now=None):
        """A compliance lock that runs at least ten years from when the storage received the object."""
        if self.mode != LOCK_MODE or self.until is None:
            return False
        now = now or dt.datetime.now(dt.timezone.utc)
        if self.until <= now:
            return False
        if received_at is not None and self.until < lock_until(received_at) - dt.timedelta(days=1):
            return False
        return True


# ------------------------------------------------------------------------------------------- the settings
@dataclass
class PlaceSettings:
    endpoint: str
    bucket: str
    region: str
    prefix: str
    identity: str
    add_key_file: str
    verify_key_file: str
    extra: dict = field(default_factory=dict)


_KEYS = ("OAP_AUDIT_COPY_ENDPOINT", "OAP_AUDIT_COPY_BUCKET", "OAP_AUDIT_COPY_IDENTITY",
         "OAP_AUDIT_COPY_ADD_KEY_FILE", "OAP_AUDIT_COPY_VERIFY_KEY_FILE")


@dataclass
class ServiceSettings:
    """The hosted route's settings (R86 (4)): the service's address, the copy identity, the two key files."""
    service: str
    identity: str
    add_key_file: str
    verify_key_file: str


_SERVICE_KEYS = ("OAP_AUDIT_COPY_SERVICE", "OAP_AUDIT_COPY_IDENTITY", "OAP_AUDIT_COPY_ADD_KEY_FILE",
                 "OAP_AUDIT_COPY_VERIFY_KEY_FILE")
_STORAGE_ONLY = ("OAP_AUDIT_COPY_ENDPOINT", "OAP_AUDIT_COPY_BUCKET", "OAP_AUDIT_COPY_REGION", "OAP_AUDIT_COPY_PREFIX")


def _service_settings(e):
    stray = [k for k in _STORAGE_ONLY if (e.get(k) or "").strip()]
    if stray:
        raise ValueError("a hosted installation (OAP_AUDIT_COPY_SERVICE) holds no storage setting: remove %s"
                         % ", ".join(stray))
    missing = [k for k in _SERVICE_KEYS if not (e.get(k) or "").strip()]
    if missing:
        raise ValueError("the outside audit copy needs %s" % ", ".join(missing))
    s = ServiceSettings(service=e["OAP_AUDIT_COPY_SERVICE"].strip().rstrip("/"),
                        identity=e["OAP_AUDIT_COPY_IDENTITY"].strip(),
                        add_key_file=e["OAP_AUDIT_COPY_ADD_KEY_FILE"].strip(),
                        verify_key_file=e["OAP_AUDIT_COPY_VERIFY_KEY_FILE"].strip())
    u = urlparse(s.service)
    if u.scheme != "https" or not u.hostname or u.query or u.fragment or u.username or u.password:
        raise ValueError("OAP_AUDIT_COPY_SERVICE must be a plain https address")
    if not _IDENTITY_RE.match(s.identity):
        raise ValueError("OAP_AUDIT_COPY_IDENTITY must be a random value of 16 to 64 letters, digits, - or _")
    if s.add_key_file == s.verify_key_file:
        raise ValueError("the add key and the read key must be different keys")
    files_creds = (e.get("OAP_S3_CREDENTIALS_FILE") or "").strip()
    if files_creds and files_creds in (s.add_key_file, s.verify_key_file):
        raise ValueError("the outside audit copy must not use the file store's key")
    return s


def read_service_key(path):
    """One lablynxone-api key from a key file of one line. A file holding two lines is a storage key pair, which a hosted
    installation never holds (R86 (5))."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError as ex:
        raise ValueError("an outside audit copy key file cannot be read: %s" % ex.strerror)
    if len(lines) != 1 or any(ch.isspace() for ch in lines[0]):
        raise ValueError("a hosted installation's key file holds one lablynxone-api key on one line, never a storage key")
    return lines[0]


def settings_from(cfg):
    """The place's settings from the process settings, or None when none is set. Refuses a half-set place, plain http,
    an identity that isn't a random-looking value, and the file store's place or keys (R86 (4) to (6)). With
    OAP_AUDIT_COPY_SERVICE it is the hosted route (ServiceSettings); otherwise the direct route (PlaceSettings)."""
    e = getattr(cfg, "extra", None) or {}
    if (e.get("OAP_AUDIT_COPY_SERVICE") or "").strip():
        return _service_settings(e)
    given = [k for k in _KEYS if (e.get(k) or "").strip()]
    if not given:
        return None
    missing = [k for k in _KEYS if k not in given]
    if missing:
        raise ValueError("the outside audit copy needs %s" % ", ".join(missing))
    s = PlaceSettings(endpoint=e["OAP_AUDIT_COPY_ENDPOINT"].strip().rstrip("/"), bucket=e["OAP_AUDIT_COPY_BUCKET"].strip(),
                      region=(e.get("OAP_AUDIT_COPY_REGION") or "us-east-1").strip(),
                      prefix=(e.get("OAP_AUDIT_COPY_PREFIX") or "").strip(), identity=e["OAP_AUDIT_COPY_IDENTITY"].strip(),
                      add_key_file=e["OAP_AUDIT_COPY_ADD_KEY_FILE"].strip(),
                      verify_key_file=e["OAP_AUDIT_COPY_VERIFY_KEY_FILE"].strip())
    u = urlparse(s.endpoint)
    if u.scheme != "https" or not u.hostname or u.query or u.fragment or u.username or u.password:
        raise ValueError("OAP_AUDIT_COPY_ENDPOINT must be a plain https address")
    if not _IDENTITY_RE.match(s.identity):
        raise ValueError("OAP_AUDIT_COPY_IDENTITY must be a random value of 16 to 64 letters, digits, - or _")
    if s.add_key_file == s.verify_key_file:
        raise ValueError("the add-only key and the verification key must be different files")
    files_creds = (e.get("OAP_S3_CREDENTIALS_FILE") or "").strip()
    if files_creds and files_creds in (s.add_key_file, s.verify_key_file):
        raise ValueError("the outside audit copy must not use the file store's key")
    fs_endpoint = (e.get("OAP_S3_ENDPOINT") or "").strip().rstrip("/")
    if fs_endpoint and fs_endpoint == s.endpoint and (e.get("OAP_S3_BUCKET") or "").strip() == s.bucket:
        raise ValueError("the outside audit copy must not be in the file store's bucket")
    return s


def read_key(path):
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError as ex:
        raise ValueError("an outside audit copy key file cannot be read: %s" % ex.strerror)
    if len(lines) < 2:
        raise ValueError("an outside audit copy key file holds two lines: access key id, secret")
    return lines[0], lines[1]


def check_keys_apart(s, extra):
    """R86 (5): neither key is the file store's key, and the two keys are not the same key."""
    add_id, _ = read_key(s.add_key_file)
    ver_id, _ = read_key(s.verify_key_file)
    if add_id == ver_id:
        raise ValueError("the add-only key and the verification key must be different keys")
    files_creds = (extra.get("OAP_S3_CREDENTIALS_FILE") or "").strip()
    if files_creds:
        from ..files.s3 import read_credentials
        try:
            fs_id, _ = read_credentials(files_creds)
        except (OSError, ValueError):
            return
        if fs_id in (add_id, ver_id):
            raise ValueError("the outside audit copy must not use the file store's key")


# ----------------------------------------------------------------------------------------------- the link
class _Link:
    """Signed requests to the place with one key. https with the certificate checked, no redirect followed (http.client
    follows none, and a 3xx answer is refused), a time limit on every call, and nothing of the key in any text."""

    def __init__(self, endpoint, bucket, region, base, access_key, secret_key, timeout=TIMEOUT_S, _plain_http_for_tests=False):
        u = urlparse(endpoint)
        from .. import connections
        connections.require("outside-audit-copy", u.scheme == "https", "the outside audit copy is reached over https only.")
        if u.scheme != "https" and not _plain_http_for_tests:
            raise ValueError("the outside audit copy is reached over https only")
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.base_path = (u.path or "").rstrip("/")
        self.bucket, self.region, self.base = bucket, region, base
        self._ak, self._sk = access_key, secret_key
        self.timeout = timeout

    def __repr__(self):
        return "<outside audit copy link %s>" % self.host

    def _hostheader(self):
        default = 443 if self.scheme == "https" else 80
        return self.host if not self.port or self.port == default else "%s:%d" % (self.host, self.port)

    def _conn(self):
        if self.scheme == "https":
            ctx = ssl.create_default_context()           # verify_mode CERT_REQUIRED and check_hostname, always
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def path(self, name=None):
        p = "%s/%s" % (self.base_path, quote(self.bucket, safe=""))
        if name is not None:
            p += "/" + quote(self.base + name, safe="/-_.~")
        return p

    def request(self, method, name=None, query=None, body=b"", headers=None):
        from ..files.s3 import sign_v4
        query = query or {}
        path = self.path(name)
        payload_sha = hashlib.sha256(body or b"").hexdigest()
        hdrs = sign_v4(self._ak, self._sk, self.region, self._hostheader(), method, path, query, headers or {}, payload_sha)
        # A sub-resource with no value (?versions, ?retention) is sent bare; it is signed as "name=" either way.
        url = path + ("?" + "&".join(("%s=%s" % (quote(k, safe="-_.~"), quote(v, safe="-_.~"))) if v != "" else
                                     quote(k, safe="-_.~") for k, v in sorted(query.items())) if query else "")
        conn = self._conn()
        try:
            conn.request(method, url, body=body or None, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        except (OSError, http.client.HTTPException) as ex:
            raise Unreachable("the outside audit copy could not be reached (%s)" % type(ex).__name__) from None
        finally:
            conn.close()


def _time(text):
    try:
        return dt.datetime.fromisoformat((text or "").replace("Z", "+00:00"))
    except ValueError:
        return None


class AddOnly:
    """The worker's side: add an absent checkpoint or setup-test object, locked ten years. Nothing else."""

    allowed = (CHECKPOINT, SETUP_TEST)

    def __init__(self, link):
        self._link = link

    def add(self, name, data, now=None):
        """'added', or 'exists' when the name is already used (the storage refuses a second object under it)."""
        p = parse_name(name)
        if p is None or p[0] not in self.allowed or not name_matches_bytes(name, data):
            raise ValueError("this side adds only a checkpoint or setup-test object under its own name")
        now = now or dt.datetime.now(dt.timezone.utc)
        until = lock_until(now) + dt.timedelta(minutes=5)
        status, _h, _d = self._link.request("PUT", name, body=data, headers={
            "Content-Length": str(len(data)), "Content-Type": "application/json",
            "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),   # noqa: S324 - S3's own check
            "If-None-Match": "*", "x-amz-object-lock-mode": LOCK_MODE,
            "x-amz-object-lock-retain-until-date": until.strftime("%Y-%m-%dT%H:%M:%SZ")})
        if status in (200, 201):
            return "added"
        if status == 412:
            return "exists"
        raise Unreachable("the outside audit copy refused an add (%d)" % status)


class RestoreAdder(AddOnly):
    """The restore key's side (R87 (6), R90 (d)): adds only restore records. Never kept on the installation."""

    allowed = (RESTORE,)


class Verifier:
    """The verification side: list (with versions, deletion marks and times) and read. Nothing else."""

    def __init__(self, link):
        self._link = link

    def listing(self):
        """{name: Entry} for every object under this installation's place. Raises Unreachable rather than return a
        list that might be short: a missing, short, unreadable or timed-out list is never a full one (R89 (3))."""
        from .. import xmlsafe
        out, q = {}, {"versions": "", "prefix": self._link.base}
        for _page in range(100000):
            status, _h, data = self._link.request("GET", query=q)
            if status != 200:
                raise Unreachable("the outside audit copy could not be listed (%d)" % status)
            try:
                root = xmlsafe.fromstring(data)
            except Exception:                                       # noqa: BLE001
                raise Unreachable("the outside audit copy's list could not be read") from None
            for el in list(root):
                tag = _local(el.tag)
                if tag not in ("Version", "DeleteMarker"):
                    continue
                key = _child(el, "Key") or ""
                if not key.startswith(self._link.base):
                    continue
                name = key[len(self._link.base):]
                at = _time(_child(el, "LastModified"))
                e = out.get(name)
                if e is None:
                    e = out[name] = Entry(name=name, versions=0, received_at=at)
                if tag == "DeleteMarker":
                    e.delete_marker = True
                else:
                    e.versions += 1
                if at is not None and (e.received_at is None or at < e.received_at):
                    e.received_at = at
            if _local(root.tag) != "ListVersionsResult":
                raise Unreachable("the outside audit copy's list could not be read")
            if (_child(root, "IsTruncated") or "").lower() != "true":
                return out
            km, vm = _child(root, "NextKeyMarker"), _child(root, "NextVersionIdMarker")
            if not km:
                raise Unreachable("the outside audit copy's list was cut short")
            q = {"versions": "", "prefix": self._link.base, "key-marker": km}
            if vm:
                q["version-id-marker"] = vm
        raise Unreachable("the outside audit copy's list did not end")

    def read(self, name):
        status, _h, data = self._link.request("GET", name)
        if status == 404:
            return None
        if status != 200:
            raise Unreachable("an outside audit copy could not be read (%d)" % status)
        return data

    def lock(self, name):
        """The object's lock: from the object's own headers (HEAD), or else from its retention (?retention). A lock
        that neither shows is Lock() with nothing set, which never counts as locked."""
        from .. import xmlsafe
        status, h, _d = self._link.request("HEAD", name)
        if status == 404:
            return Lock()
        if status != 200:
            raise Unreachable("an outside audit copy's lock could not be read (%d)" % status)
        if h.get("x-amz-object-lock-mode"):
            return Lock(mode=h.get("x-amz-object-lock-mode"), until=_time(h.get("x-amz-object-lock-retain-until-date")))
        status, _h, data = self._link.request("GET", name, query={"retention": ""})
        if status != 200:
            raise Unreachable("an outside audit copy's lock could not be read (%d)" % status)
        try:
            root = xmlsafe.fromstring(data)
        except Exception:                                           # noqa: BLE001
            return Lock()
        if _local(root.tag) != "Retention":
            return Lock()
        return Lock(mode=_child(root, "Mode"), until=_time(_child(root, "RetainUntilDate")))


@dataclass
class Place:
    """One installation's place: its copy identity, the add-only side (the worker) and the verification side."""
    identity: str
    adder: object
    verifier: object
    where: str = ""
    # What the setup test (`oap audit-copy-check`, R87 (9)) tries with each key, expecting the storage to refuse it.
    add_probe: object = None
    verify_probe: object = None


def base_of(s):
    return "%s%s/" % (s.prefix, s.identity)


def open_place(cfg, read_only=False):
    """The installation's place, or None when no outside copy is set up. A Place put on the settings object by the
    process that made it (a test's stand-in) is used as it is.

    read_only=True opens the verification side only and never reads the add key (#142 line 8.9a, D.6116): the api
    holds the read key alone (R87 (4), (5): the add key is the worker's), so its audit verification (X-03) must not
    need the add key's file. The place it gives has no adder and no add probe."""
    given = getattr(cfg, "audit_copy_place", None)
    if given is not None:
        return given
    s = settings_from(cfg)
    if s is None:
        return None
    if read_only:
        if isinstance(s, ServiceSettings):
            verifier = ServiceVerifier(ServiceLink(s.service, read_service_key(s.verify_key_file)), s.identity)
            return Place(identity=s.identity, adder=None, verifier=verifier,
                         where="%s (%s)" % (s.service.rstrip("/"), s.identity))
        base = base_of(s)
        verifier = Verifier(_Link(s.endpoint, s.bucket, s.region, base, *read_key(s.verify_key_file)))
        return Place(identity=s.identity, adder=None, verifier=verifier,
                     where="%s/%s/%s" % (s.endpoint, s.bucket, base))
    if isinstance(s, ServiceSettings):
        add_key, read_key_ = read_service_key(s.add_key_file), read_service_key(s.verify_key_file)
        if add_key == read_key_:
            raise ValueError("the add key and the read key must be different keys")
        return service_place(s.service, s.identity, add_key, read_key_)
    check_keys_apart(s, getattr(cfg, "extra", None) or {})
    base = base_of(s)
    adder = AddOnly(_Link(s.endpoint, s.bucket, s.region, base, *read_key(s.add_key_file)))
    verifier = Verifier(_Link(s.endpoint, s.bucket, s.region, base, *read_key(s.verify_key_file)))
    add_link = _Link(s.endpoint, s.bucket, s.region, base, *read_key(s.add_key_file))
    verify_link = _Link(s.endpoint, s.bucket, s.region, base, *read_key(s.verify_key_file))
    return Place(identity=s.identity, adder=adder, verifier=verifier, where="%s/%s/%s" % (s.endpoint, s.bucket, base),
                 add_probe=Probe(add_link), verify_probe=Probe(verify_link))


class Probe:
    """The setup test's tries of what a key must NOT be able to do (R87 (4), (5)). Each answers True when the storage
    refused it, False when the storage let it through, and raises Unreachable when it can't tell. Only the setup test
    uses it, and only on the setup test's own object or on names no copy uses."""

    REFUSED = (400, 403, 405, 409, 412)

    def __init__(self, link):
        self._link = link

    def _refused(self, status):
        if status in self.REFUSED:
            return True
        if 200 <= status < 300:
            return False
        raise Unreachable("the storage's answer to a barred step could not be judged (%d)" % status)

    def list(self):
        return self._refused(self._link.request("GET", query={"versions": "", "prefix": self._link.base})[0])

    def read(self, name):
        return self._refused(self._link.request("GET", name)[0])

    def overwrite(self, name, data):
        """An add over a used name with no condition: the storage itself must refuse a second object (R87 (3))."""
        return self._refused(self._link.request("PUT", name, body=data, headers={
            "Content-Length": str(len(data)), "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii")})[0])  # noqa: S324

    def delete(self, name):
        return self._refused(self._link.request("DELETE", name)[0])

    def read_lock(self, name):
        return self._refused(self._link.request("GET", name, query={"retention": ""})[0])

    def shorten_lock(self, name):
        body = ("<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>GOVERNANCE</Mode>"
                "<RetainUntilDate>%s</RetainUntilDate></Retention>"
                % (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")).encode()
        return self._refused(self._link.request("PUT", name, query={"retention": ""}, body=body, headers={
            "Content-Length": str(len(body)), "Content-MD5": base64.b64encode(hashlib.md5(body).digest()).decode("ascii"),  # noqa: S324
            "x-amz-bypass-governance-retention": "true"})[0])

    def add(self, name, data):
        """An add this key may not make (a restore record, or with the verification key anything at all)."""
        until = lock_until(dt.datetime.now(dt.timezone.utc))
        return self._refused(self._link.request("PUT", name, body=data, headers={
            "Content-Length": str(len(data)), "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),  # noqa: S324
            "If-None-Match": "*", "x-amz-object-lock-mode": LOCK_MODE,
            "x-amz-object-lock-retain-until-date": until.strftime("%Y-%m-%dT%H:%M:%SZ")})[0])

    def add_elsewhere(self, data):
        """An add outside this installation's place: another identity's name."""
        other = _Link.__new__(_Link)
        other.__dict__.update(self._link.__dict__)
        other.base = self._link.base.rstrip("/") + "-elsewhere/"
        name = checkpoint_name(1, data)
        return Probe(other).add(name, data)


# ----------------------------------------------------------------------- the hosted route: lablynxone-api's service
class ServiceLink:
    """Requests to lablynxone-api's audit-copy service with one key, as "Authorization: Bearer <key>". https with the
    certificate checked, no redirect followed (a 3xx answer is refused), a time limit on every call, nothing of the key
    in any text."""

    def __init__(self, service, key, timeout=TIMEOUT_S, _plain_http_for_tests=False):
        u = urlparse(service)
        from .. import connections
        connections.require("outside-audit-copy", u.scheme == "https", "the outside audit copy is reached over https only.")
        if u.scheme != "https" and not _plain_http_for_tests:
            raise ValueError("the outside audit copy is reached over https only")
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.base_path = (u.path or "").rstrip("/")
        self._key = key
        self.timeout = timeout

    def __repr__(self):
        return "<outside audit copy service %s>" % self.host

    def _conn(self):
        if self.scheme == "https":
            ctx = ssl.create_default_context()           # verify_mode CERT_REQUIRED and check_hostname, always
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def request(self, method, path, query=None, body=b"", headers=None):
        url = self.base_path + path
        if query:
            url += "?" + "&".join("%s=%s" % (quote(k, safe="-_.~"), quote(str(v), safe="-_.~"))
                                  for k, v in sorted(query.items()))
        hdrs = dict(headers or {})
        hdrs["Authorization"] = "Bearer " + self._key
        hdrs.setdefault("Content-Length", str(len(body or b"")))
        conn = self._conn()
        try:
            conn.request(method, url, body=body or None, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        except (OSError, http.client.HTTPException) as ex:
            raise Unreachable("the outside audit copy could not be reached (%s)" % type(ex).__name__) from None
        finally:
            conn.close()


def _object_path(name):
    return "/objects/" + quote(name, safe="/-_.~")


def confirm_place(link, identity):
    """GET /place with the read key: the service must name this installation's copy identity and a compliance lock of at
    least ten years, or the place is not trusted (Unreachable). The answer is never taken on trust otherwise."""
    status, _h, data = link.request("GET", "/place")
    if status != 200:
        raise Unreachable("the outside audit copy's place could not be read (%d)" % status)
    try:
        got = json.loads(data)
    except ValueError:
        raise Unreachable("the outside audit copy's place could not be read") from None
    if not isinstance(got, dict) or got.get("copy_identity") != identity:
        raise Unreachable("the outside audit copy's service names another copy identity than this installation's")
    years = got.get("lock_years")
    if got.get("lock_mode") != LOCK_MODE or not isinstance(years, (int, float)) or years < LOCK_YEARS:
        raise Unreachable("the outside audit copy's service does not lock in compliance mode for ten years")


class ServiceAddOnly:
    """The worker's side on the hosted route: PUT an absent checkpoint or setup-test object. Nothing else. The first add
    waits on `confirm` (the read key's check of the place), so nothing is added to a place that isn't this one's."""

    allowed = (CHECKPOINT, SETUP_TEST)

    def __init__(self, link, confirm=None):
        self._link = link
        self._confirm = confirm
        self._confirmed = confirm is None

    def add(self, name, data, now=None):
        """'added', or 'exists' when the name is already used (the service answers 412 and keeps the first)."""
        p = parse_name(name)
        if p is None or p[0] not in self.allowed or not name_matches_bytes(name, data):
            raise ValueError("this side adds only a %s object under its own name" % " or ".join(self.allowed))
        if not self._confirmed:
            self._confirm()
            self._confirmed = True
        now = now or dt.datetime.now(dt.timezone.utc)
        until = lock_until(now) + dt.timedelta(minutes=5)
        status, _h, _d = self._link.request("PUT", _object_path(name), body=data, headers={
            "Content-Type": "application/json",
            "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),   # noqa: S324 - the service's own check
            "X-Retain-Until": until.strftime("%Y-%m-%dT%H:%M:%SZ")})
        if status in (200, 201):
            return "added"
        if status == 412:
            return "exists"
        raise Unreachable("the outside audit copy refused an add (%d)" % status)


class ServiceRestoreAdder(ServiceAddOnly):
    """The restore key's side on the hosted route (R87 (6), R90 (d)): adds only restore records. Never kept on the
    installation."""

    allowed = (RESTORE,)


class ServiceVerifier:
    """The read side on the hosted route: list (every version and deletion mark, with times) and read. Nothing else.
    The place is confirmed (confirm_place) before the first answer is trusted."""

    def __init__(self, link, identity):
        self._link = link
        self._identity = identity
        self._confirmed = False

    def confirm(self):
        if not self._confirmed:
            confirm_place(self._link, self._identity)
            self._confirmed = True

    def listing(self):
        """{name: Entry}. Raises Unreachable rather than return a list that might be short (R89 (3))."""
        self.confirm()
        out, after = {}, None
        for _page in range(100000):
            status, _h, data = self._link.request("GET", "/objects", query={"after": after} if after else None)
            if status != 200:
                raise Unreachable("the outside audit copy could not be listed (%d)" % status)
            try:
                got = json.loads(data)
                rows, after = got["objects"], got.get("next")
                if not isinstance(rows, list):
                    raise TypeError
            except (ValueError, KeyError, TypeError):
                raise Unreachable("the outside audit copy's list could not be read") from None
            for r in rows:
                name = r.get("name") if isinstance(r, dict) else None
                if not name:
                    raise Unreachable("the outside audit copy's list could not be read")
                at = _time(r.get("received_at"))
                e = out.get(name)
                if e is None:
                    e = out[name] = Entry(name=name, versions=0, received_at=at)
                if r.get("deleted"):
                    e.delete_marker = True
                else:
                    e.versions += 1
                if at is not None and (e.received_at is None or at < e.received_at):
                    e.received_at = at
            if not after:
                return out
        raise Unreachable("the outside audit copy's list did not end")

    def read(self, name):
        self.confirm()
        status, _h, data = self._link.request("GET", _object_path(name))
        if status == 404:
            return None
        if status != 200:
            raise Unreachable("an outside audit copy could not be read (%d)" % status)
        return data

    def lock(self, name):
        """The object's lock, from the read's own headers. A lock it doesn't show is Lock(), never counted as locked."""
        self.confirm()
        status, h, _d = self._link.request("GET", _object_path(name))
        if status == 404:
            return Lock()
        if status != 200:
            raise Unreachable("an outside audit copy's lock could not be read (%d)" % status)
        return Lock(mode=h.get("x-lock-mode"), until=_time(h.get("x-retain-until")))


class ServiceProbe:
    """The setup test's tries of what a key must NOT be able to do, through the service (R87 (4), (5), (9)). True when
    the service refused it, False when it let it through, Unreachable when it can't tell."""

    REFUSED = (400, 401, 403, 405, 409, 412)

    def __init__(self, link):
        self._link = link

    def _refused(self, status, also=()):
        if status in self.REFUSED or status in also:
            return True
        if 200 <= status < 300:
            return False
        raise Unreachable("the service's answer to a barred step could not be judged (%d)" % status)

    def list(self):
        return self._refused(self._link.request("GET", "/objects")[0])

    def read(self, name):
        return self._refused(self._link.request("GET", _object_path(name))[0])

    def read_lock(self, name):
        # On this route an object's lock comes only with its read, so reading the lock is the same barred read.
        return self.read(name)

    def _put(self, name, data, until=None):
        until = until or lock_until(dt.datetime.now(dt.timezone.utc)) + dt.timedelta(minutes=5)
        return self._link.request("PUT", _object_path(name), body=data, headers={
            "Content-Type": "application/json",
            "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),   # noqa: S324
            "X-Retain-Until": until.strftime("%Y-%m-%dT%H:%M:%SZ")})[0]

    def overwrite(self, name, data):
        """A second PUT to a used name: the service must keep the first (R87 (3))."""
        return self._refused(self._put(name, data))

    def delete(self, name):
        return self._refused(self._link.request("DELETE", _object_path(name))[0])

    def shorten_lock(self, name):
        """A change of the object's lock to one day: the service offers no such call and must refuse it."""
        soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._refused(self._link.request("PATCH", _object_path(name), headers={"X-Retain-Until": soon})[0])

    def add(self, name, data):
        return self._refused(self._put(name, data))

    def add_elsewhere(self, data):
        """An add whose name climbs out of this key's folder: the service must refuse it (a 404 also adds nothing)."""
        name = checkpoint_name(1, data)
        return self._refused(self._link.request("PUT", "/objects/../elsewhere0000000001/" + name, body=data, headers={
            "Content-Type": "application/json",
            "Content-MD5": base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),   # noqa: S324
            "X-Retain-Until": (lock_until(dt.datetime.now(dt.timezone.utc)) + dt.timedelta(minutes=5)).strftime(
                "%Y-%m-%dT%H:%M:%SZ")})[0], also=(404,))


def service_place(service, identity, add_key, read_key_, _plain_http_for_tests=False):
    """A hosted installation's place: the add side, the read side and the setup test's probes, each with its own link.
    No storage setting or storage key is involved."""
    def link(k):
        return ServiceLink(service, k, _plain_http_for_tests=_plain_http_for_tests)
    verifier = ServiceVerifier(link(read_key_), identity)
    return Place(identity=identity, adder=ServiceAddOnly(link(add_key), confirm=verifier.confirm), verifier=verifier,
                 where="%s (%s)" % (service.rstrip("/"), identity), add_probe=ServiceProbe(link(add_key)),
                 verify_probe=ServiceProbe(link(read_key_)))
