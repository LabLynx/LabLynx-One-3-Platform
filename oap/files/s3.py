# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The S3 file store: the same interface as the disk store, so the API
does not change when a site keeps its files in object storage.

It speaks the S3 REST API itself, signed with AWS Signature Version 4, over the standard library's
HTTP client, so it brings no package (one less dependency to license and keep up to date). Objects are named <prefix><ab>/<cd>/<64 hex>, the same
location the disk store uses. Settings (process settings, read at start):

    OAP_FILES_BACKEND=s3               disk (the default) or s3
    OAP_S3_ENDPOINT=https://s3.example.org     path-style addressing: <endpoint>/<bucket>/<key>
    OAP_S3_BUCKET=oap-files
    OAP_S3_REGION=us-east-1
    OAP_S3_PREFIX=                     optional, e.g. "lablynx-one/"
    OAP_S3_CREDENTIALS_FILE=/etc/oap/s3.credentials    two lines: access key id, secret (mode 0600)
    OAP_S3_CREDENTIALS=instance        use the server's AWS instance role instead of a key file (also the
                                       behavior when OAP_S3_CREDENTIALS_FILE is not set). Temporary keys come
                                       from the EC2 instance metadata service (IMDSv2), are sent with
                                       X-Amz-Security-Token, and are fetched again 5 minutes before they expire.
    OAP_S3_METADATA_ENDPOINT=http://169.254.169.254    optional; where the metadata service is (tests only)
    OAP_S3_VERIFY_TLS=1

put() hashes while it spools the bytes to a temporary file, then sends them in one PUT whose
x-amz-content-sha256 is that hash, so the store itself checks the bytes it received. An object is
always written again, even when it exists, so its LastModified moves on and the orphan sweep's grace
period protects bytes an upload is about to register. Keys and tokens are never logged.
"""
import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
import ssl
import tempfile
import threading
from urllib.parse import quote, urlparse

from .. import xmlsafe
from .store import CHUNK, TooLarge, location

_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def sign_v4(access_key, secret_key, region, host_header, method, path, query, headers, payload_sha, now=None,
            session_token=None):
    """The headers of one request signed with AWS Signature Version 4 (the Authorization header added). Shared by the
    file store and the outside audit copy (oap/audit/outside.py), which keep their own keys and their own requests."""
    now = now or dt.datetime.now(dt.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    headers = dict(headers)
    headers.update({"host": host_header, "x-amz-date": amz, "x-amz-content-sha256": payload_sha})
    if session_token:                       # temporary (instance role) keys: the token is a signed header
        headers["x-amz-security-token"] = session_token
    names = sorted(k.lower() for k in headers)
    lower = {k.lower(): str(v).strip() for k, v in headers.items()}
    cq = "&".join("%s=%s" % (quote(k, safe="-_.~"), quote(v, safe="-_.~")) for k, v in sorted(query.items()))
    creq = "\n".join([method, path, cq, "".join("%s:%s\n" % (n, lower[n]) for n in names), ";".join(names),
                      payload_sha])
    scope = "%s/%s/s3/aws4_request" % (day, region)
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = hmac.new(("AWS4" + secret_key).encode(), day.encode(), hashlib.sha256).digest()
    for part in (region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = ("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
                                % (access_key, scope, ";".join(names), sig))
    return headers


class S3Error(Exception):
    def __init__(self, status, what):
        super().__init__("S3 %s answered %d" % (what, status))
        self.status = status


def read_credentials(path):
    with open(path, encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if len(lines) < 2:
        raise ValueError("the S3 credentials file holds two lines: access key id, secret")
    return lines[0], lines[1]


class MetadataError(Exception):
    """The instance metadata service could not give role credentials. The text never holds a key or token."""


class InstanceRoleCredentials:
    """Temporary keys for the server's AWS instance role, from the EC2 instance metadata service (IMDSv2).

    get() returns (access key id, secret, session token). The keys are cached and fetched again REFRESH_EARLY
    seconds before their Expiration; one lock keeps threads from fetching at once."""

    REFRESH_EARLY = 300
    RETRY_AFTER = 30            # when the service hands back keys already inside the early window

    def __init__(self, endpoint="http://169.254.169.254", timeout=3, clock=None):
        u = urlparse(endpoint)
        if u.scheme != "http" or not u.hostname:
            raise ValueError("OAP_S3_METADATA_ENDPOINT must be an http address")
        self.host, self.port, self.timeout = u.hostname, u.port, timeout
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._lock = threading.Lock()
        self._creds = None
        self._expires = None
        self._refresh_at = None

    def _call(self, method, path, headers):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as ex:
            raise MetadataError("the instance metadata service at %s:%s cannot be reached (%s); this server has no "
                                "instance role, or set OAP_S3_CREDENTIALS_FILE" % (self.host, self.port or 80,
                                                                                    type(ex).__name__))
        finally:
            conn.close()
        if resp.status != 200:
            raise MetadataError("the instance metadata service answered %d for %s" % (resp.status, path))
        return data.decode("utf-8")

    def _fetch(self):
        token = self._call("PUT", "/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}).strip()
        auth = {"X-aws-ec2-metadata-token": token}
        base = "/latest/meta-data/iam/security-credentials/"
        roles = self._call("GET", base, auth).split()
        if not roles:
            raise MetadataError("this server has no instance role (the metadata service lists none)")
        try:
            doc = json.loads(self._call("GET", base + roles[0], auth))
            ak, sk, tok = doc["AccessKeyId"], doc["SecretAccessKey"], doc["Token"]
            exp = dt.datetime.fromisoformat(doc["Expiration"].replace("Z", "+00:00"))
        except (ValueError, KeyError, TypeError):
            raise MetadataError("the instance metadata service gave credentials in an unexpected form")
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=dt.timezone.utc)
        return (ak, sk, tok), exp

    def get(self):
        with self._lock:
            now = self._clock()
            if self._creds is None or now >= self._refresh_at:
                try:
                    self._creds, self._expires = self._fetch()
                except MetadataError:
                    if self._creds is not None and now < self._expires:
                        return self._creds           # keep the still-valid keys; try again on the next call
                    raise
                early = self._expires - dt.timedelta(seconds=self.REFRESH_EARLY)
                self._refresh_at = early if early > now else now + dt.timedelta(seconds=self.RETRY_AFTER)
            return self._creds


class _Body:
    """A GET's body as a binary file object; closes its connection when closed."""

    def __init__(self, conn, resp):
        self._conn, self._resp = conn, resp

    def read(self, n=-1):
        return self._resp.read() if n is None or n < 0 else self._resp.read(n)

    def close(self):
        try:
            self._resp.close()
        finally:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class S3Store:
    backend = "s3"

    def __init__(self, endpoint, bucket, region, access_key=None, secret_key=None, prefix="", verify_tls=True,
                 spool_dir=None, timeout=60, credentials=None):
        u = urlparse(endpoint)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("OAP_S3_ENDPOINT must be an http(s) address")
        from .. import connections
        connections.require("file-storage", u.scheme == "https" and bool(verify_tls),
                            "file storage must be reached over https with the server's certificate checked "
                            "(OAP_S3_ENDPOINT, OAP_S3_VERIFY_TLS).")
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.base_path = (u.path or "").rstrip("/")
        self.bucket, self.region, self.prefix = bucket, region, prefix or ""
        self._ak, self._sk = access_key, secret_key
        self._provider = credentials            # an InstanceRoleCredentials, or None for the static key
        if credentials is None and not (access_key and secret_key):
            raise ValueError("the S3 store needs a key pair or an instance role")
        self.verify_tls = verify_tls
        self.spool_dir = spool_dir
        self.timeout = timeout

    # ------------------------------------------------------------------ HTTP and signing
    def _hostheader(self):
        default = 443 if self.scheme == "https" else 80
        return self.host if not self.port or self.port == default else "%s:%d" % (self.host, self.port)

    def _conn(self):
        if self.scheme == "https":
            ctx = ssl.create_default_context()
            if not self.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _path(self, key=None):
        p = "%s/%s" % (self.base_path, quote(self.bucket, safe=""))
        if key is not None:
            p += "/" + quote(key, safe="/-_.~")
        return p

    def _sign(self, method, path, query, headers, payload_sha):
        if self._provider is not None:
            ak, sk, token = self._provider.get()
            return sign_v4(ak, sk, self.region, self._hostheader(), method, path, query, headers, payload_sha,
                           session_token=token)
        return sign_v4(self._ak, self._sk, self.region, self._hostheader(), method, path, query, headers, payload_sha)

    def _request(self, method, key=None, query=None, body=None, payload_sha=EMPTY_SHA, headers=None, stream=False):
        query = query or {}
        path = self._path(key)
        hdrs = self._sign(method, path, query, headers or {}, payload_sha)
        url = path + ("?" + "&".join("%s=%s" % (quote(k, safe="-_.~"), quote(v, safe="-_.~"))
                                     for k, v in sorted(query.items())) if query else "")
        conn = self._conn()
        try:
            conn.request(method, url, body=body, headers=hdrs)
            resp = conn.getresponse()
            if stream and resp.status == 200:
                return resp.status, _Body(conn, resp)
            data = resp.read()
            conn.close()
            return resp.status, data
        except BaseException:
            conn.close()
            raise

    def key(self, sha):
        return self.prefix + location(sha)

    # ------------------------------------------------------------------ the store interface
    def ensure_bucket(self):
        status, _ = self._request("HEAD")
        if status == 404:
            status, _ = self._request("PUT")
            if status not in (200, 204):
                raise S3Error(status, "making the bucket")
        elif status not in (200, 204):
            raise S3Error(status, "reading the bucket")

    def put(self, chunks, max_size=None):
        h = hashlib.sha256()
        size = 0
        with tempfile.TemporaryFile(dir=self.spool_dir) as tmp:
            for chunk in chunks:
                if not chunk:
                    continue
                size += len(chunk)
                if max_size is not None and size > max_size:
                    raise TooLarge()
                h.update(chunk)
                tmp.write(chunk)
            tmp.flush()
            tmp.seek(0)
            sha = h.digest()
            status, _ = self._request("PUT", self.key(sha), body=tmp, payload_sha=sha.hex(),
                                      headers={"Content-Length": str(size),
                                               "Content-Type": "application/octet-stream"})
        if status not in (200, 201, 204):
            raise S3Error(status, "storing a file")
        return sha, size

    def put_bytes(self, data):
        return self.put([data])

    def open(self, sha):
        status, body = self._request("GET", self.key(sha), stream=True)
        if status == 404:
            raise FileNotFoundError(sha.hex())
        if status != 200:
            raise S3Error(status, "reading a file")
        return body

    def exists(self, sha):
        status, _ = self._request("HEAD", self.key(sha))
        if status in (200, 204):
            return True
        if status == 404:
            return False
        raise S3Error(status, "looking for a file")

    def rehash(self, sha):
        h = hashlib.sha256()
        with self.open(sha) as fh:
            for chunk in iter(lambda: fh.read(CHUNK), b""):
                h.update(chunk)
        return h.digest()

    def delete(self, sha):
        status, _ = self._request("DELETE", self.key(sha))
        if status not in (200, 204, 404):
            raise S3Error(status, "removing a file")

    def blobs(self):
        """(sha256 bytes, age in seconds) for every stored blob (ListObjectsV2, page by page)."""
        token = None
        now = dt.datetime.now(dt.timezone.utc)
        while True:
            q = {"list-type": "2", "prefix": self.prefix}
            if token:
                q["continuation-token"] = token
            status, data = self._request("GET", query=q)
            if status != 200:
                raise S3Error(status, "listing files")
            try:
                root = xmlsafe.fromstring(data)       # refused by the parser, in any encoding
            except xmlsafe.DTDRefused:
                raise S3Error(status, "listing files (a document type declaration is refused)")
            for c in root.iter(_NS + "Contents"):
                k = c.findtext(_NS + "Key") or ""
                name = k[len(self.prefix):].rsplit("/", 1)[-1]
                if len(name) != 64:
                    continue
                try:
                    sha = bytes.fromhex(name)
                except ValueError:
                    continue
                lm = c.findtext(_NS + "LastModified") or ""
                try:
                    t = dt.datetime.fromisoformat(lm.replace("Z", "+00:00"))
                    age = (now - t).total_seconds()
                except ValueError:
                    age = 0
                yield sha, age
            if (root.findtext(_NS + "IsTruncated") or "").lower() == "true":
                token = root.findtext(_NS + "NextContinuationToken")
                if not token:
                    return
            else:
                return


def from_settings(cfg):
    e = cfg.extra or {}
    mode = (e.get("OAP_S3_CREDENTIALS") or "").strip().lower()
    if mode not in ("", "instance", "file"):
        raise ValueError("OAP_S3_CREDENTIALS is instance or file")
    use_role = mode == "instance" or (mode == "" and not e.get("OAP_S3_CREDENTIALS_FILE"))
    need = ("OAP_S3_ENDPOINT", "OAP_S3_BUCKET") + (() if use_role else ("OAP_S3_CREDENTIALS_FILE",))
    missing = [k for k in need if not e.get(k)]
    if missing:
        raise ValueError("OAP_FILES_BACKEND=s3 needs %s (or OAP_S3_CREDENTIALS=instance for the server's AWS role)"
                         % ", ".join(missing))
    ak = sk = provider = None
    if use_role:
        provider = InstanceRoleCredentials(e.get("OAP_S3_METADATA_ENDPOINT") or "http://169.254.169.254")
    else:
        ak, sk = read_credentials(e["OAP_S3_CREDENTIALS_FILE"])
    spool = os.path.join(cfg.files_root, "tmp")
    os.makedirs(spool, exist_ok=True)
    return S3Store(e["OAP_S3_ENDPOINT"], e["OAP_S3_BUCKET"], e.get("OAP_S3_REGION") or "us-east-1", ak, sk,
                   prefix=e.get("OAP_S3_PREFIX") or "", verify_tls=str(e.get("OAP_S3_VERIFY_TLS", "1")) != "0",
                   spool_dir=spool, credentials=provider)
