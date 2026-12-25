# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The S3 file store with the server's AWS instance role (D.5778): temporary keys from the instance metadata
service (IMDSv2), the session token among the signed headers, refresh before Expiration, and a clear error when the
metadata service cannot be reached. A fake metadata server and a fake S3 run on this machine; no cloud is used."""
import datetime as dt
import hashlib
import http.server
import json
import re
import threading
import types

import pytest

from oap.files import s3 as s3mod

UTC = dt.timezone.utc


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def _serve(handler_cls):
    srv = _Server(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class FakeMetadata:
    """IMDSv2: a token by PUT, then the role list and the role's keys, only with that token."""

    def __init__(self, expires_in=3600, role="TestRole"):
        self.expires_in, self.role = expires_in, role
        self.calls, self.generation, self.fail_with = [], 0, None
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, text):
                b = text.encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _handle(self):
                outer.calls.append((self.command, self.path, dict(self.headers)))
                if outer.fail_with:
                    return self._send(outer.fail_with, "no")
                if self.command == "PUT" and self.path == "/latest/api/token":
                    if not self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"):
                        return self._send(400, "missing ttl")
                    return self._send(200, "TOKEN-%d" % outer.generation)
                if self.headers.get("X-aws-ec2-metadata-token") != "TOKEN-%d" % outer.generation:
                    return self._send(401, "no token")
                if self.path == "/latest/meta-data/iam/security-credentials/":
                    return self._send(200, outer.role + "\n")
                if self.path == "/latest/meta-data/iam/security-credentials/" + outer.role:
                    outer.generation += 1
                    exp = (dt.datetime.now(UTC) + dt.timedelta(seconds=outer.expires_in)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    return self._send(200, json.dumps({"Code": "Success", "AccessKeyId": "ASIAFAKE%d" % outer.generation,
                                                       "SecretAccessKey": "secret-%d" % outer.generation,
                                                       "Token": "session-token-%d" % outer.generation,
                                                       "Expiration": exp}))
                self._send(404, "nope")

            do_GET = do_PUT = _handle

        self.srv = _serve(H)
        self.endpoint = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def role_fetches(self):
        return [c for c in self.calls if c[1].endswith("/" + self.role)]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class FakeS3:
    """Keeps objects in memory and records each request's headers; checks the signature the way S3 does."""

    def __init__(self):
        self.objects, self.requests = {}, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append((self.command, self.path, dict(self.headers)))
                code, data = 200, b""
                if self.command == "PUT":
                    outer.objects[self.path] = body
                elif self.command in ("GET", "HEAD"):
                    if self.path in outer.objects:
                        data = outer.objects[self.path]
                    else:
                        code = 404
                elif self.command == "DELETE":
                    outer.objects.pop(self.path, None)
                    code = 204
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_PUT = do_HEAD = do_DELETE = _do

        self.srv = _serve(H)
        self.endpoint = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def meta():
    m = FakeMetadata()
    yield m
    m.close()


@pytest.fixture
def s3():
    s = FakeS3()
    yield s
    s.close()


def _store(s3, creds, tmp_path):
    return s3mod.S3Store(s3.endpoint, "bkt", "us-east-2", prefix="p/", spool_dir=str(tmp_path), credentials=creds)


def _signed_headers(req_headers):
    m = re.search(r"SignedHeaders=([^,]+)", req_headers["Authorization"])
    return m.group(1).split(";")


def test_imds_v2_token_then_role_then_keys(meta):
    ak, sk, tok = s3mod.InstanceRoleCredentials(meta.endpoint).get()
    assert (ak, sk, tok) == ("ASIAFAKE1", "secret-1", "session-token-1")
    assert [(m, p) for m, p, _h in meta.calls] == [
        ("PUT", "/latest/api/token"),
        ("GET", "/latest/meta-data/iam/security-credentials/"),
        ("GET", "/latest/meta-data/iam/security-credentials/TestRole")]
    assert meta.calls[0][2]["X-aws-ec2-metadata-token-ttl-seconds"]
    assert meta.calls[1][2]["X-aws-ec2-metadata-token"] == "TOKEN-0"


def test_keys_are_cached_until_the_early_window(meta):
    c = s3mod.InstanceRoleCredentials(meta.endpoint)
    c.get()
    c.get()
    c.get()
    assert len(meta.role_fetches()) == 1


def test_requests_are_signed_with_the_session_token(meta, s3, tmp_path):
    st = _store(s3, s3mod.InstanceRoleCredentials(meta.endpoint), tmp_path)
    sha, size = st.put_bytes(b"hello role")
    assert st.exists(sha)
    with st.open(sha) as fh:
        assert fh.read() == b"hello role"
    st.delete(sha)
    assert not st.exists(sha)
    assert s3.requests
    for _m, _p, h in s3.requests:
        assert h["x-amz-security-token"] == "session-token-1"
        assert "x-amz-security-token" in _signed_headers(h)           # part of the signature, not just sent
        assert h["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=ASIAFAKE1/")
        assert "secret-1" not in h["Authorization"]


def test_the_signature_covers_the_token():
    """Same request, different token: a different signature (so the token cannot be swapped without detection)."""
    now = dt.datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
    a = s3mod.sign_v4("AK", "SK", "us-east-2", "h", "GET", "/b/k", {}, {}, s3mod.EMPTY_SHA, now=now, session_token="t1")
    b = s3mod.sign_v4("AK", "SK", "us-east-2", "h", "GET", "/b/k", {}, {}, s3mod.EMPTY_SHA, now=now, session_token="t2")
    c = s3mod.sign_v4("AK", "SK", "us-east-2", "h", "GET", "/b/k", {}, {}, s3mod.EMPTY_SHA, now=now)
    assert len({a["Authorization"], b["Authorization"], c["Authorization"]}) == 3
    assert "x-amz-security-token" not in c


def test_static_key_path_sends_no_token(s3, tmp_path):
    st = s3mod.S3Store(s3.endpoint, "bkt", "us-east-2", "AKIASTATIC", "static-secret", spool_dir=str(tmp_path))
    st.put_bytes(b"static")
    h = s3.requests[0][2]
    assert "x-amz-security-token" not in h and "AKIASTATIC" in h["Authorization"]


def test_refresh_five_minutes_before_expiration(meta):
    now = [dt.datetime.now(UTC)]
    meta.expires_in = 3600
    c = s3mod.InstanceRoleCredentials(meta.endpoint, clock=lambda: now[0])
    assert c.get()[2] == "session-token-1"
    now[0] += dt.timedelta(seconds=3600 - 301)               # 301 s before expiry: still the cached keys
    assert c.get()[2] == "session-token-1"
    now[0] += dt.timedelta(seconds=2)                        # inside the last 5 minutes: fetched again
    assert c.get()[2] == "session-token-2"
    assert len(meta.role_fetches()) == 2


def test_store_uses_the_new_keys_after_refresh(meta, s3, tmp_path):
    now = [dt.datetime.now(UTC)]
    st = _store(s3, s3mod.InstanceRoleCredentials(meta.endpoint, clock=lambda: now[0]), tmp_path)
    st.put_bytes(b"one")
    now[0] += dt.timedelta(hours=1)
    st.put_bytes(b"two")
    assert [r[2]["x-amz-security-token"] for r in s3.requests] == ["session-token-1", "session-token-2"]


def test_keys_already_inside_the_window_are_not_fetched_on_every_call(meta):
    meta.expires_in = 120                                    # the service hands back keys with 2 minutes left
    c = s3mod.InstanceRoleCredentials(meta.endpoint)
    c.get()
    c.get()
    c.get()
    assert len(meta.role_fetches()) == 1


def test_still_valid_keys_survive_a_failed_refresh(meta):
    now = [dt.datetime.now(UTC)]
    c = s3mod.InstanceRoleCredentials(meta.endpoint, clock=lambda: now[0])
    c.get()
    meta.fail_with = 500
    now[0] += dt.timedelta(seconds=3400)                     # in the early window, not yet expired
    assert c.get()[2] == "session-token-1"
    now[0] += dt.timedelta(seconds=400)                      # now expired: the error comes out
    with pytest.raises(s3mod.MetadataError):
        c.get()


def test_threads_share_one_fetch(meta):
    c = s3mod.InstanceRoleCredentials(meta.endpoint)
    out = []
    ts = [threading.Thread(target=lambda: out.append(c.get())) for _ in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(out) == 12 and len(set(out)) == 1
    assert len(meta.role_fetches()) == 1


def test_metadata_unreachable_gives_a_clear_error():
    srv = _serve(http.server.BaseHTTPRequestHandler)
    port = srv.server_address[1]
    srv.shutdown()
    srv.server_close()                                       # nothing listens on this port now
    with pytest.raises(s3mod.MetadataError) as ex:
        s3mod.InstanceRoleCredentials("http://127.0.0.1:%d" % port, timeout=1).get()
    msg = str(ex.value)
    assert "cannot be reached" in msg and "instance role" in msg and "OAP_S3_CREDENTIALS_FILE" in msg


def test_no_role_and_bad_answers_are_clear(meta):
    meta.role = ""
    with pytest.raises(s3mod.MetadataError, match="no instance role"):
        s3mod.InstanceRoleCredentials(meta.endpoint).get()
    meta.fail_with = 403
    with pytest.raises(s3mod.MetadataError, match="answered 403"):
        s3mod.InstanceRoleCredentials(meta.endpoint).get()


def test_errors_never_hold_keys(meta, s3, tmp_path):
    c = s3mod.InstanceRoleCredentials(meta.endpoint)
    ak, sk, tok = c.get()
    meta.fail_with = 500
    c2 = s3mod.InstanceRoleCredentials(meta.endpoint)
    with pytest.raises(s3mod.MetadataError) as ex:
        c2.get()
    assert not any(x in str(ex.value) for x in (ak, sk, tok))


def _cfg(tmp_path, **extra):
    base = {"OAP_S3_ENDPOINT": "https://s3.us-east-2.amazonaws.com", "OAP_S3_BUCKET": "bkt",
            "OAP_S3_REGION": "us-east-2"}
    base.update(extra)
    return types.SimpleNamespace(extra=base, files_root=str(tmp_path))


def test_from_settings_without_a_key_file_uses_the_role(tmp_path):
    st = s3mod.from_settings(_cfg(tmp_path))
    assert isinstance(st._provider, s3mod.InstanceRoleCredentials)
    st = s3mod.from_settings(_cfg(tmp_path, OAP_S3_CREDENTIALS="instance"))
    assert isinstance(st._provider, s3mod.InstanceRoleCredentials)


def test_from_settings_with_a_key_file_is_unchanged(tmp_path):
    f = tmp_path / "cred"
    f.write_text("AKIAX\nsecretx\n")
    st = s3mod.from_settings(_cfg(tmp_path, OAP_S3_CREDENTIALS_FILE=str(f)))
    assert st._provider is None and st._ak == "AKIAX" and st._sk == "secretx"
    # an explicit instance setting wins over a file that is also named
    st = s3mod.from_settings(_cfg(tmp_path, OAP_S3_CREDENTIALS_FILE=str(f), OAP_S3_CREDENTIALS="instance"))
    assert st._provider is not None


def test_from_settings_refuses_a_bad_mode_and_missing_bucket(tmp_path):
    with pytest.raises(ValueError, match="instance or file"):
        s3mod.from_settings(_cfg(tmp_path, OAP_S3_CREDENTIALS="magic"))
    with pytest.raises(ValueError, match="needs OAP_S3_CREDENTIALS_FILE"):
        s3mod.from_settings(_cfg(tmp_path, OAP_S3_CREDENTIALS="file"))
    cfg = _cfg(tmp_path)
    del cfg.extra["OAP_S3_BUCKET"]
    with pytest.raises(ValueError, match="OAP_S3_BUCKET"):
        s3mod.from_settings(cfg)


def test_the_metadata_endpoint_must_be_http(tmp_path):
    with pytest.raises(ValueError):
        s3mod.InstanceRoleCredentials("ftp://x")
