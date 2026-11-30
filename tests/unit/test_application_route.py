# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A route a real application can use. Written before the code, as its contract (Charter 17.5).

An application's address carries streaming, a stated upload size and read timeout, the forwarded host and scheme, and
websockets where the manifest asks, and the application is told the public addresses. What these add for whoever builds it.
Each is a line to change here, with the reason, if the build decides otherwise.

  THE MANIFEST. An optional key "route": {"streaming": bool, "upload_mb": int, "read_timeout_seconds": int, "websockets": bool}.
  Each part is optional. It names no host, certificate or path: those stay with the server's web settings.

  THE ROUTE FILE. The Host copies those four into etc/oap-host/routes/<app>.json, leaving out what the manifest left out.

  THE WEB STEP. A route file is untrusted, so conf_for holds each to its type: streaming and websockets are true or false, and
  upload_mb and read_timeout_seconds are whole numbers of at least 1. Zero is refused on purpose, because to nginx
  client_max_body_size 0 means no limit at all.
    Every application's server gets X-Forwarded-Host and X-Forwarded-Proto, set by the web server, so a value the browser
    sends never reaches it. A route with none of the four behaves as it does today.
    On the application named to share the platform's host, all of this applies at its server path.

  THE ADDRESSES. The env file gains OAP_PUBLIC_BASE, the platform's public address, from public_base in host.json, and
  OAP_APP_ADDRESS, https://<the host this application answers at>, worked out from the web settings as the web step does.

  THE GUIDE. oap/docs/application-guide.md says a package's docs/ folder is unpacked and not served.

Most of this runs a real nginx with the web step's own output, on high local ports under a temporary folder, with a stand-in
for the application's server. No live site, no real port and no root. It skips where nginx or openssl is missing.
"""
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from test_packages_api import package, upload, uploaded

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-web-apply.py")
if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

SPEC = importlib.util.spec_from_file_location("oap_web_apply_route", SCRIPT)
W = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W)

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
NGINX = "/usr/sbin/nginx"
HOST = "demo-sample-app.example.test"
PLATFORM_HOST = "demo-platform.example.test"
ROUTE_PORT = 18200
ROUTE = {"app": APP, "version": "1.0.0", "unit": "oap-app@%s.service" % "sample-app--1.0.0", "path": "/", "port": ROUTE_PORT,
         "folder": "opt/lablynx/apps/sample-app/1.0.0/browser"}
LIMIT = 10
_serial = iter(range(1, 100000))


def _next(stem):
    return "%s-%d" % (stem, next(_serial))


# ------------------------------------------------------------------------------------ a real nginx, on scratch ports

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Upstream:
    """The application's server. It records each request's head, and answers by what the path asks for."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.seen, self.go, self.bodies = [], threading.Event(), []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _addr = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        with conn:
            conn.settimeout(LIMIT)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    got = conn.recv(65536)
                    if not got:
                        return
                    data += got
                head, _sep, body = data.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                headers = {k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in lines[1:] if ":" in x)}
                path = lines[0].split()[1]
                self.seen.append((path, headers))
                want = int(headers.get("content-length", "0"))
                while len(body) < want:
                    got = conn.recv(65536)
                    if not got:
                        return
                    body += got
                self.bodies.append(len(body))
                self._answer(conn, path, headers)
            except OSError:
                return

    def _answer(self, conn, path, headers):
        if path == "/stream":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfirst\n\r\n")
            self.go.wait(LIMIT)
            conn.sendall(b"7\r\nsecond\n\r\n0\r\n\r\n")
        elif path.startswith("/slow/"):
            time.sleep(float(path.rsplit("/", 1)[1]))
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
        elif path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            conn.sendall(conn.recv(4096))
            time.sleep(0.2)
        else:
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

    def close(self):
        self.go.set()
        self.sock.close()


class Nginx:
    def __init__(self, folder, text, upstream, cert, key):
        self.port, self.folder = free_port(), str(folder)
        browser = os.path.join(self.folder, "apps", APP, "1.0.0", "browser")
        docs = os.path.join(self.folder, "apps", APP, "1.0.0", "docs")
        os.makedirs(browser)
        os.makedirs(docs)
        with open(os.path.join(browser, "index.html"), "w", encoding="utf-8") as fh:
            fh.write("the application's page")
        with open(os.path.join(docs, "README.md"), "w", encoding="utf-8") as fh:
            fh.write("a page of its documentation")
        where_apps_are = "/" + ROUTE["folder"].split(APP)[0]
        text = text.replace(where_apps_are, self.folder + "/apps/").replace("127.0.0.1:%d" % ROUTE_PORT, "127.0.0.1:%d" % upstream.port)
        text = re.sub(r"listen\s+443\s+ssl;", "listen 127.0.0.1:%d ssl;" % self.port, text)
        text = re.sub(r"listen\s+80;", "listen 127.0.0.1:%d;" % free_port(), text)
        temp = "".join("%s_temp_path %s/t_%s;\n" % (k, self.folder, k) for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        self.conf = os.path.join(self.folder, "nginx.conf")
        with open(self.conf, "w", encoding="utf-8") as fh:
            fh.write("daemon off;\nmaster_process off;\npid %s/nginx.pid;\nerror_log %s/error.log;\nevents { worker_connections 64; }\n"
                     "http {\naccess_log off;\nserver_names_hash_bucket_size 128;\n%s%s\n}\n" % (self.folder, self.folder, temp, text))
        self.proc = subprocess.Popen([NGINX, "-e", self.folder + "/error.log", "-c", self.conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        self.close()
        with open(self.folder + "/error.log", encoding="utf-8") as fh:
            raise RuntimeError("the scratch nginx did not start: " + fh.read()[-300:])

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)

    def connect(self, host=HOST):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        sock = context.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=LIMIT), server_hostname=host)
        sock.settimeout(LIMIT)
        return sock

    def request(self, path, method="GET", body=b"", headers=(), host=HOST):
        """The status and the body. The connection closes after one answer, so reading to its end is the whole answer."""
        with self.connect(host) as sock:
            head = "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n" % (method, path, host)
            head += "".join("%s: %s\r\n" % pair for pair in headers)
            if body:
                head += "Content-Length: %d\r\n" % len(body)
            try:
                sock.sendall((head + "\r\n").encode() + body)
            except OSError:
                pass
            data = b""
            try:
                while True:
                    got = sock.recv(65536)
                    if not got:
                        break
                    data += got
            except OSError:
                pass
        top, _sep, rest = data.partition(b"\r\n\r\n")
        return int(top.split()[1]) if top.startswith(b"HTTP/") else 0, rest


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    if not os.access(NGINX, os.X_OK) or not shutil.which("openssl"):
        pytest.skip("this server has no nginx or openssl to run the route through")
    folder = tmp_path_factory.mktemp("certificate")
    cert, key = str(folder / "wild.pem"), str(folder / "wild.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                    "-subj", "/CN=*.example.test", "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


def site_of(certificate_pair, **more):
    cert, key = certificate_pair
    return dict({"apps_domain": "other-example.test", "host_prefix": "demo-", "platform_host": PLATFORM_HOST, "reserved_hosts": [],
                 "certificate": cert, "certificate_key": key, "shared_site": False, "sites": {}}, **more)


@pytest.fixture
def running(tmp_path, certificate):
    """An nginx serving what the web step wrote for this route, and the application's server behind it."""
    made = []

    def start(**fields):
        upstream = Upstream()
        site = site_of(certificate)
        text = W.conf_for(dict(ROUTE, **fields), APP + ".json", site=site)
        server = Nginx(tmp_path / ("n%d" % len(made)), text.replace("demo-sample-app.other-example.test", HOST), upstream, *certificate)
        made.append((server, upstream))
        return server, upstream
    yield start
    for server, upstream in made:
        server.close()
        upstream.close()


# ----------------------------------------------------------------------------------- what holds today, and must go on

def test_the_root_of_the_address_is_the_applications_page(running):
    server, _upstream = running()
    status, body = server.request("/")
    assert status == 200 and b"the application's page" in body


def test_its_server_answers_at_api_there(running):
    server, upstream = running()
    assert server.request("/api/count")[0] == 200 and upstream.seen[-1][0] == "/count"


@pytest.mark.parametrize("path", ["/docs/README.md", "/../docs/README.md", "/%2e%2e/docs/README.md", "/api/../docs/README.md"])
def test_a_file_in_docs_is_not_served(running, path):
    server, _upstream = running()
    assert b"a page of its documentation" not in server.request(path)[1]


@pytest.mark.parametrize("name", ["cookie", "authorization"])
def test_no_credential_reaches_the_applications_server(running, name):
    server, upstream = running()
    server.request("/api/count", headers=[("Cookie", "oap_session=the-persons-session"), ("Authorization", "a-persons-key")])
    assert not upstream.seen[-1][1].get(name)


# --------------------------------------------------------------------------------------- what the route must now carry

def read_until(sock, text):
    data = b""
    while text not in data:
        got = sock.recv(4096)
        if not got:
            break
        data += got
    return data


def test_a_stream_arrives_as_it_is_written(running):
    """The second piece is held back until the first has reached the browser, so a route that buffers cannot pass."""
    server, upstream = running(streaming=True)
    with server.connect() as sock:
        sock.sendall(("GET /api/stream HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % HOST).encode())
        sock.settimeout(3)
        try:
            first = read_until(sock, b"first")
        except OSError:
            first = b""
        finally:
            upstream.go.set()
    assert b"first" in first


def test_with_no_streaming_asked_for_a_stream_is_held_to_the_end(running):
    """The control: this is what proves the test above is looking at the switch and not at the network."""
    server, upstream = running()
    with server.connect() as sock:
        sock.sendall(("GET /api/stream HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % HOST).encode())
        sock.settimeout(1)
        with pytest.raises(OSError):
            read_until(sock, b"first")
        upstream.go.set()


def test_an_upload_of_the_stated_size_passes_and_a_larger_one_is_refused(running):
    server, upstream = running(upload_mb=2)
    assert server.request("/api/upload", "POST", b"x" * (2 * 1024 * 1024 - 1024))[0] == 200
    assert upstream.bodies[-1] == 2 * 1024 * 1024 - 1024
    assert server.request("/api/upload", "POST", b"x" * (3 * 1024 * 1024))[0] == 413


def test_a_stated_upload_size_can_be_larger_than_the_default(running):
    server, _upstream = running(upload_mb=3)
    assert server.request("/api/upload", "POST", b"x" * (2 * 1024 * 1024))[0] == 200


def test_the_read_timeout_is_the_one_stated(running):
    server, _upstream = running(read_timeout_seconds=1)
    assert server.request("/api/slow/3")[0] == 504


def test_a_timeout_longer_than_the_wait_lets_the_answer_arrive(running):
    """The control for the test above: the same slow answer, so that one is looking at the timeout and not at the server."""
    server, _upstream = running(read_timeout_seconds=30)
    status, body = server.request("/api/slow/2")
    assert status == 200 and body == b"slow"


def test_the_forwarded_host_and_scheme_arrive(running):
    server, upstream = running()
    server.request("/api/count")
    headers = upstream.seen[-1][1]
    assert headers.get("x-forwarded-proto") == "https" and headers.get("x-forwarded-host") == HOST


def test_a_browser_cannot_choose_the_forwarded_host_or_scheme(running):
    server, upstream = running()
    server.request("/api/count", headers=[("X-Forwarded-Host", "evil.example.test"), ("X-Forwarded-Proto", "gopher")])
    headers = upstream.seen[-1][1]
    assert headers.get("x-forwarded-proto") == "https" and headers.get("x-forwarded-host") == HOST


UPGRADE = "GET /api/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: oap_session=the-persons-session\r\n\r\n" % HOST


def test_a_websocket_arrives_where_the_manifest_asks(running):
    server, upstream = running(websockets=True)
    with server.connect() as sock:
        sock.sendall(UPGRADE.encode())
        assert b" 101 " in read_until(sock, b"\r\n\r\n")
        sock.sendall(b"hello")
        assert b"hello" in read_until(sock, b"hello")
    assert not upstream.seen[-1][1].get("cookie"), "a websocket carried a person's session to the application"


def test_with_no_websockets_asked_for_none_opens(running):
    server, _upstream = running()
    with server.connect() as sock:
        sock.sendall(UPGRADE.encode())
        assert b" 101 " not in read_until(sock, b"\r\n\r\n")


def test_the_exception_gets_all_of_this_at_its_own_path(tmp_path, certificate):
    env = tmp_path / "platform.env"
    env.write_text("OAP_SESSION_COOKIE_HOST_PREFIX=1\n")
    publishers = tmp_path / "publishers.json"
    publishers.write_text(json.dumps({"publishers": [{"key_id": "a1" * 8}]}))
    site = site_of(certificate, own_publishers=["a1" * 8], publishers_file=str(publishers), platform_env=str(env),
                   own_host_application={"app": APP, "server_path": "/app-api/", "platform_port": 8711})
    text = W.conf_for(dict(ROUTE, streaming=True, upload_mb=1, read_timeout_seconds=7, websockets=True), APP + ".json", site=site)
    block = re.search(r"location /app-api/ \{(.*?)\n    \}", text, re.S).group(1)
    assert "proxy_buffering off" in block and "client_max_body_size 1m" in block and "proxy_read_timeout 7s" in block
    assert "X-Forwarded-Proto" in block and "X-Forwarded-Host" in block and "Upgrade" in block


# --------------------------------------------------------------------------------------------- a route file is untrusted

BAD_FIELDS = [("streaming", "yes"), ("streaming", 1), ("websockets", "on"), ("websockets", 1), ("upload_mb", 0), ("upload_mb", -1), ("upload_mb", True),
              ("upload_mb", 1.5), ("upload_mb", "1"), ("upload_mb", "1m; include /etc/shadow"), ("read_timeout_seconds", 0), ("read_timeout_seconds", -5),
              ("read_timeout_seconds", False), ("read_timeout_seconds", "60s; return 200"), ("read_timeout_seconds", None), ("upload_mb", None)]


@pytest.mark.parametrize("field, value", BAD_FIELDS, ids=lambda x: str(x)[:12])
def test_a_route_file_is_held_to_each_type(tmp_path, field, value):
    cert, key = tmp_path / "c.pem", tmp_path / "c.key"
    cert.write_text("")
    key.write_text("")
    with pytest.raises(W.Bad):
        W.conf_for(dict(ROUTE, **{field: value}), APP + ".json", site=site_of((str(cert), str(key))))


def test_nothing_from_a_route_file_reaches_nginx_as_text(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "c.key"
    cert.write_text("")
    key.write_text("")
    text = W.conf_for(dict(ROUTE, upload_mb=5, read_timeout_seconds=9), APP + ".json", site=site_of((str(cert), str(key))))
    assert "client_max_body_size 5m;" in text and "proxy_read_timeout 9s;" in text


# ----------------------------------------------------------------------------------------- the manifest and the Host

GOOD_ROUTE = {"streaming": True, "upload_mb": 200, "read_timeout_seconds": 600, "websockets": True}


def test_both_sides_take_a_route_in_the_manifest(client, world):
    pkg = uploaded(client, world, _next("routed"), extra={"route": GOOD_ROUTE})
    assert pkg["route"] == GOOD_ROUTE
    assert host_package.beyond_api({"permissions": [], "route": GOOD_ROUTE}) == []


BAD_ROUTES = [{"host": "www.example.test"}, {"certificate": "/etc/x"}, {"path": "/"}, {"own_host": True}, {"upload_mb": 0}, {"websockets": "yes"}, "everything", ["streaming"]]


@pytest.mark.parametrize("route", BAD_ROUTES, ids=range(len(BAD_ROUTES)))
def test_a_manifest_cannot_name_a_host_or_a_certificate_through_its_route(client, world, route):
    assert upload(client, world, package(_next("claims"), extra={"route": route})).status_code == 422
    assert host_package.beyond_api({"permissions": [], "route": route})


def test_the_host_carries_the_manifests_route_into_the_route_file(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal(route=GOOD_ROUTE))
    route = server.route()
    assert {k: route.get(k) for k in GOOD_ROUTE} == GOOD_ROUTE


def test_a_package_that_says_nothing_gets_todays_route(tmp_path):
    server = Server(tmp_path)
    server.install(server.seal())
    assert not set(server.route()) & set(GOOD_ROUTE)


# -------------------------------------------------------------------------------------- what the application is told

WEB = {"apps_domain": "example.test", "host_prefix": "demo-", "platform_host": PLATFORM_HOST, "reserved_hosts": [], "sites": {}}


def test_an_application_is_told_the_sites_public_address_and_its_own(tmp_path):
    server = Server(tmp_path, web=WEB, public_base="https://" + PLATFORM_HOST)
    server.install(server.seal())
    env = server.env()
    assert env["OAP_PUBLIC_BASE"] == "https://" + PLATFORM_HOST and env["OAP_APP_ADDRESS"] == "https://" + HOST


def test_an_application_on_a_domain_of_its_own_is_told_that_one(tmp_path):
    web = dict(WEB, sites={APP: {"host": "www.labbrand.test"}})
    server = Server(tmp_path, web=web, public_base="https://" + PLATFORM_HOST)
    server.install(server.seal())
    assert server.env()["OAP_APP_ADDRESS"] == "https://www.labbrand.test"


def test_the_named_application_is_told_the_host_it_shares(tmp_path):
    web = dict(WEB, own_host_application={"app": APP, "server_path": "/app-api/", "platform_port": 8711}, own_publishers=[])
    server = Server(tmp_path, web=web, public_base="https://" + PLATFORM_HOST)
    with open(server.path("etc/oap-host/web.json"), "w", encoding="utf-8") as fh:
        json.dump(dict(web, own_publishers=[server.key_id]), fh)
    server.install(server.seal())
    assert server.env()["OAP_APP_ADDRESS"] == "https://" + PLATFORM_HOST


def test_the_addresses_are_nothing_the_manifest_can_set():
    assert host_package.beyond_api({"permissions": [], "address": "https://evil.example.test"})


def test_the_guide_says_a_packages_docs_are_not_served():
    with open(os.path.join(HERE, "docs", "application-guide.md"), encoding="utf-8") as fh:
        assert re.search(r"docs/[^\n]*(not served|never served|unpacked and not)", fh.read())
