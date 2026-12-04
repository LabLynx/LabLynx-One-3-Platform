# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The Swarm driver against the provisioning service's /v1 API (provisioner.py, THE /v1 API).

The real Host in a temporary folder, with "driver": "swarm" and swarm.api "v1" in host.json, talks HTTP to a stand-in of
the /v1 API that keeps one service per application, changes it in place, and refuses what the real one refuses. Nothing
here reaches the real service, which is checked on the test server.
"""
import base64
import json
import os
import re
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from host_stand_in import APP, Server
from oap_host import package as host_package
from oap_host import provisioner as prov
from oap_host import swarm as swarm_mod
from oap_host.host import Host
from provisioner_stand_in import CODE_PATH, CODE_VOLUME, CREDENTIAL, DATA_PATH, MASTER_KEY_FILE, RELAY, SERVER, WRITE_LOCK_ENV, write_lock_problem
from test_swarm_units import FILES, KINDS

TAG = "6f574132ca9c"
PYTHON = "lablynx/lablynxone-runner-python"
BODY_KEYS = {"version", "image", "env", "memory_mb", "cpus", "replicas", "api_key_base64"}
HEALTHCHECK_KEYS = {"test", "interval_s", "timeout_s", "retries", "start_period_s"}   # lablynxone-api's names
PY_DIGEST = "sha256:" + "7" * 64        # what lablynxone-build recorded when it pushed PYTHON:TAG (task 789)
# The image as lablynxone-api /v1 takes it once LXO_REQUIRE_IMAGE_DIGEST is on (task 822): name[:tag]@sha256:<64 hex>.
BY_DIGEST = re.compile(r"^[a-z0-9][a-z0-9./_-]*(:[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}$")


def write_digests(path, images):
    """The runner digest file lablynxone-build bakes into the Host's image (build/host/runner-digests.json)."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"commit": "", "images": images}, fh)
    return str(path)


class ApiV1:
    """A stand-in of lablynxone-api's /v1/apps/{app}: one service an application, changed in place."""

    def __init__(self):
        self.lock = threading.Lock()
        self.reset()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.handler())
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def reset(self):
        self.requests, self.apps, self.records = [], {}, {}
        # .away: (METHOD, rest) answered 503; .refuse: answered 409; .secret_clash: a PUT that brings the same key again
        # for a service that has it answers 500, because the key's secret oap-app-{app}-key-<hash> exists already.
        self.away, self.refuse, self.secret_clash = set(), set(), False
        self.stack_secrets = {}     # the stack's own secrets, name -> value (Core's write-lock credential among them)
        # .never_starts: versions whose task exits at once, so Swarm undoes the update and the old spec runs again
        # (sample-app 1.2.2, task 776 run 20); .updating: how many GETs after a PUT still show Swarm updating;
        # .record_puts counts PUT .../dns.
        self.never_starts, self.updating, self.record_puts = set(), 0, 0
        self.not_resolving = set()     # apps whose record exists but /v1 says does not resolve (run 23)
        # .routing: None answers as /v1 did before task 1025 (no "routed"; the route goes on with the record). A number N
        # answers as it does since (task 1025, message 374): PUT .../dns says routed: false, and the route goes on at the
        # Nth GET .../dns after it, which then says routed: true. .routed holds the apps whose route is on, and
        # .routed_at the request index at which it went on.
        self.routing, self.unrouted_gets, self.routed, self.routed_at = None, {}, set(), {}
        # .crash_loops: versions whose task starts and exits after a while, again and again, never passing its health
        # check (seen with lablynx-one 2.99.0 on a test stack). Swarm counts a task "running" only once the health check
        # the service carries passed, so with a check none ever runs; without one each shows running until it exits.
        # The service's own state stays "running" all along, as lablynxone-api reported it.
        self.crash_loops = set()

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def calls(self, method=None):
        return [(m, p, b) for m, p, b, s in self.requests if (method is None or m == method) and 200 <= s < 300]

    def answer(self, method, path, body, auth):
        if auth != "Bearer " + CREDENTIAL:
            return 403, {"message": "not this server's key"}
        parts = path.strip("/").split("/")
        if parts[:2] != ["v1", "apps"] or len(parts) < 3:
            return 404, {"message": "no such route"}
        app, rest = parts[2], "/".join(parts[3:])
        have = self.apps.get(app)
        if (method, rest) in self.away:
            return 503, {"message": "away"}
        if (method, rest) in self.refuse:
            return 409, {"message": "refused by the stand-in"}
        if rest == "" and method == "PUT":
            if self.secret_clash and have and have["spec"].get("api_key_base64") == body.get("api_key_base64"):
                return 500, {"detail": "llxswarm: Internal Server Error"}
            if set(body) - {"healthcheck", "secrets"} != BODY_KEYS:
                return 422, {"message": "the body must have exactly %s, and healthcheck may be added" % sorted(BODY_KEYS)}
            if "secrets" in body:
                why = write_lock_problem(app, body["secrets"], "10001:10001", self.stack_secrets, body.get("env"))
                if why:
                    return 422, {"message": why}
            elif WRITE_LOCK_ENV in (body.get("env") or {}):
                return 422, {"message": "only Core's service names the write-lock credential's file, and only with its secret"}
            check = body.get("healthcheck")
            if check is not None:
                test = check.get("test") if isinstance(check, dict) else None
                if (set(check) - HEALTHCHECK_KEYS or not isinstance(test, list) or test[:1] not in (["CMD"], ["CMD-SHELL"])
                        or len(test) < 2 or not all(isinstance(t, str) for t in test)):
                    return 422, {"message": "healthcheck.test must be [\"CMD\", prog, ...] or [\"CMD-SHELL\", cmd]"}
            if not BY_DIGEST.match(str(body.get("image"))):
                return 422, {"message": "LXO_REQUIRE_IMAGE_DIGEST: the image must carry @sha256:<digest>"}
            if "OAP_API_KEY" in body["env"]:
                return 422, {"message": "the key goes in api_key_base64, never in env"}
            if body["version"] in self.never_starts:
                if have:        # Swarm rolled back: the old spec runs, the old task never stopped
                    have.update(update="rollback_completed", left=self.updating)
                else:
                    self.apps[app] = {"spec": body, "state": "not running", "update": None, "left": 0, "tasks": 0}
                return 200, {"service": "oap-app-%s" % app}
            if body["version"] in self.crash_loops:
                self.apps[app] = {"spec": body, "state": "running", "update": None, "left": 0, "tasks": 0, "total": 1,
                                  "crash_loop": True, "reads": 0}
                return 200, {"service": "oap-app-%s" % app}
            self.apps[app] = {"spec": body, "state": "running", "update": "completed" if have else None,
                              "left": self.updating, "tasks": 1, "total": 2 if have else 1}
            return 200, {"service": "oap-app-%s" % app}
        if rest == "" and method == "GET":
            if not have:
                return 404, {"message": "missing"}
            update = have.get("update")
            if have.get("left"):
                have["left"] -= 1
                update = "updating"
            env = have["spec"].get("env") or {}
            code = env.get("OAP_RUNNER_CODE")
            sent = have["spec"].get("healthcheck")
            running = have.get("tasks", 1)
            if have.get("crash_loop"):     # every third read a task has ended and Swarm started another
                have["reads"] += 1
                have["total"] += 1 if have["reads"] % 3 == 0 else 0
                running = 0 if sent else (0 if have["reads"] % 3 == 0 else 1)
            details = {"id": "svc-%s" % app,
                       "status": {"update": update, "tasks": {"running": running, "total": have.get("total", 1)}},
                       "mounts": [{"containerPath": code, "type": "bind", "readOnly": True},
                                  {"containerPath": env.get("OAP_RUNNER_DATA"), "type": "volume"}]}
            if sent:        # as the real /v1 shows it (docs/evidence/2026-11-08/776-a41-a50-lablynxone-test-run27.txt)
                details["healthcheck"] = {"Test": sent["test"], "Interval": sent["interval_s"] * 10 ** 9,
                                          "Timeout": sent["timeout_s"] * 10 ** 9, "Retries": sent["retries"],
                                          "StartPeriod": sent["start_period_s"] * 10 ** 9}
            return 200, {"state": have["state"], "details": details}
        if rest == "" and method == "DELETE":
            self.apps.pop(app, None)
            return 200, {}
        if rest in ("stop", "start") and method == "POST":
            if not have:
                return 404, {"message": "missing"}
            have["state"] = "stopped" if rest == "stop" else "running"
            return 200, {}
        if rest == "dns":
            if method == "PUT":
                self.records[app] = body["name"]
                self.record_puts += 1
                if self.routing is None:
                    return 200, {}
                self.routed.discard(app)
                self.unrouted_gets[app] = 0
                return 200, {"name": body["name"], "routed": False}
            if method == "GET":
                said = {"name": self.records.get(app), "exists": app in self.records,
                        "resolves": app in self.records and app not in self.not_resolving}
                if self.routing is not None:
                    if app in self.records and app not in self.routed:
                        self.unrouted_gets[app] = self.unrouted_gets.get(app, 0) + 1
                        if self.unrouted_gets[app] >= self.routing:
                            self.routed.add(app)
                            self.routed_at[app] = len(self.requests)
                    said["routed"] = app in self.routed
                return 200, said
            if method == "DELETE":
                self.records.pop(app, None)
                self.routed.discard(app)
                return 200, {}
        return 404, {"message": "no such route"}

    def handler(self):
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _do(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size) or b"null") if size else None
                with api.lock:
                    status, out = api.answer(self.command, self.path, body, self.headers.get("Authorization"))
                    api.requests.append((self.command, self.path, body, status))
                data = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_PUT = do_POST = do_DELETE = _do
        return H


@pytest.fixture(scope="module")
def api_server():
    a = ApiV1()
    yield a
    a.httpd.shutdown()


@pytest.fixture
def api(api_server, monkeypatch, tmp_path):
    api_server.reset()
    monkeypatch.setenv(swarm_mod.TAG_ENV, TAG)
    monkeypatch.setattr(swarm_mod, "RUNNER_DIGESTS", write_digests(tmp_path / "t789-runner-digests.json",
                                                                   {PYTHON: {"tag": TAG, "digest": PY_DIGEST}}))
    return api_server


def settings_v1(api, **more):
    return dict({"api": "v1", "server": SERVER, "api_base": api.base, "key_file": "etc/oap-host/provisioner.key",
                 "runners": [{"language": "python", "version": "3.12.3", "image": PYTHON, "code_path": CODE_PATH,
                              "data_path": DATA_PATH}],
                 "unit_master_key_file": MASTER_KEY_FILE, "code_volume": CODE_VOLUME, "relay": RELAY,
                 "health_wait_seconds": 0.3, "health_settle_seconds": 0.06, "dns_wait_seconds": 0.3,
                 "cert_wait_seconds": 0, "poll_seconds": 0.02}, **more)


class V1Server(Server):
    def __init__(self, tmp_path, api, swarm=None, **conf):
        super().__init__(tmp_path, driver="swarm", swarm=settings_v1(api, **(swarm or {})), **conf)
        with open(self.path("etc/oap-host/provisioner.key"), "w", encoding="utf-8") as fh:
            fh.write(CREDENTIAL)
        for rel in ("etc/oap-host/host.json", "etc/oap-host/publishers.json", "etc/oap-host/web.json"):
            if os.path.exists(self.path(rel)):
                os.chmod(self.path(rel), stat.S_IRUSR | stat.S_IRGRP)

    def host(self):
        h = Host(self.root)
        real = h.run

        def run(name, *args):
            if h.swarm is not None and h.swarm.handles(name):
                return real(name, *args)
            return self.run(name, *args)
        h.run = run
        return h


def approved(sealed):
    return host_package.asks(sealed.manifest)


def last(h):
    return h.state["pending"][-1]


def ok(h):
    row = last(h)
    assert row["result"] == "ok", row
    return row


def install(server, version="1.0.0", **keys):
    sealed = server.seal(version, **keys)
    return sealed, server.install(sealed, approved_asks=approved(sealed))


def update(server, version="2.0.0", **keys):
    sealed = server.seal(version, **keys)
    h = server.host()
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-05"))
    return sealed, h


# ---------------------------------------------------------------------------------------------- install, update

def test_an_install_asks_for_the_one_service_in_the_v1_shape_with_its_key_apart(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    ok(h)
    puts = [(p, b) for m, p, b in api.calls("PUT") if p == "/v1/apps/%s" % APP]
    assert len(puts) == 1
    body = puts[0][1]
    assert set(body) == BODY_KEYS | {"healthcheck"}
    assert body["version"] == "1.0.0" and body["replicas"] == 1 and body["cpus"] == 1.0
    assert base64.b64decode(body["api_key_base64"]).decode() == "the-applications-key"
    assert "OAP_API_KEY" not in body["env"]
    assert body["env"]["OAP_RUNNER_CODE"] == "%s/%s/1.0.0" % (CODE_PATH.rstrip("/"), APP)
    assert body["env"]["OAP_RUNNER_DATA"] == DATA_PATH
    assert not [p for _m, p, _b in api.calls() if "/servers/" in p]        # no request names a server
    assert api.apps[APP]["state"] == "running"


def test_the_runner_image_is_sent_by_the_digest_the_build_recorded_with_its_builds_tag(tmp_path, api):
    """The Host sends <repository>:<commit>@sha256:<digest>, the commit its LABLYNXONE_TAG and the
    digest the one baked into its image for exactly that repository and commit."""
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    ok(h)
    sent = [b["image"] for m, p, b in api.calls("PUT") if p == "/v1/apps/%s" % APP]
    assert sent == ["%s:%s@%s" % (PYTHON, TAG, PY_DIGEST)]
    assert BY_DIGEST.match(sent[0]) and "@sha256:" in sent[0]
    name, _, digest = sent[0].partition("@")
    assert name.rsplit(":", 1) == [PYTHON, TAG], "the tag still names the build the Host belongs to"
    assert digest == PY_DIGEST
    assert h.swarm.image_of(APP, "1.0.0") == sent[0]


def test_without_the_builds_tag_the_package_is_refused_before_anything_is_asked(tmp_path, api, monkeypatch):
    monkeypatch.delenv(swarm_mod.TAG_ENV, raising=False)
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    assert last(h)["result"] == "refused" and last(h)["step"] == "runtime", last(h)
    assert api.calls() == []


@pytest.mark.parametrize("held", ["no file", "no entry", "unreadable", "not a digest"])
def test_a_runner_with_no_recorded_digest_is_refused_and_never_sent_by_its_tag(tmp_path, api, monkeypatch, held):
    path = str(tmp_path / "t789-held.json")
    if held == "no entry":
        write_digests(path, {})
    elif held == "unreadable":
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
    elif held == "not a digest":
        write_digests(path, {PYTHON: {"tag": TAG, "digest": "sha256:1234"}})
    monkeypatch.setattr(swarm_mod, "RUNNER_DIGESTS", path)
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] == "refused" and row["step"] == "runtime", row
    assert "no registry digest" in row["reason"] and PYTHON in row["reason"] and "tag alone" in row["reason"], row["reason"]
    assert api.calls() == [], "nothing is asked of the provisioning service"


def test_a_digest_recorded_for_another_build_is_refused(tmp_path, api, monkeypatch):
    other = "a" * 12
    monkeypatch.setattr(swarm_mod, "RUNNER_DIGESTS", write_digests(tmp_path / "t789-other.json",
                                                                   {PYTHON: {"tag": other, "digest": PY_DIGEST}}))
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] == "refused" and row["step"] == "runtime", row
    assert "%s:%s, not of %s:%s" % (PYTHON, other, PYTHON, TAG) in row["reason"], row["reason"]
    assert api.calls() == []


def test_a_moving_tag_is_never_accepted(tmp_path, api):
    pinned = "%s:%s@%s" % (PYTHON, TAG, PY_DIGEST)
    assert swarm_mod.Swarm.named(PYTHON + ":latest") is None
    assert swarm_mod.Swarm.named(PYTHON + ":" + TAG) == pinned
    assert swarm_mod.Swarm.named(PYTHON) == pinned
    assert swarm_mod.Swarm.named(PYTHON + ":" + "b" * 12) is None, "another build's commit has no digest here"
    given = "registry.example.test/other@sha256:" + "5" * 64
    assert swarm_mod.Swarm.named(given) == given, "a runner list that gives a digest is sent unchanged"


CTX = "ctx-" + "c0ffee" * 2 + "abcd"       # a runner's content tag: unchanged across builds


def test_a_runner_digest_under_its_content_tag_is_sent_with_that_tag_for_its_own_build(tmp_path, api, monkeypatch):
    """A runner reused from an earlier build keeps its content tag and digest; the file says which build baked it."""
    monkeypatch.setattr(swarm_mod, "RUNNER_DIGESTS", write_digests(tmp_path / "t789-ctx.json",
                                                                   {PYTHON: {"tag": CTX, "digest": PY_DIGEST, "build": TAG}}))
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    ok(h)
    sent = [b["image"] for m, p, b in api.calls("PUT") if p == "/v1/apps/%s" % APP]
    assert sent == ["%s:%s@%s" % (PYTHON, CTX, PY_DIGEST)] and BY_DIGEST.match(sent[0])
    assert swarm_mod.Swarm.named(PYTHON + ":" + TAG) == sent[0], "the runner list may name the build's commit"


@pytest.mark.parametrize("entry", [{"tag": CTX, "digest": PY_DIGEST, "build": "a" * 12},
                                   {"tag": CTX, "digest": PY_DIGEST},
                                   {"tag": "latest", "digest": PY_DIGEST, "build": TAG},
                                   {"tag": CTX, "digest": PY_DIGEST, "build": "main"}])
def test_a_content_tag_digest_for_another_build_or_no_build_is_refused(tmp_path, api, monkeypatch, entry):
    monkeypatch.setattr(swarm_mod, "RUNNER_DIGESTS", write_digests(tmp_path / "t789-ctx-other.json", {PYTHON: entry}))
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] == "refused" and row["step"] == "runtime", row
    assert api.calls() == [], "nothing is asked of the provisioning service"


def test_an_update_changes_the_one_service_in_place_and_never_stops_or_removes_it(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    _sealed, h = update(server)
    ok(h)
    assert api.apps[APP]["spec"]["version"] == "2.0.0" and api.apps[APP]["state"] == "running"
    assert [p for m, p, _b in api.calls() if m in ("DELETE",) or p.endswith("/stop")] == []
    assert h.swarm.mine["current"][APP] == "2.0.0"


# ------------------------------------------------- task 776, run 20: an update is healthy only once Swarm runs it
def test_an_update_to_a_version_that_never_starts_is_failed_and_the_old_version_runs(tmp_path, api):
    """Swarm keeps the old task running while it tries the new one and undoes the update when the new task exits, so
    /v1 says "running" throughout. The Host must not take that for the new version (run 20: 1.2.2 reported ok)."""
    server = V1Server(tmp_path, api)
    install(server)
    api.never_starts.add("2.0.0")
    _sealed, h = update(server)
    row = last(h)
    assert row["result"] != "ok" and row["action"] in ("update", "rollback"), row
    assert api.apps[APP]["spec"]["version"] == "1.0.0", "the old version's spec is what runs"
    # Going back takes no backup under /v1, so the report says the data is not restored
    assert "1.0.0 runs again and its data is not restored" in row["reason"], row["reason"]


def test_an_update_is_not_healthy_while_swarm_is_still_updating(tmp_path, api):
    server = V1Server(tmp_path, api, swarm={"health_settle_seconds": 0.0})
    install(server)
    api.updating = 3
    _sealed, h = update(server)
    ok(h)
    gets = [p for m, p, b in api.calls("GET") if p == "/v1/apps/%s" % APP]
    assert len(gets) >= 4, "it kept asking until Swarm finished the update: %d reads" % len(gets)


def test_a_new_version_counts_only_once_it_has_run_for_the_settle_time(tmp_path, api):
    server = V1Server(tmp_path, api, swarm={"health_settle_seconds": 0.15})
    install(server)
    _sealed, h = update(server)
    ok(h)
    gets = [p for m, p, b in api.calls("GET") if p == "/v1/apps/%s" % APP]
    assert len(gets) >= 4, "one healthy reading is not enough: %d reads" % len(gets)


def test_runs_version_needs_its_code_mounted_running_and_no_update_undone(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    h = server.host()
    good = api.answer("GET", "/v1/apps/%s" % APP, None, "Bearer " + CREDENTIAL)[1]
    assert h.swarm.runs_version(good, APP, "1.0.0")
    assert not h.swarm.runs_version(good, APP, "2.0.0"), "another version's code is mounted"
    for state, update, tasks in (("not running", "completed", 0), ("running", "rollback_completed", 1),
                                 ("running", "updating", 1), ("running", "rollback_started", 1)):
        seen = json.loads(json.dumps(good))
        seen["state"], seen["details"]["status"] = state, {"update": update, "tasks": {"running": tasks}}
        assert not h.swarm.runs_version(seen, APP, "1.0.0"), (state, update, tasks)
    assert not h.swarm.runs_version({"state": "running"}, APP, "1.0.0"), "no details: nothing shows the version runs"


def test_an_update_does_not_make_an_address_record_that_already_resolves(tmp_path, api, monkeypatch):
    """Run 20: the address went dark for 86 s while an update made the record again."""
    monkeypatch.setattr(Host, "address_of", lambda self, app: "https://%s.example.test" % app)
    server = V1Server(tmp_path, api)
    install(server)
    before = api.record_puts
    _sealed, h = update(server)
    ok(h)
    assert before == 1, "the install made the record"
    assert api.record_puts == before, "the update asked for the record again"


def test_an_open_address_is_not_closed_or_its_record_made_again_when_v1_says_it_does_not_resolve(tmp_path, api, monkeypatch):
    """Seen on a test run: /v1 said the existing record did not resolve at the second ask; the Host made it again and the
    address gave no answer for 300 s. A record that exists is never made again, and an open address stays open."""
    monkeypatch.setattr(Host, "address_of", lambda self, app: "https://%s.example.test" % app)
    server = V1Server(tmp_path, api)
    install(server)
    before = api.record_puts
    api.not_resolving.add(APP)
    _sealed, h = update(server)
    ok(h)
    assert api.record_puts == before == 1, "the update made the record again"


def test_the_host_opens_the_address_only_once_v1_says_it_is_routed_and_the_certificate_had_time(tmp_path, api, monkeypatch):
    """Task 1025: PUT .../dns answers routed: false and holds the front's route; GET .../dns puts it on once Route53 is
    INSYNC. The Host keeps asking GET until routed is true (the record resolving is not enough), then allows the
    certificate cert_wait_seconds before the address opens."""
    monkeypatch.setattr(Host, "address_of", lambda self, app: "https://%s.example.test" % app)
    api.routing = 4         # the route goes on at the fourth GET after the PUT; the record resolves from the first
    waits = []
    real_sleep = swarm_mod.time.sleep
    monkeypatch.setattr(swarm_mod.time, "sleep", lambda s: (waits.append(s), real_sleep(min(s, 0.02))))
    server = V1Server(tmp_path, api, swarm={"cert_wait_seconds": 30})
    install(server)
    ok(server.host())
    gets = [i for i, (m, p, _b, _s) in enumerate(api.requests) if m == "GET" and p.endswith("/dns")]
    assert APP in api.routed and len(gets) >= 4, "the Host stopped asking before the route went on"
    assert 30 in waits, "the Host did not allow the certificate its 30 s once routed"
    assert server.route() is not None, "the address was not opened"


def test_the_host_does_not_wait_for_a_certificate_on_an_api_without_routed(tmp_path, api, monkeypatch):
    """An API before task 1025 says nothing of routed: the route went on with the record, so there is no extra wait."""
    monkeypatch.setattr(Host, "address_of", lambda self, app: "https://%s.example.test" % app)
    waits = []
    real_sleep = swarm_mod.time.sleep
    monkeypatch.setattr(swarm_mod.time, "sleep", lambda s: (waits.append(s), real_sleep(min(s, 0.02))))
    server = V1Server(tmp_path, api, swarm={"cert_wait_seconds": 30})
    install(server)
    ok(server.host())
    assert 30 not in waits


def test_a_name_that_never_routed_fails_and_is_not_asked_for_again_inside_the_retry_window(tmp_path, api, monkeypatch):
    """Task 1025: a name whose try failed is not asked for again for about 15 minutes, because the certificate authority
    may still remember its "no such name" answer. The failed install says why, and so does the next try."""
    monkeypatch.setattr(Host, "address_of", lambda self, app: "https://%s.example.test" % app)
    api.routing = 10 ** 6       # never routed within the Host's (short) dns wait
    server = V1Server(tmp_path, api, swarm={"address_retry_seconds": 900})
    _sealed, _ = install(server)
    h = server.host()
    row = last(h)
    assert row["result"] == "failed" and row["step"] == "open", row
    assert "was not routed" in row["reason"], row["reason"]
    puts = api.record_puts
    api.routing = 1             # the service would route at once now, but the name failed moments ago
    sealed = server.seal("1.0.0")
    h.consider(server.entry(sealed, approved_asks=approved(sealed), requested_at="2026-11-22"))
    row = last(h)
    assert row["result"] == "failed" and "not asked for again" in row["reason"], row
    assert api.record_puts == puts, "the Host asked for the name again inside the retry window"


def test_an_in_place_update_keeps_the_port_the_route_names(tmp_path, api):
    """Seen on a test run: 1.2.0 listened on 18200 and 1.2.1 on 18201, but the front's route kept naming
    oap-app-<app>:18200 until the Host moved it after the health wait, so every read in between was refused (502).
    Under /v1 the one service changes in place, so every version keeps the running version's port."""
    server = V1Server(tmp_path, api)
    install(server)
    before = server.route()["upstream"]
    _sealed, h = update(server)
    ok(h)
    puts = puts_of(api)
    assert [b["version"] for b in puts] == ["1.0.0", "2.0.0"]
    assert puts[0]["env"]["OAP_APP_PORT"] == puts[1]["env"]["OAP_APP_PORT"], "the new version listens where the route points"
    assert server.route()["upstream"] == before, "the route never moves to another port during an in-place update"
    _sealed, h = update(server, "3.0.0")
    ok(h)
    assert {b["env"]["OAP_APP_PORT"] for b in puts_of(api)} == {puts[0]["env"]["OAP_APP_PORT"]}


def test_the_route_names_the_applications_one_service(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    route = server.route()
    assert route["upstream"].startswith("oap-app-%s:" % APP), route


def test_an_update_takes_no_backup_and_says_so(tmp_path, api, capsys):
    server = V1Server(tmp_path, api)
    install(server)
    update(server)
    assert "no backup was taken" in capsys.readouterr().out
    assert not [p for _m, p, _b in api.calls() if "backup" in p or "restore" in p]


# -------------------------------------------------------------------------- every PUT carries the app's health check
def puts_of(api):
    return [b for m, p, b in api.calls("PUT") if p == "/v1/apps/%s" % APP]


def run_probe(test, port):
    """Runs the health check's command as Swarm would, in exec form, against a local server on the port."""
    import subprocess
    import sys
    assert test[0] == "CMD"
    argv = list(test[1:])
    if argv[0] == "python3":
        argv[0] = sys.executable
    return subprocess.run(argv, capture_output=True, timeout=20).returncode


def test_every_put_carries_the_apps_health_check_on_its_port_and_route(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    update(server)
    puts = puts_of(api)
    assert [b["version"] for b in puts] == ["1.0.0", "2.0.0"]
    for body in puts:
        env, check = body["env"], body["healthcheck"]
        assert set(check) == HEALTHCHECK_KEYS, check
        assert (check["interval_s"], check["timeout_s"], check["retries"], check["start_period_s"]) == (10, 5, 3, 30)
        assert check["test"][:3] == ["CMD", "python3", "-c"], "exec form, with the Python runner's own interpreter"
        url = "http://127.0.0.1:%s%s" % (env["OAP_APP_PORT"], env.get("OAP_APP_HEALTH") or "/healthz")
        assert repr(url) in check["test"][3], (url, check["test"])


@pytest.mark.parametrize("answer,code", [(200, 0), (204, 0), (500, 1), (404, 1), (None, 1)])
def test_the_python_probe_passes_only_on_a_2xx_from_the_route(tmp_path, api, answer, code):
    import socket
    probe = swarm_mod.HEALTH_PROBES["python"]
    if answer is None:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()           # nothing listens there
        assert run_probe(probe("http://127.0.0.1:%d/healthz" % port), port) == code
        return
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):
            seen.append(self.path)
            self.send_response(answer)
            self.send_header("Content-Length", "0")
            self.end_headers()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        assert run_probe(probe("http://127.0.0.1:%d/api/healthz" % port), port) == code
        assert seen == ["/api/healthz"], "it asks the app's own route"
    finally:
        httpd.shutdown()


def test_the_node_probe_uses_nodes_own_fetch_and_quotes_the_route():
    test = swarm_mod.HEALTH_PROBES["node"]("http://127.0.0.1:8000/api/he'al\"thz")
    assert test[:3] == ["CMD", "node", "-e"]
    assert json.dumps("http://127.0.0.1:8000/api/he'al\"thz") in test[3] and "fetch(" in test[3]
    assert "process.exit(r.ok ? 0 : 1)" in test[3] and "() => process.exit(1)" in test[3]
    import shutil
    import subprocess
    node = shutil.which("node")
    if node:        # where Node.js is here, the script at least parses and fails on a port nothing listens on
        assert subprocess.run([node, "-e", test[3].replace("8080", "1")], capture_output=True, timeout=20).returncode == 1


def test_a_runner_language_with_no_probe_sends_no_health_check(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    h = server.host()
    name = h.instance(APP, "1.0.0")
    h.swarm.mine["images"][name] = dict(h.swarm.mine["images"][name], language="cobol")
    assert h.swarm.healthcheck_v1(APP, "1.0.0", {"OAP_APP_PORT": "8080"}) is None
    h.swarm.mine["images"][name]["language"] = "python"
    assert h.swarm.healthcheck_v1(APP, "1.0.0", {}) is None, "no port, no check"


def test_a_create_is_not_followed_by_a_second_put(tmp_path, api):
    """lablynxone-api applies the health check at the create too, so the install's one PUT carries it and
    no second PUT follows to attach it (the same body twice makes /v1 make the key's secret again)."""
    server = V1Server(tmp_path, api)
    install(server)
    assert [b["version"] for b in puts_of(api)] == ["1.0.0"]
    assert puts_of(api)[0]["healthcheck"]["test"][:2] == ["CMD", "python3"], "the create carries the health check"


def test_a_version_swarm_undid_is_failed_at_once_and_the_old_one_is_not_put_again(tmp_path, api, capsys):
    """With the health check, Swarm undoes the update and the old task never stopped. The Host fails the update
    as soon as /v1 shows that, not after its whole health wait, and does not PUT the old body again (which /v1 cannot
    take: the old key's secret exists)."""
    server = V1Server(tmp_path, api, swarm={"health_wait_seconds": 30})
    install(server)
    api.never_starts.add("2.0.0")
    import time as _t
    began = _t.monotonic()
    _sealed, h = update(server)
    took = _t.monotonic() - began
    row = last(h)
    assert row["result"] != "ok", row
    assert took < 15, "it waited out the health wait (%.1f s) though Swarm had undone the update" % took
    assert [b["version"] for b in puts_of(api)] == ["1.0.0", "2.0.0"], "the old version was PUT again"
    assert api.apps[APP]["spec"]["version"] == "1.0.0" and api.apps[APP]["state"] == "running"
    out = capsys.readouterr().out
    assert "Swarm undid the update itself and 1.0.0 kept serving" in out, out
    # Going back restores no data under /v1, and the report says so
    assert "1.0.0 runs again and its data is not restored" in row["reason"], row["reason"]
    h2 = server.host()
    assert h2.swarm.mine["current"][APP] == "1.0.0" and APP not in h2.swarm.mine["replaced"]


def test_an_earlier_rollback_state_is_not_read_as_this_updates(tmp_path, api):
    """After a rollback, /v1 may still say rollback_completed when the next version's PUT lands; the spec is then the
    new version's, so the new version is not taken for undone."""
    server = V1Server(tmp_path, api)
    install(server)
    h = server.host()
    seen = api.answer("GET", "/v1/apps/%s" % APP, None, "Bearer " + CREDENTIAL)[1]
    seen["details"]["status"]["update"] = "rollback_completed"
    assert not h.swarm.undone(seen, APP, "1.0.0"), "the spec is this version's"
    assert h.swarm.undone(seen, APP, "2.0.0"), "the spec is not 2.0.0's"


# ---------------------------------------------------------------------------------------------- what /v1 cannot do

def test_a_package_with_units_is_refused_and_nothing_is_asked(tmp_path, api):
    server = V1Server(tmp_path, api)
    sealed = server.seal("1.0.0", files=FILES, units=KINDS)
    h = server.install(sealed, approved_asks=approved(sealed))
    assert last(h)["result"] == "refused", last(h)
    assert "makes no units yet" in json.dumps(last(h))
    assert api.calls() == []


def test_the_relay_knows_the_caller_by_its_token_alone(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    entry = h.caller_entry(APP)
    assert entry == {}, entry          # no network of its own to name: the token alone, for now


# ---------------------------------------------------------------------------------------------- stop and removal

def test_stopping_an_older_version_leaves_the_running_one_alone(tmp_path, api):
    server = V1Server(tmp_path, api)
    install(server)
    _sealed, h = update(server)
    h.swarm.run("service", "stop", "oap-app@%s--1.0.0.service" % APP)
    assert api.apps[APP]["state"] == "running"
    h.swarm.run("service", "stop", "oap-app@%s--2.0.0.service" % APP)
    assert api.apps[APP]["state"] == "stopped"


def test_removing_the_current_version_removes_the_service(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    h.swarm.forget(APP, "1.0.0")
    assert APP not in api.apps and APP not in h.swarm.mine["current"]
    assert ("DELETE", "/v1/apps/%s" % APP) in [(m, p) for m, p, _b in api.calls()]


def test_a_stop_that_cannot_reach_limstudio_waits_and_is_retried(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    h.swarm._client.base = "http://127.0.0.1:9"          # away
    out = h.swarm.run("service", "stop", "oap-app@%s--1.0.0.service" % APP)
    assert out.returncode != 0 and h.swarm.waiting() == [{"do": "v1_stop", "app": APP, "version": "1.0.0"}]
    h.swarm._client.base = api.base
    h.swarm.retry_waiting()
    assert h.swarm.waiting() == [] and api.apps[APP]["state"] == "stopped"


# ---------------------------------------------------------------------------------------------- task 776: a job that waits

WEB = {"apps_domain": "example.test", "host_prefix": "site-"}


def a_pass(server, entry):
    """One pass of the Host as serve() makes it: a fresh Host from disk, the work in flight, then the record's row."""
    h = server.host()
    h.keys[APP] = "the-applications-key"
    h.resume()
    h.consider(entry)
    return h


def test_an_install_that_waited_at_open_resumes_without_asking_for_its_service_again_and_reports(tmp_path, api):
    """lablynxone-test, 2026-11-06: the service was made and its record put, then the provisioning service was away at the
    open step. Every later pass started the job again and asked /v1 for the same service with the same key, which /v1
    cannot make twice (the key's secret exists) and answers as away, so the install never reported."""
    server = V1Server(tmp_path, api, web=WEB)
    api.secret_clash = True
    api.away = {("GET", "dns")}
    sealed = server.seal("1.0.0")
    entry = server.entry(sealed, approved_asks=approved(sealed))
    h = server.install(sealed, approved_asks=approved(sealed))
    assert h.state["pending"] == [] and h.state["job"]["procedure"] == "install"
    assert api.apps[APP]["state"] == "running" and APP in api.records
    api.away = set()
    h = a_pass(server, entry)
    row = ok(h)
    assert row["action"] == "install" and row["step"] == "open"
    assert len([p for m, p, _b in api.calls("PUT") if p == "/v1/apps/%s" % APP]) == 1      # asked once, never again
    assert not [r for r in api.requests if r[3] >= 500 and not r[1].endswith("/dns")]


def test_a_changed_body_for_the_running_version_is_still_sent(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    h.swarm.mine["bodies"][APP] = "another"
    assert h.swarm.run("service", "start", "oap-app@%s--1.0.0.service" % APP).returncode == 0
    assert len([p for m, p, _b in api.calls("PUT") if p == "/v1/apps/%s" % APP]) == 2


def test_an_install_never_waits_for_ever_once_its_service_was_asked_for(tmp_path, api):
    server = V1Server(tmp_path, api, web=WEB, job_wait_seconds=3600)
    api.away = {("GET", "dns")}
    sealed = server.seal("1.0.0")
    entry = server.entry(sealed, approved_asks=approved(sealed))
    h = server.install(sealed, approved_asks=approved(sealed))
    assert h.state["pending"] == []
    h = a_pass(server, entry)                   # still within the wait: no report, and the wait counts from the first
    assert h.state["pending"] == []
    h.state["job"]["away_since"] -= 4000
    h.save()
    h = a_pass(server, entry)
    row = last(h)
    assert (row["action"], row["result"], row["step"]) == ("install", "failed", "open"), row
    assert "did not answer for 3600 seconds" in row["reason"]
    assert APP not in api.apps and h.state["job"] is None and APP not in h.state["apps"]


def test_a_refusal_from_the_provisioning_service_at_open_is_reported_not_lost(tmp_path, api):
    server = V1Server(tmp_path, api, web=WEB)
    api.refuse = {("PUT", "dns")}
    _sealed, h = install(server)
    row = last(h)
    assert (row["result"], row["step"]) == ("failed", "open"), row
    assert "refused" in row["reason"] and APP not in api.apps


# ---------------------------------------------------------------------------------------------- task 776: removal

def test_removing_an_install_that_never_finished_removes_its_service(tmp_path, api):
    """lablynxone-test, 2026-11-06: the removal reported ok while /v1 still ran the service, because the Host's record
    showed no finished install and so nothing was stopped or removed."""
    server = V1Server(tmp_path, api, web=WEB)
    api.away = {("GET", "dns")}
    sealed = server.seal("1.0.0")
    h = server.install(sealed, approved_asks=approved(sealed))
    assert h.state["pending"] == [] and APP not in h.state["apps"] and api.apps[APP]["state"] == "running"
    api.away = set()
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-06"))
    row = ok(h)
    assert row["action"] == "remove"
    assert APP not in api.apps and APP not in api.records
    assert not [n for n in h.state["ports"] if n.startswith(APP + "--")]
    assert APP not in h.swarm.mine["current"]


def test_a_removal_asks_v1_and_removes_a_service_the_hosts_own_state_knows_nothing_of(tmp_path, api):
    server = V1Server(tmp_path, api, web=WEB)
    sealed = server.seal("1.0.0")
    api.apps[APP] = {"spec": {"version": "1.0.0"}, "state": "running"}       # left by an earlier Host, or by a lost state
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-06"))
    assert ok(h)["action"] == "remove"
    assert APP not in api.apps
    assert ("DELETE", "/v1/apps/%s" % APP) in [(m, p) for m, p, _b in api.calls()]


def test_a_removal_that_cannot_reach_v1_waits_and_removes_the_service_later(tmp_path, api):
    server = V1Server(tmp_path, api, web=WEB)
    sealed = server.seal("1.0.0")
    api.apps[APP] = {"spec": {"version": "1.0.0"}, "state": "running"}
    api.away = {("GET", ""), ("DELETE", "")}
    h = server.host()
    h.consider(server.entry(sealed, action="remove", requested_at="2026-11-06"))
    assert ok(h)["action"] == "remove"
    assert {"do": "v1_remove", "app": APP, "version": None} in h.swarm.waiting()
    api.away = set()
    h = server.host()
    h.swarm.retry_waiting()
    assert APP not in api.apps and h.swarm.waiting() == []


# ------------------------------------- Healthy only when the application answers its own health route
def test_a_crash_looping_version_is_not_healthy_though_the_service_says_running(tmp_path, api, monkeypatch):
    """lablynx-one 2.99.0 on lablynxone-test exited about every 10 s while /v1 said "running", and the Host reported it
    installed and running (report 106). Its task never passes the health check, so none runs: the install fails."""
    said, states, real, view = [], [], swarm_mod.Swarm.do_health, prov_v1_view()
    monkeypatch.setattr(swarm_mod.Swarm, "do_health", lambda self, *a: said.append(real(self, *a)) or said[-1])
    monkeypatch.setattr(prov.ClientV1, "view", lambda self, app: states.append(view(self, app)) or states[-1])
    server = V1Server(tmp_path, api)
    api.crash_loops.add("1.0.0")
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] == "failed" and row["step"] == "health", row
    assert states and all(s.get("state") == "running" for s in states), "the service said running all along"
    assert said and said[-1].returncode == 1 and "0 of its tasks running" in said[-1].stderr, said


def prov_v1_view():
    return prov.ClientV1.view


def test_a_healthy_version_is_accepted_with_the_check_of_its_own_route_shown(tmp_path, api):
    server = V1Server(tmp_path, api)
    _sealed, h = install(server)
    ok(h)
    seen = api.answer("GET", "/v1/apps/%s" % APP, None, "Bearer " + CREDENTIAL)[1]
    env = puts_of(api)[0]["env"]
    url = "http://127.0.0.1:%s%s" % (env["OAP_APP_PORT"], env.get("OAP_APP_HEALTH") or "/healthz")
    assert repr(url) in seen["details"]["healthcheck"]["Test"][3]
    assert h.swarm.runs_version(seen, APP, "1.0.0")
    assert h.swarm.do_health(APP, "1.0.0").returncode == 0


def test_running_without_the_apps_own_health_check_is_not_healthy(tmp_path, api):
    """A task Swarm runs with no health check, or with another one, says nothing about the application's route."""
    server = V1Server(tmp_path, api)
    install(server)
    h = server.host()
    good = api.answer("GET", "/v1/apps/%s" % APP, None, "Bearer " + CREDENTIAL)[1]
    assert h.swarm.runs_version(good, APP, "1.0.0")
    for change in (lambda d: d.pop("healthcheck"),
                   lambda d: d["healthcheck"].update(Test=["CMD", "true"]),
                   lambda d: d["healthcheck"].update(Test=d["healthcheck"]["Test"][:3] + ["x"])):
        seen = json.loads(json.dumps(good))
        change(seen["details"])
        assert not h.swarm.runs_version(seen, APP, "1.0.0"), seen["details"].get("healthcheck")
    seen = json.loads(json.dumps(good))
    seen["details"]["status"]["tasks"]["running"] = 0
    assert seen["state"] == "running" and not h.swarm.runs_version(seen, APP, "1.0.0"), \
        "the service's state is never read for a task's"


def test_a_version_with_no_health_check_to_send_fails_at_health(tmp_path, api, monkeypatch):
    """Without a check Swarm counts a task running the moment it starts, and a crash-looping one shows running between
    its exits: the Host refuses to call that healthy."""
    monkeypatch.setattr(swarm_mod.Swarm, "healthcheck_v1", lambda self, app, version, env: None)
    server = V1Server(tmp_path, api)
    api.crash_loops.add("1.0.0")
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] == "failed" and row["step"] == "health", row
    said = h.swarm.do_health(APP, "1.0.0")
    assert said.returncode == 1 and "no health check" in said.stderr, said.stderr


def test_a_task_restarted_during_the_settle_time_starts_it_again(tmp_path, api, monkeypatch):
    """A task that passes its check and then ends, again and again, never counts: every restart starts the settle time
    again, so it never runs the whole of it."""
    server = V1Server(tmp_path, api, swarm={"health_settle_seconds": 0.1, "health_wait_seconds": 0.5})
    install(server)
    h = server.host()
    good = api.answer("GET", "/v1/apps/%s" % APP, None, "Bearer " + CREDENTIAL)[1]
    made = {"n": 1}

    def view(app):
        made["n"] += 1
        seen = json.loads(json.dumps(good))
        seen["details"]["status"]["tasks"]["total"] = made["n"]
        return seen
    monkeypatch.setattr(h.swarm.client, "view", view)
    assert h.swarm.do_health(APP, "1.0.0").returncode == 1
    monkeypatch.setattr(h.swarm.client, "view", lambda app: good)
    assert h.swarm.do_health(APP, "1.0.0").returncode == 0


# --------------------------------------------- The application the stack serves on its own site
SITE = "https://acme-teams.lablynx.example"


def test_the_stacks_site_app_is_given_the_site_and_the_platform_on_it_and_no_record(tmp_path, api, monkeypatch):
    monkeypatch.setenv("LABLYNXONE_SITE_APP", APP)
    monkeypatch.setenv("LABLYNXONE_SITE_ADDRESS", SITE)
    server = V1Server(tmp_path, api, web=WEB)
    _sealed, h = install(server)
    ok(h)
    env = puts_of(api)[0]["env"]
    assert env["OAP_APP_ADDRESS"] == SITE and env["OAP_PUBLIC_BASE"] == SITE + "/oap", env
    # Told to read only __Host-oap_session, so a planted plain cookie is never a session there
    assert env.get("OAP_SESSION_COOKIE_HOST_PREFIX") == "1", env
    assert api.record_puts == 0 and not [p for _m, p, _b in api.calls() if p.endswith("/dns")], \
        "no address record is asked for the stack's own site"


def test_another_app_keeps_its_own_address_and_the_platforms_public_base(tmp_path, api, monkeypatch):
    monkeypatch.setenv("LABLYNXONE_SITE_APP", "lablynx-one")
    monkeypatch.setenv("LABLYNXONE_SITE_ADDRESS", SITE)
    server = V1Server(tmp_path, api, web=WEB)
    _sealed, h = install(server)
    ok(h)
    env = puts_of(api)[0]["env"]
    assert env["OAP_APP_ADDRESS"] == "https://site-%s.example.test" % APP, env
    assert env["OAP_PUBLIC_BASE"] == h.public_base() and not env["OAP_PUBLIC_BASE"].startswith(SITE), env
    assert "OAP_SESSION_COOKIE_HOST_PREFIX" not in env, env
    assert api.record_puts == 1


# --------------------------------------------- Every arrangement that needs __Host-
# The Platform refuses to start without OAP_SESSION_COOKIE_HOST_PREFIX on a stack's own site and wherever its web settings
# have shared_site or own_host_application (oap/oap/settings.py _site_rules, _cookie_rules). In each, every application the
# Host places there is told so, and reads only __Host-oap_session; in a plain arrangement it is told nothing.
PREFIX_ARRANGEMENTS = ("stack_site", "shared_site", "own_host_application", "plain")


def env_in(arrangement, tmp_path, api, monkeypatch):
    """What the Host gives the application it places in one arrangement."""
    web = dict(WEB)
    if arrangement == "stack_site":
        monkeypatch.setenv("LABLYNXONE_SITE_APP", APP)
        monkeypatch.setenv("LABLYNXONE_SITE_ADDRESS", SITE)
    server = V1Server(tmp_path, api, web=web)
    if arrangement == "shared_site":
        web.update(shared_site=True, own_publishers=[server.key_id])
    elif arrangement == "own_host_application":     # named for another application: the Platform's cookie is __Host- for all
        web.update(own_host_application={"app": "another-app", "server_path": "/app-api/", "platform_port": 8711},
                   own_publishers=[server.key_id], platform_host="platform.example.test")
    os.chmod(server.path("etc/oap-host/web.json"), stat.S_IRUSR | stat.S_IWUSR)     # the seal's key id is known only now
    with open(server.path("etc/oap-host/web.json"), "w", encoding="utf-8") as fh:
        json.dump(web, fh)
    os.chmod(server.path("etc/oap-host/web.json"), stat.S_IRUSR | stat.S_IRGRP)
    _sealed, h = install(server)
    ok(h)
    return puts_of(api)[0]["env"]


def told_prefix(arrangement, env):
    """The property: told to read only __Host-oap_session exactly where the Platform requires that name."""
    return env.get("OAP_SESSION_COOKIE_HOST_PREFIX") == ("1" if arrangement != "plain" else None)


@pytest.mark.parametrize("arrangement", PREFIX_ARRANGEMENTS)
def test_the_host_prefix_setting_is_given_exactly_where_the_platform_requires_it(tmp_path, api, monkeypatch, arrangement):
    env = env_in(arrangement, tmp_path, api, monkeypatch)
    assert told_prefix(arrangement, env), (arrangement, env)


@pytest.mark.parametrize("arrangement", PREFIX_ARRANGEMENTS)
def test_a_planted_fault_in_each_arrangement_is_caught(tmp_path, api, monkeypatch, arrangement):
    """The planted fault: a Host that forgets this one arrangement (or, for the plain one, gives the setting everywhere).
    The property above must then fail, or it proves nothing about that arrangement."""
    real = Host.cookie_prefix_reason

    def faulty(self, app):
        if arrangement == "plain":
            return "everywhere"
        got = real(self, app)
        return None if got == arrangement else got
    monkeypatch.setattr(Host, "cookie_prefix_reason", faulty)
    env = env_in(arrangement, tmp_path, api, monkeypatch)
    assert not told_prefix(arrangement, env), (arrangement, env)


@pytest.mark.parametrize("app,address", [(APP, ""), ("", SITE), (APP, "http://acme-teams.lablynx.example"),
                                         (APP, SITE + "/one"), ("Not An App", SITE)])
def test_a_half_or_malformed_stack_site_is_refused_not_ignored(tmp_path, api, monkeypatch, app, address):
    monkeypatch.setenv("LABLYNXONE_SITE_APP", app)
    monkeypatch.setenv("LABLYNXONE_SITE_ADDRESS", address)
    server = V1Server(tmp_path, api, web=WEB)
    _sealed, h = install(server)
    row = last(h)
    assert row["result"] != "ok" and "LABLYNXONE_SITE_ADDRESS" in row["reason"], row
    assert not puts_of(api), "nothing was started with another site"
