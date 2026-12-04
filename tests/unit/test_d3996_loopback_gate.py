# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""D.3996: the loopback gate on /healthz, /readyz and /metrics uses the connection's real socket peer, never a forwarded
address. The API runs under uvicorn's proxy-header handling, which (trusting every sender) rewrites the client to whatever
X-Forwarded-For names; another container on the stack's network could then send "X-Forwarded-For: 127.0.0.1" and pass
for this machine. Each test plants that forgery through uvicorn's own middleware, trusting everyone as the stack does,
and proves it is refused. And /metrics' monitoring token (OAP_METRICS_TOKEN_FILE): Bearer, constant-time, a missing,
empty or unreadable file refuses every token, no setting leaves /metrics as it was.

Every planted file and setting is removed at the end of its test (monkeypatch, tmp_path)."""
import os

import pytest
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from oap import main as main_mod

GATED = ("/healthz", "/readyz", "/metrics")
CONTAINER = ("10.0.1.7", 41000)           # another service on the stack's network
LOOPBACK = ("127.0.0.1", 41001)


def _as(client, peer, trusted="*"):
    """A client of the same running app, connecting from `peer`, through uvicorn's proxy-header middleware trusting
    `trusted` (the stack's --forwarded-allow-ips "*"). No lifespan: the fixture's app is already started."""
    return TestClient(ProxyHeadersMiddleware(client.app, trusted_hosts=trusted), client=peer, raise_server_exceptions=False)


@pytest.fixture
def seen(client, monkeypatch):
    """The client address the application itself sees, so a test proves the forgery really reached it."""
    got = []
    real = main_mod.is_local

    def spy(request):
        got.append(request.client.host if request.client else None)
        return real(request)
    monkeypatch.setattr(main_mod, "is_local", spy)
    return got


@pytest.mark.parametrize("path", GATED)
def test_a_forged_x_forwarded_for_naming_the_loopback_is_refused(client, seen, path):
    r = _as(client, CONTAINER).get(path, headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 404, r.text
    assert seen and seen[-1] == "127.0.0.1", "the forgery reached the app as the loopback (what the old gate believed)"


@pytest.mark.parametrize("path", GATED)
@pytest.mark.parametrize("forged", ["::1", "localhost", "testclient", "127.0.0.1, 127.0.0.1", "8.8.8.8, 127.0.0.1"])
def test_every_spelling_of_the_loopback_in_x_forwarded_for_is_refused(client, path, forged):
    assert _as(client, CONTAINER).get(path, headers={"X-Forwarded-For": forged}).status_code == 404


@pytest.mark.parametrize("path", GATED)
@pytest.mark.parametrize("header", [("Forwarded", "for=127.0.0.1"), ("X-Real-IP", "127.0.0.1"),
                                    ("X-Forwarded-Host", "localhost"), ("Via", "1.1 front")])
def test_any_forwarding_header_means_not_this_machine(client, path, header):
    # Even from the loopback itself: a request that came through a proxy is not a caller on this machine.
    assert _as(client, LOOPBACK).get(path, headers=dict([header])).status_code == 404


@pytest.mark.parametrize("path", GATED)
def test_a_proxy_on_the_loopback_forwarding_an_outside_caller_is_refused(client, path):
    # A web server on this machine in front (peer 127.0.0.1) that adds X-Forwarded-For for its caller.
    assert _as(client, LOOPBACK, trusted="127.0.0.1").get(path, headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 404
    assert _as(client, LOOPBACK, trusted="127.0.0.1").get(path, headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404


@pytest.mark.parametrize("path", GATED)
def test_a_container_without_any_header_is_refused(client, path):
    assert _as(client, CONTAINER).get(path).status_code == 404


def test_the_real_loopback_still_gets_its_answers(client):
    c = _as(client, LOOPBACK)
    assert c.get("/healthz").status_code == 200
    assert c.get("/readyz").status_code in (200, 503)          # 503 only names a check; the gate let it through
    assert c.get("/metrics").status_code == 200
    assert _as(client, ("::1", 41002)).get("/healthz").status_code == 200


def test_x_forwarded_proto_alone_does_not_close_the_loopback(client):
    # Proto changes the scheme, never the client; a local monitor behind nothing that sends it is still local.
    assert _as(client, LOOPBACK).get("/healthz", headers={"X-Forwarded-Proto": "https"}).status_code == 200


# -- /metrics' monitoring token -----------------------------------------------------------------------------------------

@pytest.fixture
def token_file(cfg, tmp_path, monkeypatch):
    path = tmp_path / "metrics.token"
    path.write_text("s3cret-monitor-token\n", encoding="utf-8")
    monkeypatch.setattr(cfg, "metrics_token_file", str(path))
    return path


def test_the_right_bearer_token_opens_metrics_from_another_container(client, token_file):
    r = _as(client, CONTAINER).get("/metrics", headers={"Authorization": "Bearer s3cret-monitor-token"})
    assert r.status_code == 200 and "oap_requests_total" in r.text
    # And through the front with a forwarded address: the token, not the address, is what opens it.
    r = _as(client, CONTAINER).get("/metrics", headers={"Authorization": "bearer s3cret-monitor-token",
                                                          "X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 200


@pytest.mark.parametrize("auth", ["Bearer wrong", "Bearer s3cret-monitor-token-x", "Bearer s3cret-monitor-toke",
                                  "Basic s3cret-monitor-token", "s3cret-monitor-token", "Bearer ", ""])
def test_a_wrong_or_malformed_token_is_refused(client, token_file, auth):
    assert _as(client, CONTAINER).get("/metrics", headers={"Authorization": auth}).status_code == 404


def test_the_token_opens_only_metrics(client, token_file):
    for path in ("/healthz", "/readyz"):
        assert _as(client, CONTAINER).get(path, headers={"Authorization": "Bearer s3cret-monitor-token"}).status_code == 404


def test_an_empty_token_file_refuses_every_token(client, token_file):
    token_file.write_text("  \n", encoding="utf-8")
    for auth in ("Bearer ", "Bearer  ", "Bearer x"):
        assert _as(client, CONTAINER).get("/metrics", headers={"Authorization": auth}).status_code == 404


def test_a_missing_or_unreadable_token_file_refuses_every_token(client, token_file, cfg, monkeypatch):
    os.chmod(token_file, 0)
    try:
        if os.access(token_file, os.R_OK):
            pytest.skip("running as a user who reads every file")
        h = {"Authorization": "Bearer s3cret-monitor-token"}
        assert _as(client, CONTAINER).get("/metrics", headers=h).status_code == 404
    finally:
        os.chmod(token_file, 0o600)
    monkeypatch.setattr(cfg, "metrics_token_file", str(token_file) + ".gone")
    assert _as(client, CONTAINER).get("/metrics", headers={"Authorization": "Bearer s3cret-monitor-token"}).status_code == 404


def test_without_the_setting_a_bearer_token_does_nothing(client, cfg, monkeypatch):
    monkeypatch.setattr(cfg, "metrics_token_file", "")
    assert _as(client, CONTAINER).get("/metrics", headers={"Authorization": "Bearer anything"}).status_code == 404
    assert _as(client, LOOPBACK).get("/metrics").status_code == 200


def test_the_token_is_compared_in_constant_time(monkeypatch, tmp_path):
    calls = []
    real = main_mod.hmac.compare_digest
    monkeypatch.setattr(main_mod.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    f = tmp_path / "t"
    f.write_text("abc", encoding="utf-8")

    class R:
        headers = {"authorization": "Bearer abc"}
    assert main_mod.metrics_token_ok(R, str(f)) is True
    assert calls == [1]


def test_the_setting_is_read_from_the_settings_file(tmp_path):
    from oap import settings as settings_mod
    env = tmp_path / "oap.env"
    env.write_text("OAP_METRICS_TOKEN_FILE=/run/secrets/metrics_token\n", encoding="utf-8")
    assert settings_mod.load(str(env)).metrics_token_file == "/run/secrets/metrics_token"


# -- OAP_TRUSTED_PROXIES: a forwarded address only from the front (oap/proxies.py) -------------------------------------

from oap import proxies  # noqa: E402

FRONT = ("10.0.1.7", 42000)
OTHER = ("10.0.2.9", 42001)


@pytest.fixture
def front_trusted(client, monkeypatch):
    """The running app's own TrustedProxies, told the front is 10.0.1.7 (reverted after the test)."""
    mw = [m for m in client.app.user_middleware if m.cls is proxies.TrustedProxies][0]
    trusted = mw.kwargs["trusted"]
    monkeypatch.setattr(trusted, "networks", [proxies.ipaddress.ip_network("10.0.1.7/32")])
    return trusted


def _plain(client, peer):
    return TestClient(client.app, client=peer, raise_server_exceptions=False)


def test_with_no_setting_no_forwarded_address_is_believed(client, seen):
    _plain(client, OTHER).get("/healthz", headers={"X-Forwarded-For": "127.0.0.1"})
    assert seen[-1] == "10.0.2.9"


def test_the_front_names_the_end_user(client, seen, front_trusted):
    r = _plain(client, FRONT).get("/healthz", headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 404                     # forwarded, so not this machine
    assert seen[-1] == "203.0.113.9"                # and the address the audit and rate limits see is the end user's


def test_a_chain_through_the_front_takes_the_address_the_front_added(client, seen, front_trusted):
    _plain(client, FRONT).get("/healthz", headers={"X-Forwarded-For": "127.0.0.1, 198.51.100.7"})
    assert seen[-1] == "198.51.100.7"


def test_any_other_sender_cannot_name_an_address(client, seen, front_trusted):
    r = _plain(client, OTHER).get("/healthz", headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 404 and seen[-1] == "10.0.2.9"


def test_the_front_naming_the_loopback_does_not_open_the_gate(client, seen, front_trusted):
    for path in GATED:
        assert _plain(client, FRONT).get(path, headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404


def test_the_loopback_still_answers_with_the_setting_on(client, front_trusted):
    assert _plain(client, LOOPBACK).get("/healthz").status_code == 200


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_a_name_is_looked_up_and_a_moved_front_is_found_again():
    clock, answers, asked = _Clock(), {"tasks.s_front": {"10.0.1.7"}}, []

    def resolve(name):
        asked.append(name)
        if name not in answers:
            raise OSError("no such name")
        return {proxies.ipaddress.ip_address(a) for a in answers[name]}
    t = proxies.Trusted("tasks.s_front, tasks.nothing", resolve=resolve, clock=clock)
    assert t.has("10.0.1.7") and not t.has("10.0.1.8")
    answers["tasks.s_front"] = {"10.0.1.8"}          # the front restarted on a new address
    clock.t += proxies.RETRY_S + 0.1
    assert t.has("10.0.1.8") and not t.has("10.0.1.7")
    n = len(asked)
    assert not t.has("10.9.9.9") and len(asked) == n, "an unknown peer does not look the name up again at once"


def test_a_name_that_does_not_resolve_trusts_nothing():
    def resolve(name):
        raise OSError("no such name")
    t = proxies.Trusted("tasks.gone", resolve=resolve)
    assert not t.has("10.0.1.7") and not t.has("127.0.0.1")


@pytest.mark.parametrize("xff,want", [("203.0.113.9", "203.0.113.9"), ("1.1.1.1, 203.0.113.9", "203.0.113.9"),
                                      ("203.0.113.9, 10.0.1.7", "203.0.113.9"), ("10.0.1.7", None), ("junk", None),
                                      ("", None)])
def test_the_rightmost_untrusted_address_is_the_client(xff, want):
    assert proxies.client_from(xff, proxies.Trusted("10.0.1.0/24")) == want


def test_the_setting_is_read_from_the_settings_file_too(tmp_path):
    from oap import settings as settings_mod
    env = tmp_path / "oap.env"
    env.write_text("OAP_TRUSTED_PROXIES=tasks.lablynxone_front\n", encoding="utf-8")
    assert settings_mod.load(str(env)).trusted_proxies == "tasks.lablynxone_front"


def test_the_image_never_believes_every_sender():
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "build", "api", "Dockerfile"), encoding="utf-8") as fh:
        cmd = [line for line in fh if line.startswith("CMD")][0]
    assert "--no-proxy-headers" in cmd and "--forwarded-allow-ips" not in cmd
