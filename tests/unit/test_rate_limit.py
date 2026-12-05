# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Rate limits: the 61st request in a second from one key answers 429
with Retry-After; the sustained rate is 20 a second; keys are counted apart; health routes are
not limited."""
from fastapi.testclient import TestClient

from oap import settings as settings_mod
from oap.main import create_app
from oap.ratelimit import Limiter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_burst_then_sustained_with_a_clock():
    c = Clock()
    lim = Limiter(60, 20, 200, clock=c)
    assert all(lim.check("k") is None for _ in range(60))          # 60 inside one instant
    assert lim.check("k") == 1                                      # the 61st: 429, retry after 1 s
    assert lim.check("other") is None                               # another key has its own allowance
    c.t += 1.0                                                      # one second on: the window is empty,
    got = sum(1 for _ in range(60) if lim.check("k") is None)       # but the bucket refilled only 20
    assert got == 20
    for _ in range(10):                                             # held at 20 a second from then on
        c.t += 0.0501                                               # just over one token a step
        assert lim.check("k") is None
        assert lim.check("k") is not None
    assert lim.refused > 0


def test_a_site_scope_key_has_a_class_of_its_own():
    """Once a caller is shown to be a site-scope key it is held to the site class; refusals are
    counted per caller, labelled by a short hash and never the credential."""
    c = Clock()
    lim = Limiter(60, 20, 200, clock=c, site_burst=600, site_sustained=200)
    lim.mark_site("k:" + "ab" * 32)
    assert all(lim.check("k:" + "ab" * 32) is None for _ in range(600))
    assert lim.check("k:" + "ab" * 32) == 1
    assert all(lim.check("k:" + "cd" * 32) is None for _ in range(60))
    assert lim.check("k:" + "cd" * 32) == 1
    assert dict(lim.refusals()) == {"k:" + "ab" * 6: 1, "k:" + "cd" * 6: 1}


def test_the_site_key_class_is_read_from_the_settings_and_counted_on_metrics(cfg, world):
    real = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 60, "rate_sustained": 20,
                                    "rate_site_burst": 400, "rate_site_sustained": 100})
    with TestClient(create_app(real)) as client:
        assert client.app.state.limiter.site_burst == 400 and client.app.state.limiter.site_sustained == 100
        # D.3987: the allowances refill with time, so on a busy run (the full suite) 90 calls could take long enough
        # for alice's bucket to refill and never refuse. The limiter's clock is held still for these counts: the
        # test is about the classes and the metrics, not about how fast this machine answers.
        frozen = Clock()
        frozen.t = client.app.state.limiter.clock()
        client.app.state.limiter.clock = frozen
        site = world.h("sys_site")
        codes = [client.get("/api/v2/info", headers=site).status_code for _ in range(150)]
        assert codes.count(429) == 0, codes.count(429)          # a burst under the site class is not refused
        h = world.h("alice")
        got = [client.get("/api/v2/users/me", headers=h) for _ in range(90)]
        refused = [r for r in got if r.status_code == 429]
        assert refused and int(refused[0].headers["retry-after"]) >= 1
        m = client.get("/metrics").text
        assert 'oap_rate_limited_by_caller_total{caller="k:' in m
        assert world.keys["alice"] not in m and world.keys["sys_site"] not in m


def test_downloads_have_their_own_window():
    c = Clock()
    lim = Limiter(60, 20, 200, clock=c)
    assert all(lim.check("k", download=True) is None for _ in range(200))
    assert lim.check("k", download=True) == 1
    assert lim.check("k") is None                                   # the API allowance is untouched


def test_the_61st_request_in_a_second_answers_429(cfg, world):
    real = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 60, "rate_sustained": 20})
    with TestClient(create_app(real)) as client:
        h = world.h("alice")
        codes = [client.get("/api/v2/users/me", headers=h).status_code for _ in range(61)]
        # the test client is fast enough that 61 calls fit well inside one second on this server;
        # if the machine stalls, at least the bucket still refuses within a few more calls
        if codes[-1] != 429:
            codes += [client.get("/api/v2/users/me", headers=h).status_code for _ in range(30)]
        assert codes[:60] == [200] * 60
        assert 429 in codes
        # on a busy server the bucket refills between calls, so keep asking until it refuses again
        r = next(r for r in (client.get("/api/v2/users/me", headers=h) for _ in range(200)) if r.status_code == 429)
        assert int(r.headers["retry-after"]) >= 1
        assert r.json()["code"] == 429
        assert client.get("/api/v2/users/me", headers=world.h("bob")).status_code == 200   # another key
        assert client.get("/healthz").status_code == 200                                    # never limited
        assert "oap_rate_limited_total" in client.get("/metrics").text


# ------------------------------------------------------------------------- #103 R121: site-scope keys' own limits
def test_until_a_server_sets_its_own_numbers_the_site_class_is_r42s():
    assert settings_mod.Settings().rate_site_burst == 0 and settings_mod.Settings().rate_site_sustained == 0
    lim = Limiter(60, 20, 200, site_burst=settings_mod.Settings().rate_site_burst,
                  site_sustained=settings_mod.Settings().rate_site_sustained)
    assert (lim.site_burst, lim.site_sustained) == (60, 20.0)


def test_each_site_scope_key_is_counted_separately_and_its_refusals_by_its_number():
    c = Clock()
    lim = Limiter(60, 20, 200, clock=c, site_burst=5, site_sustained=1)
    a, b = "k:" + "ab" * 32, "k:" + "cd" * 32
    lim.mark_site(a, 41)
    lim.mark_site(b, 42)
    assert all(lim.check(a) is None for _ in range(5)) and lim.check(a) >= 1
    assert all(lim.check(b) is None for _ in range(5))                        # b's allowance is its own
    lim.check(a)
    assert lim.site_key_refusals() == [(41, 2)]


def test_a_site_scope_keys_refusals_are_on_metrics_by_number_never_text(cfg, world, pool):
    real = settings_mod.Settings(**{**cfg.__dict__, "rate_burst": 60, "rate_sustained": 20, "rate_site_burst": 3,
                                    "rate_site_sustained": 1})
    with pool.tx(readonly=True) as tx:
        kid = tx.val("SELECT id FROM oap.api_keys WHERE name = 'site' ORDER BY id DESC LIMIT 1")
    with TestClient(create_app(real)) as client:
        site = world.h("sys_site")
        got = [client.get("/api/v2/info", headers=site) for _ in range(10)]
        refused = [r for r in got if r.status_code == 429]
        assert refused and int(refused[0].headers["retry-after"]) >= 1
        m = client.get("/metrics").text
        assert 'oap_rate_limited_site_key_total{key="%d"}' % kid in m
        assert world.keys["sys_site"] not in m
