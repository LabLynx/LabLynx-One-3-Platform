# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A time zone per person (work list D.5152; John Jones, Home 1380 q743, 2026-12-10; #103 v44 R113 (6) drafted).

A person chooses their own time zone (their preference time_zone, PATCH /users/me), only for themselves, as an IANA name;
blank or null takes it away, and the installation's zone applies again. What the API answers is unchanged: times are
still written in the installation's zone, and stored UTC. A record's PDF made for a person shows its times in that
person's zone, with the zone named. Scratch databases only (conftest)."""
import datetime as dt
import io
from zoneinfo import ZoneInfo

from oap import timefmt


def _pages(data):
    import pypdf
    return "\n".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(data)).pages)


def _me(client, world, who="alice"):
    r = client.get("/api/v2/users/me", headers=world.h(who))
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------------------------------------------ the preference
def test_a_person_sets_reads_and_clears_their_own_time_zone(client, world, pool):
    try:
        r = client.patch("/api/v2/users/me", json={"time_zone": "Europe/Berlin"}, headers=world.h("alice"))
        assert r.status_code == 200, r.text
        assert r.json()["time_zone"] == "Europe/Berlin"
        assert _me(client, world)["time_zone"] == "Europe/Berlin"
        with pool.tx(readonly=True) as tx:
            got = tx.all("SELECT target, new_value FROM oap.audit_events WHERE category = 'user.update' "
                         "AND target = 'prefs.time_zone' ORDER BY id")
        assert got and got[-1]["target"] == "prefs.time_zone"
        # blank takes it away: the installation's zone applies again
        assert client.patch("/api/v2/users/me", json={"time_zone": ""}, headers=world.h("alice")).status_code == 200
        assert _me(client, world).get("time_zone") is None
        assert client.patch("/api/v2/users/me", json={"time_zone": "Asia/Kolkata"}, headers=world.h("alice")).status_code == 200
        assert client.patch("/api/v2/users/me", json={"time_zone": None}, headers=world.h("alice")).status_code == 200
        assert _me(client, world).get("time_zone") is None
    finally:
        client.patch("/api/v2/users/me", json={"time_zone": None}, headers=world.h("alice"))


def test_a_name_that_is_not_a_time_zone_is_refused_and_nothing_changes(client, world):
    client.patch("/api/v2/users/me", json={"time_zone": "America/Chicago"}, headers=world.h("alice"))
    try:
        for bad in ("Mars/Olympus_Mons", "CST6", "../etc/passwd", 5, "america/chicago"):
            r = client.patch("/api/v2/users/me", json={"time_zone": bad}, headers=world.h("alice"))
            assert r.status_code == 400, (bad, r.text)
            assert "time_zone" in r.text
        assert _me(client, world)["time_zone"] == "America/Chicago"
    finally:
        client.patch("/api/v2/users/me", json={"time_zone": None}, headers=world.h("alice"))


def test_only_the_person_sets_their_time_zone(client, world):
    alice = world.users["alice"]
    for who in ("admin", "sys"):
        r = client.patch("/api/v2/users/%d" % alice, json={"time_zone": "Asia/Tokyo"}, headers=world.h(who))
        assert r.status_code == 403, (who, r.text)
    assert _me(client, world).get("time_zone") is None


def test_the_api_still_answers_times_in_the_installations_zone(client, world):
    before = client.get("/api/v2/users/me", headers=world.h("alice")).json()["created_at"]
    client.patch("/api/v2/users/me", json={"time_zone": "Asia/Tokyo"}, headers=world.h("alice"))
    try:
        assert client.get("/api/v2/users/me", headers=world.h("alice")).json()["created_at"] == before
        assert client.get("/api/v2/info", headers=world.h("alice")).json()["timezone"] == "America/Chicago"
    finally:
        client.patch("/api/v2/users/me", json={"time_zone": None}, headers=world.h("alice"))


# ------------------------------------------------------------------------------------------------ the helpers
def test_shown_converts_site_time_to_the_persons_zone_and_names_it():
    old = timefmt.zone()
    timefmt.set_zone("America/Chicago")
    try:
        berlin, chicago, kolkata, utc = (ZoneInfo(z) for z in ("Europe/Berlin", "America/Chicago", "Asia/Kolkata", "UTC"))
        assert timefmt.shown("2026-01-15 06:00:00", berlin) == "2026-01-15 13:00 GMT+1"
        assert timefmt.shown("2026-07-15 07:00:00", berlin) == "2026-07-15 14:00 GMT+2"            # both sides in summer time
        assert timefmt.shown("2026-03-10 07:00:00", berlin) == "2026-03-10 13:00 GMT+1"            # Chicago moved, Berlin not yet
        assert timefmt.shown("2026-01-15 06:00:00", chicago) == "2026-01-15 06:00 CST"
        assert timefmt.shown("2026-07-15 06:00:00", chicago) == "2026-07-15 06:00 CDT"
        assert timefmt.shown("2026-01-15 23:00:00", kolkata) == "2026-01-16 10:30 GMT+5:30"        # the next day there
        assert timefmt.shown("2026-01-15T12:00:00Z", utc) == "2026-01-15 12:00 UTC"
        assert timefmt.shown(dt.datetime(2026, 1, 15, 12, tzinfo=dt.timezone.utc), chicago, seconds=True) == "2026-01-15 06:00:00 CST"
        for same in ("2026-01-15", "", None, "not a time"):                                       # a date has no zone
            assert timefmt.shown(same, berlin) == same
    finally:
        timefmt.set_zone(old.key)


def test_zone_names_follow_one_rule():
    when = dt.datetime(2026, 1, 15, 12, tzinfo=dt.timezone.utc)
    assert [timefmt.zone_label(ZoneInfo(z), when) for z in (
        "America/Chicago", "Pacific/Honolulu", "UTC", "Europe/London", "Europe/Berlin", "Asia/Kathmandu", "America/Sao_Paulo")] \
        == ["CST", "HST", "UTC", "GMT", "GMT+1", "GMT+5:45", "GMT-3"]


def test_person_zone_falls_back_to_the_installations():
    assert timefmt.person_zone({}) is timefmt.zone()
    assert timefmt.person_zone({"time_zone": "Nowhere/Else"}) is timefmt.zone()
    assert timefmt.person_zone({"time_zone": "Asia/Tokyo"}).key == "Asia/Tokyo"


# ------------------------------------------------------------------------------------------------ a record's PDF
def test_a_records_pdf_shows_times_in_the_readers_zone_and_names_it(client, world):
    r = client.post("/api/v2/experiments", json={"title": "Zone PDF"}, headers=world.h("alice"))
    assert r.status_code == 201, r.text
    eid = int(r.headers["location"].rsplit("/", 1)[-1])
    rec = client.get("/api/v2/experiments/%d" % eid, headers=world.h("alice")).json()
    site = timefmt.parse_datetime(rec["created_at"])                          # as the API writes it: Chicago time
    want_chi = timefmt.shown(rec["created_at"], ZoneInfo("America/Chicago"), seconds=True)
    want_tok = timefmt.shown(rec["created_at"], ZoneInfo("Asia/Tokyo"), seconds=True)
    assert want_chi != want_tok and site.tzinfo is not None
    pdf = client.get("/api/v2/experiments/%d" % eid, params={"format": "pdf"}, headers=world.h("alice"))
    assert pdf.status_code == 200
    assert want_chi in _pages(pdf.content)                                     # no choice: the installation's zone, named
    client.patch("/api/v2/users/me", json={"time_zone": "Asia/Tokyo"}, headers=world.h("alice"))
    try:
        text = _pages(client.get("/api/v2/experiments/%d" % eid, params={"format": "pdf"}, headers=world.h("alice")).content)
        assert want_tok in text and want_chi not in text
    finally:
        client.patch("/api/v2/users/me", json={"time_zone": None}, headers=world.h("alice"))
