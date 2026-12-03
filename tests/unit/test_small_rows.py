# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives lists, compounds, people, settings and single sign-on through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names
"""Small faults that need no decision, written before the code (Charter 17.5). Whoever builds them builds these, or
changes this file and says why. Scratch databases only: one for this file from conftest, dropped when it finishes.

What was read on 2.x, the Compatibility API's reference, with GET and SELECT only, on 2026-11-02:
  * a list: limit=0 answers what no limit answers (20 of 20 experiments, 49 of 49 items), and so does limit=999999;
  * a list: offset=3 with no limit, and with limit=0, is ignored; offset=3 with limit=5 is honored;
  * a compound: molecular_weight is text, '58.08'. Its column is decimal(10,2), so an unset one is '0.00';
  * GET /users/me: 73 names. PREFERENCES and DEFAULT_ACCESS below are among them;
  * GET /info: ts_balance and ts_limit are numbers, 0 and 0 on that site, whose stored settings are 0 and 0;
  * a status or category list holds live rows only, on 2.x as on the platform. A retired row needs a new way to read it,
    so nothing here asks for one.

What was assumed, because it could not be read without a write. Each is a line to change here, with the reason:
  * A NUMBER TOO LONG FOR PYTHON'S DEFAULT. Nothing reachable today writes one, so it is planted directly. These tests ask
    that it costs one record's value at the worst, and never someone else's answer. How it reads is left open, apart
    from the record's own read still holding its digits.
  * A CHOICE THAT IS NOT TEXT reads by the rule a value reads by: nothing for null and blank, a list as its members joined
    by a comma and a space, anything else as its text.
  * THE DEPTH LIMIT is not a number here. A real answer must pass, and a deep one must stop while it is being read: 256
    elements built, at the most.
  * A VALUE FOR A PREFERENCE NOBODY STORED is left open. Only the name is asked for: limit_nb and scope_* need a sentence
    in the specification first, because a default the screens show and then save would become the person's own.
"""
import base64
import datetime as dt
import json
import os
import sys
import zlib
from urllib.parse import parse_qs, urlparse

import pg8000.converters
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import db, settings as settings_mod  # noqa: E402
from oap.auth import apikeys, saml, xmldsig  # noqa: E402
from oap.auth.saml import CODE_REDIRECT  # noqa: E402
from saml_idp_local import LocalIdP, make_keypair, write_keypair  # noqa: E402

LONG_NUMBER = "1" * 4301                # one digit past Python's default limit for turning text into a number
INT4 = 23                               # the database's type number for an integer

NOTIFY = ("comment_created", "event_deleted", "step_deadline", "user_created", "user_need_validation")
PREFERENCES = ("allow_untrusted", "always_show_owned", "append_pdfs", "cjk_fonts", "disable_shortcuts", "display_mode",
               "entrypoint", "inc_files_pdf", "lang", "last_seen_version", "limit_nb", "orderby", "pdf_format", "pdf_sig",
               "sc_create", "sc_edit", "sc_favorite", "sc_search", "sc_todo", "scheduler_layout", "scope_events",
               "scope_experiments", "scope_experiments_templates", "scope_items", "scope_items_types", "scope_teamgroups",
               "show_weekends", "sort", "theme_variant", "uploads_layout", "use_isodate", "use_markdown") + tuple(
                   "notif_" + n + tail for n in NOTIFY for tail in ("", "_email"))
DEFAULT_ACCESS = ("default_read_base", "default_read_base_human", "default_write_base", "default_write_base_human")


def _id(r):
    assert r.status_code == 201, r.text
    return int(r.headers["Location"].rstrip("/").rsplit("/", 1)[1])


def _record(client, h, title="a record", kind="experiments"):
    return _id(client.post("/api/v2/" + kind, json={"title": title}, headers=h))


def _plant(pool, eid, fields):
    """Metadata as the database would hold it, whatever a write would have made of it. Text, so a number stays whole."""
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET metadata = CAST(:m AS jsonb) WHERE kind_id = 1 AND id = :i", m=fields, i=eid)


def _ids(client, h, kind, **params):
    r = client.get("/api/v2/" + kind, params=params, headers=h)
    assert r.status_code == 200, r.text
    return [row["id"] for row in r.json()]


def _extra_field(client, h, name):
    r = client.get("/api/v2/oap/entries/extra-fields", headers=h)
    assert r.status_code == 200, r.text
    return next((f for f in r.json()["fields"] if f["name"] == name), None)


@pytest.fixture
def own_server(cfg):
    """A server of its own, so a connection a test puts out of step dies with that test and reaches no other."""
    from oap.main import create_app
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def long_number(client, world, pool):
    eid = _record(client, world.h("alice"), "holds a very long number")
    _plant(pool, eid, '{"extra_fields": {"Long": {"type": "number", "value": %s}, "Beside it": {"type": "text", "value": "kept"}}}'
           % LONG_NUMBER)
    yield eid
    _plant(pool, eid, "{}")


# ------------------------------------------------------------------------------------ a very long number
def test_a_very_long_number_does_not_stop_the_area(own_server, world, long_number):
    h = world.h("alice")
    assert _extra_field(own_server, h, "Beside it")["filled"] >= 1
    assert _extra_field(own_server, h, "Long")["filled"] == 1


def test_a_record_holding_a_very_long_number_still_reads(own_server, world, long_number):
    r = own_server.get("/api/v2/experiments/%d" % long_number, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert LONG_NUMBER in r.json()["metadata"]


def test_a_list_of_whole_records_still_reads_with_a_very_long_number_in_it(own_server, world, long_number):
    r = own_server.get("/api/v2/experiments", params={"limit": 1000, "full": 1}, headers=world.h("alice"))
    assert r.status_code == 200, r.text
    assert long_number in [row["id"] for row in r.json()]


def test_reading_that_record_refuses_nobody_else(own_server, world, long_number):
    """Reading it left a connection out of step, and the next person on that connection read as having no key."""
    own_server.get("/api/v2/experiments/%d" % long_number, headers=world.h("alice"))
    answers = [own_server.get("/api/v2/users/me", headers=world.h("bob")).status_code for _ in range(8)]
    assert answers == [200] * 8


def test_a_read_that_fails_midway_leaves_its_connection_in_step(cfg):
    """Whatever fails while a row is being read. With one connection, the next statement can only use that one."""
    def fails(_text):
        raise ValueError("this row cannot be read")

    one = db.Pool(cfg.db_params(), size=1)
    try:
        con, _ = one._get()
        reads_an_int = con.pg_types[INT4]
        con.pg_types[INT4] = fails
        one._put(con)
        with pytest.raises(ValueError):
            with one.tx(readonly=True) as tx:
                tx.val("SELECT 7")
        con.pg_types[INT4] = reads_an_int
        for n in range(1, 5):
            with one.tx(readonly=True) as tx:
                assert tx.val("SELECT %d" % n) == n
    finally:
        one.close()


@pytest.mark.parametrize("as_text", (True, False), ids=("as text", "as an object"))
def test_a_number_too_large_to_hold_is_refused_and_stored_nowhere(own_server, world, as_text):
    h = world.h("alice")
    eid = _record(own_server, h)
    fields = '{"extra_fields": {"Huge": {"type": "number", "value": 1e5000}}}'
    body = json.dumps({"metadata": fields}) if as_text else '{"metadata": %s}' % fields
    r = own_server.patch("/api/v2/experiments/%d" % eid, content=body, headers=dict(h, **{"Content-Type": "application/json"}))
    assert r.status_code == 400, r.text
    assert "Huge" not in str(own_server.get("/api/v2/experiments/%d" % eid, headers=h).json()["metadata"])


@pytest.mark.parametrize("sql", ("2026-11-02 03:04:05.123456+00", "2026-11-02 03:04:05.5+00", "2026-11-02 03:04:05+00", "0044-03-15 12:00:00+00"))
def test_a_time_reads_as_the_librarys_reader_would(pool, sql):
    with pool.tx(readonly=True) as tx:
        got, text = tx.one("SELECT CAST(:t AS timestamptz) AS got, CAST(CAST(:t AS timestamptz) AS text) AS text", t=sql).values()
    assert got == pg8000.converters.timestamptz_in(text)


# ------------------------------------------------------------------------------------ a declared choice
def test_a_choice_that_is_not_text_reads_as_a_value_reads(client, world, pool):
    h = world.h("alice")
    eid = _record(client, h, "a pick-list with odd choices")
    _plant(pool, eid, json.dumps({"extra_fields": {"Odd choices": {"type": "select", "value": "c",
                                                                   "options": [None, ["a", "b"], "c", "", 3, True]}}}))
    try:
        field = _extra_field(client, h, "Odd choices")
        assert set(field["teams"][0]["choices"]) == {"a, b", "c", "3", "True"}
    finally:
        _plant(pool, eid, "{}")


# ----------------------------------------------------------------------------------- a list's parameters
@pytest.mark.parametrize("kind", ("experiments", "items"))
def test_limit_zero_answers_what_no_limit_answers(client, world, kind):
    h = world.h("alice")
    for n in range(3):
        _record(client, h, "limit zero %d" % n, kind)
    assert _ids(client, h, kind, scope=1, limit=0) == _ids(client, h, kind, scope=1) != []


@pytest.mark.parametrize("kind", ("users", "compounds"))
def test_limit_zero_on_people_and_compounds_answers_what_no_limit_answers(client, world, kind):
    """As on a record list: limit=0 asks for no limit, and never for an empty page."""
    h = world.h("alice")
    if kind == "compounds":
        for n in range(2):
            _id(client.post("/api/v2/compounds", json={"name": "Limit zero %d" % n}, headers=h))
    def listed(**params):
        r = client.get("/api/v2/" + kind, params=params, headers=h)
        assert r.status_code == 200, r.text
        return [row["userid" if kind == "users" else "id"] for row in r.json()]
    assert listed(limit=0) == listed() != []


@pytest.mark.parametrize("kind", ("experiments", "items"))
@pytest.mark.parametrize("params",({"offset": 2}, {"offset": 2, "limit": 0}), ids=("no limit", "limit zero"))
def test_an_offset_with_no_limit_is_ignored(client, world, kind, params):
    h = world.h("alice")
    for n in range(4):
        _record(client, h, "an offset %d" % n, kind)
    assert _ids(client, h, kind, scope=1, **params) == _ids(client, h, kind, scope=1) != []


def test_an_offset_with_a_limit_still_counts(client, world):
    h = world.h("alice")
    for n in range(4):
        _record(client, h, "a page %d" % n)
    everything = _ids(client, h, "experiments", scope=1)
    assert _ids(client, h, "experiments", scope=1, limit=2, offset=1) == everything[1:3]


# ---------------------------------------------------------------------------------- a compound's weight
def test_a_molecular_weight_reads_as_text_with_two_places(client, world):
    h = world.h("alice")
    weighed = _id(client.post("/api/v2/compounds", json={"name": "Acetone", "molecular_weight": 58.08}, headers=h))
    unset = _id(client.post("/api/v2/compounds", json={"name": "Nothing set"}, headers=h))
    assert client.get("/api/v2/compounds/%d" % weighed, headers=h).json()["molecular_weight"] == "58.08"
    assert client.get("/api/v2/compounds/%d" % unset, headers=h).json()["molecular_weight"] == "0.00"
    rows = {c["id"]: c["molecular_weight"] for c in client.get("/api/v2/compounds", params={"limit": 100}, headers=h).json()}
    assert (rows[weighed], rows[unset]) == ("58.08", "0.00")


# --------------------------------------------------------------------------------------- a person's answer
def test_a_person_with_nothing_stored_still_answers_every_preference_name(client, world):
    me = client.get("/api/v2/users/me", headers=world.h("bob")).json()
    assert sorted(set(PREFERENCES) - set(me)) == []


def test_a_person_answers_their_default_access_by_base_as_well(client, world):
    me = client.get("/api/v2/users/me", headers=world.h("bob")).json()
    assert sorted(set(DEFAULT_ACCESS) - set(me)) == []


def test_a_preference_a_person_stores_is_the_one_they_read(client, world):
    h = world.h("alice")
    assert client.patch("/api/v2/users/me", json={"sc_create": "x"}, headers=h).status_code == 200
    assert client.get("/api/v2/users/me", headers=h).json()["sc_create"] == "x"


# --------------------------------------------------------------------------------- the site's information
def test_the_site_information_reads_the_stored_timestamp_allowance(client, world):
    sys_h, h = world.h("sys"), world.h("alice")
    assert client.patch("/api/v2/config", json={"ts_limit": "100", "ts_balance": "7"}, headers=sys_h).status_code < 300
    try:
        info = client.get("/api/v2/info", headers=h).json()
        assert (info["ts_limit"], info["ts_balance"]) == (100, 7)
    finally:
        client.patch("/api/v2/config", json={"ts_limit": "0", "ts_balance": "0"}, headers=sys_h)


# ------------------------------------------------------------------------------------------- forcing a lock
def test_a_site_administrator_outside_the_team_cannot_force_a_lock(client, world):
    h = world.h("alice")
    eid = _record(client, h, "a site administrator can read this one")
    url = "/api/v2/experiments/%d" % eid
    assert client.patch(url, json={"canread": {"base": 40}}, headers=h).status_code == 200
    assert client.get(url, headers=world.h("sys")).status_code == 200      # readable, so a refusal is about the lock
    r = client.patch(url, json={"action": "forcelock"}, headers=world.h("sys"))
    assert r.status_code == 403, r.text
    assert client.get(url, headers=h).json()["locked"] == 0


def test_an_admin_of_the_team_forces_it_either_way(client, world):
    url = "/api/v2/experiments/%d" % _record(client, world.h("alice"), "the team's admin may")
    h = world.h("admin")
    assert client.patch(url, json={"action": "forcelock"}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["locked"] == 1
    assert client.patch(url, json={"action": "forceunlock"}, headers=h).status_code == 200
    assert client.get(url, headers=h).json()["locked"] == 0


# ------------------------------------------------------------------------------------------ a record's history
def test_history_copied_from_2x_keeps_its_own_date(client, world, pool):
    h = world.h("alice")
    eid = _record(client, h, "with history from before")
    with pool.tx() as tx:
        rid = tx.val("SELECT rid FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)
        tx.val("SELECT oap.audit_append(CAST(:p AS jsonb))",
               p=json.dumps({"actor_kind": "system", "category": "record.update", "kind_id": 1, "record_id": eid, "rid": rid,
                             "target": "status", "new_value": "5", "origin": "2x-import",
                             "orig_at": "2024-03-05T15:00:00+00:00"}))
    paged = client.get("/api/v2/oap/entries/%d/changelog" % eid, headers=h).json()["entries"]
    whole = client.get("/api/v2/experiments/%d" % eid, headers=h).json()["changelog"]
    for entries in (paged, whole):
        copied = next(e for e in entries if e["origin"] == "2x-import")
        assert copied["created_at"].startswith("2024-03-05"), copied
        assert next(e for e in entries if e["origin"] != "2x-import")["created_at"][:4] != "2024"


@pytest.mark.parametrize("limit", (-2, -5, -1000))
def test_a_history_page_with_a_limit_below_minus_one_answers_400(client, world, limit):
    """A negative limit used to answer a short page without saying so; below -1 it is refused, as a list's is."""
    h = world.h("alice")
    eid = _record(client, h, "history limit %d" % limit)
    for n in range(3):
        client.patch("/api/v2/experiments/%d" % eid, json={"title": "history limit %d %d" % (limit, n)}, headers=h)
    r = client.get("/api/v2/oap/entries/%d/changelog" % eid, params={"limit": limit}, headers=h)
    assert r.status_code == 400, r.text
    assert len(client.get("/api/v2/oap/entries/%d/changelog" % eid, headers=h).json()["entries"]) >= 4


def _history(client, h, eid, **params):
    return client.get("/api/v2/oap/entries/%d/changelog" % eid, params=params, headers=h)


@pytest.mark.parametrize("changes", (0, 3), ids=("one entry", "four entries"))
def test_a_history_page_with_limit_zero_answers_what_no_limit_answers(client, world, changes):
    """As on a record list: limit=0 asks for no limit. It used to answer 500 on any record with history."""
    h = world.h("alice")
    eid = _record(client, h, "history zero %d" % changes)
    for n in range(changes):
        client.patch("/api/v2/experiments/%d" % eid, json={"title": "history zero %d %d" % (changes, n)}, headers=h)
    r = _history(client, h, eid, limit=0)
    assert r.status_code == 200, r.text
    assert r.json() == _history(client, h, eid).json()
    assert len(r.json()["entries"]) == changes + 1


@pytest.mark.parametrize("changes", (0, 3), ids=("one entry", "four entries"))
def test_a_history_page_with_limit_minus_one_answers_400_not_500(client, world, changes):
    """-1 used to answer 500 on a record with one entry, and to drop the newest-but-last entry on any other. A history
    page is the platform's own read, not a Compatibility API list, so a list's limit=-1 (everything up to 10,000) is not
    its: its range starts at 0, and -1 is refused."""
    h = world.h("alice")
    eid = _record(client, h, "history minus one %d" % changes)
    for n in range(changes):
        client.patch("/api/v2/experiments/%d" % eid, json={"title": "history minus one %d %d" % (changes, n)}, headers=h)
    r = _history(client, h, eid, limit=-1)
    assert r.status_code == 400, r.text
    assert "limit" in r.json()["message"]


@pytest.mark.parametrize("limit", (1001, 5000, 10001))
def test_a_history_page_above_its_maximum_answers_400_not_a_cut_page(client, world, limit):
    """Above 1,000 a page used to be cut to 1,000 without saying so; it is refused, and 1,000 still reads."""
    h = world.h("alice")
    eid = _record(client, h, "history over %d" % limit)
    r = _history(client, h, eid, limit=limit)
    assert r.status_code == 400, r.text
    assert "1000" in r.json()["message"]
    assert _history(client, h, eid, limit=1000).status_code == 200


def test_a_history_page_still_pages_with_a_limit_in_range(client, world):
    h = world.h("alice")
    eid = _record(client, h, "history paged")
    for n in range(3):
        client.patch("/api/v2/experiments/%d" % eid, json={"title": "history paged %d" % n}, headers=h)
    first = _history(client, h, eid, limit=1).json()
    assert len(first["entries"]) == 1 and first["next"]
    rest = _history(client, h, eid, limit=1000, cursor=first["next"]).json()
    assert [e["id"] for e in first["entries"] + rest["entries"]] == [e["id"] for e in _history(client, h, eid).json()["entries"]]
    assert rest["next"] is None


def test_extra_field_names_with_limit_zero_answer_what_no_limit_answers(client, world, pool):
    """As on a record list: limit=0 asks for no limit. It used to answer an empty list."""
    h = world.h("alice")
    eid = _record(client, h, "extra field names")
    _plant(pool, eid, json.dumps({"extra_fields": {"Limit zero key": {"type": "text", "value": "x"}}}))
    def names(**params):
        r = client.get("/api/v2/extra_fields_keys", params=params, headers=h)
        assert r.status_code == 200, r.text
        return [row["extra_fields_key"] for row in r.json()]
    assert names(limit=0) == names() != []
    assert "Limit zero key" in names(limit=0)


# ------------------------------------------------------------------------------------------------ deep XML
def _deep(levels):
    return ("<a>" * levels + "</a>" * levels).encode("ascii")


BASE = "https://testserver"
SP_ENTITY = BASE + "/auth/saml/metadata"
ACS = BASE + "/auth/saml/acs"


@pytest.fixture(scope="module")
def sso(cfg, scratchdb, pool, world, tmp_path_factory):
    """A browser's view of a server with single sign-on set up, and the test's identity provider."""
    t = tmp_path_factory.mktemp("small-sso")
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(t, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(t / "pepper"),
                              files_root=str(t / "files"), base_url=BASE, timezone="America/Chicago", pool_size=4,
                              rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    idp = LocalIdP()
    with pool.tx() as tx:
        idp.install(tx, binding=CODE_REDIRECT)
    from oap.main import create_app
    return create_app(c), idp


def _started(app):
    b = TestClient(app, base_url=BASE, follow_redirects=False, raise_server_exceptions=False)
    r = b.get("/auth/saml/login")
    assert r.status_code == 302, r.text
    return b, xmldsig.parse(saml.inflate(parse_qs(urlparse(r.headers["location"]).query)["SAMLRequest"][0])).get("ID")


def test_deep_xml_is_an_xml_refusal():
    with pytest.raises(xmldsig.XMLError):
        xmldsig.parse(_deep(5000))


def test_deep_xml_stops_before_the_cost(monkeypatch):
    """Refused while reading, not after building the whole tree."""
    built = []
    real = xmldsig.Element

    class Counted(real):
        __slots__ = ()

        def __init__(self, *a):
            built.append(1)
            super().__init__(*a)

    monkeypatch.setattr(xmldsig, "Element", Counted)
    try:
        xmldsig.parse(_deep(xmldsig.MAX_BYTES // 7))
    except (xmldsig.XMLError, RecursionError):
        pass
    assert len(built) <= 256, "%d elements were built before the document was refused" % len(built)


def test_a_deep_sign_in_answer_is_refused_and_is_no_server_fault(sso):
    app, _idp = sso
    b, rid = _started(app)
    r = b.post("/auth/saml/acs", data={"SAMLResponse": base64.b64encode(_deep(5000)).decode(), "RelayState": rid})
    assert r.status_code == 400, r.text
    assert "oap_session" not in r.headers.get("set-cookie", "")


def test_a_deep_sign_out_message_is_refused_and_is_no_server_fault(sso):
    app, _idp = sso
    b = TestClient(app, base_url=BASE, follow_redirects=False, raise_server_exceptions=False)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    r = b.get("/auth/saml/sls", params={"SAMLRequest": base64.b64encode(c.compress(_deep(5000)) + c.flush()).decode()})
    assert r.status_code == 400, r.text


def test_a_real_sign_in_answer_is_not_too_deep(sso):
    app, idp = sso
    b, rid = _started(app)
    now = dt.datetime.now(dt.timezone.utc)
    xml_text = idp.response(sp_entity=SP_ENTITY, acs_url=ACS, in_response_to=rid, now=now, raw=True)
    assert xmldsig.parse(xml_text).local == "Response"
    r = b.post("/auth/saml/acs", data={"SAMLResponse": base64.b64encode(xml_text.encode()).decode(), "RelayState": rid})
    assert r.status_code == 302, r.text
